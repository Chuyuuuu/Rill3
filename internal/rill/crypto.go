package rill

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	randv2 "math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/cpuid/v2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	ProtoVersion byte = 2

	PktTypeClientHello byte = 0x10
	PktTypeServerHello byte = 0x20
	PktTypeLaneJoin    byte = 0x30
	PktTypeData        byte = 0x40
	PktTypeLaneAck     byte = 0x50
	PktTypePQClientKey byte = 0x60 // ML-KEM-768 encapsulation key for UPGen UDP hybrid PQ upgrade
	PktTypePQServerCT  byte = 0x70 // ML-KEM-768 ciphertext reply for UPGen UDP hybrid PQ upgrade

	CipherAuto             byte = 0
	CipherAES128GCM        byte = 1
	CipherChaCha20Poly1305 byte = 2

	rekeyPacketLimit uint64        = 1 << 24 // ~20 GiB per phase
	rekeyTimeLimit   time.Duration = 10 * time.Minute
	replayWindowBits               = 16384
)

var (
	be         = binary.BigEndian
	errCrypto  = errors.New("rill: authentication failed")
	errWire    = errors.New("rill: malformed wire frame")
	errVersion = errors.New("rill: unsupported protocol version")
)

// Generate creates an Ed25519 keypair and self-signed certificate for "client" or "server"
// in dir. Only the public .crt files need to be exchanged between peers.
func Generate(dir, role string) error {
	if role != "client" && role != "server" {
		return errors.New("role must be client or server")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return err
	}
	usage := x509.ExtKeyUsageClientAuth
	if role == "server" {
		usage = x509.ExtKeyUsageServerAuth
	}
	name := role + ".rill.invalid"
	cert := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		return err
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	for _, item := range []struct {
		ext, kind string
		data      []byte
	}{{".key", "PRIVATE KEY", key}, {".crt", "CERTIFICATE", der}} {
		f, err := os.OpenFile(filepath.Join(dir, role+item.ext), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		err = pem.Encode(f, &pem.Block{Type: item.kind, Bytes: item.data})
		e := f.Close()
		if err != nil {
			return err
		}
		if e != nil {
			return e
		}
	}
	return nil
}

// Identity holds Ed25519 keys loaded from the existing Rill identity directory,
// plus derived shared obfuscation and header-protection keys.
type Identity struct {
	Server    bool
	LocalPriv ed25519.PrivateKey
	LocalPub  ed25519.PublicKey
	PeerPub   ed25519.PublicKey
	PSK       string
	ObfsKey   [32]byte
	HPBlock   cipher.Block

	tlsCertMu sync.Mutex
	tlsCerts  map[string][]byte // cached self-signed X.509 DER cert per SNI for standard TLS 1.3
	upgenProf atomic.Pointer[upgenProfile]
}

// LoadIdentity loads client/server Ed25519 certificates and private key from dir.
// It is directly compatible with files produced by `rill keygen`.
func LoadIdentity(dir string, server bool, psk string) (*Identity, error) {
	me, peer := "client", "server"
	if server {
		me, peer = peer, me
	}
	keyPath := filepath.Join(dir, me+".key")
	st, err := os.Stat(keyPath)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("unsafe permissions on %s.key", me)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("invalid private key PEM")
	}
	rawKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := rawKey.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("expected Ed25519 private key")
	}
	peerPub, err := loadCertPub(filepath.Join(dir, peer+".crt"))
	if err != nil {
		return nil, err
	}
	localPub, err := loadCertPub(filepath.Join(dir, me+".crt"))
	if err != nil {
		return nil, err
	}
	if !localPub.Equal(priv.Public()) {
		return nil, errors.New("local certificate does not match private key")
	}
	return NewIdentityFromKeys(server, priv, peerPub, psk)
}

func loadCertPub(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("expected Ed25519 certificate")
	}
	return pub, nil
}

var ed25519FieldPrime = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

// ed25519PrivToX25519 derives the clamped Curve25519 scalar from an Ed25519 private key (RFC 8032/7748).
func ed25519PrivToX25519(priv ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errCrypto
	}
	h := sha512.Sum512(priv.Seed())
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return ecdh.X25519().NewPrivateKey(h[:32])
}

// ed25519PubToX25519 maps an Ed25519 Edwards public key to its Montgomery Curve25519 u-coordinate:
// u = (1 + y) * (1 - y)^(-1) mod (2^255 - 19).
func ed25519PubToX25519(pub ed25519.PublicKey) (*ecdh.PublicKey, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errCrypto
	}
	var yLE, yBE [32]byte
	copy(yLE[:], pub)
	yLE[31] &^= 0x80 // strip x sign bit
	for i := range 32 {
		yBE[i] = yLE[31-i]
	}
	y := new(big.Int).SetBytes(yBE[:])
	if y.Cmp(ed25519FieldPrime) >= 0 {
		return nil, errCrypto
	}
	one := big.NewInt(1)
	if y.Cmp(one) == 0 {
		return nil, errCrypto
	}
	num := new(big.Int).Add(one, y)
	num.Mod(num, ed25519FieldPrime)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, ed25519FieldPrime)
	inv := new(big.Int).ModInverse(den, ed25519FieldPrime)
	if inv == nil {
		return nil, errCrypto
	}
	u := new(big.Int).Mul(num, inv)
	u.Mod(u, ed25519FieldPrime)
	var uBE, uLE [32]byte
	u.FillBytes(uBE[:])
	for i := range 32 {
		uLE[i] = uBE[31-i]
	}
	return ecdh.X25519().NewPublicKey(uLE[:])
}

// NewIdentityFromKeys builds an Identity directly from raw Ed25519 keys.
// ObfsKey and Header-Protection keys are derived from a Static-Static X25519 DH shared secret
// between the local private key and peer public key (+ optional PSK), so leaking both public
// certificates (.crt) NEVER allows an attacker to strip Header Protection or decrypt handshakes.
func NewIdentityFromKeys(server bool, localPriv ed25519.PrivateKey, peerPub ed25519.PublicKey, psk string) (*Identity, error) {
	localPub := localPriv.Public().(ed25519.PublicKey)
	serverPub, clientPub := peerPub, localPub
	if server {
		serverPub, clientPub = localPub, peerPub
	}
	xPriv, err := ed25519PrivToX25519(localPriv)
	if err != nil {
		return nil, err
	}
	peerXPub, err := ed25519PubToX25519(peerPub)
	if err != nil {
		return nil, err
	}
	staticSS, err := xPriv.ECDH(peerXPub)
	if err != nil {
		return nil, err
	}

	info := make([]byte, 0, 16+len(serverPub)+len(clientPub)+1+len(psk))
	info = append(info, "rill-v2-obfs-v2"...)
	info = append(info, serverPub...)
	info = append(info, clientPub...)
	if psk != "" {
		info = append(info, 0)
		info = append(info, psk...)
	}
	obfsSlice, err := hkdf.Key(sha256.New, staticSS, []byte("rill-v2-static-dh"), string(info), 32)
	if err != nil {
		return nil, err
	}
	var obfs [32]byte
	copy(obfs[:], obfsSlice)
	hpKey, err := hkdfExpand(obfs[:], nil, "rill-v2-hp", 16)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	return &Identity{
		Server:    server,
		LocalPriv: localPriv,
		LocalPub:  localPub,
		PeerPub:   peerPub,
		PSK:       psk,
		ObfsKey:   obfs,
		HPBlock:   blk,
	}, nil
}

// PreferredCipher selects AES-128-GCM on CPUs with hardware AES, otherwise ChaCha20-Poly1305.
func PreferredCipher(requested byte) byte {
	switch requested {
	case CipherAES128GCM, CipherChaCha20Poly1305:
		return requested
	default:
		if cpuid.CPU.Supports(cpuid.AESNI) || cpuid.CPU.Supports(cpuid.AESARM) {
			return CipherAES128GCM
		}
		return CipherChaCha20Poly1305
	}
}

func makeAEAD(cipherID byte, key []byte) (cipher.AEAD, error) {
	switch cipherID {
	case CipherAES128GCM:
		b, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	case CipherChaCha20Poly1305:
		return chacha20poly1305.New(key[:32])
	default:
		return nil, errWire
	}
}

func hkdfExpand(secret, salt []byte, info string, length int) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, info, length)
}

// MaskHeader applies or removes QUIC-style header protection on bytes [0..12]
// using the 16-byte AEAD tag at the end of the datagram as the uniformly random sample.
func (id *Identity) MaskHeader(pkt []byte) {
	if len(pkt) < WireOverhead {
		return
	}
	var mask [16]byte
	id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	for i := range WireHeaderLen {
		pkt[i] ^= mask[i]
	}
}

// UnmaskHeaderInto copies the first 13 header bytes unmasked without mutating pkt.
func (id *Identity) UnmaskHeaderInto(pkt []byte, hdr *[WireHeaderLen]byte) bool {
	if len(pkt) < WireOverhead {
		return false
	}
	var mask [16]byte
	id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	for i := range WireHeaderLen {
		hdr[i] = pkt[i] ^ mask[i]
	}
	return true
}

// --- Pure-UDP Handshake (1-RTT, Zero Amplification, Active-Probe Silent Drop) ---

type ClientHello struct {
	Cipher    byte
	Lanes     byte
	Timestamp int64
	ClientPub [32]byte
	Salt      [12]byte
	Sig       [ed25519.SignatureSize]byte
}

type ServerHello struct {
	Cipher    byte
	SessionID uint64
	LaneToken uint64
	ServerPub [32]byte
	Sig       [ed25519.SignatureSize]byte
}

func (id *Identity) handshakeAEAD(salt []byte, label string) (cipher.AEAD, error) {
	key, err := hkdfExpand(id.ObfsKey[:], salt, label, 32)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

// SealClientHello builds a header-masked, AEAD-authenticated, randomly padded ClientHello.
func (id *Identity) SealClientHello(dst []byte, ephem *ecdh.PrivateKey, cipherID, lanes byte) ([]byte, [12]byte, error) {
	return id.SealClientHelloMin(dst, ephem, cipherID, lanes, 0)
}

// SealClientHelloMin builds a ClientHello padded to at least minWireLen bytes (used by CoverQUIC
// to satisfy the RFC 9000 mandatory >= 1200-byte QUIC Initial datagram size).
func (id *Identity) SealClientHelloMin(dst []byte, ephem *ecdh.PrivateKey, cipherID, lanes byte, minWireLen int) ([]byte, [12]byte, error) {
	var salt [12]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, salt, err
	}
	now := time.Now().Unix()
	pubBytes := ephem.PublicKey().Bytes()

	// Sign (version, cipher, lanes, timestamp, salt, clientPub) with client Ed25519 key.
	var transcript [1 + 1 + 1 + 8 + 12 + 32]byte
	transcript[0] = ProtoVersion
	transcript[1] = cipherID
	transcript[2] = lanes
	be.PutUint64(transcript[3:11], uint64(now))
	copy(transcript[11:23], salt[:])
	copy(transcript[23:55], pubBytes)
	sig := ed25519.Sign(id.LocalPriv, transcript[:])

	// Random padding 40..152 bytes (strictly >= ServerHello max size -> zero amplification invariant,
	// expanded cleanly when minWireLen is requested for QUIC Initial).
	var padRand [1]byte
	_, _ = rand.Read(padRand[:])
	padLen := 40 + int(padRand[0]%113)
	baseWire := WireHeaderLen + 1 + 1 + 1 + 8 + 32 + ed25519.SignatureSize + 2 + WireTagLen
	if minWireLen > baseWire {
		extra := minWireLen - baseWire
		padLen = extra + int(padRand[0]%81)
	}

	plainLen := 1 + 1 + 1 + 8 + 32 + ed25519.SignatureSize + 2 + padLen
	if len(dst) < WireHeaderLen+plainLen+WireTagLen {
		return nil, salt, errWire
	}
	hdr := dst[:WireHeaderLen]
	copy(hdr[:8], salt[:8])
	hdr[8] = PktTypeClientHello
	copy(hdr[9:13], salt[8:12])

	plain := make([]byte, plainLen)
	plain[0] = ProtoVersion
	plain[1] = cipherID
	plain[2] = lanes
	be.PutUint64(plain[3:11], uint64(now))
	copy(plain[11:43], pubBytes)
	copy(plain[43:43+ed25519.SignatureSize], sig)
	be.PutUint16(plain[43+ed25519.SignatureSize:45+ed25519.SignatureSize], uint16(padLen))
	_, _ = rand.Read(plain[45+ed25519.SignatureSize:])

	aead, err := id.handshakeAEAD(salt[:], "rill-v2-ch")
	if err != nil {
		return nil, salt, err
	}
	pkt := aead.Seal(hdr, salt[:], plain, hdr)
	id.MaskHeader(pkt)
	return pkt, salt, nil
}

// OpenClientHello verifies and parses a ClientHello (caller already unmasked hdr).
func (id *Identity) OpenClientHello(pkt []byte, hdr *[WireHeaderLen]byte) (ClientHello, error) {
	var ch ClientHello
	if len(pkt) < WireHeaderLen+1+1+1+8+32+ed25519.SignatureSize+2+WireTagLen {
		return ch, errCrypto
	}
	copy(ch.Salt[:8], hdr[:8])
	copy(ch.Salt[8:12], hdr[9:13])
	aead, err := id.handshakeAEAD(ch.Salt[:], "rill-v2-ch")
	if err != nil {
		return ch, err
	}
	plain, err := aead.Open(nil, ch.Salt[:], pkt[WireHeaderLen:], hdr[:])
	if err != nil {
		return ch, errCrypto
	}
	if len(plain) < 45+ed25519.SignatureSize || plain[0] != ProtoVersion {
		return ch, errVersion
	}
	ch.Cipher = plain[1]
	ch.Lanes = plain[2]
	ch.Timestamp = int64(be.Uint64(plain[3:11]))
	delta := time.Now().Unix() - ch.Timestamp
	if delta < -300 || delta > 300 {
		return ch, errCrypto
	}
	copy(ch.ClientPub[:], plain[11:43])
	copy(ch.Sig[:], plain[43:43+ed25519.SignatureSize])
	padLen := int(be.Uint16(plain[43+ed25519.SignatureSize : 45+ed25519.SignatureSize]))
	if 45+ed25519.SignatureSize+padLen != len(plain) {
		return ch, errWire
	}
	var transcript [55]byte
	transcript[0] = ProtoVersion
	transcript[1] = ch.Cipher
	transcript[2] = ch.Lanes
	be.PutUint64(transcript[3:11], uint64(ch.Timestamp))
	copy(transcript[11:23], ch.Salt[:])
	copy(transcript[23:55], ch.ClientPub[:])
	if !ed25519.Verify(id.PeerPub, transcript[:], ch.Sig[:]) {
		return ch, errCrypto
	}
	return ch, nil
}

// SealServerHello constructs the ServerHello response bound to ClientHello's salt.
func (id *Identity) SealServerHello(dst []byte, ch ClientHello, ephem *ecdh.PrivateKey, cipherID byte, sessionID, laneToken uint64) ([]byte, error) {
	pubBytes := ephem.PublicKey().Bytes()
	var transcript [1 + 1 + 8 + 8 + 12 + 32 + 32]byte
	transcript[0] = ProtoVersion
	transcript[1] = cipherID
	be.PutUint64(transcript[2:10], sessionID)
	be.PutUint64(transcript[10:18], laneToken)
	copy(transcript[18:30], ch.Salt[:])
	copy(transcript[30:62], ch.ClientPub[:])
	copy(transcript[62:94], pubBytes)
	sig := ed25519.Sign(id.LocalPriv, transcript[:])

	var padRand [1]byte
	_, _ = rand.Read(padRand[:])
	padLen := 8 + int(padRand[0]%24) // small padding; total <= ClientHello (0 amplification)

	plainLen := 1 + 1 + 8 + 8 + 32 + ed25519.SignatureSize + 2 + padLen
	if len(dst) < WireHeaderLen+plainLen+WireTagLen {
		return nil, errWire
	}
	hdr := dst[:WireHeaderLen]
	copy(hdr[:8], ch.Salt[:8])
	hdr[8] = PktTypeServerHello
	copy(hdr[9:13], ch.Salt[8:12])

	plain := make([]byte, plainLen)
	plain[0] = ProtoVersion
	plain[1] = cipherID
	be.PutUint64(plain[2:10], sessionID)
	be.PutUint64(plain[10:18], laneToken)
	copy(plain[18:50], pubBytes)
	copy(plain[50:50+ed25519.SignatureSize], sig)
	be.PutUint16(plain[50+ed25519.SignatureSize:52+ed25519.SignatureSize], uint16(padLen))
	_, _ = rand.Read(plain[52+ed25519.SignatureSize:])

	aead, err := id.handshakeAEAD(ch.Salt[:], "rill-v2-sh")
	if err != nil {
		return nil, err
	}
	pkt := aead.Seal(hdr, ch.Salt[:], plain, hdr)
	id.MaskHeader(pkt)
	return pkt, nil
}

// OpenServerHello verifies ServerHello and authenticates the server Ed25519 signature.
func (id *Identity) OpenServerHello(pkt []byte, hdr *[WireHeaderLen]byte, chSalt [12]byte, clientPub []byte) (ServerHello, error) {
	var sh ServerHello
	if len(pkt) < WireHeaderLen+52+ed25519.SignatureSize+WireTagLen {
		return sh, errCrypto
	}
	var salt [12]byte
	copy(salt[:8], hdr[:8])
	copy(salt[8:12], hdr[9:13])
	if salt != chSalt {
		return sh, errCrypto
	}
	aead, err := id.handshakeAEAD(chSalt[:], "rill-v2-sh")
	if err != nil {
		return sh, err
	}
	plain, err := aead.Open(nil, chSalt[:], pkt[WireHeaderLen:], hdr[:])
	if err != nil {
		return sh, errCrypto
	}
	if len(plain) < 52+ed25519.SignatureSize || plain[0] != ProtoVersion {
		return sh, errVersion
	}
	sh.Cipher = plain[1]
	sh.SessionID = be.Uint64(plain[2:10])
	sh.LaneToken = be.Uint64(plain[10:18])
	copy(sh.ServerPub[:], plain[18:50])
	copy(sh.Sig[:], plain[50:50+ed25519.SignatureSize])
	padLen := int(be.Uint16(plain[50+ed25519.SignatureSize : 52+ed25519.SignatureSize]))
	if 52+ed25519.SignatureSize+padLen != len(plain) {
		return sh, errWire
	}
	var transcript [94]byte
	transcript[0] = ProtoVersion
	transcript[1] = sh.Cipher
	be.PutUint64(transcript[2:10], sh.SessionID)
	be.PutUint64(transcript[10:18], sh.LaneToken)
	copy(transcript[18:30], chSalt[:])
	copy(transcript[30:62], clientPub)
	copy(transcript[62:94], sh.ServerPub[:])
	if !ed25519.Verify(id.PeerPub, transcript[:], sh.Sig[:]) {
		return sh, errCrypto
	}
	return sh, nil
}

// --- Session Data-Plane Crypto with Seamless Key-Phase Rotation ---

type SessionCrypto struct {
	id        *Identity
	server    bool
	cipherID  byte
	sessionID uint64
	salt      [12]byte
	ctrlAEAD  cipher.AEAD // authenticates LaneJoin / LaneAck
	txLenAEAD cipher.AEAD // authenticates UPGen-TCP 2-byte length chunks (TX)
	rxLenAEAD cipher.AEAD // authenticates UPGen-TCP 2-byte length chunks (RX)

	txMu     sync.RWMutex
	txPhase  byte
	txSecret [2][32]byte
	txAEAD   [2]cipher.AEAD
	txSince  time.Time
	txCount  atomic.Uint64

	rxMu       sync.RWMutex
	rxPhase    byte
	rxSecret   [2][32]byte
	rxAEAD     [2]cipher.AEAD
	rxHasPhase [2]bool

	pqMu          sync.Mutex
	pqDone        bool
	pqPeer        netip.AddrPort // Original ClientHello / PQ peer; retries MUST match this exact AddrPort
	pqDoneAt      time.Time      // Timestamp when PQ upgrade completed (bounds retry grace window)
	pqEKHash      [32]byte       // SHA-256 of accepted ML-KEM-768 EK (retries MUST carry same EK)
	pqSeenSalts   [8]uint32      // Reject exact byte-for-byte nonceSalt replays even from same peer
	pqSeenCount   int
	pqRetries     int
	pqReplyCT     []byte         // Cached encrypted ML-KEM ciphertext on server for bounded same-peer UDP retries
	pqReplyActive atomic.Bool    // Fast lock-free flag cleared once first PQ-upgraded data packet arrives
}

const (
	upgenPQRetryWindow = 10 * time.Second
	upgenPQMaxRetries  = 4
)

// SetPQExpectedPeer binds the expected UPGen-UDP PQ upgrade peer to the ClientHello source.
func (sc *SessionCrypto) SetPQExpectedPeer(from netip.AddrPort) {
	if sc == nil || !from.IsValid() {
		return
	}
	norm := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	sc.pqMu.Lock()
	if !sc.pqPeer.IsValid() {
		sc.pqPeer = norm
	}
	sc.pqMu.Unlock()
}

// ConfirmPQDataReceived immediately clears the cached UPGen-UDP PQServerCT reply once the
// client proves it completed UpgradePQ by transmitting a valid PQ-encrypted data packet.
func (sc *SessionCrypto) ConfirmPQDataReceived() {
	if sc == nil || !sc.pqReplyActive.Load() {
		return
	}
	sc.pqMu.Lock()
	if len(sc.pqReplyCT) > 0 {
		clear(sc.pqReplyCT)
		sc.pqReplyCT = nil
	}
	sc.pqReplyActive.Store(false)
	sc.pqMu.Unlock()
}

func NewSessionCrypto(id *Identity, server bool, cipherID byte, sessionID uint64, sharedSecret []byte, salt [12]byte) (*SessionCrypto, error) {
	cipherID = PreferredCipher(cipherID)
	c2sRaw, err := hkdfExpand(sharedSecret, salt[:], "rill-v2-c2s-0", 32)
	if err != nil {
		return nil, err
	}
	s2cRaw, err := hkdfExpand(sharedSecret, salt[:], "rill-v2-s2c-0", 32)
	if err != nil {
		return nil, err
	}
	ctrlRaw, err := hkdfExpand(sharedSecret, salt[:], "rill-v2-ctrl", 32)
	if err != nil {
		return nil, err
	}
	c2sLenRaw, err := hkdfExpand(sharedSecret, salt[:], "rill-v2-c2s-len", 32)
	if err != nil {
		return nil, err
	}
	s2cLenRaw, err := hkdfExpand(sharedSecret, salt[:], "rill-v2-s2c-len", 32)
	if err != nil {
		return nil, err
	}
	ctrlAEAD, err := chacha20poly1305.New(ctrlRaw)
	if err != nil {
		return nil, err
	}
	txRaw, rxRaw := c2sRaw, s2cRaw
	txLenRaw, rxLenRaw := c2sLenRaw, s2cLenRaw
	if server {
		txRaw, rxRaw = s2cRaw, c2sRaw
		txLenRaw, rxLenRaw = s2cLenRaw, c2sLenRaw
	}
	txA, err := makeAEAD(cipherID, txRaw)
	if err != nil {
		return nil, err
	}
	rxA, err := makeAEAD(cipherID, rxRaw)
	if err != nil {
		return nil, err
	}
	txLenA, err := makeAEAD(cipherID, txLenRaw)
	if err != nil {
		return nil, err
	}
	rxLenA, err := makeAEAD(cipherID, rxLenRaw)
	if err != nil {
		return nil, err
	}
	sc := &SessionCrypto{
		id:        id,
		server:    server,
		cipherID:  cipherID,
		sessionID: sessionID,
		salt:      salt,
		ctrlAEAD:  ctrlAEAD,
		txLenAEAD: txLenA,
		rxLenAEAD: rxLenA,
		txSince:   time.Now(),
	}
	copy(sc.txSecret[0][:], txRaw)
	copy(sc.rxSecret[0][:], rxRaw)
	sc.txAEAD[0] = txA
	sc.rxAEAD[0] = rxA
	sc.rxHasPhase[0] = true
	return sc, nil
}

// UpgradePQ mixes an ML-KEM-768 post-quantum shared secret into both TX/RX data-plane
// and TCP length-chunk keys before any application payload is sent (used by UPGen-UDP).
func (sc *SessionCrypto) UpgradePQ(mlkemSS []byte) error {
	if sc == nil || len(mlkemSS) == 0 {
		return errCrypto
	}
	sc.txMu.Lock()
	sc.rxMu.Lock()
	defer sc.rxMu.Unlock()
	defer sc.txMu.Unlock()

	txMix := make([]byte, 0, 32+len(mlkemSS))
	txMix = append(txMix, sc.txSecret[sc.txPhase][:]...)
	txMix = append(txMix, mlkemSS...)
	rxMix := make([]byte, 0, 32+len(mlkemSS))
	rxMix = append(rxMix, sc.rxSecret[sc.rxPhase][:]...)
	rxMix = append(rxMix, mlkemSS...)

	txRaw, err := hkdfExpand(txMix, sc.salt[:], "rill-v2-pq-data", 32)
	if err != nil {
		return err
	}
	rxRaw, err := hkdfExpand(rxMix, sc.salt[:], "rill-v2-pq-data", 32)
	if err != nil {
		return err
	}
	txLenRaw, err := hkdfExpand(txMix, sc.salt[:], "rill-v2-pq-len", 32)
	if err != nil {
		return err
	}
	rxLenRaw, err := hkdfExpand(rxMix, sc.salt[:], "rill-v2-pq-len", 32)
	if err != nil {
		return err
	}
	txA, err := makeAEAD(sc.cipherID, txRaw)
	if err != nil {
		return err
	}
	rxA, err := makeAEAD(sc.cipherID, rxRaw)
	if err != nil {
		return err
	}
	txLenA, err := makeAEAD(sc.cipherID, txLenRaw)
	if err != nil {
		return err
	}
	rxLenA, err := makeAEAD(sc.cipherID, rxLenRaw)
	if err != nil {
		return err
	}
	copy(sc.txSecret[0][:], txRaw)
	copy(sc.rxSecret[0][:], rxRaw)
	sc.txAEAD[0] = txA
	sc.rxAEAD[0] = rxA
	sc.txPhase = 0
	sc.rxPhase = 0
	sc.rxHasPhase[0] = true
	sc.rxHasPhase[1] = false
	sc.txLenAEAD = txLenA
	sc.rxLenAEAD = rxLenA
	return nil
}

func (sc *SessionCrypto) maybeRotateTX() (byte, cipher.AEAD) {
	count := sc.txCount.Add(1)
	sc.txMu.RLock()
	phase := sc.txPhase
	aead := sc.txAEAD[phase]
	needRotate := count >= rekeyPacketLimit || (count&0x3fff == 0 && time.Since(sc.txSince) >= rekeyTimeLimit)
	sc.txMu.RUnlock()
	if !needRotate {
		return phase, aead
	}
	sc.txMu.Lock()
	defer sc.txMu.Unlock()
	if sc.txCount.Load() < rekeyPacketLimit && time.Since(sc.txSince) < rekeyTimeLimit {
		return sc.txPhase, sc.txAEAD[sc.txPhase]
	}
	nextPhase := sc.txPhase ^ 1
	nextRaw, err := hkdfExpand(sc.txSecret[sc.txPhase][:], nil, "rill-v2-key-update", 32)
	if err != nil {
		return sc.txPhase, sc.txAEAD[sc.txPhase]
	}
	nextA, err := makeAEAD(sc.cipherID, nextRaw)
	if err != nil {
		return sc.txPhase, sc.txAEAD[sc.txPhase]
	}
	copy(sc.txSecret[nextPhase][:], nextRaw)
	sc.txAEAD[nextPhase] = nextA
	sc.txPhase = nextPhase
	sc.txSince = time.Now()
	sc.txCount.Store(0)
	return nextPhase, nextA
}

// ForceRekey immediately rotates the TX key phase (also used in tests).
func (sc *SessionCrypto) ForceRekey() error {
	sc.txMu.Lock()
	defer sc.txMu.Unlock()
	nextPhase := sc.txPhase ^ 1
	nextRaw, err := hkdfExpand(sc.txSecret[sc.txPhase][:], nil, "rill-v2-key-update", 32)
	if err != nil {
		return err
	}
	nextA, err := makeAEAD(sc.cipherID, nextRaw)
	if err != nil {
		return err
	}
	copy(sc.txSecret[nextPhase][:], nextRaw)
	sc.txAEAD[nextPhase] = nextA
	sc.txPhase = nextPhase
	sc.txSince = time.Now()
	sc.txCount.Store(0)
	return nil
}

// SealData seals plaintext into dst with per-lane nonce, key phase, and full header protection.
func (sc *SessionCrypto) SealData(dst []byte, laneToken uint64, laneID uint32, pktNum uint64, plain []byte) ([]byte, error) {
	if len(plain) > MaxPlaintext || len(dst) < WireHeaderLen+len(plain)+WireTagLen {
		return nil, errWire
	}
	phase, aead := sc.maybeRotateTX()
	hdr := dst[:WireHeaderLen]
	be.PutUint64(hdr[0:8], laneToken)
	hdr[8] = PktTypeData | (phase & 1)
	be.PutUint32(hdr[9:13], uint32(pktNum))

	var nonce [12]byte
	be.PutUint32(nonce[0:4], laneID)
	be.PutUint64(nonce[4:12], pktNum)

	pkt := aead.Seal(hdr, nonce[:], plain, hdr)
	sc.id.MaskHeader(pkt)
	return pkt, nil
}

// OpenData decrypts a header-unmasked raw data datagram into dst (can alias pkt[WireHeaderLen:WireHeaderLen]).
// It transparently handles key-phase rotation without losing in-flight packets.
func (sc *SessionCrypto) OpenData(dst, pkt []byte, hdr *[WireHeaderLen]byte, laneID uint32, pktNum uint64) ([]byte, error) {
	return sc.openDataWithAAD(dst, pkt[WireHeaderLen:], hdr[:], hdr[8]&1, laneID, pktNum)
}

func (sc *SessionCrypto) openDataWithAAD(dst, ciphertext, aad []byte, phase byte, laneID uint32, pktNum uint64) ([]byte, error) {
	var nonce [12]byte
	be.PutUint32(nonce[0:4], laneID)
	be.PutUint64(nonce[4:12], pktNum)

	sc.rxMu.RLock()
	curPhase := sc.rxPhase
	has := sc.rxHasPhase[phase]
	aead := sc.rxAEAD[phase]
	sc.rxMu.RUnlock()

	if has {
		if plain, err := aead.Open(dst, nonce[:], ciphertext, aad); err == nil {
			return plain, nil
		}
		// Could be a wrap-around to the next generation of the same phase bit.
		if phase == curPhase {
			return nil, errCrypto
		}
	}

	// Peer rotated key phase: tentatively derive next key from curPhase and verify BEFORE committing.
	sc.rxMu.Lock()
	defer sc.rxMu.Unlock()
	if sc.rxPhase == phase && sc.rxHasPhase[phase] {
		return sc.rxAEAD[phase].Open(dst, nonce[:], ciphertext, aad)
	}
	nextRaw, err := hkdfExpand(sc.rxSecret[sc.rxPhase][:], nil, "rill-v2-key-update", 32)
	if err != nil {
		return nil, err
	}
	nextA, err := makeAEAD(sc.cipherID, nextRaw)
	if err != nil {
		return nil, err
	}
	plain, err := nextA.Open(dst, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, errCrypto
	}
	copy(sc.rxSecret[phase][:], nextRaw)
	sc.rxAEAD[phase] = nextA
	sc.rxHasPhase[phase] = true
	sc.rxPhase = phase
	return plain, nil
}

// SealLaneCtrl seals a LaneJoin or LaneAck control datagram authenticated by ctrlAEAD.
// Includes a monotonic anti-replay joinSeq and full 32-bit nonceSalt with packet-type domain separation.
func (sc *SessionCrypto) SealLaneCtrl(dst []byte, pktType byte, laneID uint32, laneToken, joinSeq uint64, nonceSalt uint32) ([]byte, error) {
	var padRand [1]byte
	_, _ = rand.Read(padRand[:])
	// Pad to >= 64 bytes total rawCtrl so QUIC 2-byte VarInt length encoding is always canonical
	// and LaneJoin/LaneAck packet sizes are spread across a wide 68..147B range.
	padLen := 18 + int(padRand[0]%80)

	plain := make([]byte, 4+8+8+2+padLen)
	be.PutUint32(plain[0:4], laneID)
	be.PutUint64(plain[4:12], laneToken)
	be.PutUint64(plain[12:20], joinSeq)
	be.PutUint16(plain[20:22], uint16(padLen))
	_, _ = rand.Read(plain[22:])

	hdr := dst[:WireHeaderLen]
	be.PutUint64(hdr[0:8], sc.sessionID)
	hdr[8] = pktType
	be.PutUint32(hdr[9:13], nonceSalt)

	// Full 32-bit nonceSalt in nonce[8:12] + pktType domain separator in nonce[7] (zero truncation).
	var nonce [12]byte
	copy(nonce[0:7], hdr[0:7])
	nonce[7] = pktType
	copy(nonce[8:12], hdr[9:13])

	pkt := sc.ctrlAEAD.Seal(hdr, nonce[:], plain, hdr)
	sc.id.MaskHeader(pkt)
	return pkt, nil
}

// OpenLaneCtrl decrypts and verifies a LaneJoin or LaneAck datagram, returning (laneID, laneToken, joinSeq).
func (sc *SessionCrypto) OpenLaneCtrl(pkt []byte, hdr *[WireHeaderLen]byte) (laneID uint32, laneToken, joinSeq uint64, err error) {
	if len(pkt) < WireHeaderLen+22+WireTagLen {
		return 0, 0, 0, errCrypto
	}
	var nonce [12]byte
	copy(nonce[0:7], hdr[0:7])
	nonce[7] = hdr[8]
	copy(nonce[8:12], hdr[9:13])
	plain, err := sc.ctrlAEAD.Open(nil, nonce[:], pkt[WireHeaderLen:], hdr[:])
	if err != nil || len(plain) < 22 {
		return 0, 0, 0, errCrypto
	}
	padLen := int(be.Uint16(plain[20:22]))
	if 22+padLen != len(plain) {
		return 0, 0, 0, errWire
	}
	return be.Uint32(plain[0:4]), be.Uint64(plain[4:12]), be.Uint64(plain[12:20]), nil
}

// ReconstructPktNum expands a 32-bit wire packet number to 64 bits closest to largest+1.
func ReconstructPktNum(largest uint64, low uint32) uint64 {
	expected := largest + 1
	cand := (expected & ^uint64(0xffffffff)) | uint64(low)
	const half = uint64(1) << 31
	if cand+half <= expected && cand < (uint64(1)<<63) {
		cand += uint64(1) << 32
	} else if cand > expected+half && cand >= (uint64(1)<<32) {
		cand -= uint64(1) << 32
	}
	return cand
}

// ReplayFilter 按数值保留最近 16384 个序号。调用方须串行化对同一窗口的访问。
type ReplayFilter struct {
	top uint64
	// 窗口两端可能各占半个字。多留一个槽，进入新字时才不会清掉仍有效的低端位。
	seen [replayWindowBits/64 + 1]uint64
}

func (rf *ReplayFilter) Accept(n uint64) bool {
	// 先比较再作差，避免接近 MaxUint64 时加法回绕。
	if n == 0 || (n <= rf.top && rf.top-n >= replayWindowBits) {
		return false
	}
	if n > rf.top {
		if n-rf.top >= replayWindowBits {
			clear(rf.seen[:])
		} else {
			for w := rf.top/64 + 1; w <= n/64; w++ {
				rf.seen[w%uint64(len(rf.seen))] = 0
			}
		}
		rf.top = n
	}
	idx := (n / 64) % uint64(len(rf.seen))
	bit := uint64(1) << (n % 64)
	if rf.seen[idx]&bit != 0 {
		return false
	}
	rf.seen[idx] |= bit
	return true
}

func randomUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	v := be.Uint64(b[:])
	if v == 0 {
		v = 1
	}
	return v
}

func randomUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return be.Uint32(b[:])
}

// fastRandomUint32 uses Go's lock-free OS-seeded ChaCha8 PRNG for non-secret hot-path jitter.
func fastRandomUint32() uint32 {
	return randv2.Uint32()
}
