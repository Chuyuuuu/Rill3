package rill

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	ProtoVersionPQ byte = 3

	HybridFlagPQ       byte = 1 << 0 // X25519 + ML-KEM-768 hybrid master secret
	HybridFlagPathJoin byte = 1 << 1 // Attach a new lane/rail to an existing SessionID (0-RTT look!)
	HybridFlagResume   byte = 1 << 2 // Re-open an idle browser-like flow on an existing SessionID

	HybridX25519Size = 32
	HybridKEMEKSize  = mlkem.EncapsulationKeySize768 // 1184 bytes
	HybridKEMCTSize  = mlkem.CiphertextSize768       // 1088 bytes

	// Standard Chrome ECH placeholder payload lengths (nonce[12] || sealed).
	echPayloadLen144 = 144
	echPayloadLen176 = 176
	echPayloadLen208 = 208
	echPayloadLen240 = 240
)

var validECHPayloadLens = [...]int{echPayloadLen144, echPayloadLen176, echPayloadLen208, echPayloadLen240}

func isValidECHPayloadLen(n int) bool {
	for _, v := range validECHPayloadLens {
		if n == v {
			return true
		}
	}
	return false
}

// MultiIdentity holds a server's own Ed25519 key plus one or more authorized client identities,
// each with a cryptographically isolated Static-Static X25519 ObfsKey & HPBlock.
// Leaking or compromising one client NEVER exposes another client's handshake or header protection!
type MultiIdentity struct {
	mu    sync.RWMutex
	peers []*PeerIdentity
}

type PeerIdentity struct {
	Name string
	ID   *Identity
}

func NewMultiIdentity(primary *Identity) *MultiIdentity {
	m := &MultiIdentity{}
	if primary != nil {
		m.peers = append(m.peers, &PeerIdentity{Name: "default", ID: primary})
	}
	return m
}

func (m *MultiIdentity) AddPeer(name string, serverPriv ed25519.PrivateKey, clientPub ed25519.PublicKey, psk string) (*Identity, error) {
	id, err := NewIdentityFromKeys(true, serverPriv, clientPub, psk)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.peers = append(m.peers, &PeerIdentity{Name: name, ID: id})
	m.mu.Unlock()
	return id, nil
}

func (m *MultiIdentity) Peers() []*PeerIdentity {
	m.mu.RLock()
	out := append([]*PeerIdentity(nil), m.peers...)
	m.mu.RUnlock()
	return out
}

// HybridInit carries the client's 1-RTT asymmetric + post-quantum handshake fields.
// On the wire (QUIC Mimic / TLS 1.3 REALITY):
//   - EK[1184] || ClientPub[32] ride inside the standard TLS 1.3 0x11ec (X25519MLKEM768) key_share
//   - Sealed ECH payload rides inside the standard Chrome encrypted_client_hello (0xfe0d) extension!
type HybridInit struct {
	Version   byte
	Cipher    byte
	Lanes     byte
	Flags     byte
	Timestamp int64
	SessionID uint64 // non-zero for PathJoin / Resume
	LaneID    uint32
	LaneToken uint64
	JoinSeq   uint64
	ClientPub [HybridX25519Size]byte
	EK        [HybridKEMEKSize]byte
	Sig       [ed25519.SignatureSize]byte
}

// HybridReply carries the server's 1-RTT authenticated post-quantum response.
// On the wire:
//   - CT[1088] || ServerPub[32] ride inside the standard TLS 1.3 ServerHello 0x11ec key_share
//   - Sealed reply rides inside a QUIC Handshake packet or TLS 1.3 ApplicationData record!
type HybridReply struct {
	Version   byte
	Cipher    byte
	Flags     byte
	SessionID uint64
	LaneID    uint32
	LaneToken uint64
	JoinSeq   uint64
	ServerPub [HybridX25519Size]byte
	CT        [HybridKEMCTSize]byte
	Sig       [ed25519.SignatureSize]byte
}

func (id *Identity) hybridInitAEAD(ephC, ek []byte) (cipher.AEAD, error) {
	ekHash := sha256.Sum256(ek)
	info := make([]byte, 0, 20+len(ephC)+32)
	info = append(info, "rill-v3-hybrid-init|"...)
	info = append(info, ephC...)
	info = append(info, ekHash[:]...)
	key, err := hkdf.Key(sha256.New, id.ObfsKey[:], []byte("rill-v3-pq-hs"), string(info), 32)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

func (id *Identity) hybridReplyAEAD(ephC, ephS, ct []byte) (cipher.AEAD, error) {
	ctHash := sha256.Sum256(ct)
	info := make([]byte, 0, 22+len(ephC)+len(ephS)+32)
	info = append(info, "rill-v3-hybrid-reply|"...)
	info = append(info, ephC...)
	info = append(info, ephS...)
	info = append(info, ctHash[:]...)
	key, err := hkdf.Key(sha256.New, id.ObfsKey[:], []byte("rill-v3-pq-hs"), string(info), 32)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

func hybridInitTranscript(ver, cipherID, lanes, flags byte, ts int64, sessID uint64, laneID uint32, laneToken, joinSeq uint64, ephC, ek []byte) [104]byte {
	ekHash := sha256.Sum256(ek)
	var tr [104]byte
	tr[0] = ver
	tr[1] = cipherID
	tr[2] = lanes
	tr[3] = flags
	be.PutUint64(tr[4:12], uint64(ts))
	be.PutUint64(tr[12:20], sessID)
	be.PutUint32(tr[20:24], laneID)
	be.PutUint64(tr[24:32], laneToken)
	be.PutUint64(tr[32:40], joinSeq)
	copy(tr[40:72], ephC)
	copy(tr[72:104], ekHash[:])
	return tr
}

func hybridReplyTranscript(ver, cipherID, flags byte, sessID uint64, laneID uint32, laneToken, joinSeq uint64, ephC, ephS, ct []byte) [123]byte {
	ctHash := sha256.Sum256(ct)
	var tr [123]byte
	tr[0] = ver
	tr[1] = cipherID
	tr[2] = flags
	be.PutUint64(tr[3:11], sessID)
	be.PutUint32(tr[11:15], laneID)
	be.PutUint64(tr[15:23], laneToken)
	be.PutUint64(tr[23:31], joinSeq)
	copy(tr[31:63], ephC)
	copy(tr[63:95], ephS)
	copy(tr[95:123], ctHash[:28])
	return tr
}

// SealHybridInit creates an Ed25519-signed, Static-DH-encrypted ECH payload sized to a
// legitimate Chrome ECH placeholder length (144, 176, 208, or 240 bytes).
// Zero offline password-guessing surface!
func (id *Identity) SealHybridInit(ephem *ecdh.PrivateKey, dk *mlkem.DecapsulationKey768, cipherID, lanes, flags byte, sessID uint64, laneID uint32, laneToken, joinSeq uint64, targetPayloadLen int) ([]byte, error) {
	if ephem == nil || dk == nil {
		return nil, errCrypto
	}
	if !isValidECHPayloadLen(targetPayloadLen) {
		targetPayloadLen = validECHPayloadLens[randomUint32()%uint32(len(validECHPayloadLens))]
	}
	ephC := ephem.PublicKey().Bytes()
	ek := dk.EncapsulationKey().Bytes()
	now := time.Now().Unix()
	flags |= HybridFlagPQ

	tr := hybridInitTranscript(ProtoVersionPQ, cipherID, lanes, flags, now, sessID, laneID, laneToken, joinSeq, ephC, ek)
	sig := ed25519.Sign(id.LocalPriv, tr[:])

	// Plaintext layout (104 fixed + zero/random pad):
	//   [0]: ver, [1]: cipher, [2]: lanes, [3]: flags
	//   [4..12]: ts, [12..20]: sessID, [20..24]: laneID, [24..32]: laneToken, [32..40]: joinSeq
	//   [40..104]: Ed25519 signature (64B)
	const fixedPlain = 104
	plainLen := targetPayloadLen - 12 - WireTagLen // 12B nonce + 16B AEAD tag
	if plainLen < fixedPlain {
		return nil, errWire
	}
	plain := make([]byte, plainLen)
	plain[0] = ProtoVersionPQ
	plain[1] = cipherID
	plain[2] = lanes
	plain[3] = flags
	be.PutUint64(plain[4:12], uint64(now))
	be.PutUint64(plain[12:20], sessID)
	be.PutUint32(plain[20:24], laneID)
	be.PutUint64(plain[24:32], laneToken)
	be.PutUint64(plain[32:40], joinSeq)
	copy(plain[40:104], sig)
	if plainLen > fixedPlain {
		_, _ = rand.Read(plain[fixedPlain:])
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	aead, err := id.hybridInitAEAD(ephC, ek)
	if err != nil {
		return nil, err
	}
	aad := make([]byte, 0, len(ephC)+len(ek))
	aad = append(aad, ephC...)
	aad = append(aad, ek...)

	out := make([]byte, 12, targetPayloadLen)
	copy(out[:12], nonce[:])
	out = aead.Seal(out, nonce[:], plain, aad)
	return out, nil
}

// OpenHybridInit authenticates and decrypts the ECH payload against ephC and ek.
func (id *Identity) OpenHybridInit(echPayload, ephC, ek []byte) (HybridInit, error) {
	var hi HybridInit
	if len(ephC) != HybridX25519Size || len(ek) != HybridKEMEKSize || !isValidECHPayloadLen(len(echPayload)) {
		return hi, errCrypto
	}
	aead, err := id.hybridInitAEAD(ephC, ek)
	if err != nil {
		return hi, err
	}
	aad := make([]byte, 0, len(ephC)+len(ek))
	aad = append(aad, ephC...)
	aad = append(aad, ek...)

	plain, err := aead.Open(nil, echPayload[:12], echPayload[12:], aad)
	if err != nil || len(plain) < 104 || plain[0] != ProtoVersionPQ {
		return hi, errCrypto
	}
	hi.Version = plain[0]
	hi.Cipher = plain[1]
	hi.Lanes = plain[2]
	hi.Flags = plain[3]
	hi.Timestamp = int64(be.Uint64(plain[4:12]))
	delta := time.Now().Unix() - hi.Timestamp
	if delta < -300 || delta > 300 {
		return hi, errCrypto
	}
	hi.SessionID = be.Uint64(plain[12:20])
	hi.LaneID = be.Uint32(plain[20:24])
	hi.LaneToken = be.Uint64(plain[24:32])
	hi.JoinSeq = be.Uint64(plain[32:40])
	copy(hi.ClientPub[:], ephC)
	copy(hi.EK[:], ek)
	copy(hi.Sig[:], plain[40:104])

	tr := hybridInitTranscript(hi.Version, hi.Cipher, hi.Lanes, hi.Flags, hi.Timestamp, hi.SessionID, hi.LaneID, hi.LaneToken, hi.JoinSeq, ephC, ek)
	if !ed25519.Verify(id.PeerPub, tr[:], hi.Sig[:]) {
		return hi, errCrypto
	}
	return hi, nil
}

// OpenHybridInit tries every authorized client identity in MultiIdentity and returns
// the matched client's isolated Identity on success.
func (m *MultiIdentity) OpenHybridInit(echPayload, ephC, ek []byte) (HybridInit, *Identity, error) {
	for _, p := range m.Peers() {
		if hi, err := p.ID.OpenHybridInit(echPayload, ephC, ek); err == nil {
			return hi, p.ID, nil
		}
	}
	return HybridInit{}, nil, errCrypto
}

// SealHybridReply produces the server's Ed25519-signed, Static-DH-encrypted reply payload
// (12B nonce + 95B fixed + random pad + 16B tag = >= 123B) and performs ML-KEM-768 encapsulation!
func (id *Identity) SealHybridReply(hi HybridInit, srvEphem *ecdh.PrivateKey, cipherID, flags byte, sessID uint64, laneID uint32, laneToken, joinSeq uint64, padToLen int) (sealedReply []byte, ct []byte, pqShared []byte, err error) {
	ekObj, err := mlkem.NewEncapsulationKey768(hi.EK[:])
	if err != nil {
		return nil, nil, nil, err
	}
	pqShared, ct = ekObj.Encapsulate()
	ephS := srvEphem.PublicKey().Bytes()

	tr := hybridReplyTranscript(ProtoVersionPQ, cipherID, flags, sessID, laneID, laneToken, joinSeq, hi.ClientPub[:], ephS, ct)
	sig := ed25519.Sign(id.LocalPriv, tr[:])

	// Plaintext layout (95B fixed):
	//   [0]: ver, [1]: cipher, [2]: flags, [3..11]: sessID, [11..15]: laneID,
	//   [15..23]: laneToken, [23..31]: joinSeq, [31..95]: Ed25519 sig (64B)
	const fixedPlain = 95
	plainLen := fixedPlain
	if padToLen > 12+fixedPlain+WireTagLen {
		plainLen = padToLen - 12 - WireTagLen
	}
	plain := make([]byte, plainLen)
	plain[0] = ProtoVersionPQ
	plain[1] = cipherID
	plain[2] = flags
	be.PutUint64(plain[3:11], sessID)
	be.PutUint32(plain[11:15], laneID)
	be.PutUint64(plain[15:23], laneToken)
	be.PutUint64(plain[23:31], joinSeq)
	copy(plain[31:95], sig)
	if plainLen > fixedPlain {
		_, _ = rand.Read(plain[fixedPlain:])
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, nil, err
	}
	aead, err := id.hybridReplyAEAD(hi.ClientPub[:], ephS, ct)
	if err != nil {
		return nil, nil, nil, err
	}
	aad := make([]byte, 0, len(ephS)+len(ct))
	aad = append(aad, ephS...)
	aad = append(aad, ct...)

	out := make([]byte, 12, 12+plainLen+WireTagLen)
	copy(out[:12], nonce[:])
	out = aead.Seal(out, nonce[:], plain, aad)
	return out, ct, pqShared, nil
}

// OpenHybridReply verifies the server's Ed25519 signature, decrypts the reply payload,
// and decapsulates the ML-KEM-768 ciphertext to recover the post-quantum shared secret.
func (id *Identity) OpenHybridReply(sealedReply, ephC, ephS, ct []byte, dk *mlkem.DecapsulationKey768) (HybridReply, []byte, error) {
	var hr HybridReply
	if len(sealedReply) < 12+95+WireTagLen || len(ephC) != HybridX25519Size || len(ephS) != HybridX25519Size || len(ct) != HybridKEMCTSize {
		return hr, nil, errCrypto
	}
	aead, err := id.hybridReplyAEAD(ephC, ephS, ct)
	if err != nil {
		return hr, nil, err
	}
	aad := make([]byte, 0, len(ephS)+len(ct))
	aad = append(aad, ephS...)
	aad = append(aad, ct...)

	plain, err := aead.Open(nil, sealedReply[:12], sealedReply[12:], aad)
	if err != nil || len(plain) < 95 || plain[0] != ProtoVersionPQ {
		return hr, nil, errCrypto
	}
	hr.Version = plain[0]
	hr.Cipher = plain[1]
	hr.Flags = plain[2]
	hr.SessionID = be.Uint64(plain[3:11])
	hr.LaneID = be.Uint32(plain[11:15])
	hr.LaneToken = be.Uint64(plain[15:23])
	hr.JoinSeq = be.Uint64(plain[23:31])
	copy(hr.ServerPub[:], ephS)
	copy(hr.CT[:], ct)
	copy(hr.Sig[:], plain[31:95])

	tr := hybridReplyTranscript(hr.Version, hr.Cipher, hr.Flags, hr.SessionID, hr.LaneID, hr.LaneToken, hr.JoinSeq, ephC, ephS, ct)
	if !ed25519.Verify(id.PeerPub, tr[:], hr.Sig[:]) {
		return hr, nil, errCrypto
	}
	pqShared, err := dk.Decapsulate(ct)
	if err != nil {
		return hr, nil, errors.Join(errCrypto, err)
	}
	return hr, pqShared, nil
}

// DeriveHybridMasterSecret mixes Static-Static DH (id.ObfsKey) + Ephemeral X25519 DH + ML-KEM-768
// into a 32-byte post-quantum forward-secret session key material + 12-byte derivation salt.
func DeriveHybridMasterSecret(id *Identity, xShared, pqShared, ephC, ephS, ek, ct []byte) (master []byte, salt [12]byte, err error) {
	ikm := make([]byte, 0, len(xShared)+len(pqShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, pqShared...)

	h := sha256.New()
	h.Write(ephC)
	h.Write(ephS)
	h.Write(ek)
	h.Write(ct)
	transcriptHash := h.Sum(nil)

	info := make([]byte, 0, 18+len(transcriptHash))
	info = append(info, "rill-v3-pq-master|"...)
	info = append(info, transcriptHash...)

	master, err = hkdf.Key(sha256.New, ikm, id.ObfsKey[:], string(info), 32)
	if err != nil {
		return nil, salt, err
	}
	copy(salt[:], transcriptHash[:12])
	return master, salt, nil
}
