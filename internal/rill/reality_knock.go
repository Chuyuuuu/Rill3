package rill

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	stdtls "crypto/tls"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mlkem"
)

// Dual-Stack REALITY Pre-Handshake Knock & Replay Defense (default bare-IP mode).
//
// Security properties:
//   - Knock key is derived from the peer's Static-Static X25519 DH ObfsKey (never from
//     public serverPub alone), so leaking server.crt or revoking a co-tenant never
//     exposes another peer's knock gate.
//   - BOTH TCP-REALITY and QUIC-REALITY cryptographically bind their pre-handshake knock
//     to the exact ML-KEM-768 encapsulation key carried inside the TLS 1.3 ClientHello's
//     X25519MLKEM768 key_share extension (1184B). An on-path attacker that intercepts/drops
//     a legitimate ClientHello CANNOT substitute its own key_share to elicit and decrypt
//     Rill's server certificate (IND-CCA2 post-quantum binding).
//   - QUIC-REALITY embeds the 32-byte knock (salt[16] || HMAC[16]) inside TLS 1.3
//     ClientHello.Random (allowing standard 8-byte QUIC client CIDs instead of an
//     anomalous 16-byte knock SCID). The server reassembles ClientHello CRYPTO frames
//     from RFC 9001 public-salt Initial packets BEFORE quic-go sees them and binds
//     same-peer retransmissions strictly to (from, DCID, ekHash).
//   - TCP-REALITY embeds salt[16] || HMAC[16] inside TLS 1.3 ClientHello.SessionID
//     (keeping ClientRandom untouched crypto/rand) while binding ClientRandom + ekHash.
//   - All unauthenticated, replayed, or key_share-substituted probes are transparently
//     L4-forwarded to the genuine donor HTTP/3 / HTTPS site.

const (
	realityQUICClientCIDLen = 8 // Standard 8-byte QUIC CID (matches Safari/Firefox/Cloudflare)
	realitySaltLen          = 16
	realityTimeBucketSec    = 30
	realityReplayTTL        = 120 * time.Second
	realitySamePeerTTL      = 15 * time.Second
	realityPeerAuthTTL      = 90 * time.Second
	realityMaxReplays       = 16384
	realityMaxAuthPeers     = 8192
	realityMaxPendingInit   = 1024
	realityMaxPendingBytes  = 4096
	realityPendingFlushWait = 120 * time.Millisecond

	realityDefaultCertLenMin = 3200
	realityDefaultCertLenMax = 3800
	realityCertLenCap        = 8192

	tlsExtSupportedGroups   uint16 = 0x000a
	tlsExtSupportedVersions uint16 = 0x002b
	tlsExtKeyShare          uint16 = 0x0033
	tlsGroupX25519MLKEM768  uint16 = 0x11ec
	tlsX25519MLKEMShareLen         = mlkem.EncapsulationKeySize768 + 32 // 1184 + 32 = 1216
)

var (
	realityKnockKeyDomain = []byte("rill4-reality-knock-key-v2:")
	realityQUICTagDomain  = []byte("rill4-quic-reality-v2:")
	realityTCPTagDomain   = []byte("rill4-tcp-reality-v2:")
	// Standard CT Signed Certificate Timestamp List OID (present in real CA certs; no custom Rill OID).
	realityCertPadOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

	// RFC 9001 Section 5.2 QUIC v1 Initial salt.
	quicV1InitialSalt = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
		0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a,
	}
)

// deriveRealityKnockKey derives an isolated 32-byte pre-handshake knock key from id.ObfsKey
// (which itself comes from Static-Static X25519 DH + serverPub + clientPub + PSK).
// Public server.crt alone can NEVER derive this key.
func deriveRealityKnockKey(id *Identity) [32]byte {
	var out [32]byte
	if id == nil {
		return out
	}
	mac := hmac.New(sha256.New, id.ObfsKey[:])
	mac.Write(realityKnockKeyDomain)
	copy(out[:], mac.Sum(nil))
	return out
}

func collectServerRealityKnockKeys(reg *MultiIdentity) [][32]byte {
	if reg == nil {
		return nil
	}
	peers := reg.Peers()
	seen := make(map[[32]byte]struct{}, len(peers))
	out := make([][32]byte, 0, len(peers))
	for _, p := range peers {
		if p == nil || p.ID == nil || len(p.ID.LocalPub) != ed25519.PublicKeySize {
			continue
		}
		k := deriveRealityKnockKey(p.ID)
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	return out
}

func realityTimeBucket(now time.Time) uint64 {
	sec := now.Unix()
	if sec < 0 {
		return 0
	}
	return uint64(sec / realityTimeBucketSec)
}

func computeQuicRealityTag(knockKey [32]byte, bucket uint64, ekHash [32]byte, salt [realitySaltLen]byte) [16]byte {
	var msg [len("rill4-quic-reality-v2:") + 8 + 32 + realitySaltLen]byte
	n := copy(msg[:], realityQUICTagDomain)
	binary.BigEndian.PutUint64(msg[n:n+8], bucket)
	n += 8
	n += copy(msg[n:], ekHash[:])
	copy(msg[n:], salt[:])
	mac := hmac.New(sha256.New, knockKey[:])
	mac.Write(msg[:])
	var tag [16]byte
	copy(tag[:], mac.Sum(nil)[:16])
	return tag
}

func computeTCPRealityTag(knockKey [32]byte, bucket uint64, clientRandom [32]byte, ekHash [32]byte, salt [realitySaltLen]byte) [16]byte {
	var msg [len("rill4-tcp-reality-v2:") + 8 + 32 + 32 + realitySaltLen]byte
	n := copy(msg[:], realityTCPTagDomain)
	binary.BigEndian.PutUint64(msg[n:n+8], bucket)
	n += 8
	n += copy(msg[n:], clientRandom[:])
	n += copy(msg[n:], ekHash[:])
	copy(msg[n:], salt[:])
	mac := hmac.New(sha256.New, knockKey[:])
	mac.Write(msg[:])
	var tag [16]byte
	copy(tag[:], mac.Sum(nil)[:16])
	return tag
}

// realityKeyShareRand plugs directly into metacubex/tls.Config.Rand for BOTH TCP-REALITY
// and QUIC-REALITY. It pre-generates the 64-byte ML-KEM-768 seed and binds its 1184-byte
// encapsulation key hash into the ClientHello knock BEFORE feeding that exact 64-byte seed
// back when metacubex/tls builds the X25519MLKEM768 key_share.
// Works identically across Go 1.25, 1.26, and 1.27+ (independent of crypto/ecdh CustomReader).
type realityKeyShareRand struct {
	mu           sync.Mutex
	knockKey     [32]byte
	isQUIC       bool
	nowFn        func() time.Time
	stage        int
	seedReady    bool
	seedConsumed bool
	mlkemSeed    [mlkem.SeedSize]byte
	ekHash       [32]byte
	clientRandom [32]byte
}

func newTCPRealityRand(knockKey [32]byte) io.Reader {
	return &realityKeyShareRand{
		knockKey: knockKey,
		isQUIC:   false,
		nowFn:    time.Now,
	}
}

func newQUICRealityRand(knockKey [32]byte) io.Reader {
	return &realityKeyShareRand{
		knockKey: knockKey,
		isQUIC:   true,
		nowFn:    time.Now,
	}
}

func (r *realityKeyShareRand) ensureMLKEMSeedLocked() error {
	if r.seedReady {
		return nil
	}
	if _, err := io.ReadFull(rand.Reader, r.mlkemSeed[:]); err != nil {
		return err
	}
	dk, err := mlkem.NewDecapsulationKey768(r.mlkemSeed[:])
	if err != nil {
		return err
	}
	r.ekHash = sha256.Sum256(dk.Encapsulator().Bytes())
	r.seedReady = true
	return nil
}

func (r *realityKeyShareRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.isQUIC {
		// QUIC (RFC 9001 §8.4): no legacy_session_id.
		// Call #1 (32B): ClientHello.Random = salt[16] || HMAC(knockKey, bucket || ekHash || salt)[:16]
		if r.stage == 0 && len(p) == 32 {
			if err := r.ensureMLKEMSeedLocked(); err != nil {
				return 0, err
			}
			var salt [realitySaltLen]byte
			if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
				return 0, err
			}
			tag := computeQuicRealityTag(r.knockKey, realityTimeBucket(r.nowFn()), r.ekHash, salt)
			copy(p[0:16], salt[:])
			copy(p[16:32], tag[:])
			r.stage = 2
			return 32, nil
		}
	} else {
		// TCP TLS 1.3:
		// Call #1 (32B): ClientHello.Random -> untouched crypto/rand (full 256-bit entropy).
		if r.stage == 0 && len(p) == 32 {
			n, err := io.ReadFull(rand.Reader, p)
			if err != nil {
				return n, err
			}
			copy(r.clientRandom[:], p)
			r.stage = 1
			return 32, nil
		}
		// Call #2 (32B): ClientHello.SessionID = salt[16] || HMAC(knockKey, bucket || Random || ekHash || salt)[:16]
		if r.stage == 1 && len(p) == 32 {
			if err := r.ensureMLKEMSeedLocked(); err != nil {
				return 0, err
			}
			var salt [realitySaltLen]byte
			if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
				return 0, err
			}
			tag := computeTCPRealityTag(r.knockKey, realityTimeBucket(r.nowFn()), r.clientRandom, r.ekHash, salt)
			copy(p[0:16], salt[:])
			copy(p[16:32], tag[:])
			r.stage = 2
			return 32, nil
		}
	}

	// Next 64-byte read is metacubex/tls hybridKeyExchange.keyShares reading mlkem.SeedSize.
	if r.stage >= 2 && r.seedReady && !r.seedConsumed && len(p) == mlkem.SeedSize {
		copy(p, r.mlkemSeed[:])
		clear(r.mlkemSeed[:])
		r.seedConsumed = true
		return mlkem.SeedSize, nil
	}

	return rand.Reader.Read(p)
}

// --- Full TLS 1.3 ClientHello Parser (Extracts Random, SessionID, ML-KEM-768 KeyShare) ---

type parsedRealityClientHello struct {
	clientRandom  [32]byte
	hasSessionID  bool
	sessionID     [32]byte
	ekHash        [32]byte
	hasMLKEMShare bool
	hasMLKEMGroup bool
	hasTLS13      bool
}

// parseTLSClientHelloHandshake parses a raw TLS Handshake message (starting at 0x01 ClientHello,
// without the 5-byte TCP TLS record header) and extracts Random, SessionID, and the ML-KEM-768
// encapsulation key hash from the X25519MLKEM768 key_share extension.
func parseTLSClientHelloHandshake(hs []byte) (parsedRealityClientHello, bool) {
	var out parsedRealityClientHello
	// Handshake header: type(1)=0x01, len(3)
	// Body: legacy_version(2), random(32), sid_len(1) -> min 39 bytes.
	if len(hs) < 39 || hs[0] != 0x01 {
		return out, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 35 || 4+hsLen > len(hs) {
		return out, false
	}
	body := hs[4 : 4+hsLen]
	// legacy_version (2) + random (32)
	copy(out.clientRandom[:], body[2:34])
	pos := 34

	// legacy_session_id
	if pos >= len(body) {
		return out, false
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return out, false
	}
	if sidLen == 32 {
		copy(out.sessionID[:], body[pos:pos+32])
		out.hasSessionID = true
	}
	pos += sidLen

	// cipher_suites
	if pos+2 > len(body) {
		return out, false
	}
	csLen := int(be.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen == 0 || csLen%2 != 0 || pos+csLen > len(body) {
		return out, false
	}
	pos += csLen

	// legacy_compression_methods
	if pos+1 > len(body) {
		return out, false
	}
	compLen := int(body[pos])
	pos++
	if compLen == 0 || pos+compLen > len(body) {
		return out, false
	}
	pos += compLen

	// extensions
	if pos+2 > len(body) {
		return out, false
	}
	extTotal := int(be.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(body) {
		return out, false
	}
	exts := body[pos : pos+extTotal]

	for ep := 0; ep+4 <= len(exts); {
		extType := be.Uint16(exts[ep : ep+2])
		extLen := int(be.Uint16(exts[ep+2 : ep+4]))
		ep += 4
		if ep+extLen > len(exts) {
			return out, false
		}
		extData := exts[ep : ep+extLen]
		ep += extLen

		switch extType {
		case tlsExtSupportedGroups:
			if len(extData) >= 2 {
				gl := int(be.Uint16(extData[0:2]))
				if 2+gl <= len(extData) {
					for i := 2; i+2 <= 2+gl; i += 2 {
						if be.Uint16(extData[i:i+2]) == tlsGroupX25519MLKEM768 {
							out.hasMLKEMGroup = true
						}
					}
				}
			}
		case tlsExtSupportedVersions:
			if len(extData) >= 3 {
				vl := int(extData[0])
				if 1+vl <= len(extData) {
					for i := 1; i+2 <= 1+vl; i += 2 {
						if be.Uint16(extData[i:i+2]) == 0x0304 {
							out.hasTLS13 = true
						}
					}
				}
			}
		case tlsExtKeyShare:
			if len(extData) >= 2 {
				kl := int(be.Uint16(extData[0:2]))
				if 2+kl <= len(extData) {
					for kp := 2; kp+4 <= 2+kl; {
						grp := be.Uint16(extData[kp : kp+2])
						slen := int(be.Uint16(extData[kp+2 : kp+4]))
						kp += 4
						if kp+slen > 2+kl {
							return out, false
						}
						if grp == tlsGroupX25519MLKEM768 && slen == tlsX25519MLKEMShareLen {
							// X25519MLKEM768 layout (draft-ietf-tls-ecdhe-mlkem):
							// ML-KEM-768 encapsulation key (1184B) || X25519 share (32B).
							out.ekHash = sha256.Sum256(extData[kp : kp+mlkem.EncapsulationKeySize768])
							out.hasMLKEMShare = true
						}
						kp += slen
					}
				}
			}
		}
	}

	return out, true
}

func verifyQuicRealityClientHello(knockKeys [][32]byte, ch parsedRealityClientHello, now time.Time) (salt [realitySaltLen]byte, ok bool) {
	if len(knockKeys) == 0 || !ch.hasMLKEMShare || !ch.hasMLKEMGroup || !ch.hasTLS13 {
		return salt, false
	}
	copy(salt[:], ch.clientRandom[:realitySaltLen])
	wireTag := ch.clientRandom[realitySaltLen:]
	cur := realityTimeBucket(now)
	buckets := [3]uint64{cur, cur + 1, cur}
	if cur > 0 {
		buckets[2] = cur - 1
	}
	for _, k := range knockKeys {
		for _, b := range buckets {
			want := computeQuicRealityTag(k, b, ch.ekHash, salt)
			if subtle.ConstantTimeCompare(want[:], wireTag) == 1 {
				return salt, true
			}
		}
	}
	return salt, false
}

func verifyTCPRealityClientHello(knockKeys [][32]byte, ch parsedRealityClientHello, now time.Time) (salt [realitySaltLen]byte, ok bool) {
	if len(knockKeys) == 0 || !ch.hasSessionID || !ch.hasMLKEMShare || !ch.hasMLKEMGroup || !ch.hasTLS13 {
		return salt, false
	}
	copy(salt[:], ch.sessionID[:realitySaltLen])
	wireTag := ch.sessionID[realitySaltLen:]
	cur := realityTimeBucket(now)
	buckets := [3]uint64{cur, cur + 1, cur}
	if cur > 0 {
		buckets[2] = cur - 1
	}
	for _, k := range knockKeys {
		for _, b := range buckets {
			want := computeTCPRealityTag(k, b, ch.clientRandom, ch.ekHash, salt)
			if subtle.ConstantTimeCompare(want[:], wireTag) == 1 {
				return salt, true
			}
		}
	}
	return salt, false
}

// --- RFC 9001 Section 5.2 QUIC v1 Initial Decryption & CRYPTO Frame Reassembly ---

type quicInitialHeader struct {
	dcid  []byte
	scid  []byte
	pnPos int
	end   int
}

func parseQUICv1InitialHeader(raw []byte) (quicInitialHeader, bool) {
	ver, dcid, scid, ok := parseQUICLongHeaderCIDs(raw)
	if !ok || raw[0]&0xF0 != 0xC0 || ver != 1 || len(dcid) == 0 {
		return quicInitialHeader{}, false
	}
	pos := 7 + len(dcid) + len(scid)
	tokLen, n, ok := consumeQUICVarint(raw[pos:])
	if !ok || pos+n+int(tokLen) >= len(raw) {
		return quicInitialHeader{}, false
	}
	pos += n + int(tokLen)
	pktLen, n, ok := consumeQUICVarint(raw[pos:])
	if !ok || pktLen < 20 || pos+n+int(pktLen) > len(raw) {
		return quicInitialHeader{}, false
	}
	pos += n
	return quicInitialHeader{
		dcid:  dcid,
		scid:  scid,
		pnPos: pos,
		end:   pos + int(pktLen),
	}, true
}

func openQUICv1ClientInitial(raw, keyDCID []byte) ([]byte, error) {
	hdr, ok := parseQUICv1InitialHeader(raw)
	if !ok {
		return nil, errWire
	}
	sec, err := hkdf.Extract(sha256.New, keyDCID, quicV1InitialSalt)
	if err != nil {
		return nil, err
	}
	cliSec, err := tls13HKDFExpandLabel(sha256.New, sec, "client in", 32)
	if err != nil {
		return nil, err
	}
	key, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic key", 16)
	if err != nil {
		return nil, err
	}
	ivSlice, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic hp", 16)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	samplePos := hdr.pnPos + 4
	if samplePos+16 > hdr.end {
		return nil, errWire
	}
	var mask [16]byte
	hp.Encrypt(mask[:], raw[samplePos:samplePos+16])
	first := raw[0] ^ (mask[0] & 0x0F)
	pnLen := int(first&0x03) + 1
	if hdr.pnPos+pnLen+16 > hdr.end {
		return nil, errWire
	}
	var aadBuf [256]byte
	var aad []byte
	if hdr.pnPos+pnLen <= len(aadBuf) {
		aad = aadBuf[:hdr.pnPos+pnLen]
	} else {
		aad = make([]byte, hdr.pnPos+pnLen)
	}
	copy(aad, raw[:hdr.pnPos+pnLen])
	aad[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := raw[hdr.pnPos+i] ^ mask[1+i]
		aad[hdr.pnPos+i] = b
		pn = (pn << 8) | uint64(b)
	}
	var nonce [12]byte
	copy(nonce[:], ivSlice)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	return aead.Open(nil, nonce[:], raw[hdr.pnPos+pnLen:hdr.end], aad)
}

type quicCryptoChunk struct {
	offset int
	data   []byte
}

func extractQUICInitialCryptoFrames(payload []byte) ([]quicCryptoChunk, bool) {
	var out []quicCryptoChunk
	for pos := 0; pos < len(payload); {
		ft := payload[pos]
		pos++
		switch ft {
		case 0x00, 0x01: // PADDING or PING
			continue
		case 0x06: // CRYPTO frame
			off, n1, ok1 := consumeQUICVarint(payload[pos:])
			if !ok1 || off > realityMaxPendingBytes {
				return nil, false
			}
			pos += n1
			ln, n2, ok2 := consumeQUICVarint(payload[pos:])
			if !ok2 || ln > realityMaxPendingBytes || pos+n2+int(ln) > len(payload) {
				return nil, false
			}
			pos += n2
			if ln > 0 {
				out = append(out, quicCryptoChunk{
					offset: int(off),
					data:   payload[pos : pos+int(ln)],
				})
			}
			pos += int(ln)
		default:
			// Ignore non-CRYPTO frames (e.g. ACK) that may appear in retransmitted Initials.
			return out, len(out) > 0
		}
	}
	return out, len(out) > 0
}

// quicCryptoAssembler reassembles out-of-order CRYPTO frames (including USENIX '25 SNI splits
// spanning 1-2 QUIC Initial packets) into a contiguous TLS 1.3 ClientHello buffer.
type quicCryptoAssembler struct {
	buf      [realityMaxPendingBytes]byte
	filled   [realityMaxPendingBytes / 64]uint64
	maxEnd   int
	needLen  int // 4 + ClientHello handshake length once bytes [0..4) have arrived
	rawPkts  [][]byte
	sendBack func([]byte, netip.AddrPort)
	timer    *time.Timer
	created  time.Time
}

func (a *quicCryptoAssembler) addChunk(off int, data []byte) bool {
	if off < 0 || off+len(data) > realityMaxPendingBytes {
		return false
	}
	copy(a.buf[off:off+len(data)], data)
	for i := off; i < off+len(data); i++ {
		a.filled[i/64] |= uint64(1) << uint(i%64)
	}
	if off+len(data) > a.maxEnd {
		a.maxEnd = off + len(data)
	}
	if a.needLen == 0 && a.hasRange(0, 4) {
		if a.buf[0] != 0x01 {
			return false
		}
		hsLen := int(a.buf[1])<<16 | int(a.buf[2])<<8 | int(a.buf[3])
		if hsLen < 35 || 4+hsLen > realityMaxPendingBytes {
			return false
		}
		a.needLen = 4 + hsLen
	}
	return true
}

func (a *quicCryptoAssembler) hasRange(start, end int) bool {
	if start < 0 || end > realityMaxPendingBytes || end < start {
		return false
	}
	for i := start; i < end; i++ {
		if a.filled[i/64]&(uint64(1)<<uint(i%64)) == 0 {
			return false
		}
	}
	return true
}

func (a *quicCryptoAssembler) completeClientHello() ([]byte, bool) {
	if a.needLen <= 0 || !a.hasRange(0, a.needLen) {
		return nil, false
	}
	return a.buf[:a.needLen], true
}

// --- Server-Side QUIC-REALITY Pre-Handshake Gate ---

type quicRealityReplay struct {
	firstPeer netip.AddrPort
	dcid      cidKey
	ekHash    [32]byte
	seenAt    time.Time
}

type quicPeerDCIDKey struct {
	peer netip.AddrPort
	dcid cidKey
}

type quicRealityGate struct {
	knockKeys [][32]byte
	fallback  *FallbackRelay
	nowFn     func() time.Time

	mu        sync.Mutex
	closed    bool
	replays   map[[realitySaltLen]byte]quicRealityReplay
	authDCIDs map[quicPeerDCIDKey]time.Time
	authPeers map[netip.AddrPort]time.Time
	pending   map[quicPeerDCIDKey]*quicCryptoAssembler
	lastSweep time.Time
}

func newQuicRealityGate(knockKeys [][32]byte, fallback *FallbackRelay) *quicRealityGate {
	return &quicRealityGate{
		knockKeys: knockKeys,
		fallback:  fallback,
		nowFn:     time.Now,
		replays:   make(map[[realitySaltLen]byte]quicRealityReplay, 256),
		authDCIDs: make(map[quicPeerDCIDKey]time.Time, 256),
		authPeers: make(map[netip.AddrPort]time.Time, 256),
		pending:   make(map[quicPeerDCIDKey]*quicCryptoAssembler, 64),
	}
}

func (g *quicRealityGate) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.closed = true
	for k, p := range g.pending {
		if p.timer != nil {
			p.timer.Stop()
		}
		delete(g.pending, k)
	}
	g.mu.Unlock()
	if g.fallback != nil {
		g.fallback.Close()
	}
}

// InspectPacket inspects an incoming UDP packet BEFORE quic-go sees it.
// Returns:
//   - (nil, false): pass raw directly to quic-go (zero copy).
//   - (pkts, false): deliver buffered pkts (in order) to quic-go.
//   - (nil, true): intercepted (buffered awaiting Initial #2, forwarded to Donor, or dropped).
func (g *quicRealityGate) InspectPacket(frontSock *net.UDPConn, raw []byte, from netip.AddrPort) ([][]byte, bool) {
	return g.InspectPacketFunc(func(pkt []byte, to netip.AddrPort) {
		if frontSock != nil {
			_, _ = frontSock.WriteToUDPAddrPort(pkt, to)
		}
	}, raw, from)
}

// InterceptPacket keeps compatibility for callers expecting a simple bool (single-packet check).
func (g *quicRealityGate) InterceptPacket(frontSock *net.UDPConn, raw []byte, from netip.AddrPort) bool {
	_, intercepted := g.InspectPacket(frontSock, raw, from)
	return intercepted
}

func (g *quicRealityGate) flushPendingToFallback(key quicPeerDCIDKey, asm *quicCryptoAssembler) {
	g.mu.Lock()
	if g.closed || g.pending[key] != asm {
		g.mu.Unlock()
		return
	}
	delete(g.pending, key)
	pkts := asm.rawPkts
	sendBack := asm.sendBack
	g.mu.Unlock()

	if g.fallback != nil && sendBack != nil {
		for _, pkt := range pkts {
			g.fallback.HandlePacketFunc(sendBack, key.peer, pkt)
		}
	}
}

func (g *quicRealityGate) InspectPacketFunc(sendBack func([]byte, netip.AddrPort), raw []byte, from netip.AddrPort) ([][]byte, bool) {
	if g == nil {
		return nil, false
	}
	from = normalizePeerAddrPort(from)
	if !from.IsValid() {
		return nil, true
	}
	now := g.nowFn()

	// Check if raw is a QUIC v1 Initial packet.
	isInit := len(raw) >= 24 && raw[0]&0xF0 == 0xC0 && be.Uint32(raw[1:5]) == 1
	if isInit {
		hdr, ok := parseQUICv1InitialHeader(raw)
		if !ok {
			if g.fallback != nil {
				g.fallback.HandlePacketFunc(sendBack, from, raw)
			}
			return nil, true
		}
		dcidKey := makeCIDKey(hdr.dcid)
		pdKey := quicPeerDCIDKey{peer: from, dcid: dcidKey}

		// Fast path: already-verified (from, DCID) retransmitting Initial or sending Initial ACK.
		g.mu.Lock()
		if exp, authed := g.authDCIDs[pdKey]; authed && now.Before(exp) {
			g.authPeers[from] = now.Add(realityPeerAuthTTL)
			g.mu.Unlock()
			return nil, false
		}
		g.mu.Unlock()

		plain, oerr := openQUICv1ClientInitial(raw, hdr.dcid)
		if oerr != nil {
			if g.fallback != nil {
				g.fallback.HandlePacketFunc(sendBack, from, raw)
			}
			return nil, true
		}
		chunks, hasCrypto := extractQUICInitialCryptoFrames(plain)
		if !hasCrypto {
			if g.fallback != nil {
				g.fallback.HandlePacketFunc(sendBack, from, raw)
			}
			return nil, true
		}

		// Fast path: single-packet complete ClientHello (no prior pending state needed).
		g.mu.Lock()
		g.maybeSweepLocked(now)
		asm := g.pending[pdKey]
		if asm == nil {
			var stackAsm quicCryptoAssembler
			validChunks := true
			for _, ch := range chunks {
				if !stackAsm.addChunk(ch.offset, ch.data) {
					validChunks = false
					break
				}
			}
			if !validChunks {
				g.mu.Unlock()
				if g.fallback != nil {
					g.fallback.HandlePacketFunc(sendBack, from, raw)
				}
				return nil, true
			}
			if chBytes, complete := stackAsm.completeClientHello(); complete {
				authorized := g.authorizeCompleteClientHelloLocked(from, dcidKey, chBytes, now)
				g.mu.Unlock()
				if authorized {
					return nil, false
				}
				if g.fallback != nil {
					g.fallback.HandlePacketFunc(sendBack, from, raw)
				}
				return nil, true
			}
			// Multi-packet ClientHello (e.g. X25519MLKEM768 spanning 2 Initials): buffer Initial #1.
			if len(g.pending) >= realityMaxPendingInit {
				g.sweepLocked(now)
			}
			if len(g.pending) >= realityMaxPendingInit || g.closed {
				g.mu.Unlock()
				if g.fallback != nil {
					g.fallback.HandlePacketFunc(sendBack, from, raw)
				}
				return nil, true
			}
			heapAsm := new(quicCryptoAssembler)
			*heapAsm = stackAsm
			heapAsm.created = now
			heapAsm.sendBack = sendBack
			cp := make([]byte, len(raw))
			copy(cp, raw)
			heapAsm.rawPkts = [][]byte{cp}
			heapAsm.timer = time.AfterFunc(realityPendingFlushWait, func() {
				g.flushPendingToFallback(pdKey, heapAsm)
			})
			g.pending[pdKey] = heapAsm
			g.mu.Unlock()
			return nil, true
		}

		// Continuation packet for existing pending (from, DCID).
		validChunks := true
		for _, ch := range chunks {
			if !asm.addChunk(ch.offset, ch.data) {
				validChunks = false
				break
			}
		}
		if !validChunks || len(asm.rawPkts) >= 4 {
			if asm.timer != nil {
				asm.timer.Stop()
			}
			delete(g.pending, pdKey)
			buffered := asm.rawPkts
			g.mu.Unlock()
			if g.fallback != nil {
				for _, p := range buffered {
					g.fallback.HandlePacketFunc(sendBack, from, p)
				}
				g.fallback.HandlePacketFunc(sendBack, from, raw)
			}
			return nil, true
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		asm.rawPkts = append(asm.rawPkts, cp)

		chBytes, complete := asm.completeClientHello()
		if !complete {
			g.mu.Unlock()
			return nil, true
		}
		if asm.timer != nil {
			asm.timer.Stop()
		}
		delete(g.pending, pdKey)
		buffered := asm.rawPkts
		authorized := g.authorizeCompleteClientHelloLocked(from, dcidKey, chBytes, now)
		g.mu.Unlock()

		if authorized {
			return buffered, false
		}
		if g.fallback != nil {
			for _, p := range buffered {
				g.fallback.HandlePacketFunc(sendBack, from, p)
			}
		}
		return nil, true
	}

	// Non-Initial packets (Handshake, 1-RTT CUBIC, ACKs): allow only already-authorized peers.
	g.mu.Lock()
	g.maybeSweepLocked(now)
	exp, authed := g.authPeers[from]
	if authed && now.Before(exp) {
		g.authPeers[from] = now.Add(realityPeerAuthTTL)
		g.mu.Unlock()
		return nil, false
	}
	if authed {
		delete(g.authPeers, from)
	}
	g.mu.Unlock()

	if g.fallback != nil {
		g.fallback.HandlePacketFunc(sendBack, from, raw)
	}
	return nil, true
}

func (g *quicRealityGate) authorizeCompleteClientHelloLocked(from netip.AddrPort, dcidKey cidKey, chBytes []byte, now time.Time) bool {
	parsed, ok := parseTLSClientHelloHandshake(chBytes)
	if !ok {
		return false
	}
	salt, valid := verifyQuicRealityClientHello(g.knockKeys, parsed, now)
	if !valid {
		return false
	}
	rep, seen := g.replays[salt]
	if !seen {
		if len(g.replays) >= realityMaxReplays {
			g.sweepLocked(now)
		}
		g.replays[salt] = quicRealityReplay{
			firstPeer: from,
			dcid:      dcidKey,
			ekHash:    parsed.ekHash,
			seenAt:    now,
		}
		g.authDCIDs[quicPeerDCIDKey{peer: from, dcid: dcidKey}] = now.Add(realitySamePeerTTL)
		g.authPeers[from] = now.Add(realityPeerAuthTTL)
		return true
	}
	// Strictly require identical (peer, DCID, ML-KEM key) for UDP retransmission within grace window.
	// A spoofed packet with a new DCID or swapped key_share is unconditionally rejected!
	if rep.firstPeer == from && rep.dcid == dcidKey && rep.ekHash == parsed.ekHash && now.Sub(rep.seenAt) <= realitySamePeerTTL {
		g.authDCIDs[quicPeerDCIDKey{peer: from, dcid: dcidKey}] = now.Add(realitySamePeerTTL)
		g.authPeers[from] = now.Add(realityPeerAuthTTL)
		return true
	}
	return false
}

func (g *quicRealityGate) maybeSweepLocked(now time.Time) {
	if now.Sub(g.lastSweep) < 30*time.Second && len(g.replays) < realityMaxReplays && len(g.authPeers) < realityMaxAuthPeers && len(g.pending) < realityMaxPendingInit {
		return
	}
	g.sweepLocked(now)
}

func (g *quicRealityGate) sweepLocked(now time.Time) {
	g.lastSweep = now
	for k, rep := range g.replays {
		if now.Sub(rep.seenAt) > realityReplayTTL {
			delete(g.replays, k)
		}
	}
	for k, exp := range g.authDCIDs {
		if !now.Before(exp) {
			delete(g.authDCIDs, k)
		}
	}
	for peer, exp := range g.authPeers {
		if !now.Before(exp) {
			delete(g.authPeers, peer)
		}
	}
	for k, p := range g.pending {
		if now.Sub(p.created) > 2*time.Second {
			if p.timer != nil {
				p.timer.Stop()
			}
			delete(g.pending, k)
		}
	}
}

// --- Server-Side TCP-REALITY Pre-TLS Gate (Full ClientHello ML-KEM-768 KeyShare Bound) ---

type tcpRealityGate struct {
	knockKeys [][32]byte
	nowFn     func() time.Time

	mu        sync.Mutex
	replays   map[[realitySaltLen]byte]time.Time
	lastSweep time.Time
}

func newTCPRealityGate(knockKeys [][32]byte) *tcpRealityGate {
	return &tcpRealityGate{
		knockKeys: knockKeys,
		nowFn:     time.Now,
		replays:   make(map[[realitySaltLen]byte]time.Time, 256),
	}
}

// AuthorizeClientHello peeks the full incoming TLS ClientHello record BEFORE TLS Server runs.
// Returns true ONLY for a valid, strictly single-use (non-replayed) REALITY ClientHello whose
// SessionID MAC cryptographically binds ClientRandom AND the exact ML-KEM-768 key_share.
func (g *tcpRealityGate) AuthorizeClientHello(br *bufio.Reader) bool {
	if g == nil || br == nil {
		return false
	}
	hdr, err := br.Peek(5)
	if err != nil || hdr[0] != 0x16 || hdr[1] != 0x03 {
		return false
	}
	recLen := int(be.Uint16(hdr[3:5]))
	if recLen < 71 || recLen > 16384 {
		return false
	}
	fullRec, err := br.Peek(5 + recLen)
	if err != nil {
		return false
	}
	parsed, ok := parseTLSClientHelloHandshake(fullRec[5:])
	if !ok {
		return false
	}
	now := g.nowFn()
	salt, valid := verifyTCPRealityClientHello(g.knockKeys, parsed, now)
	if !valid {
		return false
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.lastSweep) >= 30*time.Second || len(g.replays) >= realityMaxReplays {
		g.lastSweep = now
		for k, seen := range g.replays {
			if now.Sub(seen) > realityReplayTTL {
				delete(g.replays, k)
			}
		}
	}
	if _, replayed := g.replays[salt]; replayed {
		return false
	}
	g.replays[salt] = now
	return true
}

// --- Passive TLS 1.3 Server Handshake Certificate-Chain Length Alignment ---

// defaultRealityCertTargetLen deterministically chooses a realistic 3200..3800 byte certificate
// length per server public key so bare-IP REALITY handshakes match typical CA certificate chains
// even when offline or before donor probing completes.
func defaultRealityCertTargetLen(pub ed25519.PublicKey) int {
	if len(pub) == 0 {
		return 3450
	}
	sum := sha256.Sum256(pub)
	span := realityDefaultCertLenMax - realityDefaultCertLenMin
	return realityDefaultCertLenMin + int(binary.BigEndian.Uint16(sum[:2]))%span
}

// probeDonorCertChainLen performs a fast TLS 1.3 handshake against donorAddr to measure the
// real donor server's X.509 certificate chain byte length for passive Server Handshake alignment.
func probeDonorCertChainLen(ctx context.Context, donorAddr, sni string) int {
	donorAddr = strings.TrimSpace(donorAddr)
	if donorAddr == "" {
		return 0
	}
	if sni == "" {
		if h, _, err := net.SplitHostPort(donorAddr); err == nil && net.ParseIP(h) == nil {
			sni = h
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	d := &net.Dialer{Timeout: 2 * time.Second}
	raw, err := d.DialContext(dialCtx, "tcp", donorAddr)
	if err != nil {
		return 0
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	tc := stdtls.Client(raw, &stdtls.Config{
		ServerName:         sni,
		MinVersion:         stdtls.VersionTLS13,
		InsecureSkipVerify: true, // Measurement only: never sends credentials or trusts peer
	})
	if err := tc.HandshakeContext(dialCtx); err != nil {
		return 0
	}
	total := 0
	for _, cert := range tc.ConnectionState().PeerCertificates {
		total += len(cert.Raw)
	}
	if total < 800 || total > realityCertLenCap {
		return 0
	}
	return total
}

var _ = errors.New
