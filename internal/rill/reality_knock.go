package rill

import (
	"bufio"
	"bytes"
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
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mlkem"
	"github.com/metacubex/quic-go"
	mtls "github.com/metacubex/tls"
)

// Dual-Stack REALITY Pre-Handshake Knock & Replay Defense (default bare-IP mode).
//
// Security properties:
//   - Knock key is derived from the peer's Static-Static X25519 DH ObfsKey (never from
//     public serverPub alone), so leaking server.crt or revoking a co-tenant never
//     exposes another peer's knock gate.
//   - BOTH TCP-REALITY and QUIC-REALITY cryptographically bind their pre-handshake knock
//     to the exact ML-KEM-768 encapsulation key carried inside the TLS 1.3 ClientHello's
//     X25519MLKEM768 key_share extension (1184B) AND to lower(SNI), while validating TLS 1.3
//     cipher suites, ALPN ("h3"/"h2"), supported_versions, and signature_algorithms (0x0807
//     Ed25519) before admission so mutated ClientHellos never elicit a server TLS alert.
//   - QUIC-REALITY embeds salt[12] || preTag[8] || fullTag[12] inside TLS 1.3
//     ClientHello.Random (allowing standard 8-byte QUIC client CIDs). Initial #1 must pass
//     RFC 9000 §14.1 (>=1200B) and preTag verification in 0ms before allocating g.pending,
//     eliminating both the 750ms incomplete-probe oracle and single-IP g.pending DoS.
//     Non-v1-Initial Long Headers (including QUIC v2 0x6b3343cf) never bypass via authPeers.
//   - TCP-REALITY embeds salt[16] || HMAC[16] inside TLS 1.3 ClientHello.SessionID
//     (keeping ClientRandom untouched crypto/rand) while binding ClientRandom + ekHash + SNI.
//   - All unauthenticated, replayed, or mutated probes are transparently L4-forwarded to
//     the genuine donor HTTP/3 / HTTPS site.

const (
	DefaultRealitySNI       = "www.cloudflare.com"     // Globally serves HTTP/3 + HTTP/2 + X25519MLKEM768 + TLS_AES_128_GCM_SHA256
	DefaultRealityDest      = "www.cloudflare.com:443" // Dual-stack H3+H2 donor default (unlike TCP-only www.apple.com)
	realityQUICClientCIDLen = 8                        // Standard 8-byte QUIC client CID (matches Safari/Firefox/Cloudflare)
	realityQUICServerCIDLen = 8                        // Fallback REALITY server CID length when donor SCID length is unavailable
	realitySaltLen          = 16                       // TCP-REALITY SessionID salt length (128-bit)
	realityQUICSaltLen      = 12                       // QUIC-REALITY ClientRandom salt length (96-bit)
	realityQUICPreTagLen    = 8                        // QUIC-REALITY Initial #1 early-admission tag (64-bit)
	realityQUICFullTagLen   = 12                       // QUIC-REALITY full ClientHello binding tag (96-bit)
	realityTimeBucketSec    = 30
	realityTimeBucketWindow = 4                 // Allow ±4 buckets (±120s..150s) for drifted VPS/mobile clocks without NTP
	realityReplayTTL        = 300 * time.Second // Strictly >= (2*realityTimeBucketWindow+1)*realityTimeBucketSec (270s)
	realitySamePeerTTL      = 15 * time.Second
	realityPeerAuthTTL      = 90 * time.Second
	realityMaxReplays       = 16384
	realityMaxAuthPeers     = 8192
	realityMaxPendingInit   = 1024
	realityMaxPendingPerIP  = 16
	realityMaxPendingPkts   = 8
	realityMaxPendingBytes  = 4096
	// Covers high-RTT inter-packet jitter + 1st QUIC Initial PTO retransmit (~333-666ms)
	// ONLY for Initial #1 packets that already pass cryptographic preTag verification.
	// Unauthenticated probes flush in 0ms without entering g.pending!
	realityPendingFlushWait  = 750 * time.Millisecond
	realityReorderFlushWait  = 150 * time.Millisecond
	realityFlushedCacheTTL   = 5 * time.Second
	realityMaxDonorPace      = 80 * time.Millisecond
	realityMinDonorPace      = 2 * time.Millisecond
	realityDonorProbeWait    = 1500 * time.Millisecond

	realityDefaultCertLenMin = 3200
	realityDefaultCertLenMax = 3800
	realityCertLenCap        = 8192

	tlsExtServerName          uint16 = 0x0000
	tlsExtSupportedGroups     uint16 = 0x000a
	tlsExtSignatureAlgorithms uint16 = 0x000d
	tlsExtALPN                uint16 = 0x0010
	tlsExtPreSharedKey        uint16 = 0x0029
	tlsExtEarlyData           uint16 = 0x002a
	tlsExtSupportedVersions   uint16 = 0x002b
	tlsExtSignatureAlgsCert   uint16 = 0x0032
	tlsExtKeyShare            uint16 = 0x0033

	tlsSigAlgPKCS1SHA256  uint16 = 0x0401
	tlsSigAlgECDSAP256    uint16 = 0x0403
	tlsSigAlgPKCS1SHA384  uint16 = 0x0501
	tlsSigAlgECDSAP384    uint16 = 0x0503
	tlsSigAlgECDSAP521    uint16 = 0x0603
	tlsSigAlgRSAPSSSHA256 uint16 = 0x0804
	tlsSigAlgRSAPSSSHA384 uint16 = 0x0805
	tlsSigAlgRSAPSSSHA512 uint16 = 0x0806
	tlsSigAlgEd25519      uint16 = 0x0807

	tlsGroupP256           uint16 = 0x0017
	tlsGroupP384           uint16 = 0x0018
	tlsGroupX25519         uint16 = 0x001d
	tlsGroupX25519MLKEM768 uint16 = 0x11ec
	tlsX25519MLKEMShareLen        = mlkem.EncapsulationKeySize768 + 32 // 1184 + 32 = 1216

	// Bitmask of all 7 core WebPKI TLS 1.3 signature schemes that Rill's metacubex/tls client
	// always advertises: Ed25519 + ECDSA (P-256/P-384/P-521) + RSA-PSS (SHA-256/384/512).
	// Requiring the full set blocks BOTH Ed25519 removal (0x0807->0x0403) AND Ed25519-only
	// reverse active-MITM mutation ([0x0807]) against ECDSA/RSA donors on TCP & QUIC REALITY.
	requiredTLS13SigMask uint16 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6)
	requiredCertSigMask  uint16 = requiredTLS13SigMask | (1 << 7) | (1 << 8)
	requiredGroupsMask   uint8  = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3)
	requiredCiphersMask  uint8  = (1 << 0) | (1 << 1) | (1 << 2)
)

var (
	realityKnockKeyDomain  = []byte("rill4-reality-knock-key-v2:")
	realityQUICEarlyDomain = []byte("rill4-quic-early-v3:")
	realityQUICTagDomain   = []byte("rill4-quic-reality-v3:")
	realityTCPTagDomain    = []byte("rill4-tcp-reality-v3:")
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

// realityAllowedBuckets returns the valid 30s time buckets centered at now (cur first,
// then alternating +1/-1..±realityTimeBucketWindow) so ±120s clock drift succeeds while
// remaining strictly bounded inside realityReplayTTL.
func realityAllowedBuckets(now time.Time) [2*realityTimeBucketWindow + 1]uint64 {
	cur := realityTimeBucket(now)
	var out [2*realityTimeBucketWindow + 1]uint64
	out[0] = cur
	idx := 1
	for d := uint64(1); d <= realityTimeBucketWindow; d++ {
		out[idx] = cur + d
		idx++
		if cur >= d {
			out[idx] = cur - d
		} else {
			out[idx] = 0
		}
		idx++
	}
	return out
}

func computeQuicRealityPreTag(knockKey [32]byte, bucket uint64, salt [realityQUICSaltLen]byte) [realityQUICPreTagLen]byte {
	var msg [len("rill4-quic-early-v3:") + 8 + realityQUICSaltLen]byte
	n := copy(msg[:], realityQUICEarlyDomain)
	binary.BigEndian.PutUint64(msg[n:n+8], bucket)
	n += 8
	copy(msg[n:], salt[:])
	mac := hmac.New(sha256.New, knockKey[:])
	mac.Write(msg[:])
	var tag [realityQUICPreTagLen]byte
	copy(tag[:], mac.Sum(nil)[:realityQUICPreTagLen])
	return tag
}

func computeQuicRealityFullTag(knockKey [32]byte, bucket uint64, ekHash [32]byte, salt [realityQUICSaltLen]byte, sni string) [realityQUICFullTagLen]byte {
	sni = strings.ToLower(strings.TrimSpace(sni))
	mac := hmac.New(sha256.New, knockKey[:])
	mac.Write(realityQUICTagDomain)
	var bBuf [8]byte
	binary.BigEndian.PutUint64(bBuf[:], bucket)
	mac.Write(bBuf[:])
	mac.Write(ekHash[:])
	mac.Write(salt[:])
	mac.Write([]byte(sni))
	var tag [realityQUICFullTagLen]byte
	copy(tag[:], mac.Sum(nil)[:realityQUICFullTagLen])
	return tag
}

func computeTCPRealityTag(knockKey [32]byte, bucket uint64, clientRandom [32]byte, ekHash [32]byte, salt [realitySaltLen]byte, sni string) [16]byte {
	sni = strings.ToLower(strings.TrimSpace(sni))
	mac := hmac.New(sha256.New, knockKey[:])
	mac.Write(realityTCPTagDomain)
	var bBuf [8]byte
	binary.BigEndian.PutUint64(bBuf[:], bucket)
	mac.Write(bBuf[:])
	mac.Write(clientRandom[:])
	mac.Write(ekHash[:])
	mac.Write(salt[:])
	mac.Write([]byte(sni))
	var tag [16]byte
	copy(tag[:], mac.Sum(nil)[:16])
	return tag
}

// realityKeyShareRand plugs directly into metacubex/tls.Config.Rand for BOTH TCP-REALITY
// and QUIC-REALITY. It pre-generates the 64-byte ML-KEM-768 seed and binds its 1184-byte
// encapsulation key hash AND configured SNI into the ClientHello knock BEFORE feeding that
// exact 64-byte seed back when metacubex/tls builds the X25519MLKEM768 key_share.
// Works identically across Go 1.25, 1.26, and 1.27+ (independent of crypto/ecdh CustomReader).
type realityKeyShareRand struct {
	mu           sync.Mutex
	knockKey     [32]byte
	sni          string
	isQUIC       bool
	nowFn        func() time.Time
	stage        int
	seedReady    bool
	seedConsumed bool
	mlkemSeed    [mlkem.SeedSize]byte
	ekHash       [32]byte
	clientRandom [32]byte
}

func newTCPRealityRand(knockKey [32]byte, sni string) io.Reader {
	if sni == "" {
		sni = DefaultRealitySNI
	}
	return &realityKeyShareRand{
		knockKey: knockKey,
		sni:      strings.ToLower(strings.TrimSpace(sni)),
		isQUIC:   false,
		nowFn:    time.Now,
	}
}

func newQUICRealityRand(knockKey [32]byte, sni string) io.Reader {
	if sni == "" {
		sni = DefaultRealitySNI
	}
	return &realityKeyShareRand{
		knockKey: knockKey,
		sni:      strings.ToLower(strings.TrimSpace(sni)),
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
		// Call #1 (32B): ClientHello.Random = salt[12] || preTag[8] || fullTag[12]
		//   - preTag allows Initial #1 zero-delay admission (eliminates 750ms active-probing oracle & pending DoS)
		//   - fullTag cryptographically binds ekHash + SNI + salt + time bucket
		if r.stage == 0 && len(p) == 32 {
			if err := r.ensureMLKEMSeedLocked(); err != nil {
				return 0, err
			}
			var salt [realityQUICSaltLen]byte
			if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
				return 0, err
			}
			bucket := realityTimeBucket(r.nowFn())
			preTag := computeQuicRealityPreTag(r.knockKey, bucket, salt)
			fullTag := computeQuicRealityFullTag(r.knockKey, bucket, r.ekHash, salt, r.sni)
			copy(p[0:realityQUICSaltLen], salt[:])
			copy(p[realityQUICSaltLen:realityQUICSaltLen+realityQUICPreTagLen], preTag[:])
			copy(p[realityQUICSaltLen+realityQUICPreTagLen:32], fullTag[:])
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
		// Call #2 (32B): ClientHello.SessionID = salt[16] || HMAC(knockKey, bucket || Random || ekHash || salt || sni)[:16]
		if r.stage == 1 && len(p) == 32 {
			if err := r.ensureMLKEMSeedLocked(); err != nil {
				return 0, err
			}
			var salt [realitySaltLen]byte
			if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
				return 0, err
			}
			tag := computeTCPRealityTag(r.knockKey, realityTimeBucket(r.nowFn()), r.clientRandom, r.ekHash, salt, r.sni)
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
	clientRandom       [32]byte
	hasSessionID       bool
	sessionID          [32]byte
	ekHash             [32]byte
	sni                string
	hasAllTLS13Ciphers bool
	hasMLKEMShare      bool
	hasRequiredGroups  bool
	hasTLS13           bool
	hasRequiredSigAlgs bool
	hasSigAlgsCert     bool
	hasRequiredCertSig bool
	hasALPNH3          bool
	hasALPNH2          bool
	hasALPNH11         bool
	alpnCount          int
}

func sigAlgRequiredBit(alg uint16) uint16 {
	switch alg {
	case tlsSigAlgEd25519:
		return 1 << 0
	case tlsSigAlgECDSAP256:
		return 1 << 1
	case tlsSigAlgECDSAP384:
		return 1 << 2
	case tlsSigAlgECDSAP521:
		return 1 << 3
	case tlsSigAlgRSAPSSSHA256:
		return 1 << 4
	case tlsSigAlgRSAPSSSHA384:
		return 1 << 5
	case tlsSigAlgRSAPSSSHA512:
		return 1 << 6
	case tlsSigAlgPKCS1SHA256:
		return 1 << 7
	case tlsSigAlgPKCS1SHA384:
		return 1 << 8
	default:
		return 0
	}
}

// RFC 7748 Curve25519 low-order u-coordinates (with bit 255 cleared).
var x25519LowOrderPoints = [7][32]byte{
	// 0
	{},
	// 1
	{0x01},
	// 325606250916557431795983626356110631294008115727848805560023387167927233504
	{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	// 39382357235489614581723060781553021112529911719440698176882885853963445705823
	{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
		0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
	// p - 1 = 2^255 - 20
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	// p = 2^255 - 19
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	// p + 1 = 2^255 - 18
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}

func isLowOrderX25519(pub []byte) bool {
	if len(pub) != 32 {
		return true
	}
	var masked [32]byte
	copy(masked[:], pub)
	masked[31] &= 0x7f
	for i := range x25519LowOrderPoints {
		if masked == x25519LowOrderPoints[i] {
			return true
		}
	}
	return false
}

func parseSigAlgList(extData []byte) (mask uint16, ok bool) {
	if len(extData) < 4 {
		return 0, false
	}
	sl := int(be.Uint16(extData[0:2]))
	if sl < 2 || sl%2 != 0 || 2+sl != len(extData) || sl/2 > 32 {
		return 0, false
	}
	var seen [32]uint16
	seenN := 0
	for i := 2; i < 2+sl; i += 2 {
		alg := be.Uint16(extData[i : i+2])
		for j := range seenN {
			if seen[j] == alg {
				return 0, false
			}
		}
		seen[seenN] = alg
		seenN++
		mask |= sigAlgRequiredBit(alg)
	}
	return mask, true
}

// parseTLSClientHelloHandshake parses a raw TLS Handshake message (starting at 0x01 ClientHello,
// without the 5-byte TCP TLS record header) and strictly validates framing, TLS 1.3 cipher suites,
// supported_groups, full WebPKI signature_algorithms / signature_algorithms_cert sets, ALPN, SNI,
// and the ML-KEM-768 encapsulation key hash.
func parseTLSClientHelloHandshake(hs []byte) (parsedRealityClientHello, bool) {
	var out parsedRealityClientHello
	// Handshake header: type(1)=0x01, len(3)
	// Body: legacy_version(2), random(32), sid_len(1) -> min 39 bytes.
	if len(hs) < 39 || hs[0] != 0x01 {
		return out, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 35 || 4+hsLen != len(hs) {
		return out, false
	}
	body := hs[4 : 4+hsLen]
	// legacy_version (must be TLS 1.2 = 0x0303 per RFC 8446 §4.1.2) + random (32)
	if body[0] != 0x03 || body[1] != 0x03 {
		return out, false
	}
	copy(out.clientRandom[:], body[2:34])
	pos := 34

	// legacy_session_id (RFC 8446: 0 for QUIC or 32 for TCP middlebox compat)
	if pos >= len(body) {
		return out, false
	}
	sidLen := int(body[pos])
	pos++
	if (sidLen != 0 && sidLen != 32) || pos+sidLen > len(body) {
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
	var csMask uint8
	for i := pos; i+2 <= pos+csLen; i += 2 {
		switch be.Uint16(body[i : i+2]) {
		case 0x1301:
			csMask |= 1 << 0
		case 0x1302:
			csMask |= 1 << 1
		case 0x1303:
			csMask |= 1 << 2
		}
	}
	out.hasAllTLS13Ciphers = (csMask & requiredCiphersMask) == requiredCiphersMask
	pos += csLen

	// legacy_compression_methods (RFC 8446 §4.1.2: MUST be exact [0x01, 0x00])
	if pos+2 > len(body) || body[pos] != 1 || body[pos+1] != 0x00 {
		return out, false
	}
	pos += 2

	// extensions
	if pos+2 > len(body) {
		return out, false
	}
	extTotal := int(be.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal != len(body) {
		return out, false
	}
	exts := body[pos : pos+extTotal]

	var seenExts [32]uint16
	seenExtN := 0
	ep := 0
	for ep+4 <= len(exts) {
		extType := be.Uint16(exts[ep : ep+2])
		extLen := int(be.Uint16(exts[ep+2 : ep+4]))
		ep += 4
		if ep+extLen > len(exts) {
			return out, false
		}
		// RFC 8446 §4.2: duplicate extensions in ClientHello are forbidden.
		if seenExtN >= len(seenExts) {
			return out, false
		}
		for i := range seenExtN {
			if seenExts[i] == extType {
				return out, false
			}
		}
		seenExts[seenExtN] = extType
		seenExtN++

		extData := exts[ep : ep+extLen]
		ep += extLen

		switch extType {
		case tlsExtEarlyData:
			// Rill clients never send 0-RTT early data.
			return out, false
		case tlsExtPreSharedKey:
			// RFC 8446 §4.2.11: pre_shared_key MUST be the final extension in ClientHello
			// and have well-formed identities + binders lengths (allows decoy-ticket full handshake
			// fallback while blocking malformed PSK injection alerts).
			if ep != len(exts) || len(extData) < 6 {
				return out, false
			}
			idLen := int(be.Uint16(extData[0:2]))
			if idLen == 0 || 2+idLen+2 > len(extData) {
				return out, false
			}
			bindLen := int(be.Uint16(extData[2+idLen : 4+idLen]))
			if bindLen == 0 || 4+idLen+bindLen != len(extData) {
				return out, false
			}
		case tlsExtServerName:
			if len(extData) < 2 {
				return out, false
			}
			nl := int(be.Uint16(extData[0:2]))
			if 2+nl != len(extData) {
				return out, false
			}
			sp := 2
			for sp+3 <= 2+nl {
				nt := extData[sp]
				sl := int(be.Uint16(extData[sp+1 : sp+3]))
				sp += 3
				if sl == 0 || sp+sl > 2+nl {
					return out, false
				}
				if nt == 0 {
					if out.sni != "" {
						return out, false
					}
					out.sni = strings.ToLower(strings.TrimSpace(string(extData[sp : sp+sl])))
				}
				sp += sl
			}
			if sp != 2+nl {
				return out, false
			}
		case tlsExtSupportedGroups:
			if len(extData) < 4 {
				return out, false
			}
			gl := int(be.Uint16(extData[0:2]))
			if gl == 0 || gl%2 != 0 || 2+gl != len(extData) {
				return out, false
			}
			var gMask uint8
			for i := 2; i < 2+gl; i += 2 {
				switch be.Uint16(extData[i : i+2]) {
				case tlsGroupX25519MLKEM768:
					gMask |= 1 << 0
				case tlsGroupX25519:
					gMask |= 1 << 1
				case tlsGroupP256:
					gMask |= 1 << 2
				case tlsGroupP384:
					gMask |= 1 << 3
				}
			}
			out.hasRequiredGroups = (gMask & requiredGroupsMask) == requiredGroupsMask
		case tlsExtSignatureAlgorithms:
			sigMask, ok := parseSigAlgList(extData)
			if !ok {
				return out, false
			}
			out.hasRequiredSigAlgs = (sigMask & requiredTLS13SigMask) == requiredTLS13SigMask
		case tlsExtSignatureAlgsCert:
			out.hasSigAlgsCert = true
			certMask, ok := parseSigAlgList(extData)
			if !ok {
				return out, false
			}
			out.hasRequiredCertSig = (certMask & requiredCertSigMask) == requiredCertSigMask
		case tlsExtALPN:
			if len(extData) < 3 {
				return out, false
			}
			al := int(be.Uint16(extData[0:2]))
			if al == 0 || 2+al != len(extData) {
				return out, false
			}
			ap := 2
			for ap < 2+al {
				pl := int(extData[ap])
				ap++
				if pl == 0 || ap+pl > 2+al {
					return out, false
				}
				proto := string(extData[ap : ap+pl])
				switch proto {
				case "h3":
					out.hasALPNH3 = true
				case "h2":
					out.hasALPNH2 = true
				case "http/1.1":
					out.hasALPNH11 = true
				}
				out.alpnCount++
				ap += pl
			}
			if ap != 2+al {
				return out, false
			}
		case tlsExtSupportedVersions:
			if len(extData) < 3 {
				return out, false
			}
			vl := int(extData[0])
			if vl < 2 || vl%2 != 0 || 1+vl != len(extData) {
				return out, false
			}
			for i := 1; i < 1+vl; i += 2 {
				if be.Uint16(extData[i:i+2]) == 0x0304 {
					out.hasTLS13 = true
				}
			}
		case tlsExtKeyShare:
			if len(extData) < 2 {
				return out, false
			}
			kl := int(be.Uint16(extData[0:2]))
			if 2+kl != len(extData) {
				return out, false
			}
			kp := 2
			for kp+4 <= 2+kl {
				grp := be.Uint16(extData[kp : kp+2])
				slen := int(be.Uint16(extData[kp+2 : kp+4]))
				kp += 4
				if kp+slen > 2+kl {
					return out, false
				}
				switch grp {
				case tlsGroupX25519MLKEM768:
					if slen != tlsX25519MLKEMShareLen {
						return out, false
					}
					// X25519MLKEM768 layout (draft-ietf-tls-ecdhe-mlkem):
					// ML-KEM-768 encapsulation key (1184B) || X25519 share (32B).
					x25519Share := extData[kp+mlkem.EncapsulationKeySize768 : kp+tlsX25519MLKEMShareLen]
					if isLowOrderX25519(x25519Share) {
						return out, false
					}
					out.ekHash = sha256.Sum256(extData[kp : kp+mlkem.EncapsulationKeySize768])
					out.hasMLKEMShare = true
				case tlsGroupX25519:
					if slen != 32 || isLowOrderX25519(extData[kp:kp+slen]) {
						return out, false
					}
				}
				kp += slen
			}
			if kp != 2+kl {
				return out, false
			}
		}
	}
	if ep != len(exts) {
		return out, false
	}

	return out, true
}

// verifyQuicRealityPreTag validates the 64-bit Initial #1 early-admission tag embedded in
// ClientHello.Random[12:20] so unauthenticated incomplete Initial #1 probes are NEVER buffered
// for 750ms and NEVER consume g.pending slots.
func verifyQuicRealityPreTag(knockKeys [][32]byte, clientRandom []byte, now time.Time) (salt [realityQUICSaltLen]byte, ok bool) {
	if len(knockKeys) == 0 || len(clientRandom) != 32 {
		return salt, false
	}
	copy(salt[:], clientRandom[:realityQUICSaltLen])
	wirePre := clientRandom[realityQUICSaltLen : realityQUICSaltLen+realityQUICPreTagLen]
	buckets := realityAllowedBuckets(now)
	for _, k := range knockKeys {
		for _, b := range buckets {
			want := computeQuicRealityPreTag(k, b, salt)
			if subtle.ConstantTimeCompare(want[:], wirePre) == 1 {
				return salt, true
			}
		}
	}
	return salt, false
}

func verifyQuicRealityClientHello(knockKeys [][32]byte, ch parsedRealityClientHello, now time.Time) (salt [realityQUICSaltLen]byte, ok bool) {
	if len(knockKeys) == 0 || !ch.hasMLKEMShare || !ch.hasRequiredGroups || !ch.hasTLS13 || !ch.hasAllTLS13Ciphers ||
		!ch.hasRequiredSigAlgs || !ch.hasSigAlgsCert || !ch.hasRequiredCertSig ||
		!ch.hasALPNH3 || ch.alpnCount != 1 || ch.sni == "" {
		return salt, false
	}
	copy(salt[:], ch.clientRandom[:realityQUICSaltLen])
	wirePre := ch.clientRandom[realityQUICSaltLen : realityQUICSaltLen+realityQUICPreTagLen]
	wireFull := ch.clientRandom[realityQUICSaltLen+realityQUICPreTagLen : 32]
	buckets := realityAllowedBuckets(now)
	for _, k := range knockKeys {
		for _, b := range buckets {
			wantPre := computeQuicRealityPreTag(k, b, salt)
			wantFull := computeQuicRealityFullTag(k, b, ch.ekHash, salt, ch.sni)
			if subtle.ConstantTimeCompare(wantPre[:], wirePre) == 1 && subtle.ConstantTimeCompare(wantFull[:], wireFull) == 1 {
				return salt, true
			}
		}
	}
	return salt, false
}

func verifyTCPRealityClientHello(knockKeys [][32]byte, ch parsedRealityClientHello, now time.Time) (salt [realitySaltLen]byte, ok bool) {
	if len(knockKeys) == 0 || !ch.hasSessionID || !ch.hasMLKEMShare || !ch.hasRequiredGroups || !ch.hasTLS13 || !ch.hasAllTLS13Ciphers ||
		!ch.hasRequiredSigAlgs || !ch.hasSigAlgsCert || !ch.hasRequiredCertSig ||
		!ch.hasALPNH2 || !ch.hasALPNH11 || ch.alpnCount != 2 || ch.sni == "" {
		return salt, false
	}
	copy(salt[:], ch.sessionID[:realitySaltLen])
	wireTag := ch.sessionID[realitySaltLen:]
	buckets := realityAllowedBuckets(now)
	for _, k := range knockKeys {
		for _, b := range buckets {
			want := computeTCPRealityTag(k, b, ch.clientRandom, ch.ekHash, salt, ch.sni)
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

type quicPeerODCIDEntry struct {
	odcid cidKey
	exp   time.Time
}

type quicRealityGate struct {
	knockKeys [][32]byte
	fallback  *FallbackRelay
	nowFn     func() time.Time
	flushWait time.Duration

	mu              sync.Mutex
	closed          bool
	replays         map[[realityQUICSaltLen]byte]quicRealityReplay
	authDCIDs       map[quicPeerDCIDKey]time.Time
	authPeerODCIDs  map[netip.AddrPort][]quicPeerODCIDEntry
	authPeers       map[netip.AddrPort]time.Time
	pending         map[quicPeerDCIDKey]*quicCryptoAssembler
	pendingByIP     map[netip.Addr]int
	flushedFallback map[quicPeerDCIDKey]time.Time
	lastSweep       time.Time
}

func newQuicRealityGate(knockKeys [][32]byte, fallback *FallbackRelay) *quicRealityGate {
	return &quicRealityGate{
		knockKeys:       knockKeys,
		fallback:        fallback,
		nowFn:           time.Now,
		flushWait:       realityPendingFlushWait,
		replays:         make(map[[realityQUICSaltLen]byte]quicRealityReplay, 256),
		authDCIDs:       make(map[quicPeerDCIDKey]time.Time, 256),
		authPeerODCIDs:  make(map[netip.AddrPort][]quicPeerODCIDEntry, 256),
		authPeers:       make(map[netip.AddrPort]time.Time, 256),
		pending:         make(map[quicPeerDCIDKey]*quicCryptoAssembler, 64),
		pendingByIP:     make(map[netip.Addr]int, 64),
		flushedFallback: make(map[quicPeerDCIDKey]time.Time, 64),
	}
}

func (g *quicRealityGate) deletePendingLocked(key quicPeerDCIDKey, asm *quicCryptoAssembler) {
	if asm != nil && asm.timer != nil {
		asm.timer.Stop()
	}
	delete(g.pending, key)
	ip := key.peer.Addr()
	if c := g.pendingByIP[ip]; c <= 1 {
		delete(g.pendingByIP, ip)
	} else {
		g.pendingByIP[ip] = c - 1
	}
}

func (g *quicRealityGate) pendingFlushWait() time.Duration {
	if g != nil && g.flushWait > 0 {
		return g.flushWait
	}
	return realityPendingFlushWait
}

func (g *quicRealityGate) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.closed = true
	for k, p := range g.pending {
		g.deletePendingLocked(k, p)
	}
	g.mu.Unlock()
	if g.fallback != nil {
		g.fallback.Close()
	}
}

// ObserveServerOutbound records the server's chosen QUIC v1 SCID from outbound Server Initial /
// Handshake packets to an already-authorized peer. Per RFC 9000 §7.2, the client switches its
// Initial ACK DCID from the random ODCID to the server's chosen SCID; recording (peer, SCID)
// in authDCIDs ensures coalesced [Initial(ACK) | Handshake(Finished)] packets pass straight to
// quic-go without leaking to the donor FallbackRelay or stalling for PTO.
func (g *quicRealityGate) ObserveServerOutbound(peer netip.AddrPort, raw []byte) {
	if g == nil || len(raw) < 7 || raw[0]&0x80 == 0 {
		return
	}
	peer = normalizePeerAddrPort(peer)
	if !peer.IsValid() {
		return
	}
	ver, _, scid, ok := parseQUICLongHeaderCIDs(raw)
	if !ok || ver != 1 || len(scid) < 4 || len(scid) > 20 {
		return
	}
	now := g.nowFn()
	key := quicPeerDCIDKey{peer: peer, dcid: makeCIDKey(scid)}
	g.mu.Lock()
	if exp, authed := g.authPeers[peer]; authed && now.Before(exp) {
		g.authDCIDs[key] = now.Add(realitySamePeerTTL)
	}
	g.mu.Unlock()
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
	g.deletePendingLocked(key, asm)
	if len(g.flushedFallback) < realityMaxPendingInit {
		g.flushedFallback[key] = g.nowFn().Add(realityFlushedCacheTTL)
	}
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
		if exp, flushed := g.flushedFallback[pdKey]; flushed && now.Before(exp) {
			g.mu.Unlock()
			if g.fallback != nil {
				g.fallback.HandlePacketFunc(sendBack, from, raw)
			}
			return nil, true
		}
		var savedODCIDs []cidKey
		if entries := g.authPeerODCIDs[from]; len(entries) > 0 {
			for _, e := range entries {
				if now.Before(e.exp) {
					savedODCIDs = append(savedODCIDs, e.odcid)
				}
			}
		}
		g.mu.Unlock()

		plain, oerr := openQUICv1ClientInitial(raw, hdr.dcid)
		if oerr != nil {
			// Per RFC 9000 §7.2 & RFC 9001 §5.2, after receiving Server Initial or 1-RTT
			// NEW_CONNECTION_ID, a legitimate client switches its Initial packet DCID to a
			// server-issued CID while continuing to encrypt Initial frames under its original
			// ODCID. Verify AES-128-GCM integrity under any active authorized ODCID for this peer.
			for _, od := range savedODCIDs {
				if _, derr := openQUICv1ClientInitial(raw, od.raw[:od.n]); derr == nil {
					g.mu.Lock()
					g.authDCIDs[pdKey] = now.Add(realitySamePeerTTL)
					g.authPeers[from] = now.Add(realityPeerAuthTTL)
					g.mu.Unlock()
					return nil, false
				}
			}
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
			// Multi-packet ClientHello (e.g. X25519MLKEM768 spanning 2 Initials):
			// Enforce RFC 9000 §14.1 >=1200B minimum size AND verify the 64-bit Initial #1 preTag
			// BEFORE allocating a g.pending slot! Unauthenticated probes flush in 0ms (eliminating
			// both the 750ms active-probing timing oracle and single-IP g.pending exhaustion DoS).
			if len(raw) < quicMinInitialSize {
				g.mu.Unlock()
				if g.fallback != nil {
					g.fallback.HandlePacketFunc(sendBack, from, raw)
				}
				return nil, true
			}
			wait := g.pendingFlushWait()
			if stackAsm.hasRange(0, 38) {
				preSalt, preOK := verifyQuicRealityPreTag(g.knockKeys, stackAsm.buf[6:38], now)
				if !preOK {
					g.mu.Unlock()
					if g.fallback != nil {
						g.fallback.HandlePacketFunc(sendBack, from, raw)
					}
					return nil, true
				}
				if rep, seen := g.replays[preSalt]; seen {
					if rep.firstPeer != from || rep.dcid != dcidKey || now.Sub(rep.seenAt) > realitySamePeerTTL {
						g.mu.Unlock()
						if g.fallback != nil {
							g.fallback.HandlePacketFunc(sendBack, from, raw)
						}
						return nil, true
					}
				}
			} else if stackAsm.hasRange(0, 1) {
				// Packet starts at CRYPTO offset 0 (Initial #1) yet doesn't even carry ClientHello.Random
				// (bytes 0..37): synthetic/malformed probe -> flush immediately in 0ms!
				g.mu.Unlock()
				if g.fallback != nil {
					g.fallback.HandlePacketFunc(sendBack, from, raw)
				}
				return nil, true
			} else {
				// Out-of-order Initial #2 arrived before Initial #1 (ClientHello.Random not yet present):
				// cap wait tightly to reorder grace so active probes cannot stall for 750ms.
				if wait > realityReorderFlushWait {
					wait = realityReorderFlushWait
				}
			}
			if len(g.pending) >= realityMaxPendingInit {
				g.sweepLocked(now)
			}
			ip := from.Addr()
			if len(g.pending) >= realityMaxPendingInit || g.pendingByIP[ip] >= realityMaxPendingPerIP || g.closed {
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
			heapAsm.timer = time.AfterFunc(wait, func() {
				g.flushPendingToFallback(pdKey, heapAsm)
			})
			g.pending[pdKey] = heapAsm
			g.pendingByIP[ip]++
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
		dupPkt := false
		for _, existing := range asm.rawPkts {
			if bytes.Equal(existing, raw) {
				dupPkt = true
				break
			}
		}
		if !validChunks || (!dupPkt && len(asm.rawPkts) >= realityMaxPendingPkts) {
			g.deletePendingLocked(pdKey, asm)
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
		if !dupPkt {
			cp := make([]byte, len(raw))
			copy(cp, raw)
			asm.rawPkts = append(asm.rawPkts, cp)
		}

		chBytes, complete := asm.completeClientHello()
		if !complete {
			// If ClientHello.Random just arrived via out-of-order Initial #1, validate preTag immediately!
			if asm.hasRange(0, 38) {
				if _, preOK := verifyQuicRealityPreTag(g.knockKeys, asm.buf[6:38], now); !preOK {
					g.deletePendingLocked(pdKey, asm)
					buffered := asm.rawPkts
					g.mu.Unlock()
					if g.fallback != nil {
						for _, p := range buffered {
							g.fallback.HandlePacketFunc(sendBack, from, p)
						}
					}
					return nil, true
				}
			}
			g.mu.Unlock()
			return nil, true
		}
		g.deletePendingLocked(pdKey, asm)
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

	// Non-v1-Initial Long Header packets (QUIC v2 Initial 0xD0 / 0x6b3343cf, Version Negotiation,
	// 0-RTT, Retry, Handshake): NEVER admit via authPeers[from] alone! Only admit QUIC v1
	// Handshake (0xE0) packets whose (from, DCID) matches an active server-issued authDCIDs entry.
	// Everything else (including QUIC v2 Initials from an active authPeers IP:port!) routes to Donor!
	if len(raw) >= 7 && raw[0]&0x80 != 0 {
		ver, dcid, _, ok := parseQUICLongHeaderCIDs(raw)
		if ok && ver == 1 && raw[0]&0xF0 == 0xE0 && len(dcid) >= 4 && len(dcid) <= 20 {
			pdKey := quicPeerDCIDKey{peer: from, dcid: makeCIDKey(dcid)}
			g.mu.Lock()
			if exp, authed := g.authDCIDs[pdKey]; authed && now.Before(exp) {
				g.authPeers[from] = now.Add(realityPeerAuthTTL)
				g.mu.Unlock()
				return nil, false
			}
			g.mu.Unlock()
		}
		if g.fallback != nil {
			g.fallback.HandlePacketFunc(sendBack, from, raw)
		}
		return nil, true
	}

	// Short Header packets (1-RTT CUBIC, ACKs): cannot initiate a new TLS handshake;
	// allow only already-authorized peers.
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
		g.recordAuthorizedPeerODCIDLocked(from, dcidKey, now)
		g.authDCIDs[quicPeerDCIDKey{peer: from, dcid: dcidKey}] = now.Add(realitySamePeerTTL)
		g.authPeers[from] = now.Add(realityPeerAuthTTL)
		return true
	}
	// Strictly require identical (peer, DCID, ML-KEM key) for UDP retransmission within grace window.
	// A spoofed packet with a new DCID or swapped key_share is unconditionally rejected!
	if rep.firstPeer == from && rep.dcid == dcidKey && rep.ekHash == parsed.ekHash && now.Sub(rep.seenAt) <= realitySamePeerTTL {
		g.recordAuthorizedPeerODCIDLocked(from, dcidKey, now)
		g.authDCIDs[quicPeerDCIDKey{peer: from, dcid: dcidKey}] = now.Add(realitySamePeerTTL)
		g.authPeers[from] = now.Add(realityPeerAuthTTL)
		return true
	}
	return false
}

func (g *quicRealityGate) recordAuthorizedPeerODCIDLocked(from netip.AddrPort, dcidKey cidKey, now time.Time) {
	exp := now.Add(realitySamePeerTTL)
	cur := g.authPeerODCIDs[from]
	kept := cur[:0]
	found := false
	for _, e := range cur {
		if !now.Before(e.exp) {
			continue
		}
		if e.odcid == dcidKey {
			e.exp = exp
			found = true
		}
		kept = append(kept, e)
	}
	if !found {
		if len(kept) >= 8 {
			kept = kept[len(kept)-7:]
		}
		kept = append(kept, quicPeerODCIDEntry{odcid: dcidKey, exp: exp})
	}
	g.authPeerODCIDs[from] = kept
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
	for peer, entries := range g.authPeerODCIDs {
		kept := entries[:0]
		for _, e := range entries {
			if now.Before(e.exp) {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(g.authPeerODCIDs, peer)
		} else {
			g.authPeerODCIDs[peer] = kept
		}
	}
	for peer, exp := range g.authPeers {
		if !now.Before(exp) {
			delete(g.authPeers, peer)
		}
	}
	pendingTTL := g.pendingFlushWait()
	for k, p := range g.pending {
		if now.Sub(p.created) >= pendingTTL {
			g.deletePendingLocked(k, p)
		}
	}
	for k, exp := range g.flushedFallback {
		if !now.Before(exp) {
			delete(g.flushedFallback, k)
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
	if err != nil {
		return false
	}
	// Plaintext non-TLS traffic (e.g. HTTP GET /) or invalid TLS major version: forward immediately.
	if hdr[0] < 0x14 || hdr[0] > 0x17 || hdr[1] != 0x03 {
		return false
	}
	recLen := int(be.Uint16(hdr[3:5]))
	// RFC 8446 §5.1 invalid record lengths (0 or >16384): Donor itself alerts immediately.
	if recLen == 0 || recLen > 16384 {
		return false
	}
	// Always peek the full declared TLS record BEFORE checking hdr[0] == 0x16 or recLen >= 71,
	// eliminating the recLen=70 vs 71 and 0x16 vs 0x17 incomplete-record timing cliffs.
	fullRec, err := br.Peek(5 + recLen)
	if err != nil {
		return false
	}
	if hdr[0] != 0x16 || recLen < 71 {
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

// --- Dual-Stack REALITY Donor Profiling & Wire-Fingerprint Alignment ---

// realityDonorProfile captures the live TCP (HTTPS/HTTP2) and UDP (QUIC/HTTP3) handshake
// properties of the configured REALITY donor so Rill mirrors the donor's SCID length,
// encrypted certificate chain length, post-handshake NewSessionTicket emission, and
// handshake RTT — eliminating split-brain active-probing discrepancies.
type realityDonorProfile struct {
	TCPProbed       bool
	TCPCertChainLen int
	TCPCurveID      stdtls.CurveID
	TCPCipherSuite  uint16
	TCPSendsTicket  bool
	TCPRTT          time.Duration

	QUICProbed       bool
	QUICSupported    bool
	QUICServerCIDLen int
	QUICCertChainLen int
	QUICCurveID      mtls.CurveID
	QUICCipherSuite  uint16
	QUICRTT          time.Duration
}

func (p *realityDonorProfile) effectiveQUICServerCIDLen() int {
	if p != nil && p.QUICServerCIDLen >= 4 && p.QUICServerCIDLen <= 20 {
		return p.QUICServerCIDLen
	}
	return realityQUICServerCIDLen
}

func (p *realityDonorProfile) effectiveCertLen(pub ed25519.PublicKey) int {
	if p != nil {
		if p.QUICCertChainLen >= 800 && p.QUICCertChainLen <= realityCertLenCap {
			return p.QUICCertChainLen
		}
		if p.TCPCertChainLen >= 800 && p.TCPCertChainLen <= realityCertLenCap {
			return p.TCPCertChainLen
		}
	}
	return defaultRealityCertTargetLen(pub)
}

func (p *realityDonorProfile) effectiveEmitSessionTickets() bool {
	if p == nil || !p.TCPProbed {
		return true
	}
	return p.TCPSendsTicket
}

func paceDelayFromRTT(rtt time.Duration) time.Duration {
	if rtt < realityMinDonorPace {
		return 0
	}
	if rtt > realityMaxDonorPace {
		rtt = realityMaxDonorPace
	}
	// +/-15% jitter around the measured VPS <-> Donor handshake RTT.
	factor := 0.85 + float64(fastRandomUint32()%3001)/10000.0
	return time.Duration(float64(rtt) * factor)
}

func (p *realityDonorProfile) tcpPaceDelay() time.Duration {
	if p == nil || !p.TCPProbed {
		return 0
	}
	return paceDelayFromRTT(p.TCPRTT)
}

func (p *realityDonorProfile) quicPaceDelay() time.Duration {
	if p == nil {
		return 0
	}
	if p.QUICSupported && p.QUICRTT >= realityMinDonorPace {
		return paceDelayFromRTT(p.QUICRTT)
	}
	if p.TCPProbed && p.TCPRTT >= realityMinDonorPace {
		return paceDelayFromRTT(p.TCPRTT)
	}
	return 0
}

func sleepWithContext(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	if ctx == nil {
		time.Sleep(d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (p *realityDonorProfile) logCompatibilityWarnings(donorAddr string) {
	if p == nil || strings.TrimSpace(donorAddr) == "" {
		return
	}
	if p.QUICProbed && !p.QUICSupported {
		log.Printf("[WARNING] REALITY donor %q did NOT respond to QUIC/HTTP3 on UDP; active UDP/443 probes will blackhole while Rill speaks QUIC! Use a dual-stack H3+H2+PQ donor (e.g. %s) or switch to -cover masque with a real domain.", donorAddr, DefaultRealityDest)
	}
	if p.TCPProbed && p.TCPCurveID != 0 && p.TCPCurveID != stdtls.X25519MLKEM768 {
		log.Printf("[WARNING] REALITY donor %q negotiated TCP curve 0x%04x instead of X25519MLKEM768 (0x11ec); plaintext ServerHello will differ from Rill's PQ-bound REALITY handshake. Recommend a PQ-capable H3+H2 donor (e.g. %s) or -cover masque.", donorAddr, uint16(p.TCPCurveID), DefaultRealityDest)
	}
	if p.QUICSupported && p.QUICCurveID != 0 && p.QUICCurveID != mtls.X25519MLKEM768 {
		log.Printf("[WARNING] REALITY donor %q negotiated QUIC curve 0x%04x instead of X25519MLKEM768 (0x11ec); QUIC Server Initial ServerHello will differ from Rill. Recommend a PQ-capable H3+H2 donor (e.g. %s) or -cover masque.", donorAddr, uint16(p.QUICCurveID), DefaultRealityDest)
	}
}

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

type ticketProbeCache struct {
	seen atomic.Bool
	onPut func()
}

func (c *ticketProbeCache) Get(string) (*stdtls.ClientSessionState, bool) { return nil, false }
func (c *ticketProbeCache) Put(_ string, cs *stdtls.ClientSessionState) {
	if cs != nil {
		if !c.seen.Swap(true) && c.onPut != nil {
			c.onPut()
		}
	}
}

type donorQUICSniffConn struct {
	net.PacketConn
	scidLen atomic.Int32
}

func (c *donorQUICSniffConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if n >= 7 && c.scidLen.Load() == 0 {
		if ver, _, scid, ok := parseQUICLongHeaderCIDs(p[:n]); ok && ver == 1 && len(scid) >= 4 && len(scid) <= 20 {
			c.scidLen.CompareAndSwap(0, int32(len(scid)))
		}
	}
	return n, addr, err
}

// probeDonorProfile probes donorAddr over BOTH TCP (TLS 1.3) and UDP (QUIC v1 / HTTP/3) in
// parallel (bounded by realityDonorProbeWait) to measure cert chain length, negotiated PQ curve,
// cipher suite, NewSessionTicket emission, QUIC Server CID length, and handshake RTT.
func probeDonorProfile(ctx context.Context, donorAddr, sni string) *realityDonorProfile {
	prof := &realityDonorProfile{}
	donorAddr = strings.TrimSpace(donorAddr)
	if donorAddr == "" {
		return prof
	}
	if sni == "" {
		if h, _, err := net.SplitHostPort(donorAddr); err == nil && net.ParseIP(h) == nil {
			sni = h
		}
	}
	if sni == "" {
		sni = DefaultRealitySNI
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, realityDonorProbeWait)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)

	// 1. TCP TLS 1.3 probe (cert chain len, curve, cipher, NewSessionTicket, handshake RTT).
	go func() {
		defer wg.Done()
		d := &net.Dialer{Timeout: realityDonorProbeWait}
		raw, err := d.DialContext(probeCtx, "tcp", donorAddr)
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(realityDonorProbeWait))
		ticketCache := &ticketProbeCache{
			onPut: func() { _ = raw.SetReadDeadline(time.Now()) },
		}
		tc := stdtls.Client(raw, &stdtls.Config{
			ServerName:             sni,
			MinVersion:             stdtls.VersionTLS13,
			MaxVersion:             stdtls.VersionTLS13,
			NextProtos:             []string{"h2", "http/1.1"},
			CurvePreferences:       []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519, stdtls.CurveP256, stdtls.CurveP384},
			SessionTicketsDisabled: false,
			ClientSessionCache:     ticketCache,
			InsecureSkipVerify:     true, // Measurement only: never sends credentials or trusts peer
		})
		t0 := time.Now()
		if err := tc.HandshakeContext(probeCtx); err != nil {
			return
		}
		prof.TCPRTT = time.Since(t0)
		prof.TCPProbed = true
		cs := tc.ConnectionState()
		prof.TCPCurveID = cs.CurveID
		prof.TCPCipherSuite = cs.CipherSuite
		total := 0
		for _, cert := range cs.PeerCertificates {
			total += len(cert.Raw)
		}
		if total >= 800 && total <= realityCertLenCap {
			prof.TCPCertChainLen = total
		}
		// Briefly read post-handshake TLS 1.3 records so crypto/tls processes NewSessionTicket
		// (returns in <5ms as soon as ticketCache.onPut fires, or times out after 120ms).
		_ = raw.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
		var one [1]byte
		_, _ = tc.Read(one[:])
		prof.TCPSendsTicket = ticketCache.seen.Load()
	}()

	// 2. UDP QUIC v1 / HTTP/3 probe (QUIC reachability, Server SCID length, curve, cipher, cert len, RTT).
	go func() {
		defer wg.Done()
		prof.QUICProbed = true
		uaddr, err := net.ResolveUDPAddr("udp", donorAddr)
		if err != nil {
			return
		}
		netw := "udp4"
		if uaddr.IP != nil && uaddr.IP.To4() == nil {
			netw = "udp6"
		}
		sock, err := net.ListenUDP(netw, nil)
		if err != nil {
			return
		}
		defer sock.Close()
		sniff := &donorQUICSniffConn{PacketConn: sock}
		tr := &quic.Transport{Conn: sniff, ConnectionIDLength: realityQUICClientCIDLen}
		defer tr.Close()

		qTLS := &mtls.Config{
			ServerName:             sni,
			MinVersion:             mtls.VersionTLS13,
			MaxVersion:             mtls.VersionTLS13,
			NextProtos:             []string{"h3"},
			CurvePreferences:       []mtls.CurveID{mtls.X25519MLKEM768, mtls.X25519, mtls.CurveP256, mtls.CurveP384},
			SessionTicketsDisabled: false,
			ClientSessionCache:     noOpMetaSessionCache{},
			InsecureSkipVerify:     true, // Measurement only
		}
		qConf := &quic.Config{
			HandshakeIdleTimeout: realityDonorProbeWait,
			MaxIdleTimeout:       2 * time.Second,
		}
		t0 := time.Now()
		conn, derr := tr.Dial(probeCtx, uaddr, qTLS, qConf)
		if scidLen := int(sniff.scidLen.Load()); scidLen >= 4 && scidLen <= 20 {
			prof.QUICServerCIDLen = scidLen
		}
		if derr != nil {
			return
		}
		defer conn.CloseWithError(0, "")
		prof.QUICRTT = time.Since(t0)
		prof.QUICSupported = true
		cs := conn.ConnectionState().TLS
		prof.QUICCurveID = cs.CurveID
		prof.QUICCipherSuite = cs.CipherSuite
		total := 0
		for _, cert := range cs.PeerCertificates {
			total += len(cert.Raw)
		}
		if total >= 800 && total <= realityCertLenCap {
			prof.QUICCertChainLen = total
		}
	}()

	wg.Wait()
	return prof
}

// probeDonorCertChainLen measures the donor server's X.509 certificate chain byte length.
func probeDonorCertChainLen(ctx context.Context, donorAddr, sni string) int {
	p := probeDonorProfile(ctx, donorAddr, sni)
	if p.QUICCertChainLen >= 800 && p.QUICCertChainLen <= realityCertLenCap {
		return p.QUICCertChainLen
	}
	return p.TCPCertChainLen
}

var _ = errors.New
