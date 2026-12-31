package rill

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	stdtls "crypto/tls"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/quic-go"
)

// Dual-Stack REALITY Pre-Handshake Knock & Replay Defense (Plan A default out-of-the-box mode).
//
// Design grounded in NDSS '20 ("Detecting Probe-resistant Proxies"), USENIX FOCI ("Chasing Shadows"),
// and TLS 1.3 passive handshake-size analysis:
//   - QUIC-REALITY (UDP): Client carries an indistinguishable 16-byte SCID = salt[8] || HMAC[8]
//     (RFC 9000 compliant, TokenLen=0) via quic.Transport.ConnectionIDGenerator. Server checks
//     the knock in stdQUICMuxConn BEFORE quic-go sees the packet. Unauthenticated and replayed
//     packets are transparently L4-forwarded by FallbackRelay (RFC 9000 §8.1 3x anti-amplification)
//     to the genuine donor HTTP/3 site — active probers never trigger quic-go or see a self-signed cert.
//   - TCP-REALITY (TCP): Client embeds salt[16] || HMAC[16] into TLS 1.3 ClientHello.SessionID via
//     crypto/tls.Config.Rand (keeping ClientRandom 100% unmodified crypto/rand and zero transcript
//     mismatch). Server peeks raw TCP bytes BEFORE crypto/tls.Server().Handshake(). Unauthenticated
//     and replayed probes are transparently L4-spliced to the genuine donor HTTPS site.
//   - Passive Handshake Alignment: Authenticated TLS 1.3 Server Handshake certificates are encrypted
//     under X25519MLKEM768, and the Ed25519 leaf DER size is aligned to the donor site's certificate
//     chain length so passive observers cannot distinguish handshake ciphertext length either.

const (
	realityQUICSCIDLen   = 16
	realityQUICSaltLen   = 8
	realityTCPSaltLen    = 16
	realityTimeBucketSec = 30
	realityReplayTTL     = 120 * time.Second
	realitySamePeerTTL   = 15 * time.Second // Allows client Initial #2 (USENIX '25 SNI split) & UDP retransmit
	realityPeerAuthTTL   = 90 * time.Second
	realityMaxReplays    = 16384
	realityMaxAuthPeers  = 8192

	realityDefaultCertLenMin = 3200
	realityDefaultCertLenMax = 3800
	realityCertLenCap        = 8192
)

var (
	realityKnockKeyDomain = []byte("rill4-reality-knock-key-v1:")
	realityQUICTagDomain  = []byte("rill4-quic-reality-v1:")
	realityTCPTagDomain   = []byte("rill4-tcp-reality-v1:")
	realityCertPadOID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 4, 1}
)

// deriveRealityKnockKey derives a 32-byte symmetric knock key from the server's Ed25519 public key
// and optional PSK so zero extra credentials are required out-of-the-box.
func deriveRealityKnockKey(serverPub ed25519.PublicKey, psk string) [32]byte {
	mac := hmac.New(sha256.New, serverPub)
	mac.Write(realityKnockKeyDomain)
	mac.Write([]byte(psk))
	var out [32]byte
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
		k := deriveRealityKnockKey(p.ID.LocalPub, p.ID.PSK)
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

func computeQuicRealityTag(knockKey [32]byte, bucket uint64, salt [realityQUICSaltLen]byte) [8]byte {
	var msg [len("rill4-quic-reality-v1:") + 8 + realityQUICSaltLen]byte
	n := copy(msg[:], realityQUICTagDomain)
	binary.BigEndian.PutUint64(msg[n:n+8], bucket)
	n += 8
	copy(msg[n:], salt[:])
	mac := hmac.New(sha256.New, knockKey[:])
	mac.Write(msg[:])
	var tag [8]byte
	copy(tag[:], mac.Sum(nil)[:8])
	return tag
}

func makeQuicRealitySCID(knockKey [32]byte, now time.Time) ([realityQUICSCIDLen]byte, error) {
	var scid [realityQUICSCIDLen]byte
	var salt [realityQUICSaltLen]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return scid, err
	}
	tag := computeQuicRealityTag(knockKey, realityTimeBucket(now), salt)
	copy(scid[0:8], salt[:])
	copy(scid[8:16], tag[:])
	return scid, nil
}

func verifyQuicRealitySCID(knockKeys [][32]byte, scid []byte, now time.Time) (salt [realityQUICSaltLen]byte, ok bool) {
	if len(scid) != realityQUICSCIDLen || len(knockKeys) == 0 {
		return salt, false
	}
	copy(salt[:], scid[:realityQUICSaltLen])
	wireTag := scid[realityQUICSaltLen:]
	cur := realityTimeBucket(now)
	buckets := [3]uint64{cur, cur + 1, cur}
	if cur > 0 {
		buckets[2] = cur - 1
	}
	for _, k := range knockKeys {
		for _, b := range buckets {
			want := computeQuicRealityTag(k, b, salt)
			if subtle.ConstantTimeCompare(want[:], wireTag) == 1 {
				return salt, true
			}
		}
	}
	return salt, false
}

// quicRealityCIDGen generates RFC 9000 compliant 16-byte uniform-random-looking QUIC SCIDs
// carrying the time-bound pre-handshake knock for QUIC-REALITY.
type quicRealityCIDGen struct {
	knockKey [32]byte
}

func newQuicRealityCIDGen(knockKey [32]byte) *quicRealityCIDGen {
	return &quicRealityCIDGen{knockKey: knockKey}
}

func (g *quicRealityCIDGen) GenerateConnectionID() (quic.ConnectionID, error) {
	scid, err := makeQuicRealitySCID(g.knockKey, time.Now())
	if err != nil {
		return quic.ConnectionID{}, err
	}
	return quic.ConnectionIDFromBytes(scid[:]), nil
}

func (g *quicRealityCIDGen) ConnectionIDLen() int {
	return realityQUICSCIDLen
}

// --- Server-Side QUIC-REALITY Pre-Handshake Gate ---

type quicRealityReplay struct {
	firstPeer netip.AddrPort
	seenAt    time.Time
}

type quicRealityGate struct {
	knockKeys [][32]byte
	fallback  *FallbackRelay
	nowFn     func() time.Time

	mu        sync.Mutex
	replays   map[[realityQUICSaltLen]byte]quicRealityReplay
	authPeers map[netip.AddrPort]time.Time
	lastSweep time.Time
}

func newQuicRealityGate(knockKeys [][32]byte, fallback *FallbackRelay) *quicRealityGate {
	return &quicRealityGate{
		knockKeys: knockKeys,
		fallback:  fallback,
		nowFn:     time.Now,
		replays:   make(map[[realityQUICSaltLen]byte]quicRealityReplay, 256),
		authPeers: make(map[netip.AddrPort]time.Time, 256),
	}
}

func (g *quicRealityGate) Close() {
	if g != nil && g.fallback != nil {
		g.fallback.Close()
	}
}

// InterceptPacket inspects an incoming UDP packet BEFORE quic-go sees it.
// Returns false if the packet is authorized to enter quic-go, or true if it was intercepted
// (forwarded transparently via FallbackRelay to the real donor HTTP/3 site, or silently dropped).
func (g *quicRealityGate) InterceptPacket(frontSock *net.UDPConn, raw []byte, from netip.AddrPort) bool {
	return g.InterceptPacketFunc(func(pkt []byte, to netip.AddrPort) {
		if frontSock != nil {
			_, _ = frontSock.WriteToUDPAddrPort(pkt, to)
		}
	}, raw, from)
}

func (g *quicRealityGate) InterceptPacketFunc(sendBack func([]byte, netip.AddrPort), raw []byte, from netip.AddrPort) bool {
	if g == nil {
		return false
	}
	from = normalizePeerAddrPort(from)
	if !from.IsValid() {
		return true
	}
	now := g.nowFn()

	// Check if raw is a QUIC v1 Initial packet carrying a 16-byte knock SCID.
	isInit := len(raw) >= 24 && raw[0]&0xF0 == 0xC0 && be.Uint32(raw[1:5]) == 1
	if isInit {
		if _, _, scid, ok := parseQUICLongHeaderCIDs(raw); ok && len(scid) == realityQUICSCIDLen {
			if salt, valid := verifyQuicRealitySCID(g.knockKeys, scid, now); valid {
				g.mu.Lock()
				g.maybeSweepLocked(now)
				rep, seen := g.replays[salt]
				if !seen {
					if len(g.replays) >= realityMaxReplays {
						g.sweepLocked(now)
					}
					g.replays[salt] = quicRealityReplay{firstPeer: from, seenAt: now}
					g.authPeers[from] = now.Add(realityPeerAuthTTL)
					g.mu.Unlock()
					return false // Authorized fresh client Initial -> pass to quic-go!
				}
				if rep.firstPeer == from && now.Sub(rep.seenAt) <= realitySamePeerTTL {
					// Legitimate client's coalesced Initial #2 (SNI split) or UDP retransmission.
					g.authPeers[from] = now.Add(realityPeerAuthTTL)
					g.mu.Unlock()
					return false
				}
				g.mu.Unlock()
				// Replayed Initial from another IP/port or outside grace window -> route to donor!
				if g.fallback != nil {
					g.fallback.HandlePacketFunc(sendBack, from, raw)
				}
				return true
			}
		}
		// Unauthenticated QUIC Initial (active probe / scanner) -> route directly to donor HTTP/3 site!
		if g.fallback != nil {
			g.fallback.HandlePacketFunc(sendBack, from, raw)
		}
		return true
	}

	// Non-Initial packets (Handshake, 1-RTT CUBIC, ACKs): allow only already-authorized peers.
	g.mu.Lock()
	g.maybeSweepLocked(now)
	exp, authed := g.authPeers[from]
	if authed && now.Before(exp) {
		g.authPeers[from] = now.Add(realityPeerAuthTTL)
		g.mu.Unlock()
		return false
	}
	if authed {
		delete(g.authPeers, from)
	}
	g.mu.Unlock()

	if g.fallback != nil {
		g.fallback.HandlePacketFunc(sendBack, from, raw)
	}
	return true
}

func (g *quicRealityGate) maybeSweepLocked(now time.Time) {
	if now.Sub(g.lastSweep) < 30*time.Second && len(g.replays) < realityMaxReplays && len(g.authPeers) < realityMaxAuthPeers {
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
	for peer, exp := range g.authPeers {
		if !now.Before(exp) {
			delete(g.authPeers, peer)
		}
	}
}

// --- TCP-REALITY Pre-TLS ClientHello.SessionID Knock (Zero Self-Signed Cert Leakage) ---

func computeTCPRealityTag(knockKey [32]byte, bucket uint64, clientRandom [32]byte, salt [realityTCPSaltLen]byte) [16]byte {
	var msg [len("rill4-tcp-reality-v1:") + 8 + 32 + realityTCPSaltLen]byte
	n := copy(msg[:], realityTCPTagDomain)
	binary.BigEndian.PutUint64(msg[n:n+8], bucket)
	n += 8
	n += copy(msg[n:], clientRandom[:])
	copy(msg[n:], salt[:])
	mac := hmac.New(sha256.New, knockKey[:])
	mac.Write(msg[:])
	var tag [16]byte
	copy(tag[:], mac.Sum(nil)[:16])
	return tag
}

// tcpRealityRand plugs directly into standard Go crypto/tls.Config.Rand for TLS 1.3 TCP clients.
// In Go stdlib crypto/tls/handshake_client.go:
//   - Call #1 (32B): fills ClientHello.Random -> untouched crypto/rand (full 256-bit entropy).
//   - Call #2 (32B): fills ClientHello.SessionID -> salt[16] || HMAC-SHA256(knockKey, bucket || Random || salt)[:16].
//   - Call #3+: delegates straight to crypto/rand for all ECDHE/ML-KEM keyshares and signatures.
type tcpRealityRand struct {
	mu           sync.Mutex
	knockKey     [32]byte
	nowFn        func() time.Time
	stage        int
	clientRandom [32]byte
}

func newTCPRealityRand(knockKey [32]byte) io.Reader {
	return &tcpRealityRand{
		knockKey: knockKey,
		nowFn:    time.Now,
	}
}

func (r *tcpRealityRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stage == 0 && len(p) == 32 {
		n, err := io.ReadFull(rand.Reader, p)
		if err != nil {
			return n, err
		}
		copy(r.clientRandom[:], p)
		r.stage = 1
		return 32, nil
	}
	if r.stage == 1 && len(p) == 32 {
		var salt [realityTCPSaltLen]byte
		if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
			return 0, err
		}
		tag := computeTCPRealityTag(r.knockKey, realityTimeBucket(r.nowFn()), r.clientRandom, salt)
		copy(p[0:16], salt[:])
		copy(p[16:32], tag[:])
		r.stage = 2
		return 32, nil
	}
	r.stage = 2
	return rand.Reader.Read(p)
}

// parseTLSClientHelloKnockFields extracts ClientRandom (32B) and legacy SessionID (32B)
// from a raw TLS 1.x ClientHello record without consuming or mutating any stream bytes.
func parseTLSClientHelloKnockFields(rec []byte) (clientRandom [32]byte, sessionID [32]byte, ok bool) {
	// Record header: type(1)=0x16, version(2)=0x0301..0x0303, recLen(2)
	// Handshake header: type(1)=0x01 (ClientHello), hsLen(3)
	// Body: legacyVersion(2), random(32), sidLen(1)=32, sessionID(32) -> minimum 76 bytes.
	if len(rec) < 76 || rec[0] != 0x16 || rec[1] != 0x03 {
		return clientRandom, sessionID, false
	}
	recLen := int(be.Uint16(rec[3:5]))
	if recLen < 71 || recLen > 16384 {
		return clientRandom, sessionID, false
	}
	if rec[5] != 0x01 { // HandshakeTypeClientHello
		return clientRandom, sessionID, false
	}
	if rec[43] != 32 { // TLS 1.3 middlebox-compatibility legacy_session_id is always 32 bytes
		return clientRandom, sessionID, false
	}
	copy(clientRandom[:], rec[11:43])
	copy(sessionID[:], rec[44:76])
	return clientRandom, sessionID, true
}

func verifyTCPRealitySessionID(knockKeys [][32]byte, clientRandom, sessionID [32]byte, now time.Time) (salt [realityTCPSaltLen]byte, ok bool) {
	if len(knockKeys) == 0 {
		return salt, false
	}
	copy(salt[:], sessionID[:realityTCPSaltLen])
	wireTag := sessionID[realityTCPSaltLen:]
	cur := realityTimeBucket(now)
	buckets := [3]uint64{cur, cur + 1, cur}
	if cur > 0 {
		buckets[2] = cur - 1
	}
	for _, k := range knockKeys {
		for _, b := range buckets {
			want := computeTCPRealityTag(k, b, clientRandom, salt)
			if subtle.ConstantTimeCompare(want[:], wireTag) == 1 {
				return salt, true
			}
		}
	}
	return salt, false
}

type tcpRealityGate struct {
	knockKeys [][32]byte
	nowFn     func() time.Time

	mu        sync.Mutex
	replays   map[[realityTCPSaltLen]byte]time.Time
	lastSweep time.Time
}

func newTCPRealityGate(knockKeys [][32]byte) *tcpRealityGate {
	return &tcpRealityGate{
		knockKeys: knockKeys,
		nowFn:     time.Now,
		replays:   make(map[[realityTCPSaltLen]byte]time.Time, 256),
	}
}

// AuthorizeClientHello peeks the incoming raw TCP stream BEFORE crypto/tls.Server runs.
// Returns true ONLY for a valid, strictly single-use (non-replayed) REALITY ClientHello.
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
	head, err := br.Peek(76)
	if err != nil {
		return false
	}
	clientRandom, sessionID, ok := parseTLSClientHelloKnockFields(head)
	if !ok {
		return false
	}
	now := g.nowFn()
	salt, valid := verifyTCPRealitySessionID(g.knockKeys, clientRandom, sessionID, now)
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
