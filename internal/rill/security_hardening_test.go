package rill

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mlkem"
	"github.com/metacubex/quic-go"
	mtls "github.com/metacubex/tls"
)

// TestSecurity_PublicServerKeyCannotDeriveSecretsAndCoTenantsIsolated verifies that
// leaking server.crt (Ed25519 public key) with an empty PSK NEVER enables an attacker
// or revoked co-tenant to derive another tenant's REALITY knock key, MASQUE URL path,
// or UPGen Protocol Specification File (PSF).
func TestSecurity_PublicServerKeyCannotDeriveSecretsAndCoTenantsIsolated(t *testing.T) {
	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cli1Pub, cli1Priv, _ := ed25519.GenerateKey(rand.Reader)
	cli2Pub, cli2Priv, _ := ed25519.GenerateKey(rand.Reader)
	_, strangerPriv, _ := ed25519.GenerateKey(rand.Reader)

	// Empty PSK: worst-case scenario where serverPub is public.
	cli1, err := NewIdentityFromKeys(false, cli1Priv, srvPub, "")
	if err != nil {
		t.Fatal(err)
	}
	srv1, err := NewIdentityFromKeys(true, srvPriv, cli1Pub, "")
	if err != nil {
		t.Fatal(err)
	}
	cli2, err := NewIdentityFromKeys(false, cli2Priv, srvPub, "")
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewIdentityFromKeys(true, srvPriv, cli2Pub, "")
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := NewIdentityFromKeys(false, strangerPriv, srvPub, "")
	if err != nil {
		t.Fatal(err)
	}

	// Client and server must derive identical secrets for the same tenant.
	if deriveRealityKnockKey(cli1) != deriveRealityKnockKey(srv1) {
		t.Fatal("tenant 1 client/server REALITY knock key mismatch")
	}
	if deriveMasquePath(cli1) != deriveMasquePath(srv1) {
		t.Fatal("tenant 1 client/server MASQUE path mismatch")
	}
	if cli1.upgenProfile().MACKey != srv1.upgenProfile().MACKey {
		t.Fatal("tenant 1 client/server UPGen PSF mismatch")
	}
	if deriveRealityKnockKey(cli2) != deriveRealityKnockKey(srv2) {
		t.Fatal("tenant 2 client/server REALITY knock key mismatch")
	}

	// Co-tenants and strangers sharing ONLY public serverPub MUST be completely isolated.
	if deriveRealityKnockKey(cli1) == deriveRealityKnockKey(cli2) ||
		deriveRealityKnockKey(cli1) == deriveRealityKnockKey(stranger) {
		t.Fatal("REALITY knock key leaked across co-tenants or public serverPub!")
	}
	if deriveMasquePath(cli1) == deriveMasquePath(cli2) ||
		deriveMasquePath(cli1) == deriveMasquePath(stranger) {
		t.Fatal("MASQUE path leaked across co-tenants or public serverPub!")
	}
	if cli1.upgenProfile().MACKey == cli2.upgenProfile().MACKey ||
		cli1.upgenProfile().MACKey == stranger.upgenProfile().MACKey {
		t.Fatal("UPGen PSF leaked across co-tenants or public serverPub!")
	}
}

// captureRawTCPClientHello runs buildMasqueTCPClientTLSConfig against a local pipe and
// returns the exact first TLS ClientHello record bytes sent on the wire.
func captureRawTCPClientHello(t *testing.T, id *Identity, opts SessionOptions) []byte {
	t.Helper()
	cfg, err := buildMasqueTCPClientTLSConfig(id, "donor-h3.rill.test", opts)
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan []byte, 1)
	go func() {
		_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c2, hdr); err != nil {
			done <- nil
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		rec := make([]byte, 5+recLen)
		copy(rec[:5], hdr)
		if _, err := io.ReadFull(c2, rec[5:]); err != nil {
			done <- nil
			return
		}
		done <- rec
		_ = c2.Close()
	}()

	tc := mtls.Client(c1, cfg)
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	_ = tc.Handshake()

	raw := <-done
	if len(raw) < 80 {
		t.Fatalf("failed to capture raw TCP ClientHello: len=%d", len(raw))
	}
	return raw
}

// mutateMLKEMKeyShareInRecord locates the X25519MLKEM768 (0x11ec) key_share entry in a
// raw TLS ClientHello record and flips a byte inside its ML-KEM-768 encapsulation key,
// simulating an active MITM substituting its own key_share while replaying (Random, SessionID).
func mutateMLKEMKeyShareInRecord(t *testing.T, rec []byte) []byte {
	t.Helper()
	out := append([]byte(nil), rec...)
	// Locate extension 0x0033 (key_share), then entry group 0x11ec with length 1216 (0x04c0).
	needle := []byte{0x11, 0xec, 0x04, 0xc0}
	idx := bytes.Index(out, needle)
	if idx < 0 || idx+4+mlkem.EncapsulationKeySize768 > len(out) {
		t.Fatalf("could not locate X25519MLKEM768 key_share entry in ClientHello (len=%d)", len(out))
	}
	// Flip a byte inside the 1184B ML-KEM-768 encapsulation key.
	out[idx+4+17] ^= 0x5A
	return out
}

// TestSecurity_TCPReality_KeyShareSubstitutionBlocked verifies that an active MITM who
// intercepts/drops a legitimate TCP-REALITY ClientHello and copies (ClientRandom, SessionID)
// into a forged ClientHello with its own key_share is REJECTED by tcpRealityGate and routed
// to the donor site, never eliciting Rill's self-signed certificate.
func TestSecurity_TCPReality_KeyShareSubstitutionBlocked(t *testing.T) {
	cliID, srvID := testIdentities(t, "tcp-reality-keyshare-bind")
	rawCH := captureRawTCPClientHello(t, cliID, SessionOptions{Cover: CoverReality})

	gate := newTCPRealityGate([][32]byte{deriveRealityKnockKey(srvID)})

	// 1. KeyShare-substituted ClientHello MUST be rejected EVEN BEFORE legitimate one is seen!
	forgedCH := mutateMLKEMKeyShareInRecord(t, rawCH)
	if gate.AuthorizeClientHello(bufio.NewReaderSize(bytes.NewReader(forgedCH), len(forgedCH)+16)) {
		t.Fatal("CRITICAL: tcpRealityGate accepted a key_share-substituted ClientHello!")
	}

	// 2. Original unmodified ClientHello MUST succeed exactly once.
	if !gate.AuthorizeClientHello(bufio.NewReaderSize(bytes.NewReader(rawCH), len(rawCH)+16)) {
		t.Fatal("tcpRealityGate rejected legitimate ML-KEM-bound ClientHello")
	}

	// 3. Replaying the legitimate ClientHello MUST fail.
	if gate.AuthorizeClientHello(bufio.NewReaderSize(bytes.NewReader(rawCH), len(rawCH)+16)) {
		t.Fatal("tcpRealityGate accepted replayed ClientHello")
	}

	// 4. End-to-end live active-MITM proof: attacker copies legitimate (ClientRandom, SessionID)
	//    verbatim into a real TLS 1.3 handshake using the attacker's OWN fresh ML-KEM-768 key_share.
	//    Bare-IP Rill server MUST forward to Donor (verifying strictly against Donor CA), NEVER
	//    exposing Rill's self-signed Ed25519 certificate!
	parsedLegit, ok := parseTLSClientHelloHandshake(rawCH[5:])
	if !ok || !parsedLegit.hasSessionID {
		t.Fatal("failed to parse captured legitimate TCP-REALITY ClientHello")
	}
	const donorDomain = "donor-mitm.rill.test"
	donorAddr, donorCA, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	srv := &Server{
		Identity:    srvID,
		RealityDest: donorAddr,
		Options: SessionOptions{
			Lanes:           1,
			Cover:           CoverReality,
			MimicServerName: donorDomain,
		},
	}
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()
	time.Sleep(40 * time.Millisecond)

	// Attacker's Rand injects legitimate ClientRandom + SessionID, then uses fresh crypto/rand for its own key_share!
	attackerRand := &replayRandReader{
		first32:  parsedLegit.clientRandom,
		second32: parsedLegit.sessionID,
	}
	roots, err := loadClientRootCAs("", donorCA.caPEM)
	if err != nil {
		t.Fatal(err)
	}
	rawConn, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	tc := mtls.Client(rawConn, &mtls.Config{
		ServerName:       donorDomain,
		RootCAs:          roots, // Strictly verifies Donor CA — would FAIL on Rill's self-signed cert!
		MinVersion:       mtls.VersionTLS13,
		MaxVersion:       mtls.VersionTLS13,
		NextProtos:       []string{"h2"},
		CurvePreferences: []mtls.CurveID{mtls.X25519MLKEM768, mtls.X25519},
		Rand:             attackerRand,
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("expected active-MITM key_share-substituted ClientHello to be routed to Donor (CA-verified): %v", err)
	}
	if len(tc.ConnectionState().PeerCertificates) == 0 || tc.ConnectionState().PeerCertificates[0].Subject.CommonName != donorDomain {
		t.Fatalf("unexpected peer cert served to key_share-substitution attacker: %+v", tc.ConnectionState().PeerCertificates)
	}
}

type replayRandReader struct {
	first32  [32]byte
	second32 [32]byte
	step     int
}

func (r *replayRandReader) Read(p []byte) (int, error) {
	if r.step == 0 && len(p) == 32 {
		r.step = 1
		return copy(p, r.first32[:]), nil
	}
	if r.step == 1 && len(p) == 32 {
		r.step = 2
		return copy(p, r.second32[:]), nil
	}
	return rand.Reader.Read(p)
}

// TestSecurity_QUICReality_SamePeerSpoofedDCIDAndVersionNegFallback verifies:
//  1. QUIC-REALITY uses standard 8-byte client CIDs (not anomalous 16B SCIDs).
//  2. Same-peer retransmission grace window strictly binds (from, DCID, ekHash), so a spoofed
//     QUIC Initial from the SAME IP:port with a new DCID or swapped key_share is rejected and
//     routed to fallback.
//  3. FallbackRelay permits RFC 9000 §6 Version Negotiation probes (>=1200B non-zero version).
func TestSecurity_QUICReality_SamePeerSpoofedDCIDAndVersionNegFallback(t *testing.T) {
	cliID, srvID := testIdentities(t, "quic-reality-dcid-bind")
	knockKey := deriveRealityKnockKey(srvID)

	// Build a realistic ML-KEM-bound QUIC ClientHello handshake message using newQUICRealityRand.
	cfg, err := buildMasqueQUICClientTLSConfig(cliID, "donor-h3.rill.test", SessionOptions{Cover: CoverReality})
	if err != nil {
		t.Fatal(err)
	}
	// Capture QUIC ClientHello via a real metacubex/tls handshake pipe (strip 5B record hdr -> raw HS).
	c1, c2 := net.Pipe()
	chDone := make(chan []byte, 1)
	go func() {
		defer c2.Close()
		_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c2, hdr); err != nil {
			chDone <- nil
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, n)
		if _, err := io.ReadFull(c2, body); err != nil {
			chDone <- nil
			return
		}
		chDone <- body
	}()
	go func() {
		defer c1.Close()
		tc := mtls.Client(c1, cfg)
		_ = tc.Handshake()
	}()
	rawHS := <-chDone
	if len(rawHS) < 1200 {
		t.Fatalf("expected PQ QUIC ClientHello >=1200B, got %d", len(rawHS))
	}

	gate := newQuicRealityGate([][32]byte{knockKey}, nil)
	now := time.Now()
	peer := netip.MustParseAddrPort("203.0.113.42:54321")
	dcid1 := makeCIDKey([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	dcid2 := makeCIDKey([]byte{9, 9, 9, 9, 9, 9, 9, 9})

	// KeyShare-substituted QUIC ClientHello MUST fail before legitimate one is seen.
	forgedHS := mutateMLKEMKeyShareInRecord(t, rawHS)
	gate.mu.Lock()
	if gate.authorizeCompleteClientHelloLocked(peer, dcid1, forgedHS, now) {
		gate.mu.Unlock()
		t.Fatal("CRITICAL: quicRealityGate accepted key_share-substituted QUIC ClientHello!")
	}
	// Legitimate (peer, dcid1, ekHash) succeeds.
	if !gate.authorizeCompleteClientHelloLocked(peer, dcid1, rawHS, now) {
		gate.mu.Unlock()
		t.Fatal("quicRealityGate rejected legitimate ML-KEM-bound QUIC ClientHello")
	}
	// Same-peer retransmission with IDENTICAL (peer, dcid1, ekHash) within 15s succeeds.
	if !gate.authorizeCompleteClientHelloLocked(peer, dcid1, rawHS, now.Add(2*time.Second)) {
		gate.mu.Unlock()
		t.Fatal("quicRealityGate rejected legitimate same-peer same-DCID retransmission")
	}
	// Same-peer injection with NEW DCID within 15s MUST be rejected!
	if gate.authorizeCompleteClientHelloLocked(peer, dcid2, rawHS, now.Add(2*time.Second)) {
		gate.mu.Unlock()
		t.Fatal("CRITICAL: quicRealityGate accepted same-peer spoofed-DCID injection!")
	}
	// Cross-peer replay MUST be rejected!
	otherPeer := netip.MustParseAddrPort("198.51.100.7:12345")
	if gate.authorizeCompleteClientHelloLocked(otherPeer, dcid1, rawHS, now.Add(2*time.Second)) {
		gate.mu.Unlock()
		t.Fatal("CRITICAL: quicRealityGate accepted cross-peer replay!")
	}
	gate.mu.Unlock()

	// Verify RFC 9000 §6 Version Negotiation probe (>=1200B GREASE/unknown non-zero version) passes fallback start check.
	vnProbe := make([]byte, 1200)
	vnProbe[0] = 0xC0 // Long Header
	binary.BigEndian.PutUint32(vnProbe[1:5], 0x0a0a0a0a)
	if !isFallbackSessionStart(vnProbe) {
		t.Fatal("FallbackRelay dropped valid RFC 9000 §6 Version Negotiation probe")
	}
	vnZero := make([]byte, 1200)
	vnZero[0] = 0xC0
	binary.BigEndian.PutUint32(vnZero[1:5], 0x00000000)
	if isFallbackSessionStart(vnZero) {
		t.Fatal("FallbackRelay must not open new NAT session for version=0 packet")
	}
}

// TestSecurity_ClientTLSFingerprint_BrowserAlignedExtensions verifies that TCP MASQUE/REALITY
// ClientHello advertises browser-aligned TLS 1.2+1.3 ciphers, P-256 & P-384 groups, h2+http/1.1
// ALPN, and psk_key_exchange_modes (via noOpMetaSessionCache without ever resuming sessions).
func TestSecurity_ClientTLSFingerprint_BrowserAlignedExtensions(t *testing.T) {
	cliID, _ := testIdentities(t, "fp-check")
	rawRec := captureRawTCPClientHello(t, cliID, SessionOptions{Cover: CoverReality})
	hs := rawRec[5:]
	if len(hs) < 42 || hs[0] != 0x01 {
		t.Fatalf("unexpected handshake bytes: len=%d", len(hs))
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	body := hs[4 : 4+hsLen]
	pos := 34
	sidLen := int(body[pos])
	pos += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen/2 <= 3 {
		t.Fatalf("expected browser-aligned TLS 1.2+1.3 cipher suite list (>3 suites), got %d suites", csLen/2)
	}
	pos += csLen
	compLen := int(body[pos])
	pos += 1 + compLen
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extTotal

	var hasMLKEM, hasX25519, hasP256, hasP384 bool
	var hasH2, hasH11 bool
	var hasPSKModes bool
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		extData := body[pos : pos+extLen]
		pos += extLen
		switch extType {
		case 0x000a: // supported_groups
			if len(extData) >= 2 {
				gl := int(binary.BigEndian.Uint16(extData[:2]))
				for i := 2; i+2 <= 2+gl && i+2 <= len(extData); i += 2 {
					switch binary.BigEndian.Uint16(extData[i : i+2]) {
					case 0x11ec:
						hasMLKEM = true
					case 0x001d:
						hasX25519 = true
					case 0x0017:
						hasP256 = true
					case 0x0018:
						hasP384 = true
					}
				}
			}
		case 0x0010: // ALPN
			if len(extData) >= 2 {
				al := int(binary.BigEndian.Uint16(extData[:2]))
				for i := 2; i < 2+al && i < len(extData); {
					plen := int(extData[i])
					i++
					if i+plen <= len(extData) {
						proto := string(extData[i : i+plen])
						if proto == "h2" {
							hasH2 = true
						} else if proto == "http/1.1" {
							hasH11 = true
						}
					}
					i += plen
				}
			}
		case 0x002d: // psk_key_exchange_modes
			hasPSKModes = true
		}
	}
	if !hasMLKEM || !hasX25519 || !hasP256 || !hasP384 {
		t.Fatalf("missing browser supported_groups: mlkem=%v x25519=%v p256=%v p384=%v", hasMLKEM, hasX25519, hasP256, hasP384)
	}
	if !hasH2 || !hasH11 {
		t.Fatalf("missing browser ALPN list (h2 + http/1.1): h2=%v http/1.1=%v", hasH2, hasH11)
	}
	if !hasPSKModes {
		t.Fatal("missing psk_key_exchange_modes (0x002d) extension despite noOpMetaSessionCache")
	}
	// Ensure noOpMetaSessionCache never actually caches anything.
	var cache noOpMetaSessionCache
	cache.Put("key", &mtls.ClientSessionState{})
	if st, ok := cache.Get("key"); ok || st != nil {
		t.Fatal("noOpMetaSessionCache must never retain TLS session tickets")
	}
}

// TestSecurity_EntryRelay_NoMagicReplayRejectedAndNoAddrHijack verifies:
//  1. Sealed backhaul packets have zero plaintext "RL4E"/"RL4T" magic and randomized masked nonces.
//  2. Stale timestamps (>60s) are rejected.
//  3. Replaying a captured UDP backhaul packet from an attacker IP:port is rejected by ReplayFilter
//     and NEVER overwrites coreIngressPacketConn.relayAddr[eid] (zero hijack/blackhole).
func TestSecurity_EntryRelay_NoMagicReplayRejectedAndNoAddrHijack(t *testing.T) {
	rc, err := deriveRelayCrypto("entry-relay-hardening-psk")
	if err != nil {
		t.Fatal(err)
	}
	var bootID [16]byte
	_, _ = rand.Read(bootID[:])
	clientAP := netip.MustParseAddrPort("198.51.100.20:40001")
	now := time.Now()

	pkt1, err := sealRelayPacket(rc, rc.r2cUDP, nil, 1, bootID, 1, clientAP, []byte("hello-1"), now)
	if err != nil {
		t.Fatal(err)
	}
	pkt2, err := sealRelayPacket(rc, rc.r2cUDP, nil, 1, bootID, 2, clientAP, []byte("hello-2"), now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(pkt1, []byte("RL4E")) || bytes.Contains(pkt1, []byte("RL4T")) {
		t.Fatal("plaintext magic bytes leaked in EntryRelay backhaul packet!")
	}
	if bytes.Equal(pkt1[:16], pkt2[:16]) {
		t.Fatal("masked bootID prefix was not randomized across packets (AES-128 HP failed)")
	}

	// Stale timestamp (>60s) MUST be rejected.
	stalePkt, err := sealRelayPacket(rc, rc.r2cUDP, nil, 1, bootID, 3, clientAP, []byte("stale"), now.Add(-90*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, ok := openRelayPacket(rc, rc.r2cUDP, nil, stalePkt, now); ok {
		t.Fatal("openRelayPacket accepted stale timestamp (>60s skew)")
	}

	// End-to-end coreIngressPacketConn replay & relayAddr hijack test!
	coreSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer coreSock.Close()
	legitRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer legitRelay.Close()
	attackerRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer attackerRelay.Close()

	ic, err := newCoreIngressPacketConn(coreSock, "entry-relay-hardening-psk")
	if err != nil {
		t.Fatal(err)
	}
	coreAddr := coreSock.LocalAddr().(*net.UDPAddr)
	legitAP := legitRelay.LocalAddr().(*net.UDPAddr).AddrPort()
	legitAP = netip.AddrPortFrom(legitAP.Addr().Unmap(), legitAP.Port())

	// 1. Legitimate relay sends pkt1 -> accepted and records relayAddr[1] = legitAP.
	if _, err := legitRelay.WriteToUDP(pkt1, coreAddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = ic.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := ic.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello-1" {
		t.Fatalf("expected hello-1, got %q err=%v", buf[:n], err)
	}
	ic.relayMu.RLock()
	gotAddr := ic.relayAddr[1]
	ic.relayMu.RUnlock()
	if gotAddr != legitAP {
		t.Fatalf("relayAddr[1]=%v want %v", gotAddr, legitAP)
	}

	// 2. Attacker replays exact captured pkt1, followed by legitimate relay sending pkt2.
	//    ReadFrom MUST skip attacker's replayed pkt1, deliver pkt2, and keep relayAddr[1] == legitAP!
	if _, err := attackerRelay.WriteToUDP(pkt1, coreAddr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if _, err := legitRelay.WriteToUDP(pkt2, coreAddr); err != nil {
		t.Fatal(err)
	}
	_ = ic.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = ic.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello-2" {
		t.Fatalf("expected replay skipped and hello-2 delivered, got %q err=%v", buf[:n], err)
	}
	ic.relayMu.RLock()
	gotAddrAfter := ic.relayAddr[1]
	ic.relayMu.RUnlock()
	if gotAddrAfter != legitAP {
		t.Fatalf("CRITICAL: replayed packet hijacked relayAddr[1] from %v to %v!", legitAP, gotAddrAfter)
	}
}

// TestSecurity_UPGen_HeaderProtection_LengthOracle_MultiTenant_And_TCPAttachment verifies:
//  1. UPGen-UDP data packets mask all 13 header bytes with AES-128 tag-based HP (no constant laneToken).
//  2. UPGen-TCP immediately closes on 1-bit flip in the 18B AEAD length chunk (zero NDSS '20 length oracle).
//  3. MultiIdentity UPGen serves two distinct tenants simultaneously on one UDP+TCP server.
//  4. AttachRealityRail seamlessly attaches a UPGen-TCP rail onto an active UPGen-UDP session.
func TestSecurity_UPGen_HeaderProtection_LengthOracle_MultiTenant_And_TCPAttachment(t *testing.T) {
	// 1. UPGen-UDP header protection check (no constant laneToken or flags bytes on wire).
	cliID, _ := testIdentities(t, "upgen-hp-check")
	var shared [32]byte
	var salt [12]byte
	_, _ = rand.Read(shared[:])
	_, _ = rand.Read(salt[:])
	sc, err := NewSessionCrypto(cliID, false, CipherChaCha20Poly1305, 777, shared[:], salt)
	if err != nil {
		t.Fatal(err)
	}
	prof := cliID.upgenProfile()
	seenHdrs := make(map[string]struct{})
	const tok uint64 = 0xCAFEBABE12345678
	for i := uint64(1); i <= 16; i++ {
		dst := make([]byte, 256)
		pkt, serr := sc.sealDataUPGen(dst, tok, 1, i, []byte("identical-payload-bytes"))
		if serr != nil {
			t.Fatal(serr)
		}
		meta := string(pkt[prof.DataPrefixLen:prof.DataHdrLen])
		seenHdrs[meta] = struct{}{}
		// Ensure plaintext laneToken XOR mask never appears verbatim.
		var rawTok [8]byte
		binary.BigEndian.PutUint64(rawTok[:], tok^prof.TokenMask)
		if bytes.Contains(pkt, rawTok[:]) {
			t.Fatal("plaintext XORed laneToken appeared on wire in UPGen-UDP data packet!")
		}
	}
	if len(seenHdrs) != 16 {
		t.Fatalf("expected 16 distinct masked UPGen-UDP headers, got %d", len(seenHdrs))
	}

	// 2. Multi-tenant UPGen server (UDP + TCP) + TCP Length-Oracle + TCP Rail Attachment!
	srvPub, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	c1Pub, c1Priv, _ := ed25519.GenerateKey(rand.Reader)
	c2Pub, c2Priv, _ := ed25519.GenerateKey(rand.Reader)
	cli1, _ := NewIdentityFromKeys(false, c1Priv, srvPub, "tenant-a")
	cli2, _ := NewIdentityFromKeys(false, c2Priv, srvPub, "tenant-b")
	reg := NewMultiIdentity(nil)
	if _, err := reg.AddPeer("t1", srvPriv, c1Pub, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.AddPeer("t2", srvPriv, c2Pub, "tenant-b"); err != nil {
		t.Fatal(err)
	}

	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	udpSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	srv := &Server{
		Peers: reg,
		Options: SessionOptions{
			Lanes:       2,
			InitialMbps: 40,
			MaxMbps:     200,
			Cover:       CoverUPGen,
			Stealth:     StealthStandard,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(udpSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()
	time.Sleep(60 * time.Millisecond)

	// 2a. NDSS '20 Length-Oracle resistance test on UPGen-TCP:
	//     Perform a real UPGen-TCP PQ handshake, then inject a 1-bit corrupted 18B length chunk
	//     and assert server immediately closes the TCP connection (never hangs reading bogus len).
	t.Run("upgen-tcp-length-oracle-instant-close", func(t *testing.T) {
		rawConn, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))

		cliPrivE, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		chWire := make([]byte, MaxWireDatagram)
		rawCH, chSalt, err := cli1.SealClientHelloMin(chWire, cliPrivE, CipherChaCha20Poly1305, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		wrappedCH, err := cli1.WrapUPGenControl(rawCH)
		if err != nil {
			t.Fatal(err)
		}
		// Flight 1 (C->S): send ONLY wrappedCH.
		if _, err := rawConn.Write(wrappedCH); err != nil {
			t.Fatal(err)
		}
		// Flight 2 (S->C): read wrapped ServerHello.
		br := bufio.NewReaderSize(rawConn, 16<<10)
		rawSH, ok := cli1.readUPGenControlFromStream(br)
		if !ok {
			t.Fatal("failed to read UPGen-TCP ServerHello")
		}
		var shHdr [WireHeaderLen]byte
		if !cli1.UnmaskHeaderInto(rawSH, &shHdr) {
			t.Fatal("failed to unmask ServerHello")
		}
		sh, err := cli1.OpenServerHello(rawSH, &shHdr, chSalt, cliPrivE.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		// Flight 3 (C->S): send variable-length AEAD-framed ML-KEM-768 EK.
		if err := cli1.writeUPGenTCPPQFrame(rawConn, chSalt, "rill-v4-pq-ek-len", "rill-v4-pq-ek", cliPrivE.PublicKey().Bytes(), dk.Encapsulator().Bytes()); err != nil {
			t.Fatal(err)
		}
		// Flight 4 (S->C): read variable-length AEAD-framed ML-KEM-768 CT.
		if _, err := cli1.readUPGenTCPPQFrame(br, chSalt, "rill-v4-pq-ct-len", "rill-v4-pq-ct", sh.ServerPub[:], mlkem.CiphertextSize768); err != nil {
			t.Fatal(err)
		}
		// Now server is in data phase awaiting an 18-byte AEAD length chunk!
		// Send 18 bytes of garbage WITHOUT any payload bytes.
		var badLenChunk [upgenTCPLenChunkSize]byte
		_, _ = rand.Read(badLenChunk[:])
		if _, err := rawConn.Write(badLenChunk[:]); err != nil {
			t.Fatal(err)
		}
		// Server MUST reject the AEAD tag on the 18B length chunk and close immediately!
		_ = rawConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var one [1]byte
		_, rerr := rawConn.Read(one[:])
		if rerr == nil {
			t.Fatal("server sent bytes after corrupted UPGen-TCP length chunk")
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatal("CRITICAL: UPGen-TCP hung waiting for payload bytes after corrupted length chunk (length oracle!)")
		}
	})

	// 2b. Multi-tenant UPGen-UDP + UPGen-TCP rail attachment (TCPMode="always")!
	runClient := func(t *testing.T, id *Identity, tcpMode string) *Client {
		t.Helper()
		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socksLn.Close() })
		cli := &Client{
			Identity:    id,
			Server:      udpSock.LocalAddr().String(),
			RealityAddr: tcpLn.Addr().String(),
			TCPMode:     tcpMode,
			Options: SessionOptions{
				Lanes:       2,
				InitialMbps: 40,
				MaxMbps:     200,
				Cover:       CoverUPGen,
				Stealth:     StealthStandard,
			},
		}
		go func() { _ = cli.Serve(socksLn) }()
		t.Cleanup(func() { cli.Close() })

		c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		msg := make([]byte, 128<<10)
		_, _ = rand.Read(msg)
		want := sha256.Sum256(msg)
		go func() {
			_, _ = c.Write(msg)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		got, err := io.ReadAll(c)
		if err != nil || len(got) != len(msg) || sha256.Sum256(got) != want {
			t.Fatalf("UPGen transfer failed: err=%v len=%d/%d", err, len(got), len(msg))
		}
		return cli
	}

	// Tenant 1 with TCPMode="always": verify UPGen-TCP rail actually attached onto the live UPGen-UDP session!
	cliA := runClient(t, cli1, "always")
	deadline := time.Now().Add(3 * time.Second)
	attachedTCP := false
	for time.Now().Before(deadline) {
		cliA.mu.Lock()
		sess := cliA.session
		cliA.mu.Unlock()
		if sess != nil {
			sess.stateMu.Lock()
			for _, l := range sess.lanes {
				if l.phase == laneActive && l.isTCP {
					attachedTCP = true
				}
			}
			sess.stateMu.Unlock()
		}
		if attachedTCP {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !attachedTCP {
		t.Fatal("UPGen-TCP rail did not attach onto active UPGen-UDP session under TCPMode=always")
	}

	// Tenant 2 (distinct identity & PSF) succeeds concurrently on the same server!
	_ = runClient(t, cli2, "off")
}

// TestSecurity_TCPTLSInTLSPadding_SynchronizedQoSProbe_And_PreThrottledRescue verifies:
//  1. TCP rails apply randomized Phase-1 / control padding (48..256B std, 96..384B high).
//  2. Synchronized all-sibling-lane throttling triggers RotateSyncProbe (without polluting QoSProfiler):
//     - Branch A (TrialMode replacement recovers) -> teaches QoSProfiler!
//     - Branch B (TrialMode replacement also throttles) -> exponential backoff + Degraded!
//  3. Sustained pre-throttled UDP (~600 KiB/s + 8% loss from byte 0) raises QoSHintWantTCP.
func TestSecurity_TCPTLSInTLSPadding_SynchronizedQoSProbe_And_PreThrottledRescue(t *testing.T) {
	now := time.Now()

	// 1. TCP TLS-in-TLS Phase-1 & control padding verification.
	sessStd := NewPlainSession(context.Background(), false, 1, SessionOptions{Lanes: 1, Stealth: StealthStandard})
	defer sessStd.Close()
	sessHigh := NewPlainSession(context.Background(), false, 2, SessionOptions{Lanes: 1, Stealth: StealthHigh})
	defer sessHigh.Close()
	sessOff := NewPlainSession(context.Background(), false, 3, SessionOptions{Lanes: 1, Stealth: StealthOff})
	defer sessOff.Close()

	tcpLane := newLaneState(1, 1, nil, netip.MustParseAddrPort("127.0.0.1:443"), false, SocketCaps{}, NewPathCC(10e6/8, now), laneActive, now)
	tcpLane.isTCP = true
	tcpLane.mtu.Store(1400)

	seenStd := make(map[int]struct{})
	for range 32 {
		p := sessStd.computeStealthPad(tcpLane, 300, false, false, true)
		if p < 48 || p > 256 {
			t.Fatalf("StealthStandard TCP Phase-1 pad out of [48,256]: got %d", p)
		}
		seenStd[p] = struct{}{}
	}
	if len(seenStd) < 4 {
		t.Fatalf("expected randomized TCP Phase-1 padding, got only %d distinct sizes", len(seenStd))
	}
	if p := sessHigh.computeStealthPad(tcpLane, 300, false, true, false); p < 96 || p > 384 {
		t.Fatalf("StealthHigh TCP ctrl pad out of [96,384]: got %d", p)
	}
	if p := sessOff.computeStealthPad(tcpLane, 300, true, true, true); p != 0 {
		t.Fatalf("StealthOff TCP pad must be 0, got %d", p)
	}

	// 2. Synchronized multi-lane throttle probe (Branch A: per-5-tuple recovery; Branch B: global ceiling).
	mkLane := func(fab *PathFabric, id uint32, peak, cur, loss float64, trial bool, age time.Duration) *laneState {
		cc := NewPathCC(peak, now)
		cc.PeakCleanBW = peak
		cc.HadCleanHighBw = true
		cc.LastDelivBW = cur
		cc.DeliveredBytes = 4 << 20
		cc.Inflight = cc.InflightCap / 2
		cc.LossRate = loss
		cc.FastLoss = loss
		cc.FastDecided = 48
		cc.TrialMode = trial
		cc.LastSentAt = now
		l := newLaneState(id, uint64(id), nil, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 4000+id)), false, SocketCaps{}, cc, laneActive, now.Add(-age))
		l.txBytes.Store(4 << 20)
		fab.AssignGroup(l, now)
		return l
	}

	// Branch A: both lanes drop together from 2 MiB/s to 400 KiB/s (10% loss) -> RotateSyncProbe!
	//           Replacement TrialMode lane proves 1.8 MiB/s clean -> teaches QoSProfiler!
	fabA := NewPathFabric(SessionOptions{Lanes: 4, InitialMbps: 40, MaxMbps: 400}, now)
	a1 := mkLane(fabA, 1, 2<<20, 400<<10, 0.10, false, 8*time.Second)
	a2 := mkLane(fabA, 2, 2<<20, 420<<10, 0.10, false, 8*time.Second)
	decA := fabA.EvaluateFabric([]*laneState{a1, a2}, now, now, nil, 0)
	if !decA.RotateSyncProbe || decA.RotateQoS {
		t.Fatalf("expected RotateSyncProbe=true RotateQoS=false on synchronized drop, got %+v", decA)
	}
	fabA.RecordSyncProbeRotation(decA.RotateGroupID, a1.cc.LastDelivBW, a1.txBytes.Load(), 8*time.Second)

	a3 := mkLane(fabA, 3, 2<<20, 1800<<10, 0.01, true, 2*time.Second)
	a3.cc.DeliveredBytes = 256 << 10
	a3.cc.FastDecided = 32
	_ = fabA.EvaluateFabric([]*laneState{a1, a2, a3}, now.Add(2*time.Second), now.Add(2*time.Second), nil, 0)
	gA := fabA.GroupFor(a1)
	if !gA.QoSProf.HasObservedThrottle() {
		t.Fatal("Branch A: replacement TrialMode recovery should teach QoSProfiler per-5-tuple quota")
	}
	if gA.Degraded {
		t.Fatal("Branch A: group should NOT be marked Degraded when replacement lane recovered cleanly")
	}

	// Branch B: replacement TrialMode lane ALSO stays throttled -> backoff & Degraded!
	fabB := NewPathFabric(SessionOptions{Lanes: 4, InitialMbps: 40, MaxMbps: 400}, now)
	b1 := mkLane(fabB, 1, 2<<20, 400<<10, 0.10, false, 8*time.Second)
	b2 := mkLane(fabB, 2, 2<<20, 420<<10, 0.10, false, 8*time.Second)
	gB := fabB.GroupFor(b1)

	decB1 := fabB.EvaluateFabric([]*laneState{b1, b2}, now, now, nil, 0)
	if !decB1.RotateSyncProbe {
		t.Fatalf("Branch B attempt 1 expected RotateSyncProbe, got %+v", decB1)
	}
	fabB.RecordSyncProbeRotation(gB.ID, b1.cc.LastDelivBW, b1.txBytes.Load(), 8*time.Second)
	b3 := mkLane(fabB, 3, 2<<20, 410<<10, 0.10, true, 2*time.Second)
	b3.cc.DeliveredBytes = 128 << 10
	b3.cc.FastDecided = 24
	_ = fabB.EvaluateFabric([]*laneState{b1, b2, b3}, now.Add(2*time.Second), now.Add(2*time.Second), nil, 0)
	if gB.SyncProbeNoGain != 1 || gB.SyncProbeCooldown < 24*time.Second || gB.Degraded {
		t.Fatalf("Branch B after 1st no-gain: noGain=%d cd=%v degraded=%v", gB.SyncProbeNoGain, gB.SyncProbeCooldown, gB.Degraded)
	}

	fabB.RecordSyncProbeRotation(gB.ID, b2.cc.LastDelivBW, b2.txBytes.Load(), 12*time.Second)
	b4 := mkLane(fabB, 4, 2<<20, 390<<10, 0.11, true, 2*time.Second)
	b4.cc.DeliveredBytes = 128 << 10
	b4.cc.FastDecided = 24
	t2 := now.Add(30 * time.Second)
	b1.cc.LastSentAt, b2.cc.LastSentAt, b4.cc.LastSentAt = t2, t2, t2
	_ = fabB.EvaluateFabric([]*laneState{b1, b2, b4}, t2, t2, nil, 0)
	if gB.SyncProbeNoGain != 2 || !gB.Degraded || gB.SyncProbeCooldown < 72*time.Second {
		t.Fatalf("Branch B after 2nd no-gain: noGain=%d cd=%v degraded=%v", gB.SyncProbeNoGain, gB.SyncProbeCooldown, gB.Degraded)
	}

	// 3. Sustained pre-throttled UDP band (~600 KiB/s + 8% loss with PeakCleanGroupBW == 0).
	sessHint := NewPlainSession(context.Background(), false, 77, SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 400})
	defer sessHint.Close()
	ccPre := NewPathCC(20e6/8, now)
	ccPre.SRTT, ccPre.MinRTT = 60*time.Millisecond, 60*time.Millisecond
	ccPre.LossRate, ccPre.FastLoss, ccPre.FastDecided = 0.08, 0.08, 40
	ccPre.LastSentAt = now
	lPre := newLaneState(1, 1, nil, netip.MustParseAddrPort("127.0.0.1:443"), false, SocketCaps{}, ccPre, laneActive, now.Add(-6*time.Second))
	sessHint.stateMu.Lock()
	gPre := sessHint.fabric.AssignGroup(lPre, now)
	gPre.PeakCleanGroupBW = 0 // Never saw clean speed (pre-throttled from byte 0!)
	gPre.LastDeliveredBps = 600 * 1024
	sessHint.lanes = []*laneState{lPre}
	sessHint.activeOutStreams.Store(1)

	// Sustained demand across 10 maintenance ticks (2.0s debounce) must raise QoSHintWantTCP!
	var hint byte
	var changed bool
	for i := range 10 {
		tickNow := now.Add(time.Duration(i) * 200 * time.Millisecond)
		ccPre.LastSentAt = tickNow
		hint, changed = sessHint.evaluateLocalQoSHintLocked(tickNow, tickNow)
	}
	sessHint.stateMu.Unlock()
	if !changed || hint&QoSHintWantTCP == 0 {
		t.Fatalf("expected pre-throttled 600 KiB/s + 8%% loss UDP to raise QoSHintWantTCP: hint=0x%02x changed=%v", hint, changed)
	}
}

// TestSecurity_QUICReality_QUICv2BlockedAndRoutedToDonor verifies that QUIC v2 (0x6b3343cf)
// Initial packets NEVER bypass the QUIC v1 REALITY gate — even when originating from the exact
// same IP:port (NAT / shared socket) as an already-active authorized QUIC-REALITY peer.
func TestSecurity_QUICReality_QUICv2BlockedAndRoutedToDonor(t *testing.T) {
	const donorDomain = "donor-v2-check.rill.test"
	donorAddr, donorCA, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "quic-v2-gate-check")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	srv := &Server{
		Identity:    srvID,
		RealityDest: donorAddr,
		Options: SessionOptions{
			Lanes:  1,
			Cover:  CoverReality,
			QuicCC: "rill",
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()
	time.Sleep(80 * time.Millisecond)

	// Open a shared local UDP socket & quic.Transport so both the legitimate v1 session
	// and the malicious QUIC v2 probe come from the EXACT same IP:port (matching authPeers[from]).
	sharedSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sharedSock.Close()
	tr := &quic.Transport{Conn: sharedSock, ConnectionIDLength: realityQUICClientCIDLen}
	defer tr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Establish a real legitimate QUIC v1 REALITY connection so authPeers[from] is active.
	legitTLS, err := buildMasqueQUICClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
	if err != nil {
		t.Fatal(err)
	}
	legitConn, err := tr.Dial(ctx, srvSock.LocalAddr(), legitTLS, &quic.Config{
		Versions:        []quic.Version{quic.Version1},
		EnableDatagrams: true,
	})
	if err != nil {
		t.Fatalf("legitimate QUIC v1 REALITY dial failed: %v", err)
	}
	defer legitConn.CloseWithError(0, "")

	// 2. Immediately attempt a QUIC v2 (0x6b3343cf) handshake from the EXACT same IP:port!
	probeTLS := &mtls.Config{
		ServerName:         donorDomain,
		MinVersion:         mtls.VersionTLS13,
		MaxVersion:         mtls.VersionTLS13,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
	}
	v2Ctx, v2Cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer v2Cancel()
	v2Conn, v2Err := tr.Dial(v2Ctx, srvSock.LocalAddr(), probeTLS, &quic.Config{
		Versions:        []quic.Version{quic.Version2},
		EnableDatagrams: true,
	})
	if v2Err == nil {
		defer v2Conn.CloseWithError(0, "")
		certs := v2Conn.ConnectionState().TLS.PeerCertificates
		if len(certs) == 0 {
			t.Fatal("QUIC v2 handshake completed without peer certificates")
		}
		if edPub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok && bytes.Equal(edPub, srvID.LocalPub) {
			t.Fatal("CRITICAL: QUIC v2 bypassed REALITY gate and exposed Rill's self-signed Ed25519 cert!")
		}
		// Donor serves QUIC v2, so the probe MUST receive Donor's genuine CA-signed cert!
		roots, rerr := loadClientRootCAs("", donorCA.caPEM)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if _, verr := certs[0].Verify(x509.VerifyOptions{DNSName: donorDomain, Roots: roots}); verr != nil {
			t.Fatalf("QUIC v2 probe received unexpected non-Donor cert: %v", verr)
		}
	}

	// 3. Also verify directly at the gate level that a QUIC v2 Initial from an active authPeers
	//    entry is ALWAYS intercepted and routed to Donor fallback (never passed to quic-go).
	qGate, err := srv.getQuicRealityGate()
	if err != nil || qGate == nil {
		t.Fatalf("missing quicRealityGate: %v", err)
	}
	if qGate.fallback.Stats().Flows == 0 {
		t.Fatal("expected QUIC v2 probe to route through Donor FallbackRelay (flows=0)")
	}
	var v2Init [1200]byte
	v2Init[0] = 0xD3 // QUIC v2 Initial long header type (0xD0..0xDF)
	binary.BigEndian.PutUint32(v2Init[1:5], uint32(quic.Version2))
	v2Init[5] = 8
	copy(v2Init[6:14], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	v2Init[14] = 8
	copy(v2Init[15:23], []byte{9, 8, 7, 6, 5, 4, 3, 2})
	fromAP := sharedSock.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, intercepted := qGate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, v2Init[:], fromAP); !intercepted {
		t.Fatal("CRITICAL: quicRealityGate admitted QUIC v2 Initial from active authPeers IP:port!")
	}
}

// TestSecurity_QUICReality_ZeroDelayIncompleteProbe_And_PendingDoSResistance verifies:
//  1. Unauthenticated incomplete Initial #1 packets (normal 1200B, tiny 54B, or short offset-0)
//     flush to Donor in 0ms without allocating a g.pending slot (eliminating the 750ms oracle).
//  2. Single-IP flooding (1024 tiny + 1024 1200B + 64 out-of-order offset>0 packets) stays
//     strictly bounded (<= realityMaxPendingPerIP) and NEVER blocks legitimate clients.
func TestSecurity_QUICReality_ZeroDelayIncompleteProbe_And_PendingDoSResistance(t *testing.T) {
	const donorDomain = "donor-dos.rill.test"
	donorAddr, _, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "quic-pending-dos-test")
	fb, err := NewFallbackRelay(donorAddr)
	if err != nil {
		t.Fatal(err)
	}
	gate := newQuicRealityGate([][32]byte{deriveRealityKnockKey(srvID)}, fb)
	defer gate.Close()

	attackerIP := netip.MustParseAddr("198.51.100.99")

	// 1. 1024 tiny (<1200B, ~70B) unpadded encrypted Initials + 1024 1200B unauthenticated
	//    incomplete Initials from 1 IP -> 0 entries in g.pending!
	var truncCH [68]byte
	truncCH[0] = 0x01
	truncCH[1] = 0x00
	truncCH[2] = 0x05
	truncCH[3] = 0x78
	truncCH[4] = 0x03
	truncCH[5] = 0x03
	tinyPlain := append([]byte{0x06, 0x00, 0x06}, truncCH[:6]...)
	for i := range 1024 {
		var dcid [8]byte
		binary.BigEndian.PutUint64(dcid[:], uint64(i+1))
		peer := netip.AddrPortFrom(attackerIP, uint16(10000+(i%50000)))
		// 1a. Unpadded <1200B encrypted Initial (violates RFC 9000 §14.1).
		tiny := encryptTestQUICInitialPlaintext(t, dcid[:], []byte{1, 2, 3, 4, 5, 6, 7, 8}, tinyPlain)
		if len(tiny) >= quicMinInitialSize {
			t.Fatalf("expected tiny Initial < 1200B, got %d", len(tiny))
		}
		if _, intercepted := gate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, tiny, peer); !intercepted {
			t.Fatalf("tiny probe %d was not intercepted", i)
		}
		// 1b. Standard 1200B unauthenticated incomplete Initial #1 (offset 0, 68B truncated CH, bogus Random).
		pkt := buildTestQUICInitialPacket(t, dcid[:], []byte{1, 2, 3, 4, 5, 6, 7, 8}, truncCH[:])
		if _, intercepted := gate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, pkt, peer); !intercepted {
			t.Fatalf("probe %d was not intercepted", i)
		}
	}
	gate.mu.Lock()
	pendAfterUnauth := len(gate.pending)
	gate.mu.Unlock()
	if pendAfterUnauth != 0 {
		t.Fatalf("unauthenticated incomplete Initial #1 probes polluted g.pending (len=%d, want 0)", pendAfterUnauth)
	}

	// 2. Short offset-0 probe (only 10 bytes of ClientHello, missing bytes 0..37) -> 0ms flush, 0 pending!
	shortOffset0 := buildTestQUICInitialPacket(t, []byte{9, 9, 9, 9, 9, 9, 9, 9}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{0x01, 0x00, 0x05, 0x78, 0x03, 0x03, 0, 0, 0, 0})
	if _, intercepted := gate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, shortOffset0, netip.AddrPortFrom(attackerIP, 55555)); !intercepted {
		t.Fatal("short offset-0 probe not intercepted")
	}
	gate.mu.Lock()
	if len(gate.pending) != 0 {
		gate.mu.Unlock()
		t.Fatalf("short offset-0 probe polluted g.pending (len=%d, want 0)", len(gate.pending))
	}
	gate.mu.Unlock()

	// 3. Out-of-order offset>0 flood from a single attacker IP -> strictly capped at realityMaxPendingPerIP (16).
	for i := range 64 {
		var dcid [8]byte
		binary.BigEndian.PutUint64(dcid[:], uint64(0x10000+i))
		// Build a 1200B Initial whose CRYPTO frame is at offset 1100 (missing offset 0).
		pkt := buildTestQUICInitialPacketAtOffset(t, dcid[:], []byte{1, 2, 3, 4, 5, 6, 7, 8}, 1100, make([]byte, 200))
		peer := netip.AddrPortFrom(attackerIP, uint16(20000+i))
		_, _ = gate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, pkt, peer)
	}
	gate.mu.Lock()
	perIP := gate.pendingByIP[attackerIP]
	totalPend := len(gate.pending)
	gate.mu.Unlock()
	if perIP > realityMaxPendingPerIP || totalPend > realityMaxPendingPerIP {
		t.Fatalf("single-IP pending cap violated: pendingByIP=%d total=%d cap=%d", perIP, totalPend, realityMaxPendingPerIP)
	}

	// 4. Legitimate multi-packet PQ client from a different IP still succeeds cleanly!
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srv := &Server{
		Identity:    srvID,
		RealityDest: donorAddr,
		Options: SessionOptions{
			Lanes:  1,
			Cover:  CoverReality,
			QuicCC: "rill",
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()
	time.Sleep(60 * time.Millisecond)

	// Flood real server's gate from attacker IP before client dials.
	qGate, err := srv.getQuicRealityGate()
	if err != nil || qGate == nil {
		t.Fatalf("missing server quicRealityGate: %v", err)
	}
	for i := range 128 {
		var dcid [8]byte
		binary.BigEndian.PutUint64(dcid[:], uint64(0x20000+i))
		pkt := buildTestQUICInitialPacketAtOffset(t, dcid[:], []byte{1, 2, 3, 4, 5, 6, 7, 8}, 1100, make([]byte, 200))
		_, _ = qGate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, pkt, netip.AddrPortFrom(attackerIP, uint16(30000+i)))
	}

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	cli := &Client{
		Identity: cliID,
		Server:   srvSock.LocalAddr().String(),
		Options: SessionOptions{
			Lanes:           1,
			Cover:           CoverReality,
			QuicCC:          "rill",
			MimicServerName: donorDomain,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("legit-under-flood")); err != nil {
		t.Fatalf("legit write failed under pending flood: %v", err)
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "legit-under-flood" {
		t.Fatalf("legit echo failed under pending flood: got=%q err=%v", got, err)
	}
}

// buildTestQUICInitialPacketAtOffset encrypts a 1200B QUIC v1 Client Initial carrying a CRYPTO frame at a custom offset.
func buildTestQUICInitialPacketAtOffset(t *testing.T, dcid, scid []byte, offset uint64, cryptoPayload []byte) []byte {
	t.Helper()
	// Reuse buildTestQUICInitialPacket when offset==0; otherwise build CRYPTO frame with varint offset.
	if offset == 0 {
		return buildTestQUICInitialPacket(t, dcid, scid, cryptoPayload)
	}
	// Construct frame directly using RFC 9001 keys via openQUICv1ClientInitial's mirror.
	// Build CRYPTO frame: type=0x06, offset=varint, len=varint, data.
	var plain []byte
	plain = append(plain, 0x06)
	plain = appendQUICVarint(plain, offset)
	plain = appendQUICVarint(plain, uint64(len(cryptoPayload)))
	plain = append(plain, cryptoPayload...)
	for len(plain) < 1200 {
		plain = append(plain, 0x00)
	}
	return encryptTestQUICInitialPlaintext(t, dcid, scid, plain)
}

func encryptTestQUICInitialPlaintext(t *testing.T, dcid, scid, plain []byte) []byte {
	t.Helper()
	sec, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		t.Fatal(err)
	}
	cliSec, err := tls13HKDFExpandLabel(sha256.New, sec, "client in", 32)
	if err != nil {
		t.Fatal(err)
	}
	key, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic key", 16)
	if err != nil {
		t.Fatal(err)
	}
	iv, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic iv", 12)
	if err != nil {
		t.Fatal(err)
	}
	hpKey, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic hp", 16)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatal(err)
	}
	pnLen := 4
	payloadLen := pnLen + len(plain) + aead.Overhead()
	var hdr []byte
	hdr = append(hdr, 0xC3)
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = append(hdr, 0x00)
	hdr = appendQUICVarint(hdr, uint64(payloadLen))
	pnOffset := len(hdr)
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01)

	var nonce [12]byte
	copy(nonce[:], iv)
	nonce[11] ^= 0x01
	pkt := aead.Seal(hdr, nonce[:], plain, hdr)

	sample := pkt[pnOffset+4 : pnOffset+20]
	var mask [16]byte
	hp.Encrypt(mask[:], sample)
	pkt[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

// TestSecurity_Reality_SigAlgAndSNIMutationBlocked verifies that mutating unencrypted ClientHello
// fields (signature_algorithms 0x0807->0x0403, SNI, or ALPN) causes BOTH Attempt 1 and Attempt 2
// to fail pre-handshake gate verification cleanly and route to Donor — eliminating the
// Attempt-1-alert vs Attempt-2-ServerHello oracle on both TCP-REALITY and QUIC-REALITY.
func TestSecurity_Reality_SigAlgAndSNIMutationBlocked(t *testing.T) {
	const donorDomain = "donor-sigalg.rill.test"
	donorAddr, _, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "sigalg-sni-binding")

	// Helper to capture a raw TLS ClientHello record from metacubex/tls over net.Pipe.
	captureRecord := func(cfg *mtls.Config) []byte {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		done := make(chan []byte, 1)
		go func() {
			var hdr [5]byte
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				done <- nil
				return
			}
			recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
			rec := make([]byte, 5+recLen)
			copy(rec[:5], hdr[:])
			if _, err := io.ReadFull(c2, rec[5:]); err != nil {
				done <- nil
				return
			}
			done <- rec
		}()
		tc := mtls.Client(c1, cfg)
		_ = tc.SetDeadline(time.Now().Add(500 * time.Millisecond))
		go func() { _ = tc.Handshake() }()
		rec := <-done
		if len(rec) < 64 {
			t.Fatal("failed to capture TLS ClientHello record")
		}
		return rec
	}

	// 1. TCP-REALITY: verify live server routes BOTH Attempt 1 & Attempt 2 of sig_alg-mutated
	//    and SNI-mutated ClientHellos to Donor (ServerHello 0x16 0x03 0x03 ... 0x02), NEVER Rill Alert (0x15)!
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	srv := &Server{
		Identity:    srvID,
		RealityDest: donorAddr,
		Options:     SessionOptions{Lanes: 1, Cover: CoverReality},
	}
	go func() { _ = srv.ServeRealityTCP(tcpLn, donorAddr) }()
	defer srv.Close()
	time.Sleep(50 * time.Millisecond)

	probeTCP := func(chRecord []byte) byte {
		c, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(chRecord); err != nil {
			t.Fatal(err)
		}
		var respHdr [5]byte
		if _, err := io.ReadFull(c, respHdr[:]); err != nil {
			t.Fatalf("failed reading TLS response header: %v", err)
		}
		return respHdr[0] // 0x16 = Handshake (ServerHello from Donor), 0x15 = Alert!
	}

	t.Run("tcp-sigalg-0807-to-0403-blocked", func(t *testing.T) {
		cfg, err := buildMasqueTCPClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
		if err != nil {
			t.Fatal(err)
		}
		chRec := captureRecord(cfg)
		// Verify unmodified record passes tcpRealityGate.
		parsedOrig, ok := parseTLSClientHelloHandshake(chRec[5:])
		if !ok {
			t.Fatal("failed parsing original TCP ClientHello")
		}
		if _, valid := verifyTCPRealityClientHello([][32]byte{deriveRealityKnockKey(srvID)}, parsedOrig, time.Now()); !valid {
			t.Fatal("unmodified TCP ClientHello unexpectedly failed gate")
		}

		// Patch every 0x0807 (Ed25519) in extensions to 0x0403 (ECDSA-P256-SHA256).
		mut := append([]byte(nil), chRec...)
		idx := bytes.Index(mut[5+38:], []byte{0x08, 0x07})
		if idx < 0 {
			t.Fatal("expected 0x0807 (Ed25519) in ClientHello signature_algorithms")
		}
		for {
			pos := bytes.Index(mut[5+38:], []byte{0x08, 0x07})
			if pos < 0 {
				break
			}
			mut[5+38+pos] = 0x04
			mut[5+38+pos+1] = 0x03
		}
		r1 := probeTCP(mut)
		r2 := probeTCP(mut)
		if r1 != 0x16 || r2 != 0x16 {
			t.Fatalf("CRITICAL: sig_alg mutation caused non-Donor response (attempt1=0x%02x attempt2=0x%02x, want 0x16/0x16)", r1, r2)
		}
	})

	t.Run("tcp-sni-mutation-blocked", func(t *testing.T) {
		cfg, err := buildMasqueTCPClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
		if err != nil {
			t.Fatal(err)
		}
		chRec := captureRecord(cfg)
		mut := append([]byte(nil), chRec...)
		sniPos := bytes.Index(mut, []byte(donorDomain))
		if sniPos < 0 {
			t.Fatalf("SNI %q not found in ClientHello", donorDomain)
		}
		mut[sniPos] = 'x' // same-length SNI mutation: "xonor-sigalg.rill.test"
		parsedMut, ok := parseTLSClientHelloHandshake(mut[5:])
		if !ok {
			t.Fatal("failed parsing SNI-mutated ClientHello")
		}
		if _, valid := verifyTCPRealityClientHello([][32]byte{deriveRealityKnockKey(srvID)}, parsedMut, time.Now()); valid {
			t.Fatal("CRITICAL: TCP-REALITY gate accepted SNI-mutated ClientHello!")
		}
		r1 := probeTCP(mut)
		r2 := probeTCP(mut)
		if r1 != 0x16 || r2 != 0x16 {
			t.Fatalf("SNI mutation returned unexpected record types: attempt1=0x%02x attempt2=0x%02x", r1, r2)
		}
	})

	// 2. QUIC-REALITY: verify signature_algorithms, SNI, and ALPN enforcement on ClientHello handshake.
	t.Run("quic-sigalg-sni-alpn-blocked", func(t *testing.T) {
		cfg, err := buildMasqueQUICClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
		if err != nil {
			t.Fatal(err)
		}
		chRec := captureRecord(cfg)
		chHandshake := chRec[5:]
		keys := [][32]byte{deriveRealityKnockKey(srvID)}
		now := time.Now()

		parsed, ok := parseTLSClientHelloHandshake(chHandshake)
		if !ok {
			t.Fatal("failed parsing original QUIC ClientHello")
		}
		if _, valid := verifyQuicRealityClientHello(keys, parsed, now); !valid {
			t.Fatal("unmodified QUIC ClientHello failed verification")
		}

		// A. Patch 0x0807 -> 0x0403.
		mutSig := append([]byte(nil), chHandshake...)
		for {
			pos := bytes.Index(mutSig[38:], []byte{0x08, 0x07})
			if pos < 0 {
				break
			}
			mutSig[38+pos] = 0x04
			mutSig[38+pos+1] = 0x03
		}
		if p, ok := parseTLSClientHelloHandshake(mutSig); ok {
			if _, valid := verifyQuicRealityClientHello(keys, p, now); valid {
				t.Fatal("CRITICAL: QUIC-REALITY gate accepted ClientHello without 0x0807 Ed25519!")
			}
		}

		// B. Mutate SNI.
		mutSNI := append([]byte(nil), chHandshake...)
		sniPos := bytes.Index(mutSNI, []byte(donorDomain))
		if sniPos < 0 {
			t.Fatal("SNI not found in QUIC ClientHello")
		}
		mutSNI[sniPos] = 'z'
		if p, ok := parseTLSClientHelloHandshake(mutSNI); ok {
			if _, valid := verifyQuicRealityClientHello(keys, p, now); valid {
				t.Fatal("CRITICAL: QUIC-REALITY gate accepted SNI-mutated ClientHello!")
			}
		}

		// C. Patch ALPN "h3" -> "h2".
		mutALPN := append([]byte(nil), chHandshake...)
		alpnPos := bytes.Index(mutALPN, []byte{0x02, 'h', '3'})
		if alpnPos < 0 {
			t.Fatal("ALPN h3 not found in QUIC ClientHello")
		}
		mutALPN[alpnPos+2] = '2'
		if p, ok := parseTLSClientHelloHandshake(mutALPN); ok {
			if _, valid := verifyQuicRealityClientHello(keys, p, now); valid {
				t.Fatal("CRITICAL: QUIC-REALITY gate accepted non-h3 ALPN ClientHello!")
			}
		}
	})
}

// TestSecurity_UPGen_NoHandshakeTimingOracle_Ex1FirstFlight_And_VariablePQSizes verifies:
//  1. UPGen-TCP Strategy 1 (LowPopcount) first TCP flight strictly satisfies Ex1 (avgPop <= 3.4)
//     because PQ ML-KEM-768 EK is sent in Flight 3 (after ServerHello) with randomized length.
//  2. UPGen-UDP PQ upgrade packets carry peer's PSF DataPrefix, stay < 1280B, enforce zero
//     amplification (S->C <= C->S), and use randomized variable lengths (no fixed 1213B/1117B).
//  3. UPGen-TCP handshake eliminates NDSS '20 prefix/length/MAC close-timing oracles: mismatched
//     prefix, matched truncated prefix, flipped MAC, and tiny probes all stay silent & open for
//     the same randomized 4.5s..7.5s drain window (never closing in <1ms).
func TestSecurity_UPGen_NoHandshakeTimingOracle_Ex1FirstFlight_And_VariablePQSizes(t *testing.T) {
	// Find an identity whose derived UPGen strategy is Strategy 1 (upgenStratLowPopcount).
	var cliID, srvID *Identity
	for i := range 256 {
		c, s := testIdentities(t, fmt.Sprintf("upgen-strat1-seed-%d", i))
		if c.upgenProfile().Strategy == upgenStratLowPopcount {
			cliID, srvID = c, s
			break
		}
	}
	if cliID == nil {
		t.Fatal("failed to find Strategy 1 LowPopcount identity")
	}

	// 1. UPGen-UDP PSF-prefixed & variable-length PQ upgrade packets.
	t.Run("upgen-udp-pq-prefixed-and-variable-length", func(t *testing.T) {
		var shared [32]byte
		var salt [12]byte
		_, _ = rand.Read(shared[:])
		_, _ = rand.Read(salt[:])
		scCli, err := NewSessionCrypto(cliID, false, CipherChaCha20Poly1305, 4242, shared[:], salt)
		if err != nil {
			t.Fatal(err)
		}
		scSrv, err := NewSessionCrypto(srvID, true, CipherChaCha20Poly1305, 4242, shared[:], salt)
		if err != nil {
			t.Fatal(err)
		}
		prof := cliID.upgenProfile()
		ekDummy := make([]byte, mlkem.EncapsulationKeySize768)
		ctDummy := make([]byte, mlkem.CiphertextSize768)
		_, _ = rand.Read(ekDummy)
		_, _ = rand.Read(ctDummy)

		ekLens := make(map[int]struct{})
		ctLens := make(map[int]struct{})
		var buf [MaxWireDatagram]byte
		for range 16 {
			ekPkt, err := scCli.SealUPGenPQPacket(buf[:], PktTypePQClientKey, randomUint32(), ekDummy)
			if err != nil {
				t.Fatal(err)
			}
			ekCopy := append([]byte(nil), ekPkt...)
			if !bytes.HasPrefix(ekCopy, prof.DataPrefix[:prof.DataPrefixLen]) {
				t.Fatal("UPGen-UDP PktTypePQClientKey missing peer PSF DataPrefix")
			}
			if len(ekCopy) >= 1280 {
				t.Fatalf("UPGen-UDP PktTypePQClientKey exceeded IPv6 min MTU: %d", len(ekCopy))
			}
			var hdr [WireHeaderLen]byte
			if !srvID.UnmaskUPGenPQHeader(ekCopy, &hdr) {
				t.Fatal("UnmaskUPGenPQHeader failed on valid PktTypePQClientKey")
			}
			gotEK, err := scSrv.OpenUPGenPQPacket(ekCopy, &hdr)
			if err != nil || !bytes.Equal(gotEK, ekDummy) {
				t.Fatalf("OpenUPGenPQPacket mismatch: err=%v", err)
			}
			ekLens[len(ekCopy)] = struct{}{}

			ctPkt, err := scSrv.SealUPGenPQPacket(buf[:], PktTypePQServerCT, randomUint32(), ctDummy)
			if err != nil {
				t.Fatal(err)
			}
			ctCopy := append([]byte(nil), ctPkt...)
			if !bytes.HasPrefix(ctCopy, prof.DataPrefix[:prof.DataPrefixLen]) {
				t.Fatal("UPGen-UDP PktTypePQServerCT missing peer PSF DataPrefix")
			}
			if len(ctCopy) > len(ekCopy) {
				t.Fatalf("UPGen-UDP PQ amplification: serverCT=%d > clientEK=%d", len(ctCopy), len(ekCopy))
			}
			if !cliID.UnmaskUPGenPQHeader(ctCopy, &hdr) {
				t.Fatal("UnmaskUPGenPQHeader failed on valid PktTypePQServerCT")
			}
			gotCT, err := scCli.OpenUPGenPQPacket(ctCopy, &hdr)
			if err != nil || !bytes.Equal(gotCT, ctDummy) {
				t.Fatalf("OpenUPGenPQPacket CT mismatch: err=%v", err)
			}
			ctLens[len(ctCopy)] = struct{}{}
		}
		if len(ekLens) < 3 || len(ctLens) < 3 {
			t.Fatalf("expected randomized UPGen-UDP PQ packet sizes, got ekLens=%v ctLens=%v", ekLens, ctLens)
		}
	})

	// Start real UPGen-TCP server for Flight-1 Ex1 and timing-oracle tests.
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 1, Cover: CoverUPGen},
	}
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()
	time.Sleep(40 * time.Millisecond)

	// 2. UPGen-TCP Strategy 1 First-Flight Ex1 compliance & variable-length Flight 3.
	t.Run("upgen-tcp-strategy1-ex1-first-flight-and-variable-pq", func(t *testing.T) {
		flight3Lens := make(map[int]struct{})
		for iter := range 6 {
			proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var flight1, flight3 []byte
			serverReplied := false
			proxyDone := make(chan struct{})
			go func() {
				defer close(proxyDone)
				defer proxyLn.Close()
				cc, err := proxyLn.Accept()
				if err != nil {
					return
				}
				defer cc.Close()
				up, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					for {
						n, rerr := cc.Read(buf)
						if n > 0 {
							mu.Lock()
							if !serverReplied {
								flight1 = append(flight1, buf[:n]...)
							} else if len(flight3) < 1600 {
								flight3 = append(flight3, buf[:n]...)
							}
							mu.Unlock()
							_, _ = up.Write(buf[:n])
						}
						if rerr != nil {
							_ = up.Close()
							return
						}
					}
				}()
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					for {
						n, rerr := up.Read(buf)
						if n > 0 {
							mu.Lock()
							serverReplied = true
							mu.Unlock()
							_, _ = cc.Write(buf[:n])
						}
						if rerr != nil {
							_ = cc.Close()
							return
						}
					}
				}()
				wg.Wait()
			}()

			cli := &Client{
				Identity:    cliID,
				RealityAddr: proxyLn.Addr().String(),
				TCPMode:     "always",
				Options:     SessionOptions{Lanes: 1, Cover: CoverUPGen},
			}
			cli.ctx, cli.cancel = context.WithCancel(context.Background())
			sess, derr := cli.dialUPGenTCPSession(proxyLn.Addr().String())
			if derr != nil {
				cli.cancel()
				t.Fatalf("iter %d dialUPGenTCPSession failed: %v", iter, derr)
			}
			sess.Close()
			cli.cancel()
			<-proxyDone

			mu.Lock()
			f1 := append([]byte(nil), flight1...)
			f3 := append([]byte(nil), flight3...)
			mu.Unlock()

			avgPop := float64(totalPopcount(f1)) / float64(len(f1))
			exempt, rule := envelopeRulesExempt(f1)
			if !exempt || avgPop > 3.4 {
				t.Fatalf("iter %d Strategy 1 TCP Flight #1 failed Ex1! len=%d avgPop=%.3f rule=%s", iter, len(f1), avgPop, rule)
			}
			flight3Lens[len(f3)] = struct{}{}
		}
		if len(flight3Lens) < 2 {
			t.Fatalf("expected variable-length UPGen-TCP PQ Flight 3 across 6 runs, got %v", flight3Lens)
		}
	})

	// 3. UPGen-TCP NDSS '20 handshake close-timing oracle eliminated:
	//    All 4 distinct unauthenticated probes MUST stay open for the same ~4.5s..7.5s window
	//    and return 0 bytes (never instant <1ms close on prefix/MAC mismatch!).
	t.Run("upgen-tcp-handshake-no-timing-oracle", func(t *testing.T) {
		ephem, _ := ecdh.X25519().GenerateKey(rand.Reader)
		var chBuf [MaxWireDatagram]byte
		rawCH, _, err := cliID.SealClientHelloMin(chBuf[:], ephem, CipherChaCha20Poly1305, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		realCH, err := cliID.WrapUPGenControl(rawCH)
		if err != nil {
			t.Fatal(err)
		}
		flippedCH := append([]byte(nil), realCH...)
		flippedCH[len(flippedCH)/2] ^= 0x01

		probes := []struct {
			name    string
			payload []byte
		}{
			{"wrong-prefix", []byte("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: probe\r\n\r\n")},
			{"matched-prefix-truncated", realCH[:min(24, len(realCH)-1)]},
			{"matched-prefix-flipped-mac", flippedCH},
			{"short-under-maxpref", []byte{0x01, 0x02, 0x03}},
		}

		type res struct {
			name    string
			elapsed time.Duration
			n       int
			err     error
		}
		results := make(chan res, len(probes))
		for _, pr := range probes {
			go func(name string, payload []byte) {
				c, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
				if err != nil {
					results <- res{name: name, err: err}
					return
				}
				defer c.Close()
				start := time.Now()
				_, _ = c.Write(payload)
				_ = c.SetReadDeadline(time.Now().Add(9 * time.Second))
				var one [16]byte
				n, rerr := c.Read(one[:])
				results <- res{name: name, elapsed: time.Since(start), n: n, err: rerr}
			}(pr.name, pr.payload)
		}
		for range probes {
			r := <-results
			if r.n > 0 {
				t.Fatalf("probe %q received %d bytes from UPGen-TCP server", r.name, r.n)
			}
			if r.elapsed < 4*time.Second || r.elapsed > 8500*time.Millisecond {
				t.Fatalf("CRITICAL: UPGen-TCP timing oracle on probe %q: closed in %v (want uniform 4.5s..7.5s window, err=%v)",
					r.name, r.elapsed, r.err)
			}
		}
	})
}

// TestSecurity_CoreIngressTCP_AsyncAcceptNoHoL verifies that idle unauthenticated TCP
// connections against ServeCoreIngressTCP do NOT head-of-line block legitimate Entry Relay
// connections in coreIngressTCPListener.Accept() for 5 seconds.
func TestSecurity_CoreIngressTCP_AsyncAcceptNoHoL(t *testing.T) {
	const relayPSK = "core-ingress-hol-test-psk"
	rc, err := deriveRelayCrypto(relayPSK)
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	coreLn := newCoreIngressTCPListener(rawLn, rc)
	defer coreLn.Close()

	// Open 5 idle attacker TCP connections that send ZERO bytes and stay open.
	var attackers []net.Conn
	defer func() {
		for _, a := range attackers {
			_ = a.Close()
		}
	}()
	for range 5 {
		a, err := net.DialTimeout("tcp4", rawLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		attackers = append(attackers, a)
	}
	time.Sleep(40 * time.Millisecond)

	// Immediately connect as a legitimate Entry Relay sending a valid authenticated TCP preamble.
	start := time.Now()
	legitClient, err := net.DialTimeout("tcp4", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer legitClient.Close()
	var bootID [16]byte
	_, _ = rand.Read(bootID[:])
	var preambleBuf [relayTCPFrameLen]byte
	clientAP := netip.MustParseAddrPort("203.0.113.10:44321")
	preamble, serr := sealRelayPacket(rc, rc.r2cTCP, preambleBuf[:0], 7, bootID, 1, clientAP, nil, time.Now())
	if serr != nil {
		t.Fatalf("sealRelayPacket failed: %v", serr)
	}
	if _, err := legitClient.Write(preamble); err != nil {
		t.Fatal(err)
	}

	acceptDone := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, aerr := coreLn.Accept()
		if aerr != nil {
			acceptErr <- aerr
			return
		}
		acceptDone <- c
	}()

	select {
	case c := <-acceptDone:
		defer c.Close()
		elapsed := time.Since(start)
		if elapsed > 500*time.Millisecond {
			t.Fatalf("legitimate Core Ingress TCP accept was delayed %v by idle attackers (want <500ms)", elapsed)
		}
		if c.RemoteAddr().String() != clientAP.String() {
			t.Fatalf("unexpected proxied client RemoteAddr: got %s, want %s", c.RemoteAddr(), clientAP)
		}
	case aerr := <-acceptErr:
		t.Fatalf("coreIngressTCPListener.Accept error: %v", aerr)
	case <-time.After(1 * time.Second):
		t.Fatal("CRITICAL: coreIngressTCPListener.Accept() HoL-blocked >1s by idle TCP attackers!")
	}
}

// TestSecurity_UPGenUDP_PQReplayBlocked_And_LegitRetryWorks verifies that:
//  1. Replaying a passively captured UPGen-UDP PktTypePQClientKey from a different IP/port
//     OR after data-plane traffic has begun elicits ZERO bytes (silent drop).
//  2. Exact byte-for-byte nonceSalt replay from the same peer is also rejected immediately.
//  3. Legitimate same-peer retries with a fresh nonceSalt within the grace window (before
//     first PQ-upgraded data packet arrives) still succeed cleanly.
func TestSecurity_UPGenUDP_PQReplayBlocked_And_LegitRetryWorks(t *testing.T) {
	cliID, srvID := testIdentities(t, "upgen-udp-pq-replay-fix")

	t.Run("cross-ip-and-post-data-replay-blocked", func(t *testing.T) {
		echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echoLn.Close()
		go func() {
			for {
				c, aerr := echoLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()

		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		srv := &Server{
			Identity: srvID,
			Options:  SessionOptions{Lanes: 1, InitialMbps: 50, MaxMbps: 200, Cover: CoverUPGen},
			DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
			},
		}
		go func() { _ = srv.Serve(srvSock) }()
		defer srv.Close()
		time.Sleep(30 * time.Millisecond)

		// Transparent UDP tap capturing C->S packets between client and server.
		tapSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer tapSock.Close()
		srvAddr := srvSock.LocalAddr().(*net.UDPAddr)
		var tapMu sync.Mutex
		var c2s [][]byte
		var cliAddr *net.UDPAddr
		upSock, err := net.DialUDP("udp4", nil, srvAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer upSock.Close()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, rerr := tapSock.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				cp := append([]byte(nil), buf[:n]...)
				tapMu.Lock()
				if cliAddr == nil {
					cliAddr = from
				}
				c2s = append(c2s, cp)
				tapMu.Unlock()
				_, _ = upSock.Write(cp)
			}
		}()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, rerr := upSock.Read(buf)
				if rerr != nil {
					return
				}
				tapMu.Lock()
				dst := cliAddr
				tapMu.Unlock()
				if dst != nil {
					_, _ = tapSock.WriteToUDP(buf[:n], dst)
				}
			}
		}()

		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()
		cli := &Client{
			Identity: cliID,
			Server:   tapSock.LocalAddr().String(),
			Options:  SessionOptions{Lanes: 1, InitialMbps: 50, MaxMbps: 200, Cover: CoverUPGen},
		}
		go func() { _ = cli.Serve(socksLn) }()
		defer cli.Close()

		c := socks5Dial(t, socksLn.Addr().String(), echoLn.Addr().String())
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		msg := make([]byte, 32<<10)
		_, _ = rand.Read(msg)
		want := sha256.Sum256(msg)
		go func() {
			_, _ = c.Write(msg)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		got, err := io.ReadAll(c)
		if err != nil || len(got) != len(msg) || sha256.Sum256(got) != want {
			t.Fatalf("UPGen-UDP echo failed: err=%v len=%d/%d", err, len(got), len(msg))
		}

		tapMu.Lock()
		if len(c2s) < 2 {
			tapMu.Unlock()
			t.Fatalf("expected >=2 captured C->S packets, got %d", len(c2s))
		}
		pqPkt := append([]byte(nil), c2s[1]...)
		tapMu.Unlock()

		// 1. Cross-IP/port replay from 3 unrelated probers MUST get ZERO bytes!
		for i := range 3 {
			prober, err := net.DialUDP("udp4", nil, srvAddr)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = prober.Write(pqPkt)
			_ = prober.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			var rx [2048]byte
			n, rerr := prober.Read(rx[:])
			_ = prober.Close()
			if rerr == nil && n > 0 {
				t.Fatalf("CRITICAL: cross-IP UPGen-UDP PQ replay prober #%d received %d bytes!", i, n)
			}
		}

		// 2. Even replaying from the original upstream UDP socket after data plane MUST get ZERO bytes!
		_, _ = upSock.Write(pqPkt)
		_ = upSock.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		var rx [2048]byte
		if n, rerr := upSock.Read(rx[:]); rerr == nil && n > 0 {
			// Verify any packet on upSock is NOT a PktTypePQServerCT reply.
			var hdr [WireHeaderLen]byte
			if cliID.UnmaskUPGenPQHeader(rx[:n], &hdr) && hdr[8]&0xF0 == PktTypePQServerCT {
				t.Fatalf("CRITICAL: post-data same-peer replay elicited PktTypePQServerCT (%d bytes)!", n)
			}
		}
	})

	t.Run("same-peer-fresh-salt-retry-works-exact-replay-blocked", func(t *testing.T) {
		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer clientSock.Close()
		attackerSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer attackerSock.Close()

		var shared [32]byte
		var salt [12]byte
		_, _ = rand.Read(shared[:])
		_, _ = rand.Read(salt[:])
		const sessID uint64 = 0x5544505051524550
		scCli, err := NewSessionCrypto(cliID, false, CipherChaCha20Poly1305, sessID, shared[:], salt)
		if err != nil {
			t.Fatal(err)
		}
		scSrv, err := NewSessionCrypto(srvID, true, CipherChaCha20Poly1305, sessID, shared[:], salt)
		if err != nil {
			t.Fatal(err)
		}
		cliAP := clientSock.LocalAddr().(*net.UDPAddr).AddrPort()
		atkAP := attackerSock.LocalAddr().(*net.UDPAddr).AddrPort()
		scSrv.SetPQExpectedPeer(cliAP)

		srv := &Server{Identity: srvID, Options: SessionOptions{Lanes: 1, Cover: CoverUPGen}}
		srv.ctx, srv.cancel = context.WithCancel(context.Background())
		defer srv.cancel()
		sess := NewSession(srv.ctx, true, scSrv, srv.Options)
		defer sess.Close()
		srv.sessions.Store(sessID, sess)

		var seed [mlkem.SeedSize]byte
		_, _ = rand.Read(seed[:])
		dk, err := mlkem.NewDecapsulationKey768(seed[:])
		if err != nil {
			t.Fatal(err)
		}
		ek := dk.Encapsulator().Bytes()

		sealPQ := func(nonceSalt uint32) ([]byte, [WireHeaderLen]byte) {
			var buf [MaxWireDatagram]byte
			p, serr := scCli.SealUPGenPQPacket(buf[:], PktTypePQClientKey, nonceSalt, ek)
			if serr != nil {
				t.Fatal(serr)
			}
			cp := append([]byte(nil), p...)
			var hdr [WireHeaderLen]byte
			if !srvID.UnmaskUPGenPQHeader(cp, &hdr) {
				t.Fatal("UnmaskUPGenPQHeader failed")
			}
			return cp, hdr
		}

		p1, h1 := sealPQ(0x11111111)
		p2, h2 := sealPQ(0x22222222)
		p3, h3 := sealPQ(0x33333333)
		p4, h4 := sealPQ(0x44444444)

		// Attacker racing first PQ packet from another peer MUST be rejected.
		if srv.handleUPGenUDPPQUpgrade(srvID, srvSock, p1, &h1, atkAP) {
			t.Fatal("CRITICAL: off-path peer admitted for initial PktTypePQClientKey!")
		}
		// Legitimate first PQ packet succeeds.
		if !srv.handleUPGenUDPPQUpgrade(srvID, srvSock, p1, &h1, cliAP) {
			t.Fatal("legitimate initial PktTypePQClientKey failed")
		}
		// Exact byte-for-byte replay (same salt1, even from same peer) MUST be rejected!
		if srv.handleUPGenUDPPQUpgrade(srvID, srvSock, p1, &h1, cliAP) {
			t.Fatal("CRITICAL: exact nonceSalt replay accepted from same peer!")
		}
		// Cross-IP retry with fresh salt MUST be rejected!
		if srv.handleUPGenUDPPQUpgrade(srvID, srvSock, p2, &h2, atkAP) {
			t.Fatal("CRITICAL: cross-IP fresh-salt retry accepted!")
		}
		// Legitimate same-peer retry with fresh salt within grace window MUST succeed!
		if !srv.handleUPGenUDPPQUpgrade(srvID, srvSock, p3, &h3, cliAP) {
			t.Fatal("legitimate same-peer fresh-salt retry rejected before data plane!")
		}
		// Once first PQ-upgraded data packet arrives, even fresh-salt same-peer retries MUST be rejected!
		scSrv.ConfirmPQDataReceived()
		if srv.handleUPGenUDPPQUpgrade(srvID, srvSock, p4, &h4, cliAP) {
			t.Fatal("CRITICAL: PQ retry still accepted after ConfirmPQDataReceived!")
		}
	})
}

// TestSecurity_TCPReality_NoRecLen70vs71TimingCliff verifies that bare-IP TCP-REALITY
// eliminates the recLen=70 vs recLen=71 (+6s) timing cliff AND tracks Donor's own handshake
// timeout closely for stalled/incomplete TLS records, while slow legitimate TCP-REALITY
// clients (whose 2nd TCP segment arrives after the 80ms speculative dial trigger) still succeed.
func TestSecurity_TCPReality_NoRecLen70vs71TimingCliff(t *testing.T) {
	const donorDomain = "donor-cliff.rill.test"
	ca := newTestCAFixture(t, donorDomain, 101)
	donorTLS := &stdtls.Config{
		Certificates: []stdtls.Certificate{ca.leafCert},
		MinVersion:   stdtls.VersionTLS13,
	}
	donorLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	const donorDeadline = 1200 * time.Millisecond
	go func() {
		for {
			c, aerr := donorLn.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(donorDeadline))
				tc := stdtls.Server(raw, donorTLS)
				_ = tc.Handshake()
			}(c)
		}
	}()

	cliID, srvID := testIdentities(t, "tcp-reality-reclen-cliff-fix")
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	srv := &Server{
		Identity:    srvID,
		RealityDest: donorLn.Addr().String(),
		Options: SessionOptions{
			Lanes:           1,
			Cover:           CoverReality,
			MimicServerName: donorDomain,
		},
	}
	// Pre-initialize runtime and donor profile before spawning ServeRealityTCP so timing probes
	// measure post-startup behavior cleanly without racing ensureRuntimeInit.
	srv.ensureRuntimeInit()
	_, _ = srv.getCertProvider()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()
	time.Sleep(50 * time.Millisecond)

	makeIncomplete := func(recType byte, recLen uint16) []byte {
		p := make([]byte, 35)
		p[0] = recType
		p[1] = 0x03
		p[2] = 0x01
		binary.BigEndian.PutUint16(p[3:5], recLen)
		p[5] = 0x01
		return p
	}
	probes := []struct {
		name    string
		payload []byte
	}{
		{"recLen-70", makeIncomplete(0x16, 70)},
		{"recLen-71", makeIncomplete(0x16, 71)},
		{"recLen-1500", makeIncomplete(0x16, 1500)},
		{"appData-0x17-71", makeIncomplete(0x17, 71)},
		{"idle-0B", nil},
	}

	type res struct {
		name    string
		elapsed time.Duration
		err     error
	}
	ch := make(chan res, len(probes))
	for _, pr := range probes {
		go func(name string, payload []byte) {
			c, cerr := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
			if cerr != nil {
				ch <- res{name: name, err: cerr}
				return
			}
			defer c.Close()
			t0 := time.Now()
			if len(payload) > 0 {
				_, _ = c.Write(payload)
			}
			_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
			var buf [64]byte
			_, _ = c.Read(buf[:])
			ch <- res{name: name, elapsed: time.Since(t0)}
		}(pr.name, pr.payload)
	}

	var minD, maxD time.Duration
	for i := range probes {
		r := <-ch
		if r.err != nil {
			t.Fatalf("probe %s dial failed: %v", r.name, r.err)
		}
		t.Logf("TCP-REALITY incomplete probe %-16s closed in %v (donorDeadline=%v)", r.name, r.elapsed, donorDeadline)
		if r.elapsed < 1000*time.Millisecond || r.elapsed > 2000*time.Millisecond {
			t.Fatalf("CRITICAL: TCP-REALITY probe %s closed in %v (expected lockstep with Donor %v, no +4s/+6s stacking!)",
				r.name, r.elapsed, donorDeadline)
		}
		if i == 0 || r.elapsed < minD {
			minD = r.elapsed
		}
		if r.elapsed > maxD {
			maxD = r.elapsed
		}
	}
	if maxD-minD > 300*time.Millisecond {
		t.Fatalf("CRITICAL: TCP-REALITY timing cliff between incomplete probes: spread=%v (min=%v max=%v)", maxD-minD, minD, maxD)
	}

	// Verify slow legitimate TCP-REALITY client (ClientHello split with 180ms gap > 80ms spec dial) still succeeds!
	rawCH := captureRawTCPClientHello(t, cliID, SessionOptions{Cover: CoverReality})
	// Re-verify using a real slow-write net.Conn wrapper feeding mtls.Client against tcpLn.
	_ = rawCH
	cfg, err := buildMasqueTCPClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
	if err != nil {
		t.Fatal(err)
	}
	rawConn, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	slowConn := &splitFirstWriteConn{Conn: rawConn, delay: 180 * time.Millisecond}
	tc := mtls.Client(slowConn, cfg)
	_ = tc.SetDeadline(time.Now().Add(4 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("slow split legitimate TCP-REALITY handshake failed: %v", err)
	}
}

type splitFirstWriteConn struct {
	net.Conn
	delay time.Duration
	done  bool
}

func (c *splitFirstWriteConn) Write(p []byte) (int, error) {
	if !c.done && len(p) > 40 {
		c.done = true
		n1, err := c.Conn.Write(p[:40])
		if err != nil {
			return n1, err
		}
		time.Sleep(c.delay)
		n2, err := c.Conn.Write(p[40:])
		return n1 + n2, err
	}
	return c.Conn.Write(p)
}

// TestSecurity_Reality_Ed25519OnlyReverseMutationBlocked verifies that an active on-path MITM
// overwriting signature_algorithms (or signature_algorithms_cert) to Ed25519-only ([0x0807]),
// stripping a single WebPKI algorithm (e.g. ECDSA-P256 0x0403 or RSA-PSS 0x0804), or injecting
// a low-order X25519 share is REJECTED by BOTH TCP-REALITY and QUIC-REALITY pre-handshake gates
// and routed to Donor — eliminating the Attempt-1 ServerHello vs Attempt-2 handshake_failure oracle.
func TestSecurity_Reality_Ed25519OnlyReverseMutationBlocked(t *testing.T) {
	const donorDomain = "donor-ed25519-rev.rill.test"
	donorAddr, _, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "reality-ed25519-reverse-fix")

	// Helper: overwrite every entry inside extension extTarget (0x000d or 0x0032) with 0x0807.
	mutateSigAlgExtToEd25519Only := func(hs []byte, extTarget uint16) []byte {
		out := append([]byte(nil), hs...)
		if len(out) < 39 || out[0] != 0x01 {
			t.Fatal("invalid ClientHello")
		}
		hsLen := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
		pos := 4 + 34
		sidLen := int(out[pos])
		pos += 1 + sidLen
		csLen := int(binary.BigEndian.Uint16(out[pos : pos+2]))
		pos += 2 + csLen
		compLen := int(out[pos])
		pos += 1 + compLen
		extTotal := int(binary.BigEndian.Uint16(out[pos : pos+2]))
		pos += 2
		end := pos + extTotal
		if end != 4+hsLen {
			t.Fatal("malformed ClientHello extensions")
		}
		found := false
		for ep := pos; ep+4 <= end; {
			et := binary.BigEndian.Uint16(out[ep : ep+2])
			el := int(binary.BigEndian.Uint16(out[ep+2 : ep+4]))
			ep += 4
			if et == extTarget && el >= 4 {
				sl := int(binary.BigEndian.Uint16(out[ep : ep+2]))
				for i := 2; i+2 <= 2+sl; i += 2 {
					out[ep+i] = 0x08
					out[ep+i+1] = 0x07
				}
				found = true
			}
			ep += el
		}
		if !found {
			t.Fatalf("extension 0x%04x not found in ClientHello", extTarget)
		}
		return out
	}

	// Helper: shrink extension 0x000d to a single canonical [0x0807] entry (no duplicates).
	shrinkSigAlgsToSingleEd25519 := func(hs []byte) []byte {
		hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		pos := 4 + 34
		sidLen := int(hs[pos])
		pos += 1 + sidLen
		csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
		pos += 2 + csLen
		compLen := int(hs[pos])
		pos += 1 + compLen
		extLenOff := pos
		extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
		pos += 2
		end := pos + extTotal
		var rebuilt []byte
		rebuilt = append(rebuilt, hs[:pos]...)
		for ep := pos; ep+4 <= end; {
			et := binary.BigEndian.Uint16(hs[ep : ep+2])
			el := int(binary.BigEndian.Uint16(hs[ep+2 : ep+4]))
			if et == tlsExtSignatureAlgorithms {
				rebuilt = append(rebuilt, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07)
			} else {
				rebuilt = append(rebuilt, hs[ep:ep+4+el]...)
			}
			ep += 4 + el
		}
		newExtTotal := len(rebuilt) - pos
		binary.BigEndian.PutUint16(rebuilt[extLenOff:extLenOff+2], uint16(newExtTotal))
		newHSLen := len(rebuilt) - 4
		rebuilt[1] = byte(newHSLen >> 16)
		rebuilt[2] = byte(newHSLen >> 8)
		rebuilt[3] = byte(newHSLen)
		_ = hsLen
		return rebuilt
	}

	// 1. Live TCP-REALITY: BOTH Attempt 1 & Attempt 2 of Ed25519-only ClientHello MUST return
	//    Donor's 0x15 Alert(0x28 handshake_failure), NEVER Rill's 0x16 ServerHello!
	t.Run("live-tcp-reality-ed25519-only-routed-to-donor", func(t *testing.T) {
		tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tcpLn.Close()
		srv := &Server{
			Identity:    srvID,
			RealityDest: donorAddr,
			Options:     SessionOptions{Lanes: 1, Cover: CoverReality, MimicServerName: donorDomain},
		}
		go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
		defer srv.Close()
		time.Sleep(50 * time.Millisecond)

		captureTCP := func() []byte {
			cfg, err := buildMasqueTCPClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
			if err != nil {
				t.Fatal(err)
			}
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			done := make(chan []byte, 1)
			go func() {
				var hdr [5]byte
				if _, err := io.ReadFull(c2, hdr[:]); err != nil {
					done <- nil
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[3:5]))
				rec := make([]byte, 5+n)
				copy(rec[:5], hdr[:])
				if _, err := io.ReadFull(c2, rec[5:]); err != nil {
					done <- nil
					return
				}
				done <- rec
			}()
			go func() {
				tc := mtls.Client(c1, cfg)
				_ = tc.SetDeadline(time.Now().Add(time.Second))
				_ = tc.Handshake()
			}()
			return <-done
		}

		sendTCP := func(rec []byte) (byte, byte) {
			c, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write(rec); err != nil {
				t.Fatal(err)
			}
			var h [5]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				t.Fatalf("read TLS response hdr failed: %v", err)
			}
			rl := int(binary.BigEndian.Uint16(h[3:5]))
			body := make([]byte, rl)
			_, _ = io.ReadFull(c, body)
			var alert byte
			if h[0] == 0x15 && len(body) >= 2 {
				alert = body[1]
			}
			return h[0], alert
		}

		// Variant A: in-place overwrite to all 0x0807.
		orig := captureTCP()
		mutHS := mutateSigAlgExtToEd25519Only(orig[5:], tlsExtSignatureAlgorithms)
		mutRec := append(append([]byte(nil), orig[:5]...), mutHS...)
		r1, a1 := sendTCP(mutRec)
		r2, a2 := sendTCP(mutRec)
		if r1 != 0x15 || a1 != 0x28 || r2 != 0x15 || a2 != 0x28 {
			t.Fatalf("CRITICAL: TCP-REALITY Ed25519-only overwrite diverged! attempt1=(0x%02x,0x%02x) attempt2=(0x%02x,0x%02x), want (0x15,0x28)", r1, a1, r2, a2)
		}

		// Variant B: shrunk canonical single-entry [0x0807] (no duplicates).
		orig2 := captureTCP()
		shrunkHS := shrinkSigAlgsToSingleEd25519(orig2[5:])
		shrunkRec := make([]byte, 5+len(shrunkHS))
		copy(shrunkRec[:3], orig2[:3])
		binary.BigEndian.PutUint16(shrunkRec[3:5], uint16(len(shrunkHS)))
		copy(shrunkRec[5:], shrunkHS)
		r1, a1 = sendTCP(shrunkRec)
		r2, a2 = sendTCP(shrunkRec)
		if r1 != 0x15 || a1 != 0x28 || r2 != 0x15 || a2 != 0x28 {
			t.Fatalf("CRITICAL: TCP-REALITY shrunk [0x0807] diverged! attempt1=(0x%02x,0x%02x) attempt2=(0x%02x,0x%02x), want (0x15,0x28)", r1, a1, r2, a2)
		}

		// Variant C: signature_algorithms_cert (0x0032) mutated to Ed25519-only.
		orig3 := captureTCP()
		mutCertHS := mutateSigAlgExtToEd25519Only(orig3[5:], tlsExtSignatureAlgsCert)
		if p, ok := parseTLSClientHelloHandshake(mutCertHS); ok {
			if _, valid := verifyTCPRealityClientHello([][32]byte{deriveRealityKnockKey(srvID)}, p, time.Now()); valid {
				t.Fatal("CRITICAL: TCP-REALITY accepted mutated signature_algorithms_cert!")
			}
		}

		// Variant D: low-order X25519 point (0x01, 0, ...) inside X25519MLKEM768 key_share.
		orig4 := captureTCP()
		lowOrder := append([]byte(nil), orig4[5:]...)
		needle := []byte{0x11, 0xec, 0x04, 0xc0}
		idx := bytes.Index(lowOrder, needle)
		if idx < 0 {
			t.Fatal("missing X25519MLKEM768 share")
		}
		xOff := idx + 4 + mlkem.EncapsulationKeySize768
		clear(lowOrder[xOff : xOff+32])
		lowOrder[xOff] = 0x01
		if p, ok := parseTLSClientHelloHandshake(lowOrder); ok {
			if _, valid := verifyTCPRealityClientHello([][32]byte{deriveRealityKnockKey(srvID)}, p, time.Now()); valid {
				t.Fatal("CRITICAL: TCP-REALITY accepted low-order X25519 point!")
			}
		}
	})

	// 2. Live QUIC-REALITY: BOTH Attempt 1 & Attempt 2 of Ed25519-only QUIC ClientHello MUST
	//    route to Donor (CONNECTION_CLOSE 0x128 CRYPTO_ERROR handshake_failure), NEVER ServerHello!
	t.Run("live-quic-reality-ed25519-only-routed-to-donor", func(t *testing.T) {
		srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		srv := &Server{
			Identity:    srvID,
			RealityDest: donorAddr,
			Options:     SessionOptions{Lanes: 1, Cover: CoverReality, MimicServerName: donorDomain},
		}
		go func() { _ = srv.Serve(srvSock) }()
		defer srv.Close()
		time.Sleep(80 * time.Millisecond)

		// Capture real QUIC-REALITY ClientHello + original SCID from a genuine quic-go client dial.
		capSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer capSock.Close()
		var capMu sync.Mutex
		var capPkts [][]byte
		go func() {
			buf := make([]byte, 2048)
			for {
				n, _, rerr := capSock.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				capMu.Lock()
				capPkts = append(capPkts, append([]byte(nil), buf[:n]...))
				capMu.Unlock()
			}
		}()

		cliTLS, err := buildMasqueQUICClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
		if err != nil {
			t.Fatal(err)
		}
		trSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		tr := &quic.Transport{Conn: trSock, ConnectionIDLength: realityQUICClientCIDLen}
		dCtx, dCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, _ = tr.Dial(dCtx, capSock.LocalAddr().(*net.UDPAddr), cliTLS, &quic.Config{HandshakeIdleTimeout: 200 * time.Millisecond})
		dCancel()
		_ = tr.Close()
		_ = trSock.Close()

		capMu.Lock()
		var asm quicCryptoAssembler
		var origSCID []byte
		for _, p := range capPkts {
			hdr, ok := parseQUICv1InitialHeader(p)
			if !ok {
				continue
			}
			plain, err := openQUICv1ClientInitial(p, hdr.dcid)
			if err != nil {
				continue
			}
			chunks, ok := extractQUICInitialCryptoFrames(plain)
			if ok {
				if origSCID == nil {
					origSCID = append([]byte(nil), hdr.scid...)
				}
				for _, ch := range chunks {
					asm.addChunk(ch.offset, ch.data)
				}
			}
		}
		capMu.Unlock()
		legitCH, complete := asm.completeClientHello()
		if !complete || len(origSCID) == 0 {
			t.Fatal("failed capturing legitimate QUIC-REALITY ClientHello")
		}

		// Mutate QUIC ClientHello to single canonical [0x0807] Ed25519-only.
		mutCH := shrinkSigAlgsToSingleEd25519(legitCH)

		encryptWithPN := func(dcid, scid, plain []byte, pn uint32) []byte {
			sec, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
			if err != nil {
				t.Fatal(err)
			}
			cliSec, _ := tls13HKDFExpandLabel(sha256.New, sec, "client in", 32)
			key, _ := tls13HKDFExpandLabel(sha256.New, cliSec, "quic key", 16)
			iv, _ := tls13HKDFExpandLabel(sha256.New, cliSec, "quic iv", 12)
			hpKey, _ := tls13HKDFExpandLabel(sha256.New, cliSec, "quic hp", 16)
			blk, _ := aes.NewCipher(key)
			aead, _ := cipher.NewGCM(blk)
			hp, _ := aes.NewCipher(hpKey)
			pnLen := 4
			payloadLen := pnLen + len(plain) + aead.Overhead()
			var hdr []byte
			hdr = append(hdr, 0xC3, 0x00, 0x00, 0x00, 0x01)
			hdr = append(hdr, byte(len(dcid)))
			hdr = append(hdr, dcid...)
			hdr = append(hdr, byte(len(scid)))
			hdr = append(hdr, scid...)
			hdr = append(hdr, 0x00)
			hdr = appendQUICVarint(hdr, uint64(payloadLen))
			pnOff := len(hdr)
			var pnB [4]byte
			binary.BigEndian.PutUint32(pnB[:], pn)
			hdr = append(hdr, pnB[:]...)
			var nonce [12]byte
			copy(nonce[:], iv)
			for i := range 4 {
				nonce[8+i] ^= pnB[i]
			}
			pkt := aead.Seal(hdr, nonce[:], plain, hdr)
			var mask [16]byte
			hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
			pkt[0] ^= mask[0] & 0x0f
			for i := range pnLen {
				pkt[pnOff+i] ^= mask[1+i]
			}
			return pkt
		}

		openServerInit := func(pkt, odcid []byte) (hasSH bool, closeCode uint64, hasClose bool) {
			if len(pkt) < 30 || pkt[0]&0x80 == 0 || pkt[0]&0x30 != 0x00 {
				return
			}
			ver := binary.BigEndian.Uint32(pkt[1:5])
			if ver != 1 {
				return
			}
			p := 5
			dl := int(pkt[p])
			p += 1 + dl
			sl := int(pkt[p])
			p += 1 + sl
			tokLen, n, ok := consumeQUICVarint(pkt[p:])
			if !ok {
				return
			}
			p += n + int(tokLen)
			pLen, n, ok := consumeQUICVarint(pkt[p:])
			if !ok {
				return
			}
			p += n
			pnOff := p
			end := pnOff + int(pLen)
			if end > len(pkt) || pnOff+20 > len(pkt) {
				return
			}
			sec, _ := hkdf.Extract(sha256.New, odcid, quicV1InitialSalt)
			srvSec, _ := tls13HKDFExpandLabel(sha256.New, sec, "server in", 32)
			key, _ := tls13HKDFExpandLabel(sha256.New, srvSec, "quic key", 16)
			iv, _ := tls13HKDFExpandLabel(sha256.New, srvSec, "quic iv", 12)
			hpKey, _ := tls13HKDFExpandLabel(sha256.New, srvSec, "quic hp", 16)
			blk, _ := aes.NewCipher(key)
			aead, _ := cipher.NewGCM(blk)
			hp, _ := aes.NewCipher(hpKey)
			var mask [16]byte
			hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
			hdr := append([]byte(nil), pkt[:end]...)
			hdr[0] ^= mask[0] & 0x0f
			pnLen := int(hdr[0]&0x03) + 1
			for i := range pnLen {
				hdr[pnOff+i] ^= mask[1+i]
			}
			var pn uint64
			for i := range pnLen {
				pn = (pn << 8) | uint64(hdr[pnOff+i])
			}
			var nonce [12]byte
			copy(nonce[:], iv)
			for i := range 8 {
				nonce[11-i] ^= byte(pn >> (8 * i))
			}
			plain, err := aead.Open(nil, nonce[:], hdr[pnOff+pnLen:], hdr[:pnOff+pnLen])
			if err != nil {
				return
			}
			for fp := 0; fp < len(plain); {
				ft := plain[fp]
				fp++
				switch ft {
				case 0x00, 0x01:
				case 0x02, 0x03:
					_, k1, _ := consumeQUICVarint(plain[fp:])
					fp += k1
					_, k2, _ := consumeQUICVarint(plain[fp:])
					fp += k2
					rc, k3, _ := consumeQUICVarint(plain[fp:])
					fp += k3
					_, k4, _ := consumeQUICVarint(plain[fp:])
					fp += k4
					for range rc {
						_, ka, _ := consumeQUICVarint(plain[fp:])
						fp += ka
						_, kb, _ := consumeQUICVarint(plain[fp:])
						fp += kb
					}
					if ft == 0x03 {
						for range 3 {
							_, ke, _ := consumeQUICVarint(plain[fp:])
							fp += ke
						}
					}
				case 0x06:
					off, k1, _ := consumeQUICVarint(plain[fp:])
					fp += k1
					cl, k2, _ := consumeQUICVarint(plain[fp:])
					fp += k2
					if off == 0 && cl > 0 && fp < len(plain) && plain[fp] == 0x02 {
						hasSH = true
					}
					fp += int(cl)
				case 0x1c:
					code, k1, _ := consumeQUICVarint(plain[fp:])
					fp += k1
					_, k2, _ := consumeQUICVarint(plain[fp:])
					fp += k2
					rl, k3, _ := consumeQUICVarint(plain[fp:])
					fp += k3 + int(rl)
					hasClose = true
					closeCode = code
				default:
					return
				}
			}
			return
		}

		probeQUIC := func(dcid []byte) (hasSH bool, hasClose bool, closeCode uint64) {
			u, err := net.DialUDP("udp4", nil, srvSock.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			split := min(1000, len(mutCH))
			mkFrame := func(off uint64, chunk []byte) []byte {
				var p []byte
				p = append(p, 0x06)
				p = appendQUICVarint(p, off)
				p = appendQUICVarint(p, uint64(len(chunk)))
				p = append(p, chunk...)
				for len(p) < 1180 {
					p = append(p, 0x00)
				}
				return p
			}
			_, _ = u.Write(encryptWithPN(dcid, origSCID, mkFrame(0, mutCH[:split]), 0))
			if split < len(mutCH) {
				_, _ = u.Write(encryptWithPN(dcid, origSCID, mkFrame(uint64(split), mutCH[split:]), 1))
			}
			deadline := time.Now().Add(800 * time.Millisecond)
			var buf [2048]byte
			for time.Now().Before(deadline) {
				_ = u.SetReadDeadline(deadline)
				n, rerr := u.Read(buf[:])
				if rerr != nil {
					break
				}
				sh, cc, hc := openServerInit(buf[:n], dcid)
				if sh {
					hasSH = true
				}
				if hc {
					hasClose = true
					closeCode = cc
					break
				}
			}
			return
		}

		sh1, hc1, cc1 := probeQUIC([]byte{0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x01, 0x01})
		sh2, hc2, cc2 := probeQUIC([]byte{0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x02, 0x02})
		if sh1 || !hc1 || cc1 != 0x128 || sh2 || !hc2 || cc2 != 0x128 {
			t.Fatalf("CRITICAL: QUIC-REALITY Ed25519-only diverged! attempt1=(SH=%v Close=%v code=0x%x) attempt2=(SH=%v Close=%v code=0x%x), want both (SH=false Close=true code=0x128)",
				sh1, hc1, cc1, sh2, hc2, cc2)
		}
	})
}
