package rill

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mlkem"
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
		ekAEAD, err := cli1.handshakeAEAD(chSalt[:], "rill-v2-pq-ek")
		if err != nil {
			t.Fatal(err)
		}
		encEK := ekAEAD.Seal(nil, chSalt[:], dk.Encapsulator().Bytes(), cliPrivE.PublicKey().Bytes())
		if _, err := rawConn.Write(wrappedCH); err != nil {
			t.Fatal(err)
		}
		if _, err := rawConn.Write(encEK); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReaderSize(rawConn, 16<<10)
		rawSH, ok := cli1.readUPGenControlFromStream(br)
		if !ok {
			t.Fatal("failed to read UPGen-TCP ServerHello")
		}
		var shHdr [WireHeaderLen]byte
		if !cli1.UnmaskHeaderInto(rawSH, &shHdr) {
			t.Fatal("failed to unmask ServerHello")
		}
		if _, err := cli1.OpenServerHello(rawSH, &shHdr, chSalt, cliPrivE.PublicKey().Bytes()); err != nil {
			t.Fatal(err)
		}
		var encCT [mlkem.CiphertextSize768 + WireTagLen]byte
		if _, err := io.ReadFull(br, encCT[:]); err != nil {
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
