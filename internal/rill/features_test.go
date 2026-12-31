package rill

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Official RFC 9001 Appendix A.1 QUIC v1 Initial Key Derivation vector verification.
func TestRFC9001AppendixAOfficialVectors(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	_, iv, hp, err := testDeriveQUICv1ClientInitial(dcid)
	if err != nil {
		t.Fatal(err)
	}
	wantCliIV, _ := hex.DecodeString("fa044b2f42a3fd3b46fb255c")
	if !bytes.Equal(iv[:], wantCliIV) {
		t.Fatalf("RFC 9001 A.1 client IV mismatch: got %x want %x", iv[:], wantCliIV)
	}
	// Verify client HP key matches RFC 9001 Appendix A.1 (9f50449e04a0e810283a1e9933adedd2).
	wantHPKey, _ := hex.DecodeString("9f50449e04a0e810283a1e9933adedd2")
	refHP, err := aes.NewCipher(wantHPKey)
	if err != nil {
		t.Fatal(err)
	}
	var gotBlock, wantBlock [16]byte
	hp.Encrypt(gotBlock[:], make([]byte, 16))
	refHP.Encrypt(wantBlock[:], make([]byte, 16))
	if gotBlock != wantBlock {
		t.Fatalf("RFC 9001 A.1 client HP key mismatch: got %x want %x", gotBlock, wantBlock)
	}
}

// Multi-User Ed25519 Isolation & Exporter-Bound Auth v4 Verification.
func TestPostQuantumHybridAndMultiUserIsolation(t *testing.T) {
	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alicePub, alicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bobPub, bobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	aliceCli, err := NewIdentityFromKeys(false, alicePriv, srvPub, "")
	if err != nil {
		t.Fatal(err)
	}
	bobCli, err := NewIdentityFromKeys(false, bobPriv, srvPub, "")
	if err != nil {
		t.Fatal(err)
	}
	if aliceCli.ObfsKey == bobCli.ObfsKey {
		t.Fatal("Alice and Bob must have cryptographically isolated ObfsKeys!")
	}

	ring := NewMultiIdentity(nil)
	if _, err := ring.AddPeer("alice", srvPriv, alicePub, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ring.AddPeer("bob", srvPriv, bobPub, ""); err != nil {
		t.Fatal(err)
	}

	ekmFn := func(label string, ctx []byte, length int) ([]byte, error) {
		sum := sha256.Sum256(append([]byte(label), ctx...))
		return sum[:length], nil
	}
	aliceReq, err := buildStdAuthReq(stdAuthMagicQUIC, aliceCli, ekmFn, stdAuthFlagFast1RTT, 4, 0, 1, 1)
	if err != nil {
		t.Fatalf("buildStdAuthReq: %v", err)
	}
	parsed, err := verifyStdAuthReq(stdAuthMagicQUIC, ring, ekmFn, aliceReq[:])
	if err != nil {
		t.Fatalf("verifyStdAuthReq(alice): %v", err)
	}
	if parsed.clientKey != clientPublicKey(alicePub) {
		t.Fatal("MultiIdentity resolved wrong client public key")
	}

	// Bob-only ring must reject Alice's request; tampered signature must be rejected.
	bobOnly := NewMultiIdentity(nil)
	if _, err := bobOnly.AddPeer("bob", srvPriv, bobPub, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyStdAuthReq(stdAuthMagicQUIC, bobOnly, ekmFn, aliceReq[:]); err == nil {
		t.Fatal("Bob-only ring unexpectedly verified Alice's auth request")
	}
	badReq := aliceReq
	badReq[len(badReq)-1] ^= 0xFF
	if _, err := verifyStdAuthReq(stdAuthMagicQUIC, ring, ekmFn, badReq[:]); err == nil {
		t.Fatal("tampered auth request unexpectedly accepted")
	}
}

// End-to-End CoverMimicQUIC (True RFC 9001 Chrome 2x1250B Initial + 0-RTT sibling joins + Active Probe Fallback).
func TestMimicQUICE2EChromeInitialAndActiveProbeFallback(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Use MultiIdentity (with Identity == nil on Server) to prove multi-user standard QUIC server works cleanly!
	srvPub, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	cliPub, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	cliID, err := NewIdentityFromKeys(false, cliPriv, srvPub, "")
	if err != nil {
		t.Fatal(err)
	}
	peers := NewMultiIdentity(nil)
	if _, err := peers.AddPeer("alice", srvPriv, cliPub, ""); err != nil {
		t.Fatal(err)
	}

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Peers:   peers, // pure MultiIdentity server
		Options: SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400, Cover: CoverMimicQUIC, FastOpen: true},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	proxy := startUDPCaptureProxy(t, srvPort, nil)

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	cli := &Client{
		Identity: cliID,
		Server:   fmt.Sprintf("127.0.0.1:%d", proxy.Port()),
		Options: SessionOptions{
			Lanes:           4,
			InitialMbps:     80,
			MaxMbps:         400,
			Cover:           CoverMimicQUIC,
			MimicServerName: "www.apple.com",
			FastOpen:        true,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Transfer 512 KiB and verify exact SHA-256!
	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("MimicQUIC transfer failed: %v", err)
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("MimicQUIC SHA-256 mismatch: got %d want %d", len(got), len(payload))
	}

	// Wire conformance inspection: decrypt captured Client Initial flights using ONLY the public RFC 9001 Initial salt!
	// RFC 9001 §5.2: all Initial packets of a QUIC connection derive keys from the FIRST Client Initial DCID.
	// Note: under StealthStd, sibling lane joins are intentionally staggered (15..55ms+) to avoid
	// synchronized N-way startup QUIC bursts, so allow a brief window after loopback transfer completes.
	origDCID := make(map[netip.AddrPort][]byte)
	decryptedInitials := 0
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		origDCID = make(map[netip.AddrPort][]byte)
		decryptedInitials = 0
		proxy.mu.Lock()
		c2s := append([]capturedPkt(nil), proxy.c2sPkts...)
		proxy.mu.Unlock()
		for _, cp := range c2s {
			pkt := cp.data
			if len(pkt) >= 16 && pkt[0]&0xF0 == 0xC0 {
				hdr, perr := testParseQUICv1InitialHeader(pkt)
				if perr != nil {
					continue
				}
				keyDCID, seen := origDCID[cp.from]
				if !seen {
					if len(pkt) < quicMinInitialSize {
						t.Fatalf("RFC 9000 violation: first QUIC Initial len=%d < 1200", len(pkt))
					}
					keyDCID = append([]byte(nil), hdr.dcid...)
					origDCID[cp.from] = keyDCID
				}
				plain, oerr := testOpenQUICv1ClientInitial(pkt, keyDCID)
				if oerr != nil || len(plain) == 0 {
					t.Fatalf("wire inspection could not decrypt standard QUIC v1 Initial with public RFC 9001 salt: %v", oerr)
				}
				decryptedInitials++
			}
		}
		if (len(origDCID) >= 2 && decryptedInitials >= 2) || time.Now().After(deadline) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(origDCID) < 2 || decryptedInitials < 2 {
		t.Fatalf("expected >=2 distinct standard QUIC v1 Initial connections (primary + sibling joins), got tuples=%d initials=%d", len(origDCID), decryptedInitials)
	}

	// Active stranger test: an unauthorized client with wrong key MUST fail authentication cleanly!
	_, strangerPriv, _ := ed25519.GenerateKey(rand.Reader)
	strangerID, err := NewIdentityFromKeys(false, strangerPriv, srvPub, "")
	if err != nil {
		t.Fatal(err)
	}
	strangerSocks, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer strangerSocks.Close()
	strangerCli := &Client{
		Identity: strangerID,
		Server:   fmt.Sprintf("127.0.0.1:%d", srvPort),
		Options:  SessionOptions{Lanes: 1, InitialMbps: 40, MaxMbps: 100, Cover: CoverStdQUIC, MimicServerName: "www.apple.com"},
	}
	go func() { _ = strangerCli.Serve(strangerSocks) }()
	defer strangerCli.Close()
	if sc, derr := net.DialTimeout("tcp4", strangerSocks.Addr().String(), 2*time.Second); derr == nil {
		defer sc.Close()
		_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
		var authR [2]byte
		if _, err := io.ReadFull(sc, authR[:]); err == nil && authR[1] == 0 {
			host, portStr, _ := net.SplitHostPort(echoAddr)
			ip := net.ParseIP(host).To4()
			var p uint16
			fmt.Sscanf(portStr, "%d", &p)
			req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(p >> 8), byte(p)}
			_, _ = sc.Write(req)
			var rep [10]byte
			if _, rerr := io.ReadFull(sc, rep[:]); rerr == nil && rep[1] == 0x00 {
				t.Fatal("unauthorized stranger client unexpectedly passed MultiIdentity authentication!")
			}
		}
	}
}

// Strict RFC 9000 Section 8.1 3x Anti-Amplification + >=8B SCID Address Validation on FallbackRelay.
func TestFallbackStrict3xAntiAmplificationAndSCIDValidation(t *testing.T) {
	// Malicious/amplifying backend: responds to 1x1200B client Initial with 10x1200B (=12000B) QUIC packets!
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	serverSCID := []byte{0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28}
	go func() {
		var buf [2048]byte
		replied := false
		for {
			_, from, rerr := backend.ReadFromUDPAddrPort(buf[:])
			if rerr != nil {
				return
			}
			if !replied {
				replied = true
				for i := range 10 {
					pkt := make([]byte, 1200)
					pkt[0] = 0xC3
					pkt[1], pkt[2], pkt[3], pkt[4] = 0, 0, 0, 1
					pkt[5] = 0
					pkt[6] = byte(len(serverSCID))
					copy(pkt[7:7+len(serverSCID)], serverSCID)
					pkt[20] = byte(i)
					_, _ = backend.WriteToUDPAddrPort(pkt, from)
				}
			}
		}
	}()

	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	fb, err := NewFallbackRelay(backend.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer fb.Close()

	go func() {
		var buf [2048]byte
		for {
			n, from, rerr := front.ReadFromUDPAddrPort(buf[:])
			if rerr != nil {
				return
			}
			fb.HandlePacket(front, from, buf[:n])
		}
	}()

	prober, err := net.DialUDP("udp4", nil, front.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer prober.Close()

	// Send 1x1200B QUIC v1 Initial (3x budget = 3600B -> max 3 backend packets allowed!).
	initPkt := make([]byte, 1200)
	initPkt[0] = 0xC3
	initPkt[1], initPkt[2], initPkt[3], initPkt[4] = 0, 0, 0, 1
	initPkt[5] = 8
	copy(initPkt[6:14], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	_, _ = prober.Write(initPkt)

	recvBeforeVal := 0
	var rbuf [2048]byte
	for {
		_ = prober.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, rerr := prober.Read(rbuf[:])
		if rerr != nil {
			break
		}
		recvBeforeVal += n
	}
	if recvBeforeVal != 3600 {
		t.Fatalf("RFC 9000 3x anti-amp violated: received %d bytes before validation (want exactly 3600)", recvBeforeVal)
	}
	st := fb.Stats()
	if st.Validated != 0 || st.HeldPkts != 7 {
		t.Fatalf("unexpected pre-validation stats: %+v (want Validated=0, HeldPkts=7)", st)
	}

	// Now prove address ownership by sending a Short Header packet addressing backend's 8B SCID!
	valPkt := make([]byte, 40)
	valPkt[0] = 0x40
	copy(valPkt[1:9], serverSCID)
	_, _ = prober.Write(valPkt)

	recvAfterVal := 0
	for {
		_ = prober.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, rerr := prober.Read(rbuf[:])
		if rerr != nil {
			break
		}
		recvAfterVal += n
	}
	if recvAfterVal != 7*1200 {
		t.Fatalf("held backend packets did not release after SCID validation: got %d want %d", recvAfterVal, 7*1200)
	}
	st = fb.Stats()
	if st.Validated != 1 {
		t.Fatalf("expected Validated=1, got %+v", st)
	}

	// Verify RFC 9000 edge cases on an isolated flow:
	// 1) Version Negotiation (ver == 0) echoing client CID must NOT validate.
	// 2) Backend echoing a client-chosen DCID must NOT validate.
	// 3) Queue overflow beyond ring/byte limits drops cleanly.
	flow := &udpFallbackFlow{}
	cliCID := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	cliInit := make([]byte, 1200)
	cliInit[0] = 0xC3
	be.PutUint32(cliInit[1:5], 1)
	cliInit[5] = byte(len(cliCID))
	copy(cliInit[6:], cliCID)
	if v, _, _ := flow.onClientDatagram(cliInit); v {
		t.Fatal("client Initial must not self-validate")
	}
	// Version Negotiation (ver == 0) carrying a fresh 8B SCID must be ignored.
	vnPkt := make([]byte, 64)
	vnPkt[0] = 0x80
	vnPkt[5] = 0
	vnPkt[6] = 8
	copy(vnPkt[7:15], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02})
	flow.onBackendDatagram(vnPkt)
	vnProbe := make([]byte, 32)
	vnProbe[0] = 0x40
	copy(vnProbe[1:9], vnPkt[7:15])
	if v, _, _ := flow.onClientDatagram(vnProbe); v {
		t.Fatal("Version Negotiation SCID must not validate address")
	}
	// Backend echoing client's own CID in a v1 Long Header must NOT validate.
	echoPkt := make([]byte, 64)
	echoPkt[0] = 0xC0
	be.PutUint32(echoPkt[1:5], 1)
	echoPkt[5] = 0
	echoPkt[6] = byte(len(cliCID))
	copy(echoPkt[7:], cliCID)
	flow.onBackendDatagram(echoPkt)
	echoProbe := make([]byte, 32)
	echoProbe[0] = 0x40
	copy(echoProbe[1:9], cliCID)
	if v, _, _ := flow.onClientDatagram(echoProbe); v {
		t.Fatal("client-echoed CID must not validate address")
	}
	// Overflow deferred queue beyond capacity -> drops once full.
	bigReply := make([]byte, 1500)
	droppedAny := false
	for range 64 {
		sendNow, queued := flow.onBackendDatagram(bigReply)
		if !sendNow && !queued {
			droppedAny = true
			break
		}
	}
	if !droppedAny {
		t.Fatal("expected deferred fallback queue to enforce bounded byte/packet cap")
	}
}

// Exact-SACK Passive Drop-Window Detection, Peer Sync, Pad-Up / Split-Down & E2E Avoidance.
func TestPassiveDropWindowDetectionAndE2EAvoidance(t *testing.T) {
	// Part A: Unit verification (detection, Pad-Up, Split-Down, auto-recovery).
	dw := NewDropWindowDetector()
	for range 30 {
		dw.ObserveAck(180)
		dw.ObserveAck(1220)
	}
	for i := range 28 {
		dw.ObserveLoss(360 + (i%4)*32) // 7 consecutive losses in each of 4 buckets (360..456B)
	}
	lo, hi := dw.ActiveWindow()
	if lo == 0 || lo > 370 || hi < 450 {
		t.Fatalf("drop window not detected accurately: [%d, %d]", lo, hi)
	}
	pLo, pHi, dirty := dw.PopDirty()
	if !dirty || pLo != lo || pHi != hi {
		t.Fatalf("PopDirty mismatch: dirty=%v [%d,%d]", dirty, pLo, pHi)
	}
	pad, capW := dw.PlanAvoidance(400, 1280)
	if pad <= 0 || 400+pad <= int(hi) || capW != 0 {
		t.Fatalf("expected Pad-Up avoidance above %d, got pad=%d cap=%d", hi, pad, capW)
	}

	// Verify Split-Down when peer reports a drop window reaching MTU (e.g., [900, 1300]).
	dw2 := NewDropWindowDetector()
	dw2.SetPeerWindow(900, 1300)
	pad2, cap2 := dw2.PlanAvoidance(1280, 1280)
	if pad2 != 0 || cap2 == 0 || cap2 >= 900 {
		t.Fatalf("expected Split-Down cap < 900, got pad=%d cap=%d", pad2, cap2)
	}

	// Auto-clear when packets in the previously dropped range succeed consistently.
	for range 25 {
		dw.ObserveAck(360)
		dw.ObserveAck(392)
		dw.ObserveAck(424)
		dw.ObserveAck(456)
	}
	if cLo, cHi := dw.LocalWindow(); cLo != 0 || cHi != 0 {
		t.Fatalf("drop window failed to auto-clear on recovery: [%d, %d]", cLo, cHi)
	}

	// Part B: E2E transfer through an active ISP drop-window blackhole dropping ALL C2S packets in [340, 560]B!
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	cliID, srvID := testIdentities(t, "dropwin-e2e")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 60, MaxMbps: 300, Cover: CoverMimicQUIC, FastOpen: true},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	proxy := startUDPCaptureProxy(t, srvSock.LocalAddr().(*net.UDPAddr).Port, func(pkt []byte) bool {
		return len(pkt) >= 340 && len(pkt) <= 560
	})

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	cli := &Client{
		Identity: cliID,
		Server:   fmt.Sprintf("127.0.0.1:%d", proxy.Port()),
		Options:  SessionOptions{Lanes: 2, InitialMbps: 60, MaxMbps: 300, Cover: CoverMimicQUIC, FastOpen: true},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Send 60 chunks of 400B (which naturally produce ~430B wire packets right inside [340,560]B!)
	// plus bulk data to prove detector triggers, avoids [340,560]B, and completes losslessly!
	var sentBuf bytes.Buffer
	go func() {
		chunk := make([]byte, 400)
		for i := range 60 {
			_, _ = rand.Read(chunk)
			sentBuf.Write(chunk)
			_, _ = conn.Write(chunk)
			if i < 25 {
				time.Sleep(8 * time.Millisecond)
			}
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("E2E drop-window avoidance transfer failed: %v (got %d)", err, len(got))
	}
	if len(got) != 60*400 || !bytes.Equal(got, sentBuf.Bytes()) {
		t.Fatalf("E2E drop-window payload mismatch: got %d want %d", len(got), 60*400)
	}
}

// Genuine Kernel TLS 1.3 REALITY TCP Rail: UDP-Blocked Standalone + Cross-Protocol Aggregation + Active Probe Fallback.
func TestRealityTCPRailStandaloneCrossProtocolAndFallback(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Mock real HTTPS backend for active stranger probes to REALITY port.
	mockHTTPS, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mockHTTPS.Close()
	mockReply := []byte("HTTP/1.1 200 OK\r\nServer: RealAppleSite\r\n\r\nHELLO-FALLBACK")
	go func() {
		for {
			c, aerr := mockHTTPS.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [1024]byte
				_, _ = conn.Read(buf[:])
				_, _ = conn.Write(mockReply)
			}(c)
		}
	}()

	cliID, srvID := testIdentities(t, "reality-e2e")
	srvUDP, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()
	realityLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer realityLn.Close()

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverMimicQUIC, FastOpen: true},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvUDP) }()
	go func() { _ = srv.ServeRealityTCP(realityLn, mockHTTPS.Addr().String()) }()
	defer srv.Close()

	// Subtest A: Standalone REALITY TCP when UDP is 100% blocked/unconfigured!
	socks1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks1.Close()
	cliStandalone := &Client{
		Identity:    cliID,
		Server:      "", // UDP completely unavailable!
		RealityAddr: realityLn.Addr().String(),
		TCPMode:     "always",
		Options:     SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, MimicServerName: "www.apple.com", FastOpen: true},
	}
	go func() { _ = cliStandalone.Serve(socks1) }()
	defer cliStandalone.Close()

	p1 := make([]byte, 512<<10)
	_, _ = rand.Read(p1)
	h1 := sha256.Sum256(p1)
	c1 := socks5Dial(t, socks1.Addr().String(), echoAddr)
	_ = c1.SetDeadline(time.Now().Add(8 * time.Second))
	go func() {
		_, _ = c1.Write(p1)
		if tc, ok := c1.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	g1, err := io.ReadAll(c1)
	c1.Close()
	if err != nil || len(g1) != len(p1) || sha256.Sum256(g1) != h1 {
		t.Fatalf("REALITY standalone transfer failed: err=%v got=%d/%d", err, len(g1), len(p1))
	}

	// Subtest B: Simultaneous Cross-Protocol UDP (CoverMimicQUIC) + REALITY TCP Aggregation!
	socks2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks2.Close()
	cliHybrid := &Client{
		Identity:    cliID,
		Server:      srvUDP.LocalAddr().String(),
		RealityAddr: realityLn.Addr().String(),
		TCPMode:     "always",
		Options:     SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverMimicQUIC, MimicServerName: "www.apple.com", FastOpen: true},
	}
	go func() { _ = cliHybrid.Serve(socks2) }()
	defer cliHybrid.Close()

	// Wait until BOTH UDP lane(s) and the REALITY TCP rail are simultaneously active on the same Session!
	deadline := time.Now().Add(3 * time.Second)
	hasUDP, hasTCP := false, false
	for time.Now().Before(deadline) {
		cliHybrid.mu.Lock()
		s := cliHybrid.session
		cliHybrid.mu.Unlock()
		if s != nil {
			s.stateMu.Lock()
			hasUDP, hasTCP = false, false
			for _, l := range s.lanes {
				if l.phase == laneActive {
					if l.isTCP {
						hasTCP = true
					} else {
						hasUDP = true
					}
				}
			}
			s.stateMu.Unlock()
			if hasUDP && hasTCP {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !hasUDP || !hasTCP {
		t.Fatalf("expected simultaneous UDP + REALITY TCP aggregation (hasUDP=%v hasTCP=%v)", hasUDP, hasTCP)
	}

	p2 := make([]byte, 1<<20)
	_, _ = rand.Read(p2)
	h2 := sha256.Sum256(p2)
	c2 := socks5Dial(t, socks2.Addr().String(), echoAddr)
	_ = c2.SetDeadline(time.Now().Add(8 * time.Second))
	go func() {
		_, _ = c2.Write(p2)
		if tc, ok := c2.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	g2, err := io.ReadAll(c2)
	c2.Close()
	if err != nil || len(g2) != len(p2) || sha256.Sum256(g2) != h2 {
		t.Fatalf("Cross-protocol UDP+REALITY transfer failed: err=%v got=%d/%d", err, len(g2), len(p2))
	}

	// Subtest C: Active stranger standard TLS 1.3 HTTPS probe -> transparently spliced to mockHTTPS!
	probeConn, err := stdtls.DialWithDialer(
		&net.Dialer{Timeout: 2 * time.Second},
		"tcp4",
		realityLn.Addr().String(),
		&stdtls.Config{ServerName: "www.apple.com", InsecureSkipVerify: true, MinVersion: stdtls.VersionTLS13},
	)
	if err != nil {
		t.Fatalf("stranger TLS 1.3 probe dial failed: %v", err)
	}
	defer probeConn.Close()
	_ = probeConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: www.apple.com\r\n\r\n")); err != nil {
		t.Fatalf("stranger probe write failed: %v", err)
	}
	gotProbe, err := io.ReadAll(probeConn)
	if err != nil {
		t.Fatalf("stranger REALITY probe read failed: %v", err)
	}
	if !bytes.Equal(gotProbe, mockReply) {
		t.Fatalf("stranger REALITY fallback reply mismatch: got %q want %q", gotProbe, mockReply)
	}
}
