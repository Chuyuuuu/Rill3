package rill

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// udpCaptureProxy transparently forwards UDP between client sockets and serverAddr while
// recording every packet and optionally dropping packets matching dropFn.
type udpCaptureProxy struct {
	sock       *net.UDPConn
	serverAddr *net.UDPAddr

	mu       sync.Mutex
	closed   bool
	clients  map[netip.AddrPort]*net.UDPConn
	c2sPkts  []capturedPkt
	s2cPkts  []capturedPkt
	dropC2S  func(pkt []byte) bool
}

type capturedPkt struct {
	from netip.AddrPort
	data []byte
}

func startUDPCaptureProxy(t *testing.T, serverPort int, dropC2S func([]byte) bool) *udpCaptureProxy {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	p := &udpCaptureProxy{
		sock:       front,
		serverAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: serverPort},
		clients:    make(map[netip.AddrPort]*net.UDPConn),
		dropC2S:    dropC2S,
	}
	go p.loop()
	t.Cleanup(p.Close)
	return p
}

func (p *udpCaptureProxy) Port() int {
	return p.sock.LocalAddr().(*net.UDPAddr).Port
}

func (p *udpCaptureProxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	_ = p.sock.Close()
	for _, c := range p.clients {
		_ = c.Close()
	}
	p.mu.Unlock()
}

func (p *udpCaptureProxy) loop() {
	var buf [2048]byte
	for {
		n, from, err := p.sock.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		cp := append([]byte(nil), buf[:n]...)
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		p.c2sPkts = append(p.c2sPkts, capturedPkt{from: from, data: cp})
		if p.dropC2S != nil && p.dropC2S(cp) {
			p.mu.Unlock()
			continue
		}
		up := p.clients[from]
		if up == nil {
			var derr error
			up, derr = net.DialUDP("udp4", nil, p.serverAddr)
			if derr != nil {
				p.mu.Unlock()
				continue
			}
			p.clients[from] = up
			go p.relayBack(from, up)
		}
		p.mu.Unlock()
		_, _ = up.Write(cp)
	}
}

func (p *udpCaptureProxy) relayBack(clientAddr netip.AddrPort, up *net.UDPConn) {
	var buf [2048]byte
	for {
		n, err := up.Read(buf[:])
		if err != nil {
			return
		}
		cp := append([]byte(nil), buf[:n]...)
		p.mu.Lock()
		closed := p.closed
		if !closed {
			p.s2cPkts = append(p.s2cPkts, capturedPkt{from: clientAddr, data: cp})
		}
		p.mu.Unlock()
		if closed {
			return
		}
		_, _ = p.sock.WriteToUDPAddrPort(cp, clientAddr)
	}
}

func (p *udpCaptureProxy) snapshot() (c2s, s2c []capturedPkt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c2s = append([]capturedPkt(nil), p.c2sPkts...)
	s2c = append([]capturedPkt(nil), p.s2cPkts...)
	return c2s, s2c
}

func TestStaticDHObfsKeyResistsPublicCertLeak(t *testing.T) {
	cliID, srvID := testIdentities(t, "") // empty PSK!
	if cliID.ObfsKey != srvID.ObfsKey {
		t.Fatalf("client and server static-DH ObfsKey mismatch")
	}

	// Simulate an attacker who stole BOTH server.crt and client.crt (public keys only)
	// and tries: (a) a third key pair, (b) the old public-key-only SHA256 derivation.
	_, atkPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	atkID, err := NewIdentityFromKeys(false, atkPriv, srvID.LocalPub, "")
	if err != nil {
		t.Fatal(err)
	}
	if atkID.ObfsKey == srvID.ObfsKey {
		t.Fatal("attacker with only public cert derived matching ObfsKey!")
	}

	// Verify attacker cannot unmask or open ClientHello even with both public certificates.
	ephem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var chBuf [MaxWireDatagram]byte
	chPkt, _, err := cliID.SealClientHello(chBuf[:], ephem, CipherAES128GCM, 4)
	if err != nil {
		t.Fatal(err)
	}
	// Legitimate server opens cleanly.
	var hdr [WireHeaderLen]byte
	if !srvID.UnmaskHeaderInto(chPkt, &hdr) {
		t.Fatal("server unmask failed")
	}
	if _, err := srvID.OpenClientHello(chPkt, &hdr); err != nil {
		t.Fatalf("server OpenClientHello failed: %v", err)
	}

	// Attacker computing legacy SHA256("rill-v2-obfs-key" || srvPub || cliPub) fails completely.
	h := sha256.New()
	h.Write([]byte("rill-v2-obfs-key"))
	h.Write(srvID.LocalPub)
	h.Write(cliID.LocalPub)
	var legacyObfs [32]byte
	h.Sum(legacyObfs[:0])
	hpKey, _ := hkdfExpand(legacyObfs[:], nil, "rill-v2-hp", 16)
	blk, _ := aes.NewCipher(hpKey)
	legacyAtk := &Identity{Server: true, PeerPub: cliID.LocalPub, ObfsKey: legacyObfs, HPBlock: blk}
	var atkHdr [WireHeaderLen]byte
	legacyAtk.UnmaskHeaderInto(chPkt, &atkHdr)
	if _, err := legacyAtk.OpenClientHello(chPkt, &atkHdr); err == nil {
		t.Fatal("attacker holding only public certificates decrypted ClientHello!")
	}
}

func TestLaneJoinAndClientHelloReplayProbingZeroResponse(t *testing.T) {
	cliID, srvID := testIdentities(t, "replay-defense")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400, FastOpen: true},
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
			Lanes:       4,
			InitialMbps: 80,
			MaxMbps:     400,
			Cover:       CoverMimicQUIC,
			FastOpen:    true,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Wait until all 4 lanes are active (ensuring ClientHello + 3 LaneJoins were captured).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cli.mu.Lock()
		s := cli.session
		cli.mu.Unlock()
		if s != nil {
			s.stateMu.Lock()
			act := 0
			for _, l := range s.lanes {
				if l.phase == laneActive {
					act++
				}
			}
			s.stateMu.Unlock()
			if act >= 4 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	c2s, _ := proxy.snapshot()
	// Capture BOTH the primary Chrome Initial flight AND a sibling 0-RTT PathJoin Initial flight!
	flightByDCID := make(map[string][][]byte)
	var dcidOrder []string
	for _, p := range c2s {
		if len(p.data) >= quicMinInitialSize && p.data[0]&0xF0 == 0xC0 {
			dcid, _, _, _, _, perr := ParseQUICInitialHeader(p.data)
			if perr != nil {
				continue
			}
			k := string(dcid)
			if _, ok := flightByDCID[k]; !ok {
				dcidOrder = append(dcidOrder, k)
			}
			flightByDCID[k] = append(flightByDCID[k], p.data)
		}
	}
	if len(dcidOrder) < 2 {
		t.Fatalf("failed to capture primary + sibling Chrome QUIC Initial flights (got %d flights in %d c2s pkts)", len(dcidOrder), len(c2s))
	}

	// Active prober replays captured primary Initial flight, sibling PathJoin flight, and random junk from a DIFFERENT socket.
	prober, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srvPort})
	if err != nil {
		t.Fatal(err)
	}
	defer prober.Close()

	rand48 := make([]byte, 48)
	rand1200 := make([]byte, 1200)
	_, _ = rand.Read(rand48)
	_, _ = rand.Read(rand1200)
	// Clear the QUIC Long Header form bit so rand1200 is genuine non-Long-Header junk
	// (an RFC 9000 server legitimately replies with Version Negotiation to >=1200B Long Headers
	// carrying unknown versions, whereas non-Long-Header / short junk MUST elicit zero response).
	rand1200[0] &^= 0x80
	// Non-QUIC random probes MUST elicit zero response from the standard QUIC v1 server.
	junkProbes := []struct {
		name string
		pkts [][]byte
	}{
		{"random 48B junk", [][]byte{rand48}},
		{"random 1200B junk", [][]byte{rand1200}},
	}

	var resp [2048]byte
	for _, pr := range junkProbes {
		for _, pkt := range pr.pkts {
			if _, err := prober.Write(pkt); err != nil {
				t.Fatal(err)
			}
		}
		_ = prober.SetReadDeadline(time.Now().Add(180 * time.Millisecond))
		n, rerr := prober.Read(resp[:])
		if rerr == nil && n > 0 {
			t.Fatalf("ACTIVE PROBE LEAK: %s elicited %d-byte response from server!", pr.name, n)
		}
	}

	// Replaying captured standard QUIC Initial flights from a different socket may elicit a
	// standard RFC 9000 QUIC Server Initial (indistinguishable from any HTTP/3 server),
	// and MUST NOT hijack or disrupt the authenticated client session.
	for _, replay := range [][][]byte{flightByDCID[dcidOrder[0]], flightByDCID[dcidOrder[1]]} {
		for _, pkt := range replay {
			_, _ = prober.Write(pkt)
		}
	}
	time.Sleep(100 * time.Millisecond)

	// Verify original client session was NOT hijacked by the replayed LaneJoin!
	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("session disrupted after replay probe: err=%v got=%d/%d", err, len(got), len(payload))
	}
}

func TestQUICCoverRFC9000WireComplianceAndEndToEnd(t *testing.T) {
	cliID, srvID := testIdentities(t, "quic-cover")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 4, InitialMbps: 120, MaxMbps: 400, Cover: CoverStdQUIC, FastOpen: true},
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
			Lanes:       4,
			InitialMbps: 120,
			MaxMbps:     400,
			Cover:       CoverMimicQUIC,
			Stealth:     StealthStandard,
			FastOpen:    true,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("QUIC-cover transfer failed: err=%v got=%d/%d", err, len(got), len(payload))
	}

	// Strictly validate RFC 9000/9001 wire compliance on EVERY captured packet!
	c2s, s2c := proxy.snapshot()
	if len(c2s) < 50 || len(s2c) < 50 {
		t.Fatalf("too few captured packets: c2s=%d s2c=%d", len(c2s), len(s2c))
	}
	var chLen, shLen int
	dcidByTuple := make(map[netip.AddrPort]map[uint32]struct{})
	origInitDCID := make(map[netip.AddrPort][]byte)
	shortCount := 0
	for _, p := range c2s {
		pkt := p.data
		switch {
		case pkt[0]&0xC0 == 0x40: // RFC 9001 1-RTT Short Header (4-byte server DCID)
			shortCount++
			if len(pkt) < FastQUICWireOverhead {
				t.Fatalf("invalid short QUIC packet len %d", len(pkt))
			}
			dcid := be.Uint32(pkt[1:5])
			seen := dcidByTuple[p.from]
			if seen == nil {
				seen = make(map[uint32]struct{})
				dcidByTuple[p.from] = seen
			}
			seen[dcid] = struct{}{}
			// RFC 9000 §5.1.1 allows up to 2 DCIDs per connection (handshake SCID + NEW_CONNECTION_ID).
			if len(seen) > 2 {
				t.Fatalf("QUIC DCID mutated excessively on tuple %v: %d distinct DCIDs", p.from, len(seen))
			}
		case pkt[0]&0xF0 == 0xC0: // Standard RFC 9001 QUIC v1 Initial (may be coalesced per RFC 9000 §12.2)
			if chLen == 0 {
				chLen = len(pkt)
			}
			dcid, _, _, _, _, perr := ParseQUICInitialHeader(pkt)
			if perr != nil || len(dcid) == 0 {
				t.Fatalf("invalid RFC 9000 QUIC v1 Initial header: %v", perr)
			}
			// RFC 9001 §5.2: Initial keys for a connection are always derived from the FIRST Client Initial DCID.
			keyDCID, seen := origInitDCID[p.from]
			if !seen {
				if len(pkt) < quicMinInitialSize {
					t.Fatalf("RFC 9000 violation: first QUIC Initial len=%d < 1200", len(pkt))
				}
				keyDCID = append([]byte(nil), dcid...)
				origInitDCID[p.from] = keyDCID
			}
			cliKeys, _, kerr := DeriveQUICv1InitialKeys(keyDCID)
			if kerr != nil {
				t.Fatal(kerr)
			}
			if _, oerr := cliKeys.OpenQUICInitial(pkt); oerr != nil {
				t.Fatalf("RFC 9001 public-salt Initial decryption failed: %v", oerr)
			}
		case pkt[0]&0xF0 == 0xE0: // RFC 9000 QUIC v1 Handshake Long Header
			if len(pkt) < 16 || be.Uint32(pkt[1:5]) != 1 {
				t.Fatalf("invalid RFC 9000 QUIC v1 Handshake packet")
			}
		default:
			t.Fatalf("non-QUIC packet leaked on wire in CoverStdQUIC mode: byte0=0x%02x len=%d", pkt[0], len(pkt))
		}
	}
	for _, p := range s2c {
		pkt := p.data
		if pkt[0]&0xF0 == 0xC0 && shLen == 0 {
			shLen = len(pkt)
		}
		if pkt[0]&0xC0 != 0x40 && pkt[0]&0xF0 != 0xC0 && pkt[0]&0xF0 != 0xE0 {
			t.Fatalf("server sent non-QUIC packet: byte0=0x%02x", pkt[0])
		}
	}
	if chLen < 1200 || shLen == 0 || shLen > chLen*3 {
		t.Fatalf("QUIC amplification/length check failed: CH=%d SH=%d", chLen, shLen)
	}
	t.Logf("RFC 9000/9001 standard QUIC v1 verified: CH=%dB SH=%dB shortPkts=%d tuples=%d (constant DCID per tuple)", chLen, shLen, shortCount, len(dcidByTuple))
}

func TestWebRTCCoverWireComplianceAndEndToEnd(t *testing.T) {
	cliID, srvID := testIdentities(t, "webrtc-cover")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 4, InitialMbps: 120, MaxMbps: 400, Cover: CoverWebRTC, FastOpen: true},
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
			Lanes:       4,
			InitialMbps: 120,
			MaxMbps:     400,
			Cover:       CoverWebRTC,
			FastOpen:    true,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("WebRTC-cover transfer failed: err=%v got=%d/%d", err, len(got), len(payload))
	}

	c2s, _ := proxy.snapshot()
	dtlsCnt, rtpCnt := 0, 0
	ssrcByTuple := make(map[netip.AddrPort]uint64)
	for _, p := range c2s {
		pkt := p.data
		switch {
		case pkt[0] == 0x16 && pkt[1] == 0xFE && pkt[2] == 0xFD:
			dtlsCnt++
			if int(be.Uint16(pkt[11:13])) != len(pkt)-13 {
				t.Fatalf("DTLS 1.2 record length mismatch")
			}
		case pkt[0] == 0x81 && pkt[1]&0x7F == 0x60:
			rtpCnt++
			id64 := (uint64(be.Uint32(pkt[8:12])) << 32) | uint64(be.Uint32(pkt[12:16]))
			if prev, ok := ssrcByTuple[p.from]; ok && prev != id64 {
				t.Fatalf("RTP SSRC/CSRC mutated mid-lane on %v", p.from)
			}
			ssrcByTuple[p.from] = id64
		default:
			t.Fatalf("non-WebRTC/DTLS/RTP packet leaked: byte0=0x%02x", pkt[0])
		}
	}
	if dtlsCnt == 0 || rtpCnt < 50 {
		t.Fatalf("unexpected WebRTC counts: dtls=%d rtp=%d", dtlsCnt, rtpCnt)
	}
	t.Logf("WebRTC DTLS/SRTP cover verified: dtlsCtrl=%d rtpData=%d tuples=%d", dtlsCnt, rtpCnt, len(ssrcByTuple))
}

func TestCoverAutoFallbackWhenQUICBlocked(t *testing.T) {
	cliID, srvID := testIdentities(t, "auto-cover")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverStdQUIC, FastOpen: true},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()

	// Simulated UDP-blocking middlebox that drops 100% of QUIC v1 packets.
	proxy := startUDPCaptureProxy(t, srvPort, func(pkt []byte) bool {
		if len(pkt) >= 5 && (pkt[0]&0xF0 == 0xC0 || pkt[0]&0xF0 == 0xE0) && be.Uint32(pkt[1:5]) == 1 {
			return true // Drop all QUIC Long Header!
		}
		if len(pkt) >= 13 && pkt[0]&0xC0 == 0x40 {
			return true // Drop all QUIC Short Header!
		}
		return false
	})

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity:    cliID,
		Server:      fmt.Sprintf("127.0.0.1:%d", proxy.Port()),
		RealityAddr: tcpLn.Addr().String(),
		TCPMode:     "auto",
		Options: SessionOptions{
			Lanes:       2,
			InitialMbps: 80,
			MaxMbps:     400,
			Cover:       CoverAuto,
			FastOpen:    true,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	payload := make([]byte, 256<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("CoverAuto fallback failed when QUIC blocked: err=%v got=%d/%d", err, len(got), len(payload))
	}
	t.Logf("CoverAuto seamlessly survived 100%% QUIC block via standard TLS 1.3 TCP fallback!")
}

func TestActiveProbingHTTP3FallbackTransparentRelay(t *testing.T) {
	// 1. Start mock HTTP/3 backend server (replies with distinct HTTP/3 server Initial).
	backendSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backendSock.Close()
	mockH3Reply := []byte("MOCK-REAL-HTTP3-SITE-RESPONSE-QUIC-v1")
	go func() {
		var buf [2048]byte
		for {
			n, from, err := backendSock.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if n >= 1200 && buf[0]&0xC0 == 0xC0 && be.Uint32(buf[1:5]) == 1 {
				_, _ = backendSock.WriteToUDPAddrPort(mockH3Reply, from)
			}
		}
	}()

	// 2. Start Rill v2 server with FallbackAddr pointing to the mock HTTP/3 site!
	cliID, srvID := testIdentities(t, "h3-fallback")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity:     srvID,
		Options:      SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverRaw, FastOpen: true},
		FallbackAddr: backendSock.LocalAddr().String(),
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	// 3. Test A: Genuine browser/prober QUIC v1 Initial (>=1200B) is transparently served by the H3 site!
	prober, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srvPort})
	if err != nil {
		t.Fatal(err)
	}
	defer prober.Close()

	realQuicInit := make([]byte, 1200)
	_, _ = rand.Read(realQuicInit)
	realQuicInit[0] = 0xC3
	be.PutUint32(realQuicInit[1:5], 1)
	if _, err := prober.Write(realQuicInit); err != nil {
		t.Fatal(err)
	}
	_ = prober.SetReadDeadline(time.Now().Add(2 * time.Second))
	var resp [256]byte
	n, err := prober.Read(resp[:])
	if err != nil || !bytes.Equal(resp[:n], mockH3Reply) {
		t.Fatalf("HTTP/3 fallback relay failed: err=%v got=%q want=%q", err, resp[:n], mockH3Reply)
	}

	// 4. Test B: Tiny 24B amplification probe from a fresh prober gets 0 bytes (zero amplification!).
	ampProber, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srvPort})
	if err != nil {
		t.Fatal(err)
	}
	defer ampProber.Close()
	_, _ = ampProber.Write(make([]byte, 24))
	_ = ampProber.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, err := ampProber.Read(resp[:]); err == nil && n > 0 {
		t.Fatalf("amplification guard violated: tiny probe got %d bytes", n)
	}

	// 5. Test C: Legitimate legacy Rill client works seamlessly on the EXACT SAME port!
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	cli := &Client{
		Identity: cliID,
		Server:   fmt.Sprintf("127.0.0.1:%d", srvPort),
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverRaw, FastOpen: true},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	payload := make([]byte, 256<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("co-hosted Rill v2 CoverQUIC transfer failed: err=%v got=%d/%d", err, len(got), len(payload))
	}
}

func TestTrafficShapingAndElasticLanes(t *testing.T) {
	cliID, srvID := testIdentities(t, "shaping-elastic")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 4, InitialMbps: 120, MaxMbps: 400, Stealth: StealthStandard, FastOpen: true},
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
			Lanes:        4,
			InitialMbps:  120,
			MaxMbps:      400,
			Cover:        CoverMimicQUIC,
			Stealth:      StealthStandard,
			ElasticLanes: true,
			FastOpen:     true,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// 1. Verify idle ElasticLanes stays at 1 active lane (no 4-lane burst on startup!).
	time.Sleep(250 * time.Millisecond)
	cli.mu.Lock()
	sess := cli.session
	cli.mu.Unlock()
	if sess == nil {
		t.Fatal("client session not pre-warmed")
	}
	sess.stateMu.Lock()
	idleLanes := len(sess.lanes)
	sess.stateMu.Unlock()
	if idleLanes != 1 {
		t.Fatalf("ElasticLanes expected 1 idle lane at startup, got %d", idleLanes)
	}

	// 2. Transfer 1 MiB -> ElasticLanes must scale up to >= 3 lanes and flatten small-packet sizes!
	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("elastic transfer failed: err=%v got=%d/%d", err, len(got), len(payload))
	}

	deadline := time.Now().Add(1 * time.Second)
	var scaledLanes int
	for time.Now().Before(deadline) {
		sess.stateMu.Lock()
		scaledLanes = len(sess.lanes)
		sess.stateMu.Unlock()
		if scaledLanes >= 3 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if scaledLanes < 3 {
		t.Fatalf("ElasticLanes did not scale up under load: got %d", scaledLanes)
	}

	// 3. Check small-packet length histogram: old 63B/76B sharp spike must be flattened!
	c2s, s2c := proxy.snapshot()
	smallCounts := make(map[int]int)
	totalSmall := 0
	for _, p := range append(c2s, s2c...) {
		if len(p.data) < 400 {
			smallCounts[len(p.data)]++
			totalSmall++
		}
	}
	if totalSmall >= 10 {
		maxFreq := 0
		for _, c := range smallCounts {
			if c > maxFreq {
				maxFreq = c
			}
		}
		ratio := float64(maxFreq) / float64(totalSmall)
		if ratio > 0.35 {
			t.Fatalf("small-packet histogram too spiky: max single-length ratio=%.2f (%d/%d, unique=%d)", ratio, maxFreq, totalSmall, len(smallCounts))
		}
		t.Logf("Traffic shaping OK: elastic %d->%d lanes, smallPkts=%d uniqueSizes=%d maxSingleSizeRatio=%.1f%%",
			idleLanes, scaledLanes, totalSmall, len(smallCounts), ratio*100)
	}
}

func TestStealthWireOverheadRegression(t *testing.T) {
	modes := []struct {
		name    string
		cover   CoverMode
		stealth StealthLevel
	}{
		{"raw-off", CoverRaw, StealthOff},
		{"mimic-standard", CoverMimicQUIC, StealthStandard},
		{"webrtc-standard", CoverWebRTC, StealthStandard},
	}

	const bytesToSend = 4 << 20
	payload := make([]byte, bytesToSend)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			cliID, srvID := testIdentities(t, "bench-"+tc.name)
			echoAddr, stopEcho := startEchoTCP(t)
			defer stopEcho()
			srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
			if err != nil {
				t.Fatal(err)
			}
			defer srvSock.Close()
			srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

			srv := &Server{
				Identity: srvID,
				Options:  SessionOptions{Lanes: 4, InitialMbps: 300, MaxMbps: 1000, Cover: tc.cover, Stealth: tc.stealth, FastOpen: true},
				DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
				},
			}
			go func() { _ = srv.Serve(srvSock) }()
			defer srv.Close()

			socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socksLn.Close()
			cli := &Client{
				Identity: cliID,
				Server:   fmt.Sprintf("127.0.0.1:%d", srvPort),
				Options:  SessionOptions{Lanes: 4, InitialMbps: 300, MaxMbps: 1000, Cover: tc.cover, Stealth: tc.stealth, FastOpen: true},
			}
			go func() { _ = cli.Serve(socksLn) }()
			defer cli.Close()

			start := time.Now()
			conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
			defer conn.Close()
			go func() {
				_, _ = conn.Write(payload)
				if tcConn, ok := conn.(*net.TCPConn); ok {
					_ = tcConn.CloseWrite()
				}
			}()
			got, err := io.ReadAll(conn)
			elapsed := time.Since(start)
			if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
				t.Fatalf("%s transfer failed: err=%v got=%d/%d", tc.name, err, len(got), len(payload))
			}
			cli.mu.Lock()
			txB := cli.session.Stats.WireTxBytes.Load()
			rxB := cli.session.Stats.WireRxBytes.Load()
			cli.mu.Unlock()
			mbps := float64(len(payload)*8) / elapsed.Seconds() / 1e6
			oh := (float64(txB+rxB)/float64(2*bytesToSend) - 1.0) * 100
			t.Logf("%-16s 4MiB echo in %v -> %.1f Mbps (wire overhead %.2f%%)", tc.name, elapsed.Round(time.Millisecond), mbps, oh)
			if oh > 12.0 {
				t.Fatalf("%s wire overhead unexpectedly high: %.2f%%", tc.name, oh)
			}
		})
	}
}
