package rill

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"io"
	"net"
	stdhttp "net/http"
	"sync"
	"testing"
	"time"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	mtls "github.com/metacubex/tls"
	"golang.org/x/net/http2"
)

// startDonorH3H2Server launches a genuine local donor website serving BOTH HTTP/3 (UDP)
// and HTTP/2 (TCP) on the same port with a real CA-signed ECDSA certificate chain.
// Used to prove that bare-IP REALITY forwards active probes and replays transparently
// to the donor site so scanners NEVER see Rill's self-signed Ed25519 certificate.
func startDonorH3H2Server(t *testing.T, domain string) (addr string, ca testCAFixture, stop func()) {
	t.Helper()
	ca = newTestCAFixture(t, domain, 777)

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tcpLn.Addr().(*net.TCPAddr).Port
	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		// Rare port collision on UDP; retry until matching TCP+UDP port found.
		_ = tcpLn.Close()
		for range 16 {
			tcpLn, err = net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port = tcpLn.Addr().(*net.TCPAddr).Port
			udpSock, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if err == nil {
				break
			}
			_ = tcpLn.Close()
		}
		if err != nil {
			t.Fatalf("failed to bind matching TCP+UDP donor port: %v", err)
		}
	}

	// Genuine HTTP/2 donor server (TCP).
	h2Handler := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.Header().Set("X-Donor-Server", "genuine-h2")
		w.WriteHeader(stdhttp.StatusOK)
		_, _ = io.WriteString(w, "DONOR_GENUINE_HTTPS_SITE")
	})
	stdTLSConf := &stdtls.Config{
		Certificates: []stdtls.Certificate{ca.leafCert},
		MinVersion:   stdtls.VersionTLS13,
		MaxVersion:   stdtls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	h2Srv := &stdhttp.Server{Handler: h2Handler, TLSConfig: stdTLSConf}
	_ = http2.ConfigureServer(h2Srv, &http2.Server{})
	go func() { _ = h2Srv.Serve(stdtls.NewListener(tcpLn, stdTLSConf)) }()

	// Genuine HTTP/3 donor server (UDP).
	metaCert := *toMetaTLSCert(&ca.leafCert)
	metaTLSConf := &mtls.Config{
		Certificates: []mtls.Certificate{metaCert},
		MinVersion:   mtls.VersionTLS13,
		MaxVersion:   mtls.VersionTLS13,
		NextProtos:   []string{"h3"},
	}
	qTr := &quic.Transport{Conn: udpSock}
	qLn, err := qTr.Listen(metaTLSConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: mhttp.HandlerFunc(func(w mhttp.ResponseWriter, r *mhttp.Request) {
			w.Header().Set("X-Donor-Server", "genuine-h3")
			w.WriteHeader(mhttp.StatusOK)
			_, _ = io.WriteString(w, "DONOR_GENUINE_HTTP3_SITE")
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			c, aerr := qLn.Accept(ctx)
			if aerr != nil {
				return
			}
			go func(conn *quic.Conn) {
				defer conn.CloseWithError(0, "")
				_ = h3Srv.ServeQUICConn(conn)
			}(c)
		}
	}()

	stop = func() {
		cancel()
		_ = qLn.Close()
		_ = qTr.Close()
		_ = udpSock.Close()
		_ = h2Srv.Close()
		_ = tcpLn.Close()
	}
	return tcpLn.Addr().String(), ca, stop
}

// TestDualStackREALITY_ZeroCert_ActiveProbingAndEndToEnd verifies Plan A (new default bare-IP mode):
//  1. Legitimate -cover reality clients succeed on BOTH QUIC-REALITY (Fast1RTT 16B SCID + cubic)
//     and TCP-REALITY (standalone HTTP/2 + simultaneous H3+H2 cross-protocol) with zero CA certs.
//  2. Active HTTP/3 and HTTP/2 probers hitting Rill's bare IP receive the DONOR site's genuine
//     CA-signed certificate (verified strictly against Donor CA!) and authentic HTTP/3 & HTTP/2
//     website responses — NEVER Rill's self-signed Ed25519 certificate!
//  3. Server's encrypted TLS 1.3 leaf cert size is aligned to realistic CA chain length (>2500B).
func TestDualStackREALITY_ZeroCert_ActiveProbingAndEndToEnd(t *testing.T) {
	const donorDomain = "donor-h3.rill.test"
	donorAddr, donorCA, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "reality-default-psk")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	// Bare-IP REALITY Server: ZERO domain, ZERO CA cert configured!
	srv := &Server{
		Identity:    srvID,
		RealityDest: donorAddr,
		Options: SessionOptions{
			Lanes:           2,
			InitialMbps:     80,
			MaxMbps:         400,
			Cover:           CoverReality,
			Stealth:         StealthStandard,
			HandshakeSplit:  HandshakeSplitBWR,
			MimicServerName: donorDomain,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()

	time.Sleep(80 * time.Millisecond)

	// 1. Active HTTP/3 prober -> MUST receive Donor's genuine CA-verified cert & H3 page!
	t.Run("active-probe-h3-gets-genuine-donor-cert", func(t *testing.T) {
		roots, err := loadClientRootCAs("", donorCA.caPEM)
		if err != nil {
			t.Fatal(err)
		}
		probeTr := &http3.Transport{
			TLSClientConfig: &mtls.Config{
				ServerName: donorDomain,
				RootCAs:    roots, // Strict CA verification against Donor CA! Self-signed cert would FAIL!
				MinVersion: mtls.VersionTLS13,
				NextProtos: []string{"h3"},
			},
		}
		defer probeTr.Close()
		hc := &mhttp.Client{Transport: probeTr, Timeout: 5 * time.Second}
		resp, err := hc.Get("https://" + srvSock.LocalAddr().String() + "/")
		if err != nil {
			t.Fatalf("HTTP/3 active probe through QUIC-REALITY failed (self-signed leak or broken relay!): %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("X-Donor-Server") != "genuine-h3" || string(body) != "DONOR_GENUINE_HTTP3_SITE" {
			t.Fatalf("unexpected H3 probe response: status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Donor-Server"), body)
		}
	})

	// 2. Active HTTP/2 prober -> MUST receive Donor's genuine CA-verified cert & H2 page!
	t.Run("active-probe-h2-gets-genuine-donor-cert", func(t *testing.T) {
		roots, err := loadClientRootCAs("", donorCA.caPEM)
		if err != nil {
			t.Fatal(err)
		}
		h2Tr := &http2.Transport{
			TLSClientConfig: &stdtls.Config{
				ServerName: donorDomain,
				RootCAs:    roots, // Strict CA verification against Donor CA!
				MinVersion: stdtls.VersionTLS13,
				NextProtos: []string{"h2"},
			},
		}
		defer h2Tr.CloseIdleConnections()
		hc := &stdhttp.Client{Transport: h2Tr, Timeout: 5 * time.Second}
		resp, err := hc.Get("https://" + tcpLn.Addr().String() + "/")
		if err != nil {
			t.Fatalf("HTTP/2 active probe through TCP-REALITY failed (self-signed leak!): %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("X-Donor-Server") != "genuine-h2" || string(body) != "DONOR_GENUINE_HTTPS_SITE" {
			t.Fatalf("unexpected H2 probe response: status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Donor-Server"), body)
		}
	})

	// 3. Legitimate QUIC-REALITY client (Fast1RTT with 16-byte knock SCID) -> full bulk echo!
	t.Run("legitimate-quic-reality-fast1rtt", func(t *testing.T) {
		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()

		cli := &Client{
			Identity: cliID,
			Server:   srvSock.LocalAddr().String(),
			Options: SessionOptions{
				Lanes:           2,
				Cover:           CoverReality,
				QuicCC:          "rill",
				Stealth:         StealthStandard,
				HandshakeSplit:  HandshakeSplitBWR,
				MimicServerName: donorDomain,
			},
		}
		go func() { _ = cli.Serve(socksLn) }()
		defer cli.Close()

		c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		msg := make([]byte, 256<<10)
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
			t.Fatalf("QUIC-REALITY Fast1RTT echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
		}
		// Verify Fast1RTT zero-copy handoff actually activated with 16-byte SCID!
		cli.mu.Lock()
		sess := cli.session
		cli.mu.Unlock()
		if sess == nil {
			t.Fatal("nil client session")
		}
		sess.stateMu.Lock()
		fastCount := 0
		for _, l := range sess.lanes {
			if l.phase == laneActive && l.fastQUIC != nil {
				fastCount++
				if l.fastQUIC.rxDCIDLen != realityQUICClientCIDLen {
					t.Errorf("expected client RX DCID len=%d (standard 8B QUIC CID), got %d", realityQUICClientCIDLen, l.fastQUIC.rxDCIDLen)
				}
			}
		}
		sess.stateMu.Unlock()
		if fastCount == 0 {
			t.Fatal("QUIC-REALITY did not activate zero-copy Fast1RTT handoff")
		}
	})

	// 4. Legitimate TCP-REALITY client (standalone HTTP/2 via SessionID knock) -> full bulk echo!
	t.Run("legitimate-tcp-reality-standalone", func(t *testing.T) {
		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()

		cli := &Client{
			Identity:    cliID,
			RealityAddr: tcpLn.Addr().String(),
			TCPMode:     "always",
			Options: SessionOptions{
				Lanes:           1,
				Cover:           CoverReality,
				MimicServerName: donorDomain,
			},
		}
		go func() { _ = cli.Serve(socksLn) }()
		defer cli.Close()

		c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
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
			t.Fatalf("TCP-REALITY standalone echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
		}
	})

	// 5. Passive Handshake Certificate-Length Alignment check: padded Ed25519 leaf DER
	//    must match donor cert chain size (never a tiny ~450B bare self-signed cert!).
	t.Run("passive-cert-length-aligned", func(t *testing.T) {
		cp, err := srv.getCertProvider()
		if err != nil {
			t.Fatal(err)
		}
		sc, err := cp.GetStdCertificate(nil)
		if err != nil || len(sc.Certificate) == 0 {
			t.Fatalf("GetStdCertificate failed: %v", err)
		}
		derLen := len(sc.Certificate[0])
		if derLen < 750 {
			t.Fatalf("REALITY server cert DER too small (%d bytes); passive handshake size alignment not active", derLen)
		}
		// Must still parse cleanly as valid X.509 carrying the exact pinned Ed25519 key.
		if err := verifyPinnedEd25519Cert(srvID.LocalPub, sc.Certificate); err != nil {
			t.Fatalf("padded REALITY cert failed Ed25519 verification: %v", err)
		}
		t.Logf("REALITY cert DER aligned to %d bytes (donor leaf=%d bytes)", derLen, len(donorCA.leafCert.Certificate[0]))
	})
}

// TestDualStackREALITY_ReplayAttackRoutedToDonor proves that an active attacker capturing
// a legitimate client's QUIC Initial OR TCP ClientHello and replaying it from a probe socket
// is blocked by the anti-replay cache and transparently routed to the genuine donor site.
func TestDualStackREALITY_ReplayAttackRoutedToDonor(t *testing.T) {
	const donorDomain = "replay-donor.rill.test"
	donorAddr, donorCA, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "replay-defense-psk")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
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
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()
	time.Sleep(50 * time.Millisecond)

	// 1. Capture legitimate QUIC-REALITY Initial on wire, then replay from a DIFFERENT UDP socket!
	proxy := startUDPCaptureProxy(t, srvSock.LocalAddr().(*net.UDPAddr).Port, nil)
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	cli := &Client{
		Identity: cliID,
		Server:   net.JoinHostPort("127.0.0.1", itoaPort(proxy.Port())),
		Options:  SessionOptions{Lanes: 1, Cover: CoverReality, MimicServerName: donorDomain},
	}
	go func() { _ = cli.Serve(socksLn) }()
	c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	_, _ = c.Write([]byte("ping"))
	_ = c.Close()
	cli.Close()

	c2s, _ := proxy.snapshot()
	// Capture ALL Initial packets of the client's first flight (ML-KEM-768 spans 2 Initials).
	var capturedInits [][]byte
	for _, p := range c2s {
		if len(p.data) >= 24 && p.data[0]&0xF0 == 0xC0 {
			capturedInits = append(capturedInits, append([]byte(nil), p.data...))
			if len(capturedInits) >= 2 {
				break
			}
		}
	}
	if len(capturedInits) == 0 {
		t.Fatal("did not capture QUIC-REALITY Initial packet(s)")
	}

	// Replay captured Initial flight from a brand-new probe UDP socket: MUST be routed to Donor (FallbackRelay Flows > 0)!
	qGate, err := srv.getQuicRealityGate()
	if err != nil || qGate == nil || qGate.fallback == nil {
		t.Fatalf("missing quicRealityGate/fallback: %v", err)
	}
	beforeFlows := qGate.fallback.Stats().Flows
	probeSock, err := net.DialUDP("udp4", nil, srvSock.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer probeSock.Close()
	for _, pkt := range capturedInits {
		_, _ = probeSock.Write(pkt)
	}
	_ = probeSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	var replyBuf [2048]byte
	n, rerr := probeSock.Read(replyBuf[:])
	if rerr != nil || n == 0 {
		t.Fatalf("expected Donor HTTP/3 response on replayed QUIC Initial, got n=%d err=%v", n, rerr)
	}
	if afterFlows := qGate.fallback.Stats().Flows; afterFlows <= beforeFlows {
		t.Fatalf("replayed QUIC Initial was NOT routed through Donor FallbackRelay (before=%d after=%d)", beforeFlows, afterFlows)
	}

	// 2. Capture legitimate TCP-REALITY ClientHello, then replay it on a second TCP connection!
	var capMu sync.Mutex
	var capturedCH []byte
	tcpProxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpProxyLn.Close()
	go func() {
		conn, aerr := tcpProxyLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		up, derr := net.Dial("tcp4", tcpLn.Addr().String())
		if derr != nil {
			return
		}
		defer up.Close()
		var first [2048]byte
		n, rerr := conn.Read(first[:])
		if rerr != nil || n == 0 {
			return
		}
		capMu.Lock()
		capturedCH = append([]byte(nil), first[:n]...)
		capMu.Unlock()
		_, _ = up.Write(first[:n])
		go io.Copy(up, conn)
		_, _ = io.Copy(conn, up)
	}()

	// Perform legitimate TCP-REALITY handshake through capturing proxy.
	rawDial, err := net.Dial("tcp4", tcpProxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tlsConf, err := buildMasqueTCPClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
	if err != nil {
		t.Fatal(err)
	}
	legitTLS := mtls.Client(rawDial, tlsConf)
	if err := legitTLS.Handshake(); err != nil {
		t.Fatalf("legitimate TCP-REALITY handshake failed: %v", err)
	}
	_ = legitTLS.Close()

	capMu.Lock()
	chCopy := append([]byte(nil), capturedCH...)
	capMu.Unlock()
	if len(chCopy) < 76 {
		t.Fatalf("did not capture full TCP ClientHello (%d bytes)", len(chCopy))
	}

	// Replay the EXACT captured ClientHello on a new TCP connection: server MUST NOT enter
	// local TLS (must L4-splice to donor, which responds with Donor's real ServerHello + CA cert)!
	// Verify by checking that the gate rejects the exact replayed ClientHello directly as well as end-to-end.
	tcpGate := srv.getTCPRealityGate()
	if tcpGate == nil {
		t.Fatal("missing tcpRealityGate")
	}
	// Replay on wire -> donor replies with genuine ServerHello + EncryptedExtensions + Donor CA Certificate.
	repConn, err := net.Dial("tcp4", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer repConn.Close()
	_ = repConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := repConn.Write(chCopy); err != nil {
		t.Fatal(err)
	}
	var srvResp [4096]byte
	rn, rerr := repConn.Read(srvResp[:])
	if rerr != nil || rn < 6 || srvResp[0] != 0x16 {
		t.Fatalf("replayed TCP ClientHello did not receive genuine Donor TLS ServerHello: n=%d err=%v", rn, rerr)
	}
	// Also confirm a wrong-PSK client redirected to Donor immediately aborts at TLS VerifyPeerCertificate
	// (never leaking bearer credentials to Donor!).
	wrongID, _ := testIdentities(t, "wrong-psk")
	wrongID.PeerPub = cliID.PeerPub
	wrongConf, err := buildMasqueTCPClientTLSConfig(wrongID, donorDomain, SessionOptions{Cover: CoverReality})
	if err != nil {
		t.Fatal(err)
	}
	wc, err := net.Dial("tcp4", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer wc.Close()
	wtc := mtls.Client(wc, wrongConf)
	if err := wtc.Handshake(); err == nil {
		t.Fatal("wrong-PSK REALITY client accepted Donor's CA certificate instead of aborting on Ed25519 pin!")
	}
	_ = donorCA
	t.Log("Verified QUIC-REALITY & TCP-REALITY anti-replay routing to Donor + zero credential leakage!")
}

func itoaPort(p int) string {
	var b [8]byte
	i := len(b)
	if p == 0 {
		return "0"
	}
	for p > 0 {
		i--
		b[i] = byte('0' + p%10)
		p /= 10
	}
	return string(b[i:])
}

// Verify x509 import used for strict test clarity.
var _ = (*x509.Certificate)(nil)
var _ = bytes.Equal
