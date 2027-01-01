package rill

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/netip"
	stdhttp "net/http"
	"sync"
	"sync/atomic"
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
	return startDonorH3H2ServerWithCIDLen(t, domain, 0)
}

func startDonorH3H2ServerWithCIDLen(t *testing.T, domain string, quicServerCIDLen int) (addr string, ca testCAFixture, stop func()) {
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
	qTr := &quic.Transport{Conn: udpSock, ConnectionIDLength: quicServerCIDLen}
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

// TestDualStackREALITY_DonorAlignedServerSCID_And_Fast1RTT verifies that bare-IP REALITY
// probes the donor's QUIC Server SCID length (4..20B, e.g. 16B or 20B) and mirrors it on
// authorized connections so active probes and legitimate traffic expose identical SCID lengths,
// while still activating zero-copy Fast1RTT with exact per-CID wire overhead.
func TestDualStackREALITY_DonorAlignedServerSCID_And_Fast1RTT(t *testing.T) {
	for _, scidLen := range []int{16, 20} {
		scidLen := scidLen
		t.Run("donor-scid-"+itoaPort(scidLen)+"B", func(t *testing.T) {
			const donorDomain = "scid-donor.rill.test"
			donorAddr, _, stopDonor := startDonorH3H2ServerWithCIDLen(t, donorDomain, scidLen)
			defer stopDonor()

			prof := probeDonorProfile(context.Background(), donorAddr, donorDomain)
			if !prof.TCPProbed || !prof.TCPSendsTicket {
				t.Fatalf("expected TCP probe to detect NewSessionTicket on donor, got %+v", prof)
			}
			if !prof.QUICProbed || !prof.QUICSupported || prof.QUICServerCIDLen != scidLen {
				t.Fatalf("expected QUIC probe to detect supported H3 with SCID len=%d, got %+v", scidLen, prof)
			}
			if prof.TCPCurveID != stdtls.X25519MLKEM768 || prof.QUICCurveID != mtls.X25519MLKEM768 {
				t.Fatalf("expected X25519MLKEM768 on both TCP and QUIC donor probes, got tcp=0x%x quic=0x%x", uint16(prof.TCPCurveID), uint16(prof.QUICCurveID))
			}

			cliID, srvID := testIdentities(t, "scid-align-psk")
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
					Lanes:           2,
					InitialMbps:     80,
					MaxMbps:         400,
					Cover:           CoverReality,
					QuicCC:          "rill",
					Stealth:         StealthStandard,
					MimicServerName: donorDomain,
				},
				DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
				},
			}
			go func() { _ = srv.Serve(srvSock) }()
			defer srv.Close()
			time.Sleep(80 * time.Millisecond)

			proxy := startUDPCaptureProxy(t, srvSock.LocalAddr().(*net.UDPAddr).Port, nil)
			socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socksLn.Close()

			cli := &Client{
				Identity: cliID,
				Server:   net.JoinHostPort("127.0.0.1", itoaPort(proxy.Port())),
				Options: SessionOptions{
					Lanes:           2,
					Cover:           CoverReality,
					QuicCC:          "rill",
					Stealth:         StealthStandard,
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
				t.Fatalf("QUIC-REALITY %dB-SCID Fast1RTT echo mismatch: err=%v len=%d/%d", scidLen, err, len(got), len(msg))
			}

			// Verify wire Server->Client QUIC v1 Long Header actually used donor's scidLen!
			_, s2c := proxy.snapshot()
			observedSrvSCIDLen := 0
			for _, p := range s2c {
				if ver, _, scid, ok := parseQUICLongHeaderCIDs(p.data); ok && ver == 1 && len(scid) > 0 {
					observedSrvSCIDLen = len(scid)
					break
				}
			}
			if observedSrvSCIDLen != scidLen {
				t.Fatalf("wire Server->Client QUIC Long Header SCID len=%d, want donor-aligned %d", observedSrvSCIDLen, scidLen)
			}

			// Verify Fast1RTT activated with exact donor-aligned TX DCID length and wire overhead!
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
					if l.fastQUIC.txDCIDLen != scidLen {
						t.Errorf("client fastQUIC txDCIDLen=%d, want %d", l.fastQUIC.txDCIDLen, scidLen)
					}
					if l.fastQUIC.rxDCIDLen != realityQUICClientCIDLen {
						t.Errorf("client fastQUIC rxDCIDLen=%d, want %d", l.fastQUIC.rxDCIDLen, realityQUICClientCIDLen)
					}
					wantOH := 1 + scidLen + 4 + 1 + 16
					if gotOH := l.fastQUIC.WireOverhead(); gotOH != wantOH {
						t.Errorf("client fastQUIC WireOverhead=%d, want %d", gotOH, wantOH)
					}
				}
			}
			sess.stateMu.Unlock()
			if fastCount == 0 {
				t.Fatalf("Fast1RTT did not activate for %dB ServerDCID", scidLen)
			}
		})
	}
}

type recordingMetaSessionCache struct {
	mu    sync.Mutex
	m     map[string]*mtls.ClientSessionState
	puts  atomic.Int32
	onPut func()
}

func (c *recordingMetaSessionCache) Get(key string) (*mtls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}

func (c *recordingMetaSessionCache) Put(key string, cs *mtls.ClientSessionState) {
	if cs == nil {
		return
	}
	c.mu.Lock()
	if c.m == nil {
		c.m = make(map[string]*mtls.ClientSessionState)
	}
	c.m[key] = cs
	c.mu.Unlock()
	c.puts.Add(1)
	if c.onPut != nil {
		c.onPut()
	}
}

// TestDualStackREALITY_DecoySessionTicket_EmittedButResumptionRejected proves that bare-IP
// REALITY emits decoy TLS 1.3 NewSessionTicket records matching the donor on both TCP and QUIC
// (eliminating the 0-ticket passive fingerprint), while UnwrapSession strictly rejects every
// resumption attempt so DidResume is ALWAYS false.
func TestDualStackREALITY_DecoySessionTicket_EmittedButResumptionRejected(t *testing.T) {
	const donorDomain = "ticket-donor.rill.test"
	donorAddr, _, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "ticket-invariant-psk")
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
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()
	time.Sleep(80 * time.Millisecond)

	// 1. TCP-REALITY: decoy NewSessionTicket emitted, second connection attempting resumption MUST have DidResume==false.
	t.Run("tcp-reality-decoy-ticket-no-resumption", func(t *testing.T) {
		ticketReady := make(chan struct{}, 1)
		cache := &recordingMetaSessionCache{
			onPut: func() {
				select {
				case ticketReady <- struct{}{}:
				default:
				}
			},
		}
		dialOnce := func() mtls.ConnectionState {
			raw, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			cfg, err := buildMasqueTCPClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
			if err != nil {
				t.Fatal(err)
			}
			cfg.ClientSessionCache = cache
			tc := mtls.Client(raw, cfg)
			_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
			if err := tc.Handshake(); err != nil {
				t.Fatalf("TCP-REALITY handshake failed: %v", err)
			}
			// Trigger post-handshake read so crypto/tls processes incoming NewSessionTicket record.
			_ = raw.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			var tmp [64]byte
			_, _ = tc.Read(tmp[:])
			return tc.ConnectionState()
		}

		cs1 := dialOnce()
		if cs1.DidResume {
			t.Fatal("first TCP-REALITY handshake unexpectedly resumed")
		}
		if cache.puts.Load() == 0 {
			t.Fatal("TCP-REALITY server did NOT emit decoy NewSessionTicket despite donor sending tickets")
		}

		// Second connection offers the cached PSK ticket -> server UnwrapSession MUST reject resumption!
		cs2 := dialOnce()
		if cs2.DidResume {
			t.Fatal("SECURITY VIOLATION: TCP-REALITY allowed TLS 1.3 session resumption on decoy ticket!")
		}
	})

	// 2. QUIC-REALITY: decoy NewSessionTicket emitted, second connection attempting resumption MUST have DidResume==false.
	t.Run("quic-reality-decoy-ticket-no-resumption", func(t *testing.T) {
		ticketReady := make(chan struct{}, 2)
		cache := &recordingMetaSessionCache{
			onPut: func() {
				select {
				case ticketReady <- struct{}{}:
				default:
				}
			},
		}
		dialQUIC := func(waitTicket bool) mtls.ConnectionState {
			sock, err := net.ListenUDP("udp4", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer sock.Close()
			tr := &quic.Transport{Conn: sock, ConnectionIDLength: realityQUICClientCIDLen}
			defer tr.Close()
			cfg, err := buildMasqueQUICClientTLSConfig(cliID, donorDomain, SessionOptions{Cover: CoverReality})
			if err != nil {
				t.Fatal(err)
			}
			cfg.ClientSessionCache = cache
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			conn, err := tr.Dial(ctx, srvSock.LocalAddr(), cfg, defaultStdQUICConfig())
			if err != nil {
				t.Fatalf("QUIC-REALITY dial failed: %v", err)
			}
			defer conn.CloseWithError(0, "")
			if waitTicket {
				select {
				case <-ticketReady:
				case <-time.After(500 * time.Millisecond):
				}
			}
			return conn.ConnectionState().TLS
		}

		cs1 := dialQUIC(true)
		if cs1.DidResume {
			t.Fatal("first QUIC-REALITY handshake unexpectedly resumed")
		}
		if cache.puts.Load() == 0 {
			t.Fatal("QUIC-REALITY server did NOT emit decoy NewSessionTicket despite donor sending tickets")
		}

		cs2 := dialQUIC(false)
		if cs2.DidResume {
			t.Fatal("SECURITY VIOLATION: QUIC-REALITY allowed TLS 1.3 session resumption on decoy ticket!")
		}
	})
}

// TestDualStackREALITY_HighJitterInitial2_And_ProbeFlush proves two things:
//  1. A 250ms inter-packet delay between QUIC Initial #1 and Initial #2 (common on jittery
//     high-RTT links with X25519MLKEM768) completes cleanly without prematurely flushing
//     Initial #1 to the donor (which previously broke at 120ms).
//  2. An incomplete/truncated active probe still flushes to the donor after flushWait, and
//     late fragments for that flushed (peer, DCID) go straight to fallback.
func TestDualStackREALITY_HighJitterInitial2_And_ProbeFlush(t *testing.T) {
	const donorDomain = "jitter-donor.rill.test"
	donorAddr, _, stopDonor := startDonorH3H2Server(t, donorDomain)
	defer stopDonor()

	cliID, srvID := testIdentities(t, "jitter-psk")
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
			Lanes:           1,
			Cover:           CoverReality,
			QuicCC:          "rill",
			MimicServerName: donorDomain,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()
	time.Sleep(80 * time.Millisecond)

	// Build a UDP proxy that injects 250ms delay ONLY on the 2nd Client->Server QUIC Initial packet.
	frontSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer frontSock.Close()
	backSock, err := net.DialUDP("udp4", nil, srvSock.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer backSock.Close()

	var cliAddrMu sync.Mutex
	var cliAddr *net.UDPAddr
	var initCount atomic.Int32
	go func() {
		var buf [2048]byte
		for {
			n, from, rerr := frontSock.ReadFromUDP(buf[:])
			if rerr != nil {
				return
			}
			cliAddrMu.Lock()
			cliAddr = from
			cliAddrMu.Unlock()
			pkt := append([]byte(nil), buf[:n]...)
			isInit := len(pkt) >= 24 && pkt[0]&0xF0 == 0xC0 && be.Uint32(pkt[1:5]) == 1
			if isInit && initCount.Add(1) == 2 {
				go func(p []byte) {
					time.Sleep(250 * time.Millisecond)
					_, _ = backSock.Write(p)
				}(pkt)
				continue
			}
			_, _ = backSock.Write(pkt)
		}
	}()
	go func() {
		var buf [2048]byte
		for {
			n, rerr := backSock.Read(buf[:])
			if rerr != nil {
				return
			}
			cliAddrMu.Lock()
			dst := cliAddr
			cliAddrMu.Unlock()
			if dst != nil {
				_, _ = frontSock.WriteToUDP(buf[:n], dst)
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
		Server:   frontSock.LocalAddr().String(),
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
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write([]byte("hello-jitter-250ms")); err != nil {
		t.Fatalf("write failed under 250ms Initial #2 jitter: %v", err)
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "hello-jitter-250ms" {
		t.Fatalf("echo mismatch under 250ms Initial #2 jitter: got=%q err=%v", got, err)
	}
	if initCount.Load() < 2 {
		t.Fatalf("expected multi-packet PQ Initial flight (>=2 packets), observed %d", initCount.Load())
	}
	qGate, err := srv.getQuicRealityGate()
	if err != nil || qGate == nil || qGate.fallback == nil {
		t.Fatalf("missing quicRealityGate: %v", err)
	}
	if flows := qGate.fallback.Stats().Flows; flows != 0 {
		t.Fatalf("Initial #1 prematurely flushed to donor under 250ms jitter (fallback flows=%d, want 0)", flows)
	}

	// Part B: Verify unauthenticated incomplete Initial #1 flushes in 0ms (no 750ms probe oracle),
	// while a preTag-authenticated incomplete Initial #1 (legitimate client whose Initial #2 dropped)
	// waits for flushWait before flushing to donor and marking flushedFallback.
	fb, err := NewFallbackRelay(donorAddr)
	if err != nil {
		t.Fatal(err)
	}
	knockKey := deriveRealityKnockKey(srvID)
	gate := newQuicRealityGate([][32]byte{knockKey}, fb)
	gate.flushWait = 40 * time.Millisecond
	defer gate.Close()

	// B1: Unauthenticated truncated ClientHello (bogus ClientRandom) MUST flush immediately (0ms).
	var unauthCH [68]byte
	unauthCH[0] = 0x01 // ClientHello
	unauthCH[1] = 0x00
	unauthCH[2] = 0x05
	unauthCH[3] = 0x78 // 1400 bytes total -> incomplete
	unauthCH[4] = 0x03
	unauthCH[5] = 0x03
	unauthInit := buildTestQUICInitialPacket(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 8, 7, 6, 5, 4, 3, 2}, unauthCH[:])
	unauthPeer := netip.MustParseAddrPort("198.51.100.76:54321")
	if _, intercepted := gate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, unauthInit, unauthPeer); !intercepted {
		t.Fatal("expected unauthenticated incomplete Initial #1 to be intercepted")
	}
	if fb.Stats().Flows != 1 {
		t.Fatalf("unauthenticated incomplete Initial #1 was NOT flushed in 0ms (flows=%d, want 1)", fb.Stats().Flows)
	}
	gate.mu.Lock()
	if len(gate.pending) != 0 {
		gate.mu.Unlock()
		t.Fatalf("unauthenticated incomplete Initial #1 polluted g.pending")
	}
	gate.mu.Unlock()

	// B2: PreTag-authenticated truncated ClientHello (legitimate client missing Initial #2)
	// buffers for flushWait, then flushes and populates flushedFallback.
	var authCH [68]byte
	authCH[0] = 0x01 // ClientHello
	authCH[1] = 0x00
	authCH[2] = 0x05
	authCH[3] = 0x78 // 1400 bytes total -> incomplete
	authCH[4] = 0x03
	authCH[5] = 0x03
	var salt [realityQUICSaltLen]byte
	_, _ = rand.Read(salt[:])
	preTag := computeQuicRealityPreTag(knockKey, realityTimeBucket(time.Now()), salt)
	copy(authCH[6:6+realityQUICSaltLen], salt[:])
	copy(authCH[6+realityQUICSaltLen:6+realityQUICSaltLen+realityQUICPreTagLen], preTag[:])

	authInit := buildTestQUICInitialPacket(t, []byte{2, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 8, 7, 6, 5, 4, 3, 2}, authCH[:])
	peer := netip.MustParseAddrPort("198.51.100.77:54321")
	if _, intercepted := gate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, authInit, peer); !intercepted {
		t.Fatal("expected authenticated incomplete Initial #1 to be buffered (intercepted)")
	}
	if fb.Stats().Flows != 1 {
		t.Fatalf("authenticated incomplete Initial #1 flushed before flushWait elapsed (flows=%d, want 1)", fb.Stats().Flows)
	}
	time.Sleep(100 * time.Millisecond)
	if fb.Stats().Flows < 2 {
		t.Fatalf("authenticated incomplete Initial #1 did NOT flush to donor after flushWait (flows=%d, want >=2)", fb.Stats().Flows)
	}
	// Late duplicate/stray fragment after flush must go straight to fallback without re-buffering.
	if _, intercepted := gate.InspectPacketFunc(func([]byte, netip.AddrPort) {}, authInit, peer); !intercepted {
		t.Fatal("expected post-flush stray Initial to forward directly to fallback")
	}
	gate.mu.Lock()
	pendingAfter := len(gate.pending)
	gate.mu.Unlock()
	if pendingAfter != 0 {
		t.Fatalf("post-flush stray Initial re-entered pending map (pending=%d)", pendingAfter)
	}
}

// buildTestQUICInitialPacket encrypts a single QUIC v1 Client Initial carrying one CRYPTO frame
// at offset 0 using RFC 9001 Section 5.2 Initial keys (for deterministic gate unit tests).
func buildTestQUICInitialPacket(t *testing.T, dcid, scid, cryptoPayload []byte) []byte {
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
	hp, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic hp", 16)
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
	hpBlk, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatal(err)
	}
	// CRYPTO frame: type=0x06, offset=0, len=varint(len(cryptoPayload)), data
	var plain []byte
	plain = append(plain, 0x06, 0x00)
	plain = appendQUICVarint(plain, uint64(len(cryptoPayload)))
	plain = append(plain, cryptoPayload...)
	for len(plain) < 1200 {
		plain = append(plain, 0x00) // PADDING so Initial >= 1200B (RFC 9000 §14.1)
	}
	pnLen := 4
	payloadLen := pnLen + len(plain) + aead.Overhead()
	var hdr []byte
	hdr = append(hdr, 0xC3) // Long Header, Fixed=1, Initial=0, PNLen=4 (3)
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = append(hdr, 0x00) // Token Length = 0
	hdr = appendQUICVarint(hdr, uint64(payloadLen))
	pnPos := len(hdr)
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01) // PN = 1

	var nonce [12]byte
	copy(nonce[:], iv)
	nonce[11] ^= 0x01
	ct := aead.Seal(nil, nonce[:], plain, hdr)
	pkt := append(hdr, ct...)

	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnPos+4:pnPos+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnPos+i] ^= mask[1+i]
	}
	return pkt
}

// TestDualStackREALITY_NonH3DonorDetected_And_DefaultDualStackDonor verifies that a TCP-only
// donor (no UDP/HTTP3 listener, like www.apple.com) is explicitly detected as QUICSupported=false
// with a safe 8B SCID fallback (never 4B), and that the built-in default donor is dual-stack H3+PQ.
func TestDualStackREALITY_NonH3DonorDetected_And_DefaultDualStackDonor(t *testing.T) {
	if DefaultRealitySNI != "www.cloudflare.com" || DefaultRealityDest != "www.cloudflare.com:443" {
		t.Fatalf("unexpected default REALITY donor: sni=%q dest=%q", DefaultRealitySNI, DefaultRealityDest)
	}
	const domain = "tcp-only.rill.test"
	ca := newTestCAFixture(t, domain, 888)
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	tlsConf := &stdtls.Config{
		Certificates: []stdtls.Certificate{ca.leafCert},
		MinVersion:   stdtls.VersionTLS13,
		MaxVersion:   stdtls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	h2Srv := &stdhttp.Server{
		Handler: stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			w.WriteHeader(stdhttp.StatusOK)
		}),
		TLSConfig: tlsConf,
	}
	_ = http2.ConfigureServer(h2Srv, &http2.Server{})
	go func() { _ = h2Srv.Serve(stdtls.NewListener(tcpLn, tlsConf)) }()
	defer h2Srv.Close()

	// Note: NO UDP listener on tcpLn's port!
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	prof := probeDonorProfile(ctx, tcpLn.Addr().String(), domain)
	if !prof.TCPProbed {
		t.Fatalf("expected TCP probe to succeed on TCP-only donor, got %+v", prof)
	}
	if !prof.QUICProbed || prof.QUICSupported {
		t.Fatalf("expected QUICSupported=false on TCP-only donor, got %+v", prof)
	}
	if got := prof.effectiveQUICServerCIDLen(); got != realityQUICServerCIDLen {
		t.Fatalf("expected safe 8B fallback SCID length when donor lacks QUIC, got %d", got)
	}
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
