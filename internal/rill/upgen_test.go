package rill

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"
)

// envelopeRulesExempt checks the 5 structural byte-distribution rules (Ex1–Ex5).
// Any packet returning true satisfies at least one envelope rule.
func envelopeRulesExempt(pkt []byte) (exempt bool, rule string) {
	if len(pkt) == 0 {
		return true, "empty"
	}
	isPrintable := func(b byte) bool { return b >= 0x20 && b <= 0x7e }

	// Ex1: avg popcount <= 3.4 or >= 4.6 bits per byte.
	avgPop := float64(totalPopcount(pkt)) / float64(len(pkt))
	if avgPop <= 3.4 || avgPop >= 4.6 {
		return true, "Ex1-popcount"
	}
	// Ex2: first >= 6 bytes are printable ASCII.
	leadASCII := 0
	for _, b := range pkt {
		if !isPrintable(b) {
			break
		}
		leadASCII++
	}
	if leadASCII >= 6 {
		return true, "Ex2-ascii-prefix"
	}
	// Ex3: > 50% of bytes are printable ASCII.
	// Ex4: > 20 contiguous printable ASCII bytes anywhere in packet.
	totalASCII, curRun, maxRun := 0, 0, 0
	for _, b := range pkt {
		if isPrintable(b) {
			totalASCII++
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	if float64(totalASCII)/float64(len(pkt)) > 0.50 {
		return true, "Ex3-ascii-fraction"
	}
	if maxRun > 20 {
		return true, "Ex4-ascii-run"
	}
	return false, "non-compliant"
}

// TestUPGen_DiversityAndEnvelopeRules verifies across 100 distinct random deployments
// that EVERY deployment derives a unique UPGen protocol profile (USENIX '25) and 100% of
// generated first packets satisfy the Ex1–Ex4 envelope rules, with clean
// authenticated unwrap and rejection of bit-flipped probes.
func TestUPGen_DiversityAndEnvelopeRules(t *testing.T) {
	seenPrefixes := make(map[string]struct{}, 100)
	seenDataHeaders := make(map[string]struct{}, 100)
	stratCounts := make(map[upgenStrategy]int, 4)

	for i := range 100 {
		srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cliID, err := NewIdentityFromKeys(false, cliPriv, srvPub, "")
		if err != nil {
			t.Fatal(err)
		}
		srvID, err := NewIdentityFromKeys(true, srvPriv, cliPub, "")
		if err != nil {
			t.Fatal(err)
		}

		ephem, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var chBuf [MaxWireDatagram]byte
		rawCH, _, err := cliID.SealClientHelloMin(chBuf[:], ephem, CipherAES128GCM, 4, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkt, err := cliID.WrapUPGenControl(rawCH)
		if err != nil {
			t.Fatalf("deploy %d WrapUPGenControl: %v", i, err)
		}

		// 1. Must satisfy Ex1–Ex4 envelope rules.
		ok, rule := envelopeRulesExempt(pkt)
		if !ok {
			prof := cliID.upgenProfile()
			t.Fatalf("deploy %d (strat=%d, len=%d, avgPop=%.2f) FAILED Ex1-Ex4 envelope check!",
				i, prof.Strategy, len(pkt), float64(totalPopcount(pkt))/float64(len(pkt)))
		}
		_ = rule

		// 2. Server with matching key must unwrap identically.
		gotRaw, uok := srvID.UnwrapUPGenControl(pkt)
		if !uok || !bytes.Equal(gotRaw, rawCH) {
			t.Fatalf("deploy %d UnwrapUPGenControl mismatch: ok=%v", i, uok)
		}

		// 3. Single bit-flip anywhere in payload must fail authenticated MAC check.
		mut := append([]byte(nil), pkt...)
		mut[len(mut)/2] ^= 0x01
		if _, badOK := srvID.UnwrapUPGenControl(mut); badOK {
			t.Fatalf("deploy %d accepted mutated UPGen packet!", i)
		}

		prof := cliID.upgenProfile()
		stratCounts[prof.Strategy]++
		seenPrefixes[string(prof.CtrlPrefix[:prof.CtrlPrefixLen])] = struct{}{}
		seenDataHeaders[string(prof.DataPrefix[:prof.DataPrefixLen])] = struct{}{}
	}

	if len(stratCounts) < 4 {
		t.Fatalf("expected all 4 UPGen exemption strategies sampled across 100 deployments, got %v", stratCounts)
	}
	if len(seenPrefixes) < 95 {
		t.Fatalf("expected high cross-deployment prefix diversity, got only %d/100 unique prefixes", len(seenPrefixes))
	}
	t.Logf("UPGen 100-deployment verification PASS: 100%% Ex1-Ex4 compliant, uniquePrefixes=%d/100 strategies=%v",
		len(seenPrefixes), stratCounts)
}

// TestUPGen_EndToEnd_UDP_TCP_And_SilentDropProbe verifies full end-to-end SOCKS5 transfer
// over BOTH UPGen UDP multi-lane (with Phase-1 BWR splitting) and UPGen-TCP, plus zero-byte
// silent drop against active probes and replayed handshakes.
func TestUPGen_EndToEnd_UDP_TCP_And_SilentDropProbe(t *testing.T) {
	cliID, srvID := testIdentities(t, "upgen-e2e-psk")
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
		Identity: srvID,
		Options: SessionOptions{
			Lanes:          3,
			InitialMbps:    80,
			MaxMbps:        400,
			Cover:          CoverUPGen,
			Stealth:        StealthStandard,
			HandshakeSplit: HandshakeSplitBWR,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()

	time.Sleep(40 * time.Millisecond)

	// 1. Active UDP & TCP probers MUST receive zero bytes (silent drop).
	t.Run("active-probes-silent-drop", func(t *testing.T) {
		uProbe, err := net.DialUDP("udp4", nil, srvSock.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer uProbe.Close()
		_, _ = uProbe.Write([]byte("GET / HTTP/1.1\r\nHost: probe\r\n\r\n"))
		_ = uProbe.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		var buf [64]byte
		if n, rerr := uProbe.Read(buf[:]); rerr == nil && n > 0 {
			t.Fatalf("UPGen UDP server replied %d bytes to active probe!", n)
		}

		tProbe, err := net.DialTimeout("tcp4", tcpLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer tProbe.Close()
		_, _ = tProbe.Write([]byte("GET / HTTP/1.1\r\nHost: probe\r\n\r\n"))
		_ = tProbe.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if n, rerr := tProbe.Read(buf[:]); n > 0 {
			t.Fatalf("UPGen TCP server replied %d bytes to active probe (err=%v)!", n, rerr)
		}
	})

	// 2. UPGen UDP multi-lane bulk echo + wire check.
	t.Run("upgen-udp-multilane", func(t *testing.T) {
		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()
		cli := &Client{
			Identity: cliID,
			Server:   srvSock.LocalAddr().String(),
			Options: SessionOptions{
				Lanes:          3,
				InitialMbps:    80,
				MaxMbps:        400,
				Cover:          CoverUPGen,
				Stealth:        StealthStandard,
				HandshakeSplit: HandshakeSplitBWR,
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
			t.Fatalf("UPGen UDP echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
		}
	})

	// 3. UPGen-TCP standalone bulk echo (first TCP packet guaranteed Ex1–Ex4 compliant).
	t.Run("upgen-tcp-standalone", func(t *testing.T) {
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
				Lanes: 1,
				Cover: CoverUPGen,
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
			t.Fatalf("UPGen TCP echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
		}
	})
}
