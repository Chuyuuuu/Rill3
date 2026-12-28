package rill

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/quic-go"
	mtls "github.com/metacubex/tls"
)

func TestStdQUIC_TLS13_MLKEM768_And_Auth(t *testing.T) {
	cliID, srvID := testIdentities(t, "std-quic-psk")
	badCliID, _ := testIdentities(t, "wrong-key")

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverStdQUIC, MimicServerName: "www.apple.com"},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	// Wait briefly for quic.Listener startup.
	time.Sleep(30 * time.Millisecond)

	// 1. Direct quic-go dial verifies genuine RFC 9000/9001/9221 + TLS 1.3 + X25519MLKEM768!
	localSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer localSock.Close()
	tr := &quic.Transport{Conn: localSock}
	defer tr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, srvSock.LocalAddr(), buildQUICClientTLSConfig(cliID, "www.apple.com"), defaultStdQUICConfig())
	if err != nil {
		t.Fatalf("standard quic-go dial failed: %v", err)
	}
	cs := conn.ConnectionState()
	if cs.TLS.Version != mtls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (0x%04x), got 0x%04x", mtls.VersionTLS13, cs.TLS.Version)
	}
	if cs.TLS.CurveID != mtls.X25519MLKEM768 {
		t.Fatalf("expected post-quantum X25519MLKEM768 (0x%04x), got 0x%04x", mtls.X25519MLKEM768, cs.TLS.CurveID)
	}
	if cs.TLS.NegotiatedProtocol != "h3" {
		t.Fatalf("expected ALPN h3, got %q", cs.TLS.NegotiatedProtocol)
	}
	if !cs.SupportsDatagrams.Local || !cs.SupportsDatagrams.Remote {
		t.Fatalf("expected RFC 9221 datagrams enabled on both peers: %+v", cs.SupportsDatagrams)
	}

	// Stranger / wrong client key sends invalid ExportKeyingMaterial signature -> must be rejected cleanly!
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	badReq, err := buildStdAuthReq(stdAuthMagicQUIC, badCliID, cs.TLS.ExportKeyingMaterial, 0, 2, 0, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write(badReq[:]); err != nil {
		t.Fatal(err)
	}
	var resp [stdAuthRespLen]byte
	if _, err := io.ReadFull(str, resp[:]); err == nil {
		t.Fatalf("unauthorized client key should have been rejected, got resp=%x", resp)
	}
	_ = conn.CloseWithError(0, "")
	t.Logf("Verified standard quic-go + TLS 1.3 + X25519MLKEM768 (0x%04x) + RFC 9221 + ExportKeyingMaterial rejection", uint16(cs.TLS.CurveID))
}

func TestStdQUIC_BothCCModes_RillAndCubic_And_LargeUDP(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		var buf [2048]byte
		for {
			n, from, rerr := udpEcho.ReadFromUDP(buf[:])
			if rerr != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], from)
		}
	}()

	for _, ccMode := range []string{"rill", "cubic"} {
		t.Run("quic-cc-"+ccMode, func(t *testing.T) {
			cliID, srvID := testIdentities(t, "cc-"+ccMode)
			srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
			if err != nil {
				t.Fatal(err)
			}
			defer srvSock.Close()

			srv := &Server{
				Identity: srvID,
				Fixture:  true,
				Options: SessionOptions{
					Lanes:       4,
					InitialMbps: 100,
					MaxMbps:     500,
					Cover:       CoverStdQUIC,
					QuicCC:      ccMode,
				},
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
				Server:   srvSock.LocalAddr().String(),
				Options: SessionOptions{
					Lanes:       4,
					InitialMbps: 100,
					MaxMbps:     500,
					Cover:       CoverStdQUIC,
					QuicCC:      ccMode,
				},
			}
			go func() { _ = cli.Serve(socksLn) }()
			defer cli.Close()

			// 1 MiB TCP transfer with exact SHA-256 verification.
			payload := make([]byte, 1<<20)
			_, _ = rand.Read(payload)
			wantHash := sha256.Sum256(payload)
			c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			go func() {
				_, _ = c.Write(payload)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			got, err := io.ReadAll(c)
			c.Close()
			if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
				t.Fatalf("cc=%s 1MiB transfer failed: err=%v len=%d/%d", ccMode, err, len(got), len(payload))
			}

			// Wait up to 2s for sibling lanes + DPLPMTUD MTU upgrade (>1360B).
			deadline := time.Now().Add(2 * time.Second)
			activeLanes, maxMTU := 0, 0
			for time.Now().Before(deadline) {
				cli.mu.Lock()
				s := cli.session
				cli.mu.Unlock()
				if s != nil {
					s.stateMu.Lock()
					activeLanes, maxMTU = 0, 0
					for _, l := range s.lanes {
						if l.phase == laneActive {
							activeLanes++
							if m := int(l.mtu.Load()); m > maxMTU {
								maxMTU = m
							}
						}
					}
					s.stateMu.Unlock()
					if activeLanes >= 3 && maxMTU >= 1400 {
						break
					}
				}
				time.Sleep(40 * time.Millisecond)
			}
			if activeLanes < 2 {
				t.Fatalf("cc=%s expected >=2 active QUIC lanes, got %d", ccMode, activeLanes)
			}
			if maxMTU < 1380 {
				t.Fatalf("cc=%s expected DPLPMTUD MTU >= 1380, got %d", ccMode, maxMTU)
			}
			t.Logf("cc=%s pre-UDP: activeLanes=%d maxMTU=%dB", ccMode, activeLanes, maxMTU)

			// Large 1350B UDP datagram echo test via SOCKS5 UDP ASSOCIATE!
			ctrl, err := net.DialTimeout("tcp4", socksLn.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer ctrl.Close()
			_, _ = ctrl.Write([]byte{5, 1, 0})
			var authRep [2]byte
			_, _ = io.ReadFull(ctrl, authRep[:])
			_, _ = ctrl.Write([]byte{5, socksCmdUDPAssociate, 0, 1, 0, 0, 0, 0, 0, 0})
			var udpRep [10]byte
			if _, err := io.ReadFull(ctrl, udpRep[:]); err != nil || udpRep[1] != 0 {
				t.Fatalf("UDP ASSOCIATE failed: %v %v", udpRep, err)
			}
			relayPort := binary.BigEndian.Uint16(udpRep[8:10])
			relayAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), relayPort))
			u, err := net.DialUDP("udp4", nil, relayAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			bigUDP := make([]byte, 1350)
			_, _ = rand.Read(bigUDP)
			pkt, err := BuildSocksUDP(nil, udpEcho.LocalAddr().String(), bigUDP)
			if err != nil {
				t.Fatal(err)
			}
			_ = u.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := u.Write(pkt); err != nil {
				t.Fatal(err)
			}
			var rbuf [2048]byte
			n, err := u.Read(rbuf[:])
			if err != nil {
				t.Fatalf("cc=%s 1350B UDP datagram echo failed: %v", ccMode, err)
			}
			_, echoed, err := ParseSocksUDP(rbuf[:n])
			if err != nil || !bytes.Equal(echoed, bigUDP) {
				t.Fatalf("cc=%s 1350B UDP echo mismatch: err=%v len=%d", ccMode, err, len(echoed))
			}
			t.Logf("cc=%s OK: activeLanes=%d maxMTU=%dB 1MiB-TCP=OK 1350B-UDP=OK", ccMode, activeLanes, maxMTU)
		})
	}
}

func TestStdQUIC_MakeBeforeBreakRotation_And_LastRailClose(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	cliID, srvID := testIdentities(t, "rot-std-quic")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverStdQUIC},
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
		Server:   srvSock.LocalAddr().String(),
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, Cover: CoverStdQUIC},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Wait for both lanes to activate.
	var sess *Session
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		cli.mu.Lock()
		sess = cli.session
		cli.mu.Unlock()
		if sess != nil {
			sess.stateMu.Lock()
			cnt := 0
			for _, l := range sess.lanes {
				if l.phase == laneActive {
					cnt++
				}
			}
			sess.stateMu.Unlock()
			if cnt >= 2 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sess == nil {
		t.Fatal("session not established")
	}

	// Trigger server-requested lane rotation via handleLaneRetire -> verify Make-Before-Break replaces lane 1!
	sess.stateMu.Lock()
	sess.lastRotateAt = time.Time{}
	sess.stateMu.Unlock()
	sess.handleLaneRetire(1)

	rotated := false
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if sess.Stats.LaneRotations.Load() >= 1 {
			rotated = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !rotated {
		t.Fatalf("expected Make-Before-Break QUIC lane rotation via handleLaneRetire, rotations=%d", sess.Stats.LaneRotations.Load())
	}

	// Verify data transfer still succeeds cleanly after rotation.
	c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	msg := []byte("post-rotation-ok")
	_, _ = c.Write(msg)
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(c)
	c.Close()
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("post-rotation echo failed: err=%v got=%q", err, got)
	}

	// Verify closing server cleanly shuts down client session (never lingers 3m).
	srv.Close()
	closedPromptly := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if sess.Context().Err() != nil {
			closedPromptly = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !closedPromptly {
		t.Fatalf("expected client session to close promptly after all server QUIC lanes died")
	}
}

// TestStdQUIC_RFC9001_InteropWithRealQuicGo proves byte-for-byte RFC 9001 Section 5.1/5.3/5.4
// interoperability by capturing a genuine 1-RTT Short Header UDP packet emitted by unmodified
// github.com/metacubex/quic-go and decrypting it with quic1RTTKeySet.OpenShortHeaderInPlace.
func TestStdQUIC_RFC9001_InteropWithRealQuicGo(t *testing.T) {
	cliID, srvID := testIdentities(t, "rfc9001-interop")
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()

	srvKeyLog := newTLSKeyLogStore()
	srvTLS, err := buildQUICServerTLSConfig(srvID, "www.apple.com")
	if err != nil {
		t.Fatal(err)
	}
	srvTLS.KeyLogWriter = srvKeyLog
	srvTr := &quic.Transport{Conn: srvUDP, ConnectionIDLength: stdFast1RTTCIDLen}
	defer srvTr.Close()
	ln, err := srvTr.Listen(srvTLS, defaultStdQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Capture every Client->Server 1-RTT Short Header datagram emitted by real quic-go.
	var capMu sync.Mutex
	var captured [][]byte
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()
	capConn := &capturePacketConn{
		UDPConn: cliUDP,
		onWrite: func(b []byte) {
			if len(b) > 25 && b[0]&0x80 == 0 {
				cp := append([]byte(nil), b...)
				capMu.Lock()
				captured = append(captured, cp)
				capMu.Unlock()
			}
		},
	}

	cliKeyLog := newTLSKeyLogStore()
	cliTLS := buildQUICClientTLSConfig(cliID, "www.apple.com")
	cliTLS.KeyLogWriter = cliKeyLog
	cliTr := &quic.Transport{Conn: capConn, ConnectionIDLength: stdFast1RTTCIDLen}
	defer cliTr.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		c, aerr := ln.Accept(ctx)
		if aerr != nil {
			return
		}
		defer c.CloseWithError(0, "")
		st, serr := c.AcceptStream(ctx)
		if serr == nil {
			var b [1]byte
			_, _ = st.Read(b[:])
			_, _ = st.Write([]byte{'K'})
			_ = st.Close()
		}
		_, _ = c.ReceiveDatagram(ctx)
	}()

	conn, err := cliTr.Dial(ctx, srvUDP.LocalAddr(), cliTLS, defaultStdQUICConfig())
	if err != nil {
		t.Fatalf("quic dial: %v", err)
	}
	defer conn.CloseWithError(0, "")

	// Complete 1-RTT handshake confirmation via stream so subsequent DATAGRAM is a standalone 1-RTT Short Header packet.
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	_, _ = st.Write([]byte{'H'})
	var ack [1]byte
	_, _ = io.ReadFull(st, ack[:])
	_ = st.Close()

	marker := []byte("RILL-RFC9001-INTEROP-MARKER-42")
	if err := conn.SendDatagram(marker); err != nil {
		t.Fatalf("SendDatagram: %v", err)
	}
	<-srvDone

	_, cliSec, _, ok := cliKeyLog.PopSingle()
	if !ok {
		t.Fatal("missing CLIENT_TRAFFIC_SECRET_0 from KeyLogWriter")
	}
	ks, err := newQUIC1RTTKeySet(conn.ConnectionState().TLS.CipherSuite, cliSec)
	if err != nil {
		t.Fatalf("newQUIC1RTTKeySet: %v", err)
	}

	capMu.Lock()
	pkts := captured
	capMu.Unlock()
	if len(pkts) == 0 {
		t.Fatal("captured 0 1-RTT packets from real quic-go")
	}

	foundMarker := false
	decryptedAny := 0
	for _, raw := range pkts {
		cp := append([]byte(nil), raw...)
		pn, plain, oerr := ks.OpenShortHeaderInPlace(cp, stdFast1RTTCIDLen, 0)
		if oerr == nil {
			decryptedAny++
			if bytes.Contains(plain, marker) {
				foundMarker = true
				t.Logf("Decrypted genuine quic-go 1-RTT packet pn=%d len=%d containing exact RFC 9221 DATAGRAM marker!", pn, len(raw))
			}
		}
	}
	if decryptedAny == 0 || !foundMarker {
		t.Fatalf("expected to decrypt real quic-go 1-RTT DATAGRAM marker; decrypted=%d foundMarker=%v totalPkts=%d", decryptedAny, foundMarker, len(pkts))
	}
}

type capturePacketConn struct {
	*net.UDPConn
	onWrite func([]byte)
}

func (c *capturePacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if c.onWrite != nil {
		c.onWrite(b)
	}
	return c.UDPConn.WriteMsgUDP(b, oob, addr)
}

func (c *capturePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.onWrite != nil {
		c.onWrite(b)
	}
	return c.UDPConn.WriteTo(b, addr)
}

func TestStdQUIC_Fast1RTT_AllCipherSuites(t *testing.T) {
	suites := []struct {
		name  string
		id    uint16
		bytes int
	}{
		{"TLS_AES_128_GCM_SHA256", mtls.TLS_AES_128_GCM_SHA256, 32},
		{"TLS_AES_256_GCM_SHA384", mtls.TLS_AES_256_GCM_SHA384, 48},
		{"TLS_CHACHA20_POLY1305_SHA256", mtls.TLS_CHACHA20_POLY1305_SHA256, 32},
	}
	var cDCID = [stdFast1RTTCIDLen]byte{0x11, 0x22, 0x33, 0x44}
	var sDCID = [stdFast1RTTCIDLen]byte{0xaa, 0xbb, 0xcc, 0xdd}

	for _, sc := range suites {
		t.Run(sc.name, func(t *testing.T) {
			cliSec := bytes.Repeat([]byte{0x3a}, sc.bytes)
			srvSec := bytes.Repeat([]byte{0x7c}, sc.bytes)
			cliFC, err := newFastQUICCrypto(sc.id, cliSec, srvSec, sDCID, cDCID, stdFast1RTTStartPN)
			if err != nil {
				t.Fatal(err)
			}
			srvFC, err := newFastQUICCrypto(sc.id, srvSec, cliSec, cDCID, sDCID, stdFast1RTTStartPN)
			if err != nil {
				t.Fatal(err)
			}

			var wire [MaxWireDatagram]byte
			payload := bytes.Repeat([]byte("RillFast1RTT"), 100)
			for i := uint64(1); i <= 40; i++ {
				pkt, err := cliFC.SealDatagram(wire[:], i, payload, 1440)
				if err != nil {
					t.Fatalf("SealDatagram %d: %v", i, err)
				}
				if len(pkt) != len(payload)+FastQUICWireOverhead {
					t.Fatalf("unexpected wire len=%d want=%d", len(pkt), len(payload)+FastQUICWireOverhead)
				}
				pn, got, isFast, isClose, ok := srvFC.OpenDatagram(pkt)
				if !isFast || isClose || !ok || pn != i || !bytes.Equal(got, payload) {
					t.Fatalf("OpenDatagram %d mismatch: pn=%d fast=%v close=%v ok=%v", i, pn, isFast, isClose, ok)
				}
			}

			// Verify bootstrap 1-byte PN packet (pn=3 < 4096) returns isFast=false without mutating raw!
			bootPkt := make([]byte, 40)
			bootPkt[0] = 0x40 // 1-byte PN
			copy(bootPkt[1:5], sDCID[:])
			bootPkt[5] = 3
			var mask [16]byte
			cliFC.tx.headerProtectionMask(bootPkt[9:25], &mask)
			bootPkt[0] ^= mask[0] & 0x1f
			bootPkt[5] ^= mask[1]
			snap := append([]byte(nil), bootPkt...)
			_, _, isFast, _, _ := srvFC.OpenDatagram(bootPkt)
			if isFast {
				t.Fatal("bootstrap 1-byte PN packet was wrongly intercepted as fast1RTT")
			}
			if !bytes.Equal(bootPkt, snap) {
				t.Fatal("bootstrap packet buffer was mutated when isFast=false")
			}

			// Verify RFC 9000 CONNECTION_CLOSE (0x1c) roundtrip.
			cpkt, err := srvFC.SealClose(wire[:])
			if err != nil {
				t.Fatalf("SealClose: %v", err)
			}
			_, _, isFast, isClose, ok := cliFC.OpenDatagram(cpkt)
			if !isFast || !isClose || !ok {
				t.Fatalf("expected isFast=true isClose=true ok=true, got %v/%v/%v", isFast, isClose, ok)
			}
		})
	}
}

func BenchmarkFastQUIC_SealOpen(b *testing.B) {
	cliSec := bytes.Repeat([]byte{0x3a}, 32)
	srvSec := bytes.Repeat([]byte{0x7c}, 32)
	var cDCID = [stdFast1RTTCIDLen]byte{0x11, 0x22, 0x33, 0x44}
	var sDCID = [stdFast1RTTCIDLen]byte{0xaa, 0xbb, 0xcc, 0xdd}
	cliFC, _ := newFastQUICCrypto(mtls.TLS_AES_128_GCM_SHA256, cliSec, srvSec, sDCID, cDCID, stdFast1RTTStartPN)
	srvFC, _ := newFastQUICCrypto(mtls.TLS_AES_128_GCM_SHA256, srvSec, cliSec, cDCID, sDCID, stdFast1RTTStartPN)
	var wire [MaxWireDatagram]byte
	payload := bytes.Repeat([]byte("A"), 1400)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt, err := cliFC.SealDatagram(wire[:], uint64(i+1), payload, 1440)
		if err != nil {
			b.Fatal(err)
		}
		_, _, _, _, ok := srvFC.OpenDatagram(pkt)
		if !ok {
			b.Fatal("open failed")
		}
	}
}

func TestCrossLaneSkewGraceAndQuantileFEC(t *testing.T) {
	now := time.Now()

	// 1. Asymmetric dual-stack RTT spread (e.g. 80ms IPv4 vs 320ms IPv6 -> 240ms spread):
	//    receiver MUST NOT emit premature HARQ NACKs at +180ms before the slower path arrives,
	//    and MUST emit exact HARQ once elapsed exceeds rttSpread + 20ms.
	dec := NewStripeDecoder(false)
	enc := NewStripeEncoder(StripeMaxK, false)
	srcs := make([][]byte, StripeMaxK)
	for i := range StripeMaxK {
		srcs[i] = bytes.Repeat([]byte{byte(i + 1)}, 64)
		enc.AddSource(srcs[i], i == StripeMaxK-1, now)
	}
	for i := range StripeMaxK - 8 {
		dec.OnSource(1, uint8(i), false, srcs[i], now, func([]byte) {})
	}
	dec.OnSource(1, StripeMaxK-1, true, srcs[StripeMaxK-1], now, func([]byte) {})
	enc.BuildRepairs(1, 1, fecSlotSize, now, func(count uint8, seed uint16, repair []byte) {
		dec.OnRepair(1, count, seed, repair, now, func([]byte) {})
	})
	if _, _, nacks, _ := dec.SnapshotStatusBudgetSpread(now.Add(180*time.Millisecond), 320*time.Millisecond, 240*time.Millisecond, 200, false); len(nacks) != 0 {
		t.Fatalf("premature HARQ at +180ms under 240ms dual-stack skew: %+v", nacks)
	}
	if _, _, nacks, ok := dec.SnapshotStatusBudgetSpread(now.Add(280*time.Millisecond), 320*time.Millisecond, 240*time.Millisecond, 200, false); !ok || len(nacks) != 1 || nacks[0].Missing != 6 {
		t.Fatalf("expected exact HARQ missing=6 at +280ms, got ok=%v nacks=%+v", ok, nacks)
	}

	// 2. Symmetric link (rttSpread == 0): retains crisp 38ms post-repair grace (no serialization stall).
	decSym := NewStripeDecoder(false)
	for i := range StripeMaxK - 4 {
		decSym.OnSource(1, uint8(i), false, srcs[i], now, func([]byte) {})
	}
	decSym.OnSource(1, StripeMaxK-1, true, srcs[StripeMaxK-1], now, func([]byte) {})
	enc.BuildRepairs(1, 1, fecSlotSize, now, func(count uint8, seed uint16, repair []byte) {
		decSym.OnRepair(1, count, seed, repair, now, func([]byte) {})
	})
	if _, _, nacks, ok := decSym.SnapshotStatusBudgetSpread(now.Add(55*time.Millisecond), 180*time.Millisecond, 0, 200, false); !ok || len(nacks) != 1 {
		t.Fatalf("expected symmetric link HARQ by +55ms, got ok=%v nacks=%+v", ok, nacks)
	}

	// 3. Canonical quantile CalcHarqTopUp: exact 1-for-1 on clean links, single-RTT 95% margin on lossy links.
	if got := CalcHarqTopUp(1, StripeMaxK, 0.01, false); got != 1 {
		t.Fatalf("CalcHarqTopUp(1, 1%%) = %d, want 1", got)
	}
	if got := CalcHarqTopUp(4, StripeMaxK, 0.20, false); got < 6 || got > 8 {
		t.Fatalf("CalcHarqTopUp(4, 20%%) = %d, want 6..8", got)
	}
}

func TestDualStackPerFamilyECMPRotation(t *testing.T) {
	now := time.Now()
	makeLane := func(id uint32, v6 bool, loss float64, bw float64) LaneSnapshot {
		cc := NewLaneCC(40, 1000, 0, now)
		cc.State = CCProbeBW
		cc.FastDecided = 200
		cc.DeliveredBytes = 256 << 10
		cc.LossRate = loss
		cc.FastLoss = loss
		cc.BtlBw = bw
		cc.LastDelivBW = bw
		cc.PacingRate = bw
		cc.SRTT = 80 * time.Millisecond
		if v6 {
			cc.SRTT = 320 * time.Millisecond
		}
		return LaneSnapshot{
			LaneID: id,
			Age:    5 * time.Second,
			Active: true,
			IsV6:   v6,
			CC:     cc,
		}
	}

	// Case A: Entire IPv4 family is degraded (45% loss) while IPv6 is clean (4% loss).
	// Cross-family quarantine MUST throttle IPv4 lanes, while ECMP rotation MUST NOT churn IPv4
	// against IPv6 (re-dialing IPv4 on the same broken family causes startup loss bursts).
	snaps := []LaneSnapshot{
		makeLane(1, false, 0.45, 2<<20),
		makeLane(2, false, 0.48, 2<<20),
		makeLane(3, true, 0.04, 15<<20),
		makeLane(4, true, 0.04, 15<<20),
	}
	dec := Coordinate(snaps, 0)
	if dec.RotateLaneID != 0 {
		t.Fatalf("expected no cross-family ECMP rotation when entire IPv4 family is lossy, got rotate lane=%d (ecmp=%v)", dec.RotateLaneID, dec.RotateECMP)
	}
	if !snaps[0].CC.Quarantined || !snaps[1].CC.Quarantined {
		t.Fatalf("expected degraded IPv4 lanes to be quarantined while clean IPv6 exists: q0=%v q1=%v", snaps[0].CC.Quarantined, snaps[1].CC.Quarantined)
	}
	if snaps[2].CC.Quarantined || snaps[3].CC.Quarantined {
		t.Fatalf("expected clean IPv6 lanes not to be quarantined")
	}

	// Case B: One IPv4 lane is a bad ECMP outlier (48% loss) while a same-family IPv4 sibling is clean (3% loss).
	// Same-family ECMP rotation MUST rotate the broken IPv4 lane!
	snapsSame := []LaneSnapshot{
		makeLane(1, false, 0.48, 2<<20),
		makeLane(2, false, 0.03, 15<<20),
		makeLane(3, true, 0.04, 15<<20),
		makeLane(4, true, 0.04, 15<<20),
	}
	decSame := Coordinate(snapsSame, 0)
	if decSame.RotateLaneID != 1 || !decSame.RotateECMP {
		t.Fatalf("expected same-family ECMP rotation of broken IPv4 lane 1, got id=%d ecmp=%v", decSame.RotateLaneID, decSame.RotateECMP)
	}
}

func TestSessionOverdriveElasticityGovernor(t *testing.T) {
	now := time.Now()
	newSess := func() (*Session, *laneState) {
		s := NewSession(context.Background(), true, nil, SessionOptions{
			Lanes:       1,
			InitialMbps: 40,
			MaxMbps:     1000,
		})
		t.Cleanup(s.Close)
		cc := NewLaneCC(40, 1000, 0, now)
		cc.State = CCProbeBW
		cc.SRTT = 80 * time.Millisecond
		cc.MinRTT = 80 * time.Millisecond
		cc.BtlBw = 25e6
		cc.PacingRate = 60e6
		cc.LastSentAt = now
		l := newLaneState(1, 1, nil, netip.AddrPort{}, false, SocketCaps{}, cc, laneActive, now)
		s.lanes = append(s.lanes, l)
		s.aggBwPrevActive = true
		s.sharedCapProvenRandom = true
		s.sharedCapLastAt = now.Add(-200 * time.Millisecond)
		s.lastDataActivity.Store(now.UnixNano())
		return s, l
	}

	// Case 1: Independent 30% random loss (TX 300 Mbps -> Deliv 210 Mbps, 30% loss, ratio 1.43x).
	// Overdrive governor MUST NOT engage.
	sRand, lRand := newSess()
	lRand.cc.PacingRate = 38e6 // ~304 Mbps
	sRand.Stats.WireTxBytes.Store(7_600_000)
	lRand.cc.DeliveredBytes = 5_250_000
	sRand.Stats.PktsAcked.Store(350)
	sRand.Stats.PktsLost.Store(150) // 30%
	var np time.Time
	sRand.runCoordinator(now, &np, false)
	if sRand.overdriveCapBps != 0 {
		t.Fatalf("expected overdrive governor NOT to fire on 30%% independent random loss, got cap=%.1f Mbps", sRand.overdriveCapBps*8/1e6)
	}

	// Case 2: Severe congestion overdrive (TX 480 Mbps -> Deliv 192 Mbps, 55% loss, ratio 2.50x).
	// Overdrive governor MUST engage near ~1.32x delivered (~253 Mbps) and decay inflated RandomLoss.
	sOv, lOv := newSess()
	lOv.cc.PacingRate = 65e6
	lOv.cc.RandomLoss = 0.45
	lOv.cc.LossRate = 0.55
	sOv.Stats.WireTxBytes.Store(12_000_000) // 60 MB/s = 480 Mbps over 0.2s
	lOv.cc.DeliveredBytes = 4_800_000       // 24 MB/s = 192 Mbps
	sOv.Stats.PktsAcked.Store(225)
	sOv.Stats.PktsLost.Store(275) // 55%
	sOv.runCoordinator(now, &np, false)
	if sOv.overdriveCapBps <= 0 || sOv.overdriveCapBps > 40e6 {
		t.Fatalf("expected overdrive governor to engage near ~1.32x delivered (~31.7 MB/s), got %.1f Mbps", sOv.overdriveCapBps*8/1e6)
	}
	if lOv.cc.RandomLoss >= 0.40 {
		t.Fatalf("expected inflated RandomLoss to decay on overdrive trigger, got %.2f", lOv.cc.RandomLoss)
	}
}

func TestStdQUICMuxPeerLocalIPAndLanePinning(t *testing.T) {
	mux := &stdQUICMuxConn{isServer: true}
	peer := netip.MustParseAddrPort("[240e:37b:4d5b:bc00::1]:42311")
	staticV6 := netip.MustParseAddr("2a01:7a7:2:3343::d53e:b45a")

	mux.rememberPeerLocalIP(peer, staticV6)
	if got := mux.PeerLocalIP(peer); got != staticV6 {
		t.Fatalf("PeerLocalIP = %v, want %v", got, staticV6)
	}

	s := NewSession(context.Background(), true, nil, SessionOptions{Lanes: 1, InitialMbps: 40, MaxMbps: 1000})
	defer s.Close()
	l := newLaneState(1, 1, nil, peer, true, SocketCaps{}, NewLaneCC(40, 1000, 0, time.Now()), laneActive, time.Now())
	s.SetLaneLocalIP(l, staticV6)
	if got := s.laneLocalIP(l); got != staticV6 {
		t.Fatalf("laneLocalIP = %v, want %v", got, staticV6)
	}

	// Mapped IPv4-in-IPv6 must unmap cleanly to IPv4.
	mappedV4 := netip.MustParseAddr("::ffff:192.0.2.10")
	s.SetLaneLocalIP(l, mappedV4)
	if got := s.laneLocalIP(l); !got.Is4() || got.String() != "192.0.2.10" {
		t.Fatalf("unmapped laneLocalIP = %v, want 192.0.2.10", got)
	}

	mux.forgetPeerLocalIP(peer)
	if got := mux.PeerLocalIP(peer); got.IsValid() {
		t.Fatalf("expected PeerLocalIP cleared after forget, got %v", got)
	}
}

func TestStdQUIC_NoTLSResumption(t *testing.T) {
	cliID, srvID := testIdentities(t, "no-resume")
	if cfg := buildQUICClientTLSConfig(cliID, "www.apple.com"); !cfg.SessionTicketsDisabled || cfg.ClientSessionCache != nil {
		t.Fatalf("client QUIC TLS config must disable session resumption")
	}
	if cfg := buildStdTCPClientTLSConfig(cliID, "www.apple.com"); !cfg.SessionTicketsDisabled || cfg.ClientSessionCache != nil {
		t.Fatalf("client TCP TLS config must disable session resumption")
	}

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 1, Cover: CoverStdQUIC, MimicServerName: "www.apple.com"},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()
	time.Sleep(30 * time.Millisecond)

	// Even if a peer attaches a client session cache, server must never issue tickets or resume.
	cache := mtls.NewLRUClientSessionCache(16)
	for i := range 2 {
		localSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		tr := &quic.Transport{Conn: localSock}
		cliTLS := buildQUICClientTLSConfig(cliID, "www.apple.com")
		cliTLS.SessionTicketsDisabled = false
		cliTLS.ClientSessionCache = cache
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		conn, err := tr.Dial(ctx, srvSock.LocalAddr(), cliTLS, defaultStdQUICConfig())
		cancel()
		if err != nil {
			_ = tr.Close()
			_ = localSock.Close()
			t.Fatalf("dial %d: %v", i, err)
		}
		if conn.ConnectionState().TLS.DidResume {
			_ = conn.CloseWithError(0, "")
			_ = tr.Close()
			_ = localSock.Close()
			t.Fatalf("dial %d resumed a TLS session despite SessionTicketsDisabled", i)
		}
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = localSock.Close()
	}
}

func TestStdQUIC_Fast1RTT_MetadataBindingAndTableIsolation(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	aliceCli, srvID := testIdentities(t, "shared-psk")
	bobCli, _ := testIdentities(t, "shared-psk")
	peers := NewMultiIdentity(srvID)
	if _, err := peers.AddPeer("bob", srvID.LocalPriv, bobCli.LocalPub, "shared-psk"); err != nil {
		t.Fatal(err)
	}
	bobID, err := NewIdentityFromKeys(false, bobCli.LocalPriv, srvID.LocalPub, "shared-psk")
	if err != nil {
		t.Fatal(err)
	}

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srv := &Server{
		Identity: srvID,
		Peers:    peers,
		Options:  SessionOptions{Lanes: 1, InitialMbps: 80, MaxMbps: 400, Cover: CoverStdQUIC, QuicCC: "rill"},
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
	alice := &Client{
		Identity: aliceCli,
		Server:   srvSock.LocalAddr().String(),
		Options:  SessionOptions{Lanes: 1, InitialMbps: 80, MaxMbps: 400, Cover: CoverStdQUIC, QuicCC: "rill"},
	}
	go func() { _ = alice.Serve(socksLn) }()
	defer alice.Close()

	// Establish Alice's genuine Fast1RTT session and extract her live 4-byte ServerDCID.
	c1 := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	_ = c1.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c1.Write([]byte("alice-before"))
	if tc, ok := c1.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	if got, err := io.ReadAll(c1); err != nil || string(got) != "alice-before" {
		t.Fatalf("alice pre-attack echo failed: err=%v got=%q", err, got)
	}
	_ = c1.Close()

	alice.mu.Lock()
	aliceSess := alice.session
	alice.mu.Unlock()
	if aliceSess == nil || !aliceSess.fastQUICActive.Load() {
		t.Fatal("expected Alice to upgrade to Fast1RTT")
	}
	aliceSess.stateMu.Lock()
	var aliceServerDCID, aliceClientDCID [stdFast1RTTCIDLen]byte
	for _, l := range aliceSess.lanes {
		if l.fastQUIC != nil {
			aliceServerDCID = l.fastQUIC.txDCID
			aliceClientDCID = l.fastQUIC.rxDCID
			break
		}
	}
	aliceSess.stateMu.Unlock()

	// Authenticated co-tenant Bob sends forged Fast1RTT metadata:
	// (1) forged ClientRandom, (2) Alice's ServerDCID + ClientDCID.
	// Server MUST reject Fast1RTT handoff (clearing stdAuthFlagFast1RTT) without touching Alice.
	for _, tc := range []struct {
		name       string
		forgeRand  bool
		forgeCIDs  bool
	}{
		{"forged-client-random", true, false},
		{"forged-victim-cids", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			mux := newStdQUICMuxConn(u, false, false)
			tr := &quic.Transport{Conn: mux, ConnectionIDLength: stdFast1RTTCIDLen}
			defer tr.Close()
			keyLog := newTLSKeyLogStore()
			cliTLS := buildQUICClientTLSConfig(bobID, "www.apple.com")
			cliTLS.KeyLogWriter = keyLog
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			conn, err := tr.Dial(ctx, srvSock.LocalAddr(), cliTLS, defaultStdQUICConfig())
			if err != nil {
				t.Fatalf("bob dial: %v", err)
			}
			defer conn.CloseWithError(0, "")
			str, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			cr, _, _, ok1 := keyLog.PopSingle()
			cDCID, sDCID, ok2 := mux.ObservedClientHandshakeCIDs()
			if !ok1 || !ok2 {
				t.Fatal("bob failed to capture own handshake metadata")
			}
			if tc.forgeRand {
				cr[0] ^= 0xff
			}
			if tc.forgeCIDs {
				cDCID = aliceClientDCID
				sDCID = aliceServerDCID
			}
			bobTLS := conn.ConnectionState().TLS
			reqBytes, err := buildStdAuthReq(stdAuthMagicQUIC, bobID, bobTLS.ExportKeyingMaterial, stdAuthFlagFast1RTT, 1, 0, 1, 1)
			if err != nil {
				t.Fatal(err)
			}
			var out [stdAuthReqLen + stdFast1RTTMetaLen]byte
			copy(out[:stdAuthReqLen], reqBytes[:])
			copy(out[stdAuthReqLen:stdAuthReqLen+32], cr[:])
			copy(out[stdAuthReqLen+32:stdAuthReqLen+36], cDCID[:])
			copy(out[stdAuthReqLen+36:stdAuthReqLen+40], sDCID[:])
			if _, err := str.Write(out[:]); err != nil {
				t.Fatal(err)
			}
			var respRaw [stdAuthRespLen]byte
			if _, err := io.ReadFull(str, respRaw[:]); err != nil {
				t.Fatalf("read resp: %v", err)
			}
			resp, err := decodeStdAuthResp(respRaw[:])
			if err != nil {
				t.Fatalf("decode resp: %v", err)
			}
			if resp.Flags&stdAuthFlagFast1RTT != 0 {
				t.Fatalf("server accepted Fast1RTT with %s", tc.name)
			}
		})
	}

	// Alice's active Fast1RTT tunnel must remain completely unaffected after Bob's forged requests.
	c2 := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	_ = c2.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c2.Write([]byte("alice-after"))
	if tc, ok := c2.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	if got, err := io.ReadAll(c2); err != nil || string(got) != "alice-after" {
		t.Fatalf("alice post-attack echo failed: err=%v got=%q", err, got)
	}
	_ = c2.Close()

	// Table and peer-scoped suppression invariants.
	ft := newFastQUICTable()
	e1, ok := ft.TryRegister(aliceServerDCID, nil, nil)
	if !ok || e1 == nil {
		t.Fatal("first TryRegister failed")
	}
	if e2, ok := ft.TryRegister(aliceServerDCID, nil, nil); ok || e2 != nil {
		t.Fatal("duplicate TryRegister overwrote active entry")
	}
	ft.UnregisterEntry(aliceServerDCID, &fastQUICEntry{})
	if ft.Lookup(aliceServerDCID) != e1 {
		t.Fatal("foreign UnregisterEntry removed active entry")
	}
	ft.UnregisterEntry(aliceServerDCID, e1)
	if ft.Lookup(aliceServerDCID) != nil {
		t.Fatal("matching UnregisterEntry did not remove entry")
	}

	peerA := netip.MustParseAddrPort("127.0.0.1:41001")
	peerB := netip.MustParseAddrPort("127.0.0.1:41002")
	supMux := &stdQUICMuxConn{isServer: true}
	emptySup := make(map[suppressPeerDCID]int)
	supMux.suppressMap.Store(&emptySup)
	supMux.SuppressOutgoingPeerDCID(peerA, aliceClientDCID)
	pkt := make([]byte, 32)
	pkt[0] = 0x43
	copy(pkt[1:5], aliceClientDCID[:])
	if !supMux.shouldSuppressWrite(pkt, peerA) {
		t.Fatal("expected peerA write suppressed")
	}
	if supMux.shouldSuppressWrite(pkt, peerB) {
		t.Fatal("peerA suppression leaked to peerB")
	}
	supMux.UnsuppressOutgoingPeerDCID(peerA, aliceClientDCID)
	if supMux.shouldSuppressWrite(pkt, peerA) {
		t.Fatal("expected peerA suppression cleared")
	}
}

func TestStdQUIC_Fast1RTT_BootstrapPNBoundAndClosedSessionAttach(t *testing.T) {
	cDCID := [stdFast1RTTCIDLen]byte{1, 2, 3, 4}
	sDCID := [stdFast1RTTCIDLen]byte{5, 6, 7, 8}
	meta := newStdQUICConnMeta(true)
	meta.mu.Lock()
	meta.clientDCIDs[cDCID] = struct{}{}
	meta.serverDCIDs[sDCID] = struct{}{}
	meta.max1RTTTxPN, meta.has1RTTTxPN = stdFast1RTTBootstrapMaxPN-1, true
	meta.max1RTTRxPN, meta.has1RTTRxPN = stdFast1RTTBootstrapMaxPN-1, true
	meta.mu.Unlock()
	if !meta.verifyFastMeta(cDCID, sDCID) {
		t.Fatal("expected matching CIDs below bootstrap PN limit to verify")
	}
	meta.mu.Lock()
	meta.max1RTTTxPN = stdFast1RTTBootstrapMaxPN
	meta.mu.Unlock()
	if meta.verifyFastMeta(cDCID, sDCID) {
		t.Fatal("expected bootstrap TX PN at limit to be rejected")
	}
	meta.mu.Lock()
	meta.max1RTTTxPN = 10
	meta.keyPhaseRotated = true
	meta.mu.Unlock()
	if meta.verifyFastMeta(cDCID, sDCID) {
		t.Fatal("expected rotated key phase during bootstrap to be rejected")
	}

	// Closed session must reject lane attachment atomically without invoking onRegister.
	sess := NewPlainSession(context.Background(), true, 99, SessionOptions{Lanes: 1})
	registered := 0
	unregistered := 0
	sess.onRegister = func(uint64, *Session, *laneState) { registered++ }
	sess.onUnregister = func(uint64) { unregistered++ }
	l := sess.AddFastQUICLane(1, 1001, nil, netip.AddrPort{}, false, SocketCaps{}, nil, laneJoining, nil)
	if l == nil || registered != 1 {
		t.Fatalf("live AddFastQUICLane failed: l=%v reg=%d", l, registered)
	}
	sess.removeUnconfirmedLane(l)
	if unregistered != 1 {
		t.Fatalf("removeUnconfirmedLane unregistered=%d, want 1", unregistered)
	}
	sess.Close()
	if sess.AddFastQUICLane(2, 1002, nil, netip.AddrPort{}, false, SocketCaps{}, nil, laneJoining, nil) != nil {
		t.Fatal("closed session admitted Fast1RTT lane")
	}
	if sess.AddStdQUICLane(3, 1003, netip.AddrPort{}, false, stdQUICInitialMTU, nil, nil, nil, nil) != nil {
		t.Fatal("closed session admitted StdQUIC lane")
	}
	if sess.AddPlainRail(4, 1004, false, WideProbeDatagram, nil, nil, nil) != nil {
		t.Fatal("closed session admitted TCP rail")
	}
	if registered != 1 {
		t.Fatalf("closed session invoked onRegister: got %d, want 1", registered)
	}
}
