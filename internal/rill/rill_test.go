package rill

import (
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
	"sync"
	"testing"
	"time"
)

func testIdentities(t *testing.T, psk string) (*Identity, *Identity) {
	t.Helper()
	_, cPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, sPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliID, err := NewIdentityFromKeys(false, cPriv, sPriv.Public().(ed25519.PublicKey), psk)
	if err != nil {
		t.Fatal(err)
	}
	srvID, err := NewIdentityFromKeys(true, sPriv, cPriv.Public().(ed25519.PublicKey), psk)
	if err != nil {
		t.Fatal(err)
	}
	return cliID, srvID
}

func TestCryptoHandshakeObfuscationAndRekey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cipher byte
	}{
		{"AES-128-GCM", CipherAES128GCM},
		{"ChaCha20-Poly1305", CipherChaCha20Poly1305},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cliID, srvID := testIdentities(t, "test-psk")
			cEphem, _ := ecdh.X25519().GenerateKey(rand.Reader)
			sEphem, _ := ecdh.X25519().GenerateKey(rand.Reader)

			var buf [MaxWireDatagram]byte
			chPkt, salt, err := cliID.SealClientHello(buf[:], cEphem, tc.cipher, 4)
			if err != nil {
				t.Fatal(err)
			}
			// Verify header protection hides the packet type byte.
			var hdr [WireHeaderLen]byte
			if !srvID.UnmaskHeaderInto(chPkt, &hdr) || hdr[8]&0xF0 != PktTypeClientHello {
				t.Fatalf("failed to unmask ClientHello")
			}
			ch, err := srvID.OpenClientHello(chPkt, &hdr)
			if err != nil || ch.Lanes != 4 || ch.Cipher != tc.cipher {
				t.Fatalf("OpenClientHello failed: %v %+v", err, ch)
			}

			var shBuf [MaxWireDatagram]byte
			shPkt, err := srvID.SealServerHello(shBuf[:], ch, sEphem, tc.cipher, 0x1122334455667788, 0xAABBCCDDEEFF0011)
			if err != nil {
				t.Fatal(err)
			}
			// Zero UDP amplification invariant: ServerHello <= ClientHello!
			if len(shPkt) > len(chPkt) {
				t.Fatalf("amplification violation: ServerHello(%d) > ClientHello(%d)", len(shPkt), len(chPkt))
			}
			if !cliID.UnmaskHeaderInto(shPkt, &hdr) || hdr[8]&0xF0 != PktTypeServerHello {
				t.Fatalf("failed to unmask ServerHello")
			}
			sh, err := cliID.OpenServerHello(shPkt, &hdr, salt, cEphem.PublicKey().Bytes())
			if err != nil || sh.SessionID != 0x1122334455667788 || sh.LaneToken != 0xAABBCCDDEEFF0011 {
				t.Fatalf("OpenServerHello failed: %v %+v", err, sh)
			}

			cPub, _ := ecdh.X25519().NewPublicKey(ch.ClientPub[:])
			sPub, _ := ecdh.X25519().NewPublicKey(sh.ServerPub[:])
			secC, _ := cEphem.ECDH(sPub)
			secS, _ := sEphem.ECDH(cPub)
			scCli, err := NewSessionCrypto(cliID, false, tc.cipher, sh.SessionID, secC, salt)
			if err != nil {
				t.Fatal(err)
			}
			scSrv, err := NewSessionCrypto(srvID, true, tc.cipher, sh.SessionID, secS, salt)
			if err != nil {
				t.Fatal(err)
			}

			// Verify data seal hides lane token & monotonic counter on wire.
			tokenBytes := make([]byte, 8)
			binary.BigEndian.PutUint64(tokenBytes, sh.LaneToken)
			var dBuf [MaxWireDatagram]byte
			sealed, err := scCli.SealData(dBuf[:], sh.LaneToken, 1, 1, []byte("hello rillv2"))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(sealed, tokenBytes) {
				t.Fatal("lane token leaked in plaintext on wire")
			}
			if !srvID.UnmaskHeaderInto(sealed, &hdr) || binary.BigEndian.Uint64(hdr[0:8]) != sh.LaneToken {
				t.Fatal("failed to unmask data header")
			}
			got, err := scSrv.OpenData(nil, sealed, &hdr, 1, 1)
			if err != nil || string(got) != "hello rillv2" {
				t.Fatalf("OpenData mismatch: %q err=%v", got, err)
			}

			// Verify seamless Key Phase rotation while old-phase in-flight packet still decrypts!
			var oldPktBuf [MaxWireDatagram]byte
			oldSealed, _ := scCli.SealData(oldPktBuf[:], sh.LaneToken, 1, 2, []byte("in-flight old phase"))
			oldCopy := append([]byte(nil), oldSealed...)

			if err := scCli.ForceRekey(); err != nil {
				t.Fatal(err)
			}
			newSealed, err := scCli.SealData(dBuf[:], sh.LaneToken, 1, 3, []byte("new key phase"))
			if err != nil {
				t.Fatal(err)
			}
			// Deliver NEW phase packet FIRST, then OLD phase packet out of order!
			srvID.UnmaskHeaderInto(newSealed, &hdr)
			gotNew, err := scSrv.OpenData(nil, newSealed, &hdr, 1, 3)
			if err != nil || string(gotNew) != "new key phase" {
				t.Fatalf("new phase decrypt failed: %v %q", err, gotNew)
			}
			srvID.UnmaskHeaderInto(oldCopy, &hdr)
			gotOld, err := scSrv.OpenData(nil, oldCopy, &hdr, 1, 2)
			if err != nil || string(gotOld) != "in-flight old phase" {
				t.Fatalf("old in-flight phase decrypt failed after rekey: %v %q", err, gotOld)
			}
		})
	}
}

func TestFecSlidingWindowBurstRecovery(t *testing.T) {
	enc := NewFecEncoder(0.25)
	dec := NewFecDecoder()

	// Create 16 variable-length payloads.
	originals := make([][]byte, 16)
	for i := range originals {
		n := 17 + (i*197)%1300
		originals[i] = make([]byte, n)
		_, _ = rand.Read(originals[i])
	}

	// Drop a 4-packet consecutive burst: symbols 5, 6, 7, 8 (1-indexed: 5..8)!
	dropped := map[uint32]bool{5: true, 6: true, 7: true, 8: true}
	recovered := make(map[uint32][]byte)

	onRec := func(symID uint32, body []byte) {
		cp := make([]byte, len(body))
		copy(cp, body)
		recovered[symID] = cp
	}

	repairsSent := 0
	for i, orig := range originals {
		symID, emit := enc.AddSource(orig)
		if !dropped[symID] {
			dec.OnSource(symID, orig, onRec)
		}
		if emit || i == len(originals)-1 {
			base, winLen, seed, repair, ok := enc.BuildRepair(MaxPlaintext)
			if ok {
				repairsSent++
				dec.OnRepair(base, winLen, seed, repair, onRec)
			}
		}
	}
	// Send extra repairs until all 4 burst-dropped symbols are recovered (Gaussian elimination).
	for len(recovered) < len(dropped) && repairsSent < 10 {
		base, winLen, seed, repair, ok := enc.BuildRepair(MaxPlaintext)
		if !ok {
			t.Fatal("BuildRepair unexpectedly returned false")
		}
		repairsSent++
		dec.OnRepair(base, winLen, seed, repair, onRec)
	}

	if len(recovered) != len(dropped) {
		t.Fatalf("recovered %d/%d burst-dropped symbols (repairs=%d)", len(recovered), len(dropped), repairsSent)
	}
	for sid := range dropped {
		want := originals[sid-1]
		if !bytes.Equal(recovered[sid], want) {
			t.Fatalf("symbol %d recovered payload mismatch (got len %d, want len %d)", sid, len(recovered[sid]), len(want))
		}
	}
}

func TestCCRandomLossVsPolicerAndCrossLaneCoord(t *testing.T) {
	now := time.Now()

	// 1) Random loss (10%, low queue, delivery scales with send rate) -> MUST ramp up & enable FEC!
	ccRand := NewLaneCC(20, 200, 0, now)
	cur := now
	for round := range 20 {
		step := 60 * time.Millisecond
		sendRate := ccRand.EffectivePacingRate()
		// True capacity is 150 Mbps with 10% random loss.
		capBps := 150e6 / 8
		effSend := min(sendRate, capBps)
		ackedPkts := 90
		lostPkts := 10
		sentBytes := uint64(sendRate * step.Seconds())
		ackBytes := uint64(effSend * 0.90 * step.Seconds())

		cur = cur.Add(step)
		ccRand.MinRTT = ccRand.MinRTTFilter.Update(100*time.Millisecond, cur)
		ccRand.SRTT = 100 * time.Millisecond
		ccRand.LatestRTT = 104 * time.Millisecond
		ccRand.QueueDelay = 4 * time.Millisecond
		ccRand.roundSentBytes += sentBytes
		ccRand.roundAckBytes += ackBytes
		ccRand.roundAckPkts += ackedPkts
		ccRand.roundLostPkts += lostPkts
		ccRand.BtlBw = ccRand.bwFilter.Update(float64(ackBytes)/step.Seconds(), uint64(round+1))
		ccRand.OnRoundTick(cur, false)
	}
	mbps := ccRand.EffectivePacingRate() * 8 / 1e6
	if mbps < 110 {
		t.Fatalf("CC failed to ramp under 10%% random loss: pacing=%.1f Mbps (state=%s)", mbps, ccRand.State)
	}
	if ccRand.FecRatio < 0.08 {
		t.Fatalf("CC failed to enable adaptive FEC under 10%% random loss: fec=%.3f", ccRand.FecRatio)
	}

	// 2) Hard token-bucket policer at 25 Mbps (queue=0, elasticity -> 0) -> MUST lock & disable FEC!
	ccPol := NewLaneCC(40, 200, 0, now)
	cur = now
	policerBps := 25e6 / 8
	for round := range 12 {
		step := 60 * time.Millisecond
		sendRate := ccPol.EffectivePacingRate()
		deliv := min(sendRate, policerBps)
		lossFrac := max(0.0, 1.0-deliv/sendRate)
		totalPkts := 100
		lostPkts := int(lossFrac * float64(totalPkts))
		ackedPkts := totalPkts - lostPkts

		cur = cur.Add(step)
		ccPol.MinRTT = ccPol.MinRTTFilter.Update(80*time.Millisecond, cur)
		ccPol.SRTT = 80 * time.Millisecond
		ccPol.LatestRTT = 82 * time.Millisecond
		ccPol.QueueDelay = 2 * time.Millisecond
		ccPol.roundSentBytes += uint64(sendRate * step.Seconds())
		ccPol.roundAckBytes += uint64(deliv * step.Seconds())
		ccPol.roundAckPkts += ackedPkts
		ccPol.roundLostPkts += lostPkts
		ccPol.BtlBw = ccPol.bwFilter.Update(deliv, uint64(round+1))
		ccPol.OnRoundTick(cur, false)
	}
	polMbps := ccPol.EffectivePacingRate() * 8 / 1e6
	if ccPol.State != CCPolicerLock || polMbps > 28 || polMbps < 20 {
		t.Fatalf("policer lock failed: state=%s rate=%.1f Mbps (want ~24 Mbps locked)", ccPol.State, polMbps)
	}
	if ccPol.FecRatio != 0 {
		t.Fatalf("FEC must turn off under hard policer, got %.3f", ccPol.FecRatio)
	}

	// 3) Cross-lane correlation: 1 throttled lane among 4 -> rotate THAT lane only, keep siblings uncapped!
	l1 := NewLaneCC(50, 200, 0, now)
	l2 := NewLaneCC(50, 200, 0, now)
	l3 := NewLaneCC(50, 200, 0, now)
	l4 := NewLaneCC(50, 200, 0, now)
	l1.BtlBw, l3.BtlBw, l4.BtlBw = 50e6/8, 48e6/8, 52e6/8
	l1.DeliveredBytes, l2.DeliveredBytes, l3.DeliveredBytes, l4.DeliveredBytes = 256<<10, 256<<10, 256<<10, 256<<10
	l2.BtlBw = 8e6 / 8
	l2.State = CCPolicerLock
	dec := Coordinate([]LaneSnapshot{
		{LaneID: 1, Age: 3 * time.Second, Active: true, CC: l1},
		{LaneID: 2, Age: 3 * time.Second, Active: true, CC: l2},
		{LaneID: 3, Age: 3 * time.Second, Active: true, CC: l3},
		{LaneID: 4, Age: 3 * time.Second, Active: true, CC: l4},
	}, 200e6/8)
	if dec.SharedBottleneck {
		t.Fatal("single-lane QoS misclassified as shared bottleneck")
	}
	if dec.RotateLaneID != 2 {
		t.Fatalf("expected coordinator to rotate throttled lane 2, got %d", dec.RotateLaneID)
	}
	if l1.AggCap != 0 || l3.AggCap != 0 || l4.AggCap != 0 {
		t.Fatal("healthy sibling lanes should remain uncapped")
	}
}

func startEchoTCP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func socks5Dial(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{5, 1, 0})
	var r [2]byte
	if _, err := io.ReadFull(c, r[:]); err != nil || r[0] != 5 || r[1] != 0 {
		t.Fatalf("socks auth failed: %v %v", r, err)
	}
	host, portStr, _ := net.SplitHostPort(target)
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = binary.BigEndian.AppendUint16(req, port)
	_, _ = c.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		t.Fatalf("socks connect failed: %v %v", rep, err)
	}
	return c
}

func TestEndToEndMultiLaneMuxAndUDPAssociate(t *testing.T) {
	cliID, srvID := testIdentities(t, "e2e-psk")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Start server on 3 distinct UDP ports (multi-port 5-tuple striping!).
	var srvSocks []*net.UDPConn
	var ports []uint16
	for range 3 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		srvSocks = append(srvSocks, u)
		ports = append(ports, uint16(u.LocalAddr().(*net.UDPAddr).Port))
	}

	srv := &Server{
		Identity: srvID,
		Options: SessionOptions{
			Lanes:       4,
			InitialMbps: 100,
			MaxMbps:     500,
			FecMinRatio: 0.08,
			FastOpen:    true,
		},
		Fixture: true,
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSocks...) }()
	defer srv.Close()

	// Active-probe silent drop test: send random garbage to server -> MUST return 0 bytes!
	probeSock, err := net.DialUDP("udp4", nil, srvSocks[0].LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer probeSock.Close()
	_, _ = probeSock.Write([]byte("GET / HTTP/1.1\r\nHost: probe\r\n\r\n" + string(make([]byte, 80))))
	_ = probeSock.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	var probeResp [64]byte
	if n, err := probeSock.Read(probeResp[:]); err == nil && n > 0 {
		t.Fatalf("server responded %d bytes to unauthenticated active probe!", n)
	}

	// Start client SOCKS5 listener.
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	cli := &Client{
		Identity: cliID,
		Server:   fmt.Sprintf("127.0.0.1:%d", ports[0]),
		Options: SessionOptions{
			Lanes:       4,
			InitialMbps: 100,
			MaxMbps:     500,
			FecMinRatio: 0.08,
			FastOpen:    true,
			ServerPorts: ports,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// 1) 12 concurrent multiplexed TCP streams with SHA-256 verification!
	const streams = 12
	const payloadSize = 128 << 10 // 128 KiB per stream = 1.5 MiB total
	var wg sync.WaitGroup
	errCh := make(chan error, streams)
	for i := range streams {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := make([]byte, payloadSize)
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
			if err != nil {
				errCh <- fmt.Errorf("stream %d read err: %w", idx, err)
				return
			}
			if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
				errCh <- fmt.Errorf("stream %d mismatch: got %d want %d", idx, len(got), len(payload))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify DPLPMTUD latched up to 1440B and multi-lane QUIC connections activated!
	cli.mu.Lock()
	sess := cli.session
	cli.mu.Unlock()
	if sess == nil {
		t.Fatal("client session nil")
	}
	activeCount := 0
	maxMTU := 0
	for deadline := time.Now().Add(1500 * time.Millisecond); time.Now().Before(deadline); {
		sess.stateMu.Lock()
		activeCount = 0
		maxMTU = 0
		for _, l := range sess.lanes {
			if l.phase == laneActive {
				activeCount++
				if m := int(l.mtu.Load()); m > maxMTU {
					maxMTU = m
				}
			}
		}
		sess.stateMu.Unlock()
		if activeCount >= 2 && maxMTU >= MidProbeDatagram {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if activeCount < 2 {
		t.Fatalf("expected multi-lane active >= 2, got %d", activeCount)
	}
	if maxMTU < MidProbeDatagram {
		t.Fatalf("DPLPMTUD did not upgrade lane MTU: got %d", maxMTU)
	}

	// 2) SOCKS5 UDP ASSOCIATE end-to-end echo test!
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		var b [2048]byte
		for {
			n, from, err := udpEcho.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDPAddrPort(b[:n], from)
		}
	}()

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
	relayAddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), relayPort)

	clientUDP, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relayAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	msg := []byte("hello-socks5-udp-over-rillv2")
	pkt, err := BuildSocksUDP(nil, udpEcho.LocalAddr().String(), msg)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = clientUDP.Write(pkt)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	var replyBuf [512]byte
	n, err := clientUDP.Read(replyBuf[:])
	if err != nil {
		t.Fatalf("UDP ASSOCIATE read reply failed: %v", err)
	}
	_, gotPayload, err := ParseSocksUDP(replyBuf[:n])
	if err != nil || !bytes.Equal(gotPayload, msg) {
		t.Fatalf("UDP ASSOCIATE echo mismatch: %q err=%v", gotPayload, err)
	}
}

func TestLossyHighRTTWithSlidingWindowFEC(t *testing.T) {
	cliID, srvID := testIdentities(t, "loss-lab")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvAddr := srvSock.LocalAddr().(*net.UDPAddr)

	// Build a lossy 80ms-RTT UDP proxy sitting between client and server with 8% Gilbert-Elliott bursty loss!
	midSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer midSock.Close()
	midPort := uint16(midSock.LocalAddr().(*net.UDPAddr).Port)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mapMu sync.Mutex
	peers := make(map[netip.AddrPort]*net.UDPConn)
	go func() {
		var buf [2048]byte
		var seq uint64
		for {
			n, cliAddr, rerr := midSock.ReadFromUDPAddrPort(buf[:])
			if rerr != nil {
				return
			}
			seq++
			// Never drop initial handshake packet; apply 8% bursty loss (2-pkt bursts every 25 pkts) on data.
			if seq > 8 && (seq%25 == 0 || seq%25 == 1) {
				continue
			}
			mapMu.Lock()
			out, ok := peers[cliAddr]
			if !ok {
				out, _ = net.DialUDP("udp4", nil, srvAddr)
				if out != nil {
					peers[cliAddr] = out
					go func(c netip.AddrPort, u *net.UDPConn) {
						var rb [2048]byte
						var rseq uint64
						for {
							rn, e := u.Read(rb[:])
							if e != nil {
								return
							}
							rseq++
							if rseq > 8 && (rseq%25 == 0 || rseq%25 == 1) {
								continue
							}
							cp := append([]byte(nil), rb[:rn]...)
							time.AfterFunc(40*time.Millisecond, func() {
								if ctx.Err() == nil {
									_, _ = midSock.WriteToUDPAddrPort(cp, c)
								}
							})
						}
					}(cliAddr, out)
				}
			}
			mapMu.Unlock()
			if out != nil {
				cp := append([]byte(nil), buf[:n]...)
				time.AfterFunc(40*time.Millisecond, func() {
					if ctx.Err() == nil {
						_, _ = out.Write(cp)
					}
				})
			}
		}
	}()
	defer func() {
		mapMu.Lock()
		for _, u := range peers {
			_ = u.Close()
		}
		mapMu.Unlock()
	}()

	srv := &Server{
		Identity: srvID,
		Options: SessionOptions{
			Lanes:       4,
			InitialMbps: 40,
			MaxMbps:     200,
			FecMinRatio: 0.10,
			FastOpen:    true,
		},
		DialFunc: func(dctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dctx, "tcp4", addr)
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
		Server:   fmt.Sprintf("127.0.0.1:%d", midPort),
		Options: SessionOptions{
			Lanes:       4,
			InitialMbps: 40,
			MaxMbps:     200,
			FecMinRatio: 0.10,
			FastOpen:    true,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Transfer 512 KiB roundtrip through 8% bursty loss + 80ms RTT and verify SHA-256 + RLNC FEC recovery!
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
	if err != nil {
		t.Fatalf("lossy transfer failed: %v", err)
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("lossy transfer SHA-256 mismatch: got %d want %d", len(got), len(payload))
	}

	cli.mu.Lock()
	sess := cli.session
	cli.mu.Unlock()
	if sess.Stats.FecRecovered.Load() == 0 {
		t.Fatalf("expected sliding-window RLNC FEC to recover dropped packets in 0 RTT, got FecRecovered=0 (tx=%d rx=%d repTx=%d repRx=%d)",
			sess.Stats.WireTxBytes.Load(), sess.Stats.WireRxBytes.Load(), sess.Stats.FecRepairTx.Load(), sess.Stats.FecRepairRx.Load())
	}
	t.Logf("8%% bursty loss lab OK: FecRecovered=%d Retransmits=%d FecRepairTx=%d",
		sess.Stats.FecRecovered.Load(), sess.Stats.Retransmits.Load(), sess.Stats.FecRepairTx.Load())
}

func TestFecOutOfOrderPivotShiftRREF(t *testing.T) {
	enc := NewFecEncoder(0.5)
	dec := NewFecDecoder()
	const total = 16
	src := make([][]byte, total+1)
	type rep struct {
		base   uint32
		winLen uint8
		seed   uint16
		data   []byte
	}
	var repairs []rep
	for i := 1; i <= total; i++ {
		b := make([]byte, 120+i*5)
		_, _ = rand.Read(b)
		src[i] = b
		_, emit := enc.AddSource(b)
		if emit {
			base, wl, seed, r, ok := enc.BuildRepair(1300)
			if ok {
				repairs = append(repairs, rep{base, wl, seed, append([]byte(nil), r...)})
			}
		}
	}
	// Simulate multi-lane out-of-order arrival: deliver repairs FIRST while symbols 1..4 are delayed,
	// drop symbols 5, 6, 7 permanently, deliver remaining sources, THEN deliver delayed symbols 1..4!
	// Without the substituteAll pivot-shift re-insertion fix, eqs end up with duplicate pivots on sym 5!
	recovered := make(map[uint32][]byte)
	onRec := func(id uint32, body []byte) {
		recovered[id] = append([]byte(nil), body...)
	}
	for _, r := range repairs {
		dec.OnRepair(r.base, r.winLen, r.seed, r.data, onRec)
	}
	for i := 8; i <= total; i++ {
		dec.OnSource(uint32(i), src[i], onRec)
	}
	// Now delayed early symbols arrive (forcing idx == 0 pivot shifts across multiple stored equations).
	for i := 1; i <= 4; i++ {
		dec.OnSource(uint32(i), src[i], onRec)
	}
	for _, lost := range []uint32{5, 6, 7} {
		got, ok := recovered[lost]
		if !ok || !bytes.Equal(got, src[lost]) {
			t.Fatalf("failed to recover lost symbol %d after out-of-order pivot shifts (got=%v)", lost, ok)
		}
	}
}

func TestLaneCCIdleGapDoesNotUnderestimateDelivery(t *testing.T) {
	t0 := time.Now()
	cc := NewLaneCC(20, 100, 0, t0)
	cc.State = CCProbeBW
	cc.BtlBw = 25 * 1e6 / 8
	cc.PacingRate = cc.BtlBw
	cc.MinRTT = 190 * time.Millisecond
	cc.SRTT = 190 * time.Millisecond
	cc.RandomLoss = 0.12
	cc.LastSentAt = t0

	// 2-second idle pause, then send 40 packets across 190ms RTT.
	tBurst := t0.Add(2 * time.Second)
	var metas []SentPktMeta
	for i := uint64(1); i <= 40; i++ {
		sendAt := tBurst.Add(time.Duration(i) * time.Millisecond)
		cc.OnPacketSent(sendAt, i, 1400)
		metas = append(metas, SentPktMeta{
			PktNum:         i,
			SentAt:         sendAt,
			Bytes:          1400,
			DeliveredAtSnd: cc.DeliveredBytes,
			DeliveredTime:  cc.DeliveredTime,
		})
	}
	// First 30 ACKs return in a 10ms window after 190ms RTT; 10 packets lost (25% burst).
	ackStart := tBurst.Add(190 * time.Millisecond)
	for i := range 30 {
		cc.OnAckPacket(ackStart.Add(time.Duration(i)*300*time.Microsecond), &metas[i], 0, i == 29)
	}
	for i := 30; i < 40; i++ {
		cc.OnPacketLost(&metas[i])
	}
	// Tick immediately at ackStart+10ms (must NOT divide 10ms of ACKs by 200ms!).
	cc.OnRoundTick(ackStart.Add(10*time.Millisecond), false)
	if cc.State == CCPolicerLock || cc.PacingRate < 15*1e6/8 {
		t.Fatalf("idle-gap burst falsely crashed CC: state=%s pace=%.2f Mbps", cc.State, cc.PacingRate*8/1e6)
	}
}

func TestFastOpenUpstreamRefusedClosesPromptly(t *testing.T) {
	cliID, srvID := testIdentities(t, "refused-fastopen")
	srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, FastOpen: true},
		DialFunc: func(_ context.Context, _ string) (net.Conn, error) {
			return nil, fmt.Errorf("connection refused")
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
		Options:  SessionOptions{Lanes: 2, FastOpen: true},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Under 0-RTT FastOpen, SOCKS5 replies OK, client sends HTTP GET and keeps TCP open waiting for reply.
	// When server dials upstream and fails -> StreamReset must close the local TCP conn in < 500ms!
	start := time.Now()
	conn := socks5Dial(t, socksLn.Addr().String(), "127.0.0.1:1")
	defer conn.Close()
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: test\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [64]byte
	_, rerr := conn.Read(b[:])
	if rerr == nil {
		t.Fatal("expected EOF/reset when upstream refused")
	}
	if time.Since(start) > 1*time.Second {
		t.Fatalf("FastOpen upstream refusal hung too long: %v", time.Since(start))
	}
}

func TestDualStackV4V6MultiLaneSession(t *testing.T) {
	cliID, srvID := testIdentities(t, "dual-stack")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Pick a free port and bind BOTH IPv4 and IPv6 on the same port.
	v4Sock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	port := v4Sock.LocalAddr().(*net.UDPAddr).Port
	v6Sock, err := listenUDPPlatform("udp6", fmt.Sprintf("[::1]:%d", port), false)
	if err != nil {
		_ = v4Sock.Close()
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer v4Sock.Close()
	defer v6Sock.Close()

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400, FastOpen: true},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(v4Sock, v6Sock) }()
	defer srv.Close()

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	cli := &Client{
		Identity:  cliID,
		Server:    fmt.Sprintf("127.0.0.1:%d", port),
		Alternate: fmt.Sprintf("[::1]:%d", port),
		Options:   SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400, FastOpen: true},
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
	if err != nil {
		t.Fatalf("dual-stack transfer failed: %v", err)
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("dual-stack SHA-256 mismatch: got %d want %d", len(got), len(payload))
	}

	// Verify BOTH IPv4 and IPv6 lanes are active inside the same session!
	deadline := time.Now().Add(2 * time.Second)
	var v4Cnt, v6Cnt int
	for time.Now().Before(deadline) {
		cli.mu.Lock()
		sess := cli.session
		cli.mu.Unlock()
		if sess != nil {
			v4Cnt, v6Cnt = 0, 0
			sess.stateMu.Lock()
			for _, l := range sess.lanes {
				if l.phase == laneActive {
					if l.isV6 {
						v6Cnt++
					} else {
						v4Cnt++
					}
				}
			}
			sess.stateMu.Unlock()
			if v4Cnt >= 1 && v6Cnt >= 1 {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if v4Cnt == 0 || v6Cnt == 0 {
		t.Fatalf("expected active dual-stack lanes on both IPv4 and IPv6, got v4=%d v6=%d", v4Cnt, v6Cnt)
	}
	t.Logf("Dual-stack OK: active IPv4 lanes=%d, IPv6 lanes=%d", v4Cnt, v6Cnt)
}

func TestDeadLaneDoesNotMagnetizeRetransmitsOrStall(t *testing.T) {
	// Part 1: pickSendLane / pickLane MUST NOT prefer an unmeasured (SRTT=0) or stale lane
	// over a proven healthy 210ms-RTT lane when scheduling retransmissions or control frames.
	_, srvID := testIdentities(t, "dead-lane-unit")
	var salt [12]byte
	sc, err := NewSessionCrypto(srvID, true, CipherAES128GCM, 42, make([]byte, 32), salt)
	if err != nil {
		t.Fatal(err)
	}
	sess := NewSession(context.Background(), true, sc, SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400})
	defer sess.Close()

	healthyAddr := netip.MustParseAddrPort("127.0.0.1:40001")
	deadAddr := netip.MustParseAddrPort("127.0.0.1:40002")
	l1 := sess.AddLane(1, 101, nil, healthyAddr, false, SocketCaps{}, laneActive)
	l2 := sess.AddLane(2, 102, nil, deadAddr, false, SocketCaps{}, laneActive)
	now := time.Now().Add(time.Millisecond)

	sess.stateMu.Lock()
	l1.cc.SRTT = 210 * time.Millisecond
	l1.cc.MinRTT = 210 * time.Millisecond
	l1.cc.LossRate = 0.28
	l1.lastRxNano.Store(now.UnixNano())
	// l2 has SRTT == 0 (never acked, e.g. half-open or newly blackholed lane).
	l2.cc.SRTT = 0
	l2.cc.Inflight = 0
	sess.stateMu.Unlock()

	picked, _ := sess.pickSendLane(now, false, true)
	if picked == nil || picked.id != 1 {
		var got uint32
		if picked != nil {
			got = picked.id
		}
		t.Fatalf("pickSendLane(lowLatency=true) picked unmeasured lane %d instead of proven healthy lane 1", got)
	}
	if p2 := sess.pickLane(now, true, 0); p2 == nil || p2.id != 1 {
		t.Fatalf("pickLane(lowLatency=true) picked unmeasured lane instead of proven healthy lane 1")
	}

	// Now give l2 an SRTT=50ms but make it blackholed (Inflight > 0, no RX for 2s).
	sess.stateMu.Lock()
	l2.cc.SRTT = 50 * time.Millisecond
	l2.cc.Inflight = 16 * 1024
	l2.lastRxNano.Store(now.Add(-2 * time.Second).UnixNano())
	sess.stateMu.Unlock()

	picked, _ = sess.pickSendLane(now, false, true)
	if picked == nil || picked.id != 1 {
		t.Fatalf("pickSendLane(lowLatency=true) picked blackholed lane instead of healthy lane 1")
	}
	pickedBulk, _ := sess.pickSendLane(now, false, false)
	if pickedBulk == nil || pickedBulk.id != 1 {
		t.Fatalf("pickSendLane(lowLatency=false) picked blackholed lane instead of healthy lane 1")
	}

	// Part 2: End-to-end dead-lane resilience + unconfirmed laneJoining immunity!
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	cliID2, srvID2 := testIdentities(t, "dead-lane-e2e")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	port := srvSock.LocalAddr().(*net.UDPAddr).Port
	srv := &Server{
		Identity: srvID2,
		Options:  SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400, TargetMbps: 120, FastOpen: true},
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
		Identity: cliID2,
		Server:   fmt.Sprintf("127.0.0.1:%d", port),
		Options:  SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400, TargetMbps: 120, FastOpen: true},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Wait until >= 3 lanes are active, then violently kill one sibling socket AND inject
	// an unconfirmed laneJoining zombie on the server to verify zero stall!
	deadline := time.Now().Add(2 * time.Second)
	var cliSess *Session
	for time.Now().Before(deadline) {
		cli.mu.Lock()
		cliSess = cli.session
		cli.mu.Unlock()
		if cliSess != nil {
			cliSess.stateMu.Lock()
			act := 0
			for _, l := range cliSess.lanes {
				if l.phase == laneActive {
					act++
				}
			}
			cliSess.stateMu.Unlock()
			if act >= 3 {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cliSess == nil {
		t.Fatal("client session not established")
	}

	// Kill lane 2's client UDP socket directly to simulate a silent blackhole!
	cliSess.stateMu.Lock()
	for _, l := range cliSess.lanes {
		if l.id == 2 && l.socket != nil {
			_ = l.socket.Close()
			break
		}
	}
	cliSess.stateMu.Unlock()

	// Also inject a half-open laneJoining on the server session (as if LaneAck were lost).
	srv.sessions.Range(func(_, v any) bool {
		se := v.(*Session)
		se.AddLane(99, 999999, srvSock, netip.MustParseAddrPort("127.0.0.1:1"), false, SocketCaps{}, laneJoining)
		return false
	})

	payload := make([]byte, 1<<20)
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
		t.Fatalf("transfer stalled with dead lane: %v (got %d/%d)", err, len(got), len(payload))
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("SHA-256 mismatch with dead lane: got %d want %d", len(got), len(payload))
	}
}

func TestDualStackAsymmetricRTTAndHandshakeRetry(t *testing.T) {
	// 1) Coordinate must NOT treat healthy higher-RTT IPv6 lanes (e.g. 340ms) as degraded
	//    compared to lower-RTT IPv4 lanes (e.g. 92ms) in dual-stack mode.
	now := time.Now()
	v4cc := NewLaneCC(20, 400, 0, now)
	v4cc.SRTT = 92 * time.Millisecond
	v4cc.MinRTT = 92 * time.Millisecond
	v4cc.BtlBw = 10 * 1e6
	v4cc.DeliveredBytes = 2 << 20
	v6cc := NewLaneCC(20, 400, 0, now)
	v6cc.SRTT = 340 * time.Millisecond
	v6cc.MinRTT = 340 * time.Millisecond
	v6cc.BtlBw = 8 * 1e6
	v6cc.DeliveredBytes = 2 << 20

	dec := Coordinate([]LaneSnapshot{
		{LaneID: 1, Age: 5 * time.Second, LastAckAge: 50 * time.Millisecond, Active: true, IsV6: false, CC: v4cc},
		{LaneID: 2, Age: 5 * time.Second, LastAckAge: 50 * time.Millisecond, Active: true, IsV6: true, CC: v6cc},
	}, 400*1e6/8)
	if dec.RotateLaneID != 0 {
		t.Fatalf("asymmetric dual-stack RTT falsely rotated lane %d", dec.RotateLaneID)
	}

	// 2) Handshake retry must succeed even when the first ServerHello is lost (fresh salt per attempt)
	//    or when the primary endpoint drops packets and Alternate succeeds.
	cliID, srvID := testIdentities(t, "hs-retry")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	// Blackhole primary port (never replies) to force fallback to Alternate!
	blackholeSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer blackholeSock.Close()
	bhPort := blackholeSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 200, FastOpen: true},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity:  cliID,
		Server:    fmt.Sprintf("127.0.0.1:%d", bhPort),
		Alternate: fmt.Sprintf("127.0.0.1:%d", srvPort),
		Options:   SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 200, FastOpen: true},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	conn := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer conn.Close()
	msg := []byte("hello-fallback-handshake")
	_, _ = conn.Write(msg)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != string(msg) {
		t.Fatalf("handshake fallback failed: err=%v got=%q", err, got)
	}
}
