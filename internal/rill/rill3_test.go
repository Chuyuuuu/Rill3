package rill

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// 1. SIMD GF(256) bit-for-bit verification (NEON / AVX2 / SSSE3 vs scalar table).
func TestRill3_SIMDGf256ExactParity(t *testing.T) {
	lengths := []int{0, 1, 7, 15, 16, 17, 31, 32, 33, 64, 127, 128, 1400}
	for _, n := range lengths {
		src := make([]byte, n)
		base := make([]byte, n)
		_, _ = rand.Read(src)
		_, _ = rand.Read(base)

		for c := 0; c < 256; c++ {
			coeff := byte(c)
			// Verify gfMulAdd
			got := append([]byte(nil), base...)
			want := append([]byte(nil), base...)
			gfMulAdd(got, src, coeff)
			if coeff != 0 {
				row := &gfMulTable[coeff]
				for i := range want {
					want[i] ^= row[src[i]]
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("gfMulAdd mismatch len=%d coeff=%d", n, coeff)
			}

			// Verify gfScale
			gotS := append([]byte(nil), src...)
			wantS := append([]byte(nil), src...)
			gfScale(gotS, coeff)
			row := &gfMulTable[coeff]
			for i := range wantS {
				wantS[i] = row[wantS[i]]
			}
			if !bytes.Equal(gotS, wantS) {
				t.Fatalf("gfScale mismatch len=%d coeff=%d", n, coeff)
			}
		}
	}
}

// 2. Official RFC 9001 Appendix A.1 / A.2 QUIC v1 Initial Key Derivation & Seal/Open verification.
func TestRill3_RFC9001AppendixAOfficialVectors(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	cliKeys, srvKeys, err := DeriveQUICv1InitialKeys(dcid)
	if err != nil {
		t.Fatal(err)
	}
	wantCliIV, _ := hex.DecodeString("fa044b2f42a3fd3b46fb255c")
	if !bytes.Equal(cliKeys.IV[:], wantCliIV) {
		t.Fatalf("RFC 9001 A.1 client IV mismatch: got %x want %x", cliKeys.IV[:], wantCliIV)
	}
	// Verify client HP key matches RFC 9001 Appendix A.1 (9f50449e04a0e810283a1e9933adedd2).
	wantHPKey, _ := hex.DecodeString("9f50449e04a0e810283a1e9933adedd2")
	refHP, err := aes.NewCipher(wantHPKey)
	if err != nil {
		t.Fatal(err)
	}
	var gotBlock, wantBlock [16]byte
	cliKeys.HP.Encrypt(gotBlock[:], make([]byte, 16))
	refHP.Encrypt(wantBlock[:], make([]byte, 16))
	if gotBlock != wantBlock {
		t.Fatalf("RFC 9001 A.1 client HP key mismatch: got %x want %x", gotBlock, wantBlock)
	}

	// Verify RFC 9001 SealQUICInitial / OpenQUICInitial round-trip across pnLen = 1..4 and exact padding.
	payload := appendQUICCryptoFrame(nil, 0, []byte("hello-rfc9001-quic-v1"))
	for _, pnLen := range []int{1, 2, 3, 4} {
		pkt, err := cliKeys.SealQUICInitial(dcid, []byte{1, 2, 3, 4}, nil, uint32(pnLen*17), pnLen, payload, quicMimicDatagramSize)
		if err != nil {
			t.Fatalf("SealQUICInitial pnLen=%d: %v", pnLen, err)
		}
		if len(pkt) != quicMimicDatagramSize {
			t.Fatalf("pnLen=%d len=%d want %d", pnLen, len(pkt), quicMimicDatagramSize)
		}
		parsed, err := cliKeys.OpenQUICInitial(pkt)
		if err != nil {
			t.Fatalf("OpenQUICInitial pnLen=%d: %v", pnLen, err)
		}
		if parsed.PN != uint64(pnLen*17) || !bytes.Equal(parsed.DCID, dcid) {
			t.Fatalf("pnLen=%d parsed mismatch: pn=%d dcid=%x", pnLen, parsed.PN, parsed.DCID)
		}
		cks, err := extractQUICCryptoFrames(parsed.Payload)
		if err != nil || len(cks) != 1 || string(cks[0].data) != "hello-rfc9001-quic-v1" {
			t.Fatalf("pnLen=%d crypto frame mismatch: %+v err=%v", pnLen, cks, err)
		}
		// Wrong direction key must fail AEAD authentication.
		if _, err := srvKeys.OpenQUICInitial(pkt); err == nil {
			t.Fatalf("server keys unexpectedly opened client Initial")
		}
	}
	_ = srvKeys
}

// 3. Post-Quantum 1-RTT Hybrid Auth (Ed25519 + X25519 + ML-KEM-768) & Multi-User Isolation.
func TestRill3_PostQuantumHybridAndMultiUserIsolation(t *testing.T) {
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
	aliceSrv, err := ring.AddPeer("alice", srvPriv, alicePub, "")
	if err != nil {
		t.Fatal(err)
	}
	bobSrv, err := ring.AddPeer("bob", srvPriv, bobPub, "")
	if err != nil {
		t.Fatal(err)
	}

	// Test every Chrome ECH length (144, 176, 208, 240).
	for _, echLen := range validECHPayloadLens {
		cliEphem, _ := ecdh.X25519().GenerateKey(rand.Reader)
		dk, _ := mlkem.GenerateKey768()
		ech, err := aliceCli.SealHybridInit(cliEphem, dk, CipherAES128GCM, 4, HybridFlagPQ, 0, 1, 0, 1, echLen)
		if err != nil {
			t.Fatalf("SealHybridInit(%d): %v", echLen, err)
		}
		if len(ech) != echLen {
			t.Fatalf("ECH len=%d want %d", len(ech), echLen)
		}
		// Bob's server identity MUST NOT decrypt Alice's handshake!
		if _, err := bobSrv.OpenHybridInit(ech, cliEphem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()); err == nil {
			t.Fatal("Bob's isolated identity unexpectedly opened Alice's HybridInit!")
		}
		hi, matchedID, err := ring.OpenHybridInit(ech, cliEphem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes())
		if err != nil || matchedID != aliceSrv {
			t.Fatalf("MultiIdentity failed to match Alice: err=%v", err)
		}

		srvEphem, _ := ecdh.X25519().GenerateKey(rand.Reader)
		sealedReply, ct, srvPQ, err := matchedID.SealHybridReply(hi, srvEphem, CipherAES128GCM, HybridFlagPQ, 0x11223344, 1, 0x55667788, 1, 1225)
		if err != nil {
			t.Fatal(err)
		}
		if len(sealedReply) != 1225 {
			t.Fatalf("sealedReply len=%d want 1225", len(sealedReply))
		}
		// Bob's client identity MUST NOT open Alice's reply!
		if _, _, err := bobCli.OpenHybridReply(sealedReply, cliEphem.PublicKey().Bytes(), srvEphem.PublicKey().Bytes(), ct, dk); err == nil {
			t.Fatal("Bob unexpectedly opened Alice's HybridReply!")
		}
		hr, cliPQ, err := aliceCli.OpenHybridReply(sealedReply, cliEphem.PublicKey().Bytes(), srvEphem.PublicKey().Bytes(), ct, dk)
		if err != nil {
			t.Fatalf("Alice OpenHybridReply: %v", err)
		}
		if hr.SessionID != 0x11223344 || hr.LaneToken != 0x55667788 || !bytes.Equal(cliPQ, srvPQ) {
			t.Fatal("HybridReply fields or ML-KEM-768 shared secret mismatch")
		}

		// Tampering with ML-KEM ciphertext must fail verification!
		badCT := append([]byte(nil), ct...)
		badCT[0] ^= 0xFF
		if _, _, err := aliceCli.OpenHybridReply(sealedReply, cliEphem.PublicKey().Bytes(), srvEphem.PublicKey().Bytes(), badCT, dk); err == nil {
			t.Fatal("tampered ML-KEM ciphertext unexpectedly accepted")
		}

		srvPubObj, _ := ecdh.X25519().NewPublicKey(srvEphem.PublicKey().Bytes())
		cliPubObj, _ := ecdh.X25519().NewPublicKey(cliEphem.PublicKey().Bytes())
		cliX, _ := cliEphem.ECDH(srvPubObj)
		srvX, _ := srvEphem.ECDH(cliPubObj)
		cliMaster, cliSalt, err := DeriveHybridMasterSecret(aliceCli, cliX, cliPQ, cliEphem.PublicKey().Bytes(), srvEphem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes(), ct)
		if err != nil {
			t.Fatal(err)
		}
		srvMaster, srvSalt, err := DeriveHybridMasterSecret(aliceSrv, srvX, srvPQ, cliEphem.PublicKey().Bytes(), srvEphem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes(), ct)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cliMaster, srvMaster) || cliSalt != srvSalt {
			t.Fatal("Hybrid PQ master secret mismatch")
		}
	}
}

// 4. End-to-End CoverMimicQUIC (True RFC 9001 Chrome 2x1250B Initial + 0-RTT sibling joins + Active Probe Fallback).
func TestRill3_MimicQUICE2EChromeInitialAndActiveProbeFallback(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Mock HTTP/3 fallback server that replies with a recognizable QUIC Long Header carrying an 8B SCID.
	fbSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fbSock.Close()
	fbTag := []byte("REAL-HTTP3-SITE-REPLY")
	go func() {
		var buf [2048]byte
		for {
			n, from, rerr := fbSock.ReadFromUDPAddrPort(buf[:])
			if rerr != nil {
				return
			}
			if n >= quicMinInitialSize {
				reply := make([]byte, 64)
				reply[0] = 0xC3
				reply[1], reply[2], reply[3], reply[4] = 0, 0, 0, 1
				reply[5] = 0
				reply[6] = 8
				copy(reply[7:15], []byte{0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44})
				copy(reply[16:], fbTag)
				_, _ = fbSock.WriteToUDPAddrPort(reply, from)
			}
		}
	}()

	// Use MultiIdentity (with Identity == nil on Server) to prove multi-user MimicQUIC server works cleanly!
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
		Peers:        peers, // pure MultiIdentity server
		FallbackAddr: fbSock.LocalAddr().String(),
		Options:      SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400, Cover: CoverMimicQUIC, FastOpen: true},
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

	// DPI inspection: decrypt captured Client Initial flights using ONLY the public RFC 9001 Initial salt!
	proxy.mu.Lock()
	c2s := append([]capturedPkt(nil), proxy.c2sPkts...)
	proxy.mu.Unlock()

	type dcidGroup struct {
		chunks []quicCryptoChunk
		sizes  []int
	}
	groups := make(map[string]*dcidGroup)
	for _, cp := range c2s {
		pkt := cp.data
		if len(pkt) >= quicMinInitialSize && pkt[0]&0xF0 == 0xC0 {
			dcid, _, _, _, _, perr := ParseQUICInitialHeader(pkt)
			if perr != nil {
				continue
			}
			cliKeys, _, kerr := DeriveQUICv1InitialKeys(dcid)
			if kerr != nil {
				continue
			}
			parsed, oerr := cliKeys.OpenQUICInitial(pkt)
			if oerr != nil {
				t.Fatalf("DPI could not decrypt MimicQUIC Initial with public RFC 9001 salt: %v", oerr)
			}
			cks, cerr := extractQUICCryptoFrames(parsed.Payload)
			if cerr != nil {
				t.Fatalf("extractQUICCryptoFrames: %v", cerr)
			}
			key := string(dcid)
			g := groups[key]
			if g == nil {
				g = &dcidGroup{}
				groups[key] = g
			}
			g.chunks = append(g.chunks, cks...)
			g.sizes = append(g.sizes, len(pkt))
		}
	}
	if len(groups) < 2 {
		t.Fatalf("expected >=2 distinct Chrome QUIC Initial flights (primary + sibling joins), got %d", len(groups))
	}
	validMain := 0
	validJoin := 0
	for _, g := range groups {
		for _, sz := range g.sizes {
			if sz != quicMimicDatagramSize {
				t.Fatalf("Chrome Initial datagram size=%d want %d", sz, quicMimicDatagramSize)
			}
		}
		chBytes, ok := reassembleCryptoStream(g.chunks)
		if !ok {
			continue
		}
		ch, err := ParseChromeTLSClientHello(chBytes)
		if err != nil {
			t.Fatalf("DPI failed to parse TLS 1.3 ClientHello inside MimicQUIC Initial: %v", err)
		}
		if ch.ServerName != "www.apple.com" || len(ch.EK) != HybridKEMEKSize || len(ch.EphC) != HybridX25519Size || !isValidECHPayloadLen(len(ch.ECHPayload)) {
			t.Fatalf("unexpected Chrome CH fields: sni=%q ek=%d eph=%d ech=%d", ch.ServerName, len(ch.EK), len(ch.EphC), len(ch.ECHPayload))
		}
		if ch.HasPSK {
			validJoin++
		} else {
			validMain++
		}
	}
	if validMain < 1 || validJoin < 1 {
		t.Fatalf("expected valid main (%d) and 0-RTT PSK sibling join (%d) Chrome Initials", validMain, validJoin)
	}

	// Active stranger probe test: send a genuine Chrome QUIC Initial with unauthorized ECH to server port!
	stranger, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srvPort})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	sEphem, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sDK, _ := mlkem.GenerateKey768()
	var fakeECH [echPayloadLen176]byte
	var sDCID [8]byte
	_, _ = rand.Read(fakeECH[:])
	_, _ = rand.Read(sDCID[:])
	sFlight, err := BuildMimicQUICClientFlight("www.apple.com", sDCID[:], sEphem.PublicKey().Bytes(), sDK.EncapsulationKey().Bytes(), fakeECH[:], false, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range sFlight {
		_, _ = stranger.Write(d)
	}
	_ = stranger.SetReadDeadline(time.Now().Add(2 * time.Second))
	var fbResp [256]byte
	n, err := stranger.Read(fbResp[:])
	if err != nil {
		t.Fatalf("stranger active probe did not receive fallback HTTP/3 reply: %v", err)
	}
	if !bytes.Contains(fbResp[:n], fbTag) {
		t.Fatalf("stranger fallback reply mismatch: got %q", fbResp[:n])
	}
}

// 5. Strict RFC 9000 Section 8.1 3x Anti-Amplification + >=8B SCID Address Validation on FallbackRelay.
func TestRill3_FallbackStrict3xAntiAmplificationAndSCIDValidation(t *testing.T) {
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
}

// 6. Exact-SACK Passive Drop-Window Detection, Peer Sync, Pad-Up / Split-Down & E2E Avoidance.
func TestRill3_PassiveDropWindowDetectionAndE2EAvoidance(t *testing.T) {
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

// 7. CC v3: Forward OWD Reverse-Queue Immunity, 40% Pure-Adaptive Loss, Shared OWD Queue, & Dynamic QoSProfiler.
func TestRill3_CCv3_OWD_40PctLoss_SharedQueue_QoSProfiler(t *testing.T) {
	// Subtest A: Reverse-path 200ms congestion MUST NOT pollute forward OWD or trigger CCDrain!
	epoch := time.Now().Add(-10 * time.Second)
	now := epoch.Add(10 * time.Second)
	cc := NewLaneCC(40, 400, 0, now)
	cc.State = CCProbeBW
	const clockOffsetUS = int64(5_000_000) // arbitrary 5s peer clock offset
	const fwdPropUS = int64(25_000)        // flat 25ms forward delay

	for i := uint64(1); i <= 40; i++ {
		sentAt := now
		meta := SentPktMeta{
			PktNum:         i,
			SentAt:         sentAt,
			Bytes:          1200,
			DeliveredAtSnd: cc.DeliveredBytes,
			DeliveredTime:  cc.DeliveredTime,
			Round:          cc.Round,
		}
		cc.OnPacketSent(sentAt, i, 1200)
		// Reverse path jumps from 25ms to 225ms (+200ms reverse bufferbloat!) on packets 15..40,
		// while forward arrival timestamp stays completely flat at +25ms!
		revDelay := 25 * time.Millisecond
		if i >= 15 {
			revDelay = 225 * time.Millisecond
		}
		ackAt := sentAt.Add(25*time.Millisecond + revDelay)
		rxMonoUS := uint32(sentAt.Sub(epoch).Microseconds() + fwdPropUS + clockOffsetUS)
		cc.OnAckPacketOWD(ackAt, &meta, 0, true, rxMonoUS, epoch)
		cc.OnRoundTick(ackAt, false)
		now = now.Add(2 * time.Millisecond)
	}
	if cc.OneWayQueue > 5*time.Millisecond {
		t.Fatalf("reverse-path queue polluted forward OneWayQueue: %v (RTT QueueDelay=%v)", cc.OneWayQueue, cc.QueueDelay)
	}
	if cc.QueueDelay < 150*time.Millisecond {
		t.Fatalf("expected RTT QueueDelay >= 150ms from reverse congestion, got %v", cc.QueueDelay)
	}
	if cc.State == CCDrain {
		t.Fatalf("reverse-path congestion falsely triggered CCDrain despite flat forward OWD!")
	}

	// Subtest B: Pure-adaptive (TargetFloor=0) 40% random loss with flat forward OWD sustains high compensation!
	t0 := time.Now()
	ccLoss := NewLaneCC(60, 500, 0, t0)
	ccLoss.State = CCProbeBW
	ccLoss.BtlBw = 10 * 1e6 // 80 Mbps
	ccLoss.PacingRate = 10 * 1e6
	cur := t0
	var pn uint64
	for round := 0; round < 12; round++ {
		for k := 0; k < 25; k++ {
			pn++
			sentAt := cur
			meta := SentPktMeta{
				PktNum:         pn,
				SentAt:         sentAt,
				Bytes:          1200,
				DeliveredAtSnd: ccLoss.DeliveredBytes,
				DeliveredTime:  ccLoss.DeliveredTime,
				Round:          ccLoss.Round,
			}
			ccLoss.OnPacketSent(sentAt, pn, 1200)
			if k%5 < 2 { // exact 40% random loss
				ccLoss.OnPacketLost(&meta)
			} else {
				ackAt := sentAt.Add(50 * time.Millisecond)
				rxMono := uint32(sentAt.Sub(t0).Microseconds() + 25_000 + 1_000_000)
				ccLoss.OnAckPacketOWD(ackAt, &meta, 0, true, rxMono, t0)
			}
			cur = cur.Add(1500 * time.Microsecond)
		}
		ccLoss.OnRoundTick(cur.Add(50*time.Millisecond), false)
		cur = cur.Add(60 * time.Millisecond)
	}
	if ccLoss.State == CCPolicerLock {
		t.Fatalf("40%% pure random loss falsely tripped CCPolicerLock!")
	}
	if ccLoss.RandomLoss < 0.30 || ccLoss.PacingRate < ccLoss.BtlBw*1.35 {
		t.Fatalf("40%% pure-adaptive random loss under-compensated: RandomLoss=%.2f Pacing=%.1f BtlBw=%.1f",
			ccLoss.RandomLoss, ccLoss.PacingRate, ccLoss.BtlBw)
	}

	// Subtest C: Pairwise OWD covariance shared-buffered-queue detector!
	baseT := time.Now()
	laneA := NewLaneCC(40, 400, 0, baseT)
	laneB := NewLaneCC(40, 400, 0, baseT)
	laneC := NewLaneCC(40, 400, 0, baseT)
	laneA.MinRTT, laneB.MinRTT, laneC.MinRTT = 40*time.Millisecond, 40*time.Millisecond, 40*time.Millisecond
	laneA.hasOWD, laneB.hasOWD, laneC.hasOWD = true, true, true
	laneA.OneWayQueue, laneB.OneWayQueue, laneC.OneWayQueue = 45*time.Millisecond, 45*time.Millisecond, 45*time.Millisecond
	wave := []float64{5000, 15000, 30000, 45000, 60000, 45000, 25000, 10000, 35000, 55000}
	uncorr := []float64{55000, 5000, 50000, 10000, 5000, 60000, 15000, 45000, 5000, 10000}
	for i := range wave {
		ts := baseT.Add(time.Duration(i) * 30 * time.Millisecond).UnixNano()
		laneA.owdHist[i] = owdPoint{atNS: ts, qUS: wave[i]}
		laneB.owdHist[i] = owdPoint{atNS: ts + int64(5*time.Millisecond), qUS: wave[i] * 0.95}
		laneC.owdHist[i] = owdPoint{atNS: ts, qUS: uncorr[i]}
	}
	laneA.owdHistN, laneB.owdHistN, laneC.owdHistN = len(wave), len(wave), len(wave)

	decCorr := Coordinate([]LaneSnapshot{
		{LaneID: 1, Active: true, Age: 5 * time.Second, CC: laneA},
		{LaneID: 2, Active: true, Age: 5 * time.Second, CC: laneB},
	}, 400*1e6/8)
	if !decCorr.SharedQueue {
		t.Fatal("Coordinate failed to detect correlated shared OWD queue between Lane A and Lane B")
	}
	decUncorr := Coordinate([]LaneSnapshot{
		{LaneID: 1, Active: true, Age: 5 * time.Second, CC: laneA},
		{LaneID: 3, Active: true, Age: 5 * time.Second, CC: laneC},
	}, 400*1e6/8)
	if decUncorr.SharedQueue {
		t.Fatal("Coordinate falsely flagged uncorrelated OWD lanes as SharedQueue")
	}

	// Subtest D: QoSProfiler online ISP threshold learning!
	qp := NewQoSProfiler(32<<20, 24*time.Second)
	qp.RecordThrottle(2<<20, 6*time.Second)
	qp.RecordThrottle(2<<20+256<<10, 7*time.Second)
	bq, tq := qp.Quotas()
	if bq < 1400<<10 || bq > 2<<20 {
		t.Fatalf("QoSProfiler learned byteQuota=%d out of expected [1.4MiB..2MiB]", bq)
	}
	if tq < 4*time.Second || tq > 6*time.Second {
		t.Fatalf("QoSProfiler learned timeQuota=%v out of expected [4s..6s]", tq)
	}
	for range 4 {
		qp.RecordCleanRotation()
	}
	bq2, _ := qp.Quotas()
	if bq2 <= bq {
		t.Fatalf("QoSProfiler did not relax after 4 clean rotations: before=%d after=%d", bq, bq2)
	}
}

// 8. Dual-Track Fountain RLNC (Coded-ARQ) + Decayed-Recent-Bytes SRPT Interactive Preemption.
func TestRill3_DualTrackFountainCodedARQAndSRPT(t *testing.T) {
	// Subtest A: Fountain Coded-ARQ heals two distinct lost packets without raw retransmit!
	enc := NewFecEncoderWithWindow(0.0, 12)
	dec := NewFecDecoder()

	orig := make(map[uint32][]byte)
	for i := 1; i <= 10; i++ {
		body := make([]byte, 300+i*17)
		_, _ = rand.Read(body)
		sid, _ := enc.AddSource(body)
		orig[sid] = body
		if sid == 3 || sid == 7 {
			continue // drop symbols 3 and 7!
		}
		dec.OnSource(sid, body, func(uint32, []byte) {})
	}
	if !enc.Contains(3) || !enc.Contains(7) {
		t.Fatal("expected symbols 3 and 7 still in RLNC encoder window")
	}

	recovered := make(map[uint32][]byte)
	for _, lostID := range []uint32{3, 7} {
		base, winLen, seed, repair, ok := enc.BuildCodedRetx(lostID, 1200)
		if !ok {
			t.Fatalf("BuildCodedRetx(%d) failed", lostID)
		}
		dec.OnRepair(base, winLen, seed, repair, func(symID uint32, body []byte) {
			recovered[symID] = append([]byte(nil), body...)
		})
	}
	for _, lostID := range []uint32{3, 7} {
		if !bytes.Equal(recovered[lostID], orig[lostID]) {
			t.Fatalf("Coded-ARQ failed to recover lost symbol %d", lostID)
		}
	}

	// Subtest B: SRPT scheduling prioritizes low-volume interactive stream ahead of saturated bulk stream!
	cliID, _ := testIdentities(t, "srpt")
	sc, err := NewSessionCrypto(cliID, false, CipherAES128GCM, 1, make([]byte, 32), [12]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sess := NewSession(context.Background(), false, sc, SessionOptions{Lanes: 1})
	defer sess.Close()

	bulk := newStream(sess, 1, true)
	inter := newStream(sess, 3, true)
	bulk.recentBytes = 512 << 10 // heavy bulk flow
	bulk.lastDecayAt = time.Now()
	_, _ = bulk.Write(bytes.Repeat([]byte{'B'}, 4000))
	_, _ = inter.Write(bytes.Repeat([]byte{'I'}, 500))

	sess.streamMu.Lock()
	sess.streams[1], sess.streams[3] = bulk, inter
	sess.streamOrder = []*Stream{bulk, inter} // bulk sits FIRST in round-robin order!
	sess.streamMu.Unlock()

	_, items, isInteractive := sess.packStreams(nil, nil, 540, time.Now())
	if len(items) == 0 || items[0].streamID != inter.id {
		t.Fatalf("SRPT failed to preempt bulk stream: got items=%+v", items)
	}
	if !isInteractive {
		t.Fatal("expected single interactive stream chunk to be marked isInteractive=true")
	}
}

// 9. Genuine Kernel TLS 1.3 REALITY TCP Rail: UDP-Blocked Standalone + Cross-Protocol Aggregation + Active Probe Fallback.
func TestRill3_RealityTCPRailStandalone_CrossProtocolAgg_AndActiveFallback(t *testing.T) {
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

	// Subtest C: Active stranger TLS ClientHello probe -> transparently spliced to mockHTTPS!
	probeConn, err := net.DialTimeout("tcp4", realityLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer probeConn.Close()
	_ = probeConn.SetDeadline(time.Now().Add(2 * time.Second))
	sEphem, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sDK, _ := mlkem.GenerateKey768()
	var fakeECH [echPayloadLen144]byte
	_, _ = rand.Read(fakeECH[:])
	strangerCH, err := BuildChromeTLSClientHello("www.apple.com", sEphem.PublicKey().Bytes(), sDK.EncapsulationKey().Bytes(), fakeECH[:], false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeTLSRecord(probeConn, tlsRecHandshake, strangerCH); err != nil {
		t.Fatal(err)
	}
	gotProbe, err := io.ReadAll(probeConn)
	if err != nil {
		t.Fatalf("stranger REALITY probe read failed: %v", err)
	}
	if !bytes.Equal(gotProbe, mockReply) {
		t.Fatalf("stranger REALITY fallback reply mismatch: got %q want %q", gotProbe, mockReply)
	}
}

// 10. High-Fidelity Fake-TCP Rail: SYN-ISN HMAC Auth, RFC 5961 Blind RST Mitigation & GSO/GRO Re-Framing.
func TestRill3_FakeTCPSynHmacRFC5961AndGSOGROCoalescing(t *testing.T) {
	cliID, srvID := testIdentities(t, "faketcp-1")
	otherCli, _ := testIdentities(t, "faketcp-other")

	now := time.Now()
	isn := cliID.ComputeFakeTCPSynISN(now)
	if !srvID.VerifyFakeTCPSynISN(isn, now) {
		t.Fatal("valid SYN-ISN HMAC rejected")
	}
	if !srvID.VerifyFakeTCPSynISN(isn, now.Add(2*time.Minute)) {
		t.Fatal("SYN-ISN within +2m skew window rejected")
	}
	if srvID.VerifyFakeTCPSynISN(isn, now.Add(10*time.Minute)) {
		t.Fatal("expired SYN-ISN (+10m) unexpectedly accepted")
	}
	if srvID.VerifyFakeTCPSynISN(otherCli.ComputeFakeTCPSynISN(now), now) {
		t.Fatal("unauthorized identity SYN-ISN unexpectedly accepted")
	}

	local := netip.MustParseAddrPort("10.0.0.1:41234")
	remote := netip.MustParseAddrPort("198.51.100.10:443")

	var mu sync.Mutex
	var wireOut [][]byte
	txFlow := NewFakeTCPFlow(local, remote, 1000, 5000, func(b []byte) error {
		mu.Lock()
		wireOut = append(wireOut, append([]byte(nil), b...))
		mu.Unlock()
		return nil
	})

	var challengeCh = make(chan []byte, 4)
	rxFlow := NewFakeTCPFlow(remote, local, 5000, 1000, func(b []byte) error {
		challengeCh <- append([]byte(nil), b...)
		return nil
	})

	// GSO multi-record batching: coalesce 3 Rill datagrams into 1 Fake-TCP segment!
	p1 := []byte("rill-datagram-alpha-0001")
	p2 := []byte("rill-datagram-beta-0000002")
	p3 := []byte("rill-datagram-gamma-000000003")
	if err := txFlow.SendTLSFramed(p1, p2, p3); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	rawSeg := wireOut[0]
	mu.Unlock()

	// Split the single TCP payload across two arbitrary fragments to simulate TCP re-segmentation / GRO partial boundary!
	parsed, err := ParseFakeTCPSegment(rawSeg)
	if err != nil {
		t.Fatal(err)
	}
	splitAt := len(parsed.Payload) / 2
	segA := MarshalFakeTCPSegment(local.Addr(), remote.Addr(), FakeTCPSegment{
		SrcPort: local.Port(), DstPort: remote.Port(), Seq: parsed.Seq, Ack: parsed.Ack,
		Flags: tcpFlagACK, Payload: parsed.Payload[:splitAt],
	})
	segB := MarshalFakeTCPSegment(local.Addr(), remote.Addr(), FakeTCPSegment{
		SrcPort: local.Port(), DstPort: remote.Port(), Seq: parsed.Seq + uint32(splitAt), Ack: parsed.Ack,
		Flags: tcpFlagACK | tcpFlagPSH, Payload: parsed.Payload[splitAt:],
	})
	gotA, _, err := rxFlow.OnInboundSegment(segA)
	if err != nil {
		t.Fatal(err)
	}
	gotB, _, err := rxFlow.OnInboundSegment(segB)
	if err != nil {
		t.Fatal(err)
	}
	gotAll := append(gotA, gotB...)
	if len(gotAll) != 3 || !bytes.Equal(gotAll[0], p1) || !bytes.Equal(gotAll[1], p2) || !bytes.Equal(gotAll[2], p3) {
		t.Fatalf("GSO/GRO TLS record re-framing mismatch: got %d packets", len(gotAll))
	}

	// RFC 5961 Blind RST defense:
	// 1) Out-of-window forged RST -> RstDrop, flow survives!
	outWinRst := MarshalFakeTCPSegment(local.Addr(), remote.Addr(), FakeTCPSegment{
		SrcPort: local.Port(), DstPort: remote.Port(), Seq: 1000 + 50_000_000, Flags: tcpFlagRST,
	})
	_, v1, err := rxFlow.OnInboundSegment(outWinRst)
	if err != nil || v1 != RstDrop {
		t.Fatalf("out-of-window RST verdict=%v err=%v want RstDrop", v1, err)
	}

	// 2) In-window non-exact SEQ forged RST -> RstChallengeAck, emits Challenge ACK, flow survives!
	curRcvNxt := uint32(1000 + len(parsed.Payload))
	inWinRst := MarshalFakeTCPSegment(local.Addr(), remote.Addr(), FakeTCPSegment{
		SrcPort: local.Port(), DstPort: remote.Port(), Seq: curRcvNxt + 1200, Flags: tcpFlagRST,
	})
	_, v2, err := rxFlow.OnInboundSegment(inWinRst)
	if err != nil || v2 != RstChallengeAck {
		t.Fatalf("in-window non-exact RST verdict=%v err=%v want RstChallengeAck", v2, err)
	}
	select {
	case chRaw := <-challengeCh:
		chSeg, perr := ParseFakeTCPSegment(chRaw)
		if perr != nil || chSeg.Flags != tcpFlagACK || chSeg.Ack != curRcvNxt {
			t.Fatalf("invalid Challenge ACK: %+v err=%v", chSeg, perr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("expected Challenge ACK to be emitted for in-window forged RST")
	}

	// 3) Exact expected SEQ RST -> RstAcceptClose!
	exactRst := MarshalFakeTCPSegment(local.Addr(), remote.Addr(), FakeTCPSegment{
		SrcPort: local.Port(), DstPort: remote.Port(), Seq: curRcvNxt, Flags: tcpFlagRST,
	})
	_, v3, err := rxFlow.OnInboundSegment(exactRst)
	if err != nil || v3 != RstAcceptClose {
		t.Fatalf("exact SEQ RST verdict=%v err=%v want RstAcceptClose", v3, err)
	}
}

// 11. ECMP Winner Pinning, Bad-Path Quarantine & Hunting, Zero QoSProfiler Poisoning, and Multi-Tail Fast-Track FEC.
func TestRill3_ECMPWinnerPinningBadPathHuntingAndTailFEC(t *testing.T) {
	now := time.Now()
	// Simulate CN<->France ECMP divergence: 2 gold 0%-loss lanes + 4 bad 50-65%-loss lanes.
	// Old median-based logic failed here because medLoss=0.55!
	gold1 := NewLaneCC(20, 400, 0, now)
	gold1.SRTT, gold1.MinRTT = 200*time.Millisecond, 200*time.Millisecond
	gold1.BtlBw, gold1.PacingRate, gold1.LastDelivBW = 15*1e6, 15*1e6, 15*1e6
	gold1.FastDecided, gold1.FastLoss, gold1.LossRate = 100, 0.002, 0.002
	gold1.DeliveredBytes = 2 << 20

	gold2 := NewLaneCC(20, 400, 0, now)
	gold2.SRTT, gold2.MinRTT = 202*time.Millisecond, 202*time.Millisecond
	gold2.BtlBw, gold2.PacingRate, gold2.LastDelivBW = 14*1e6, 14*1e6, 14*1e6
	gold2.FastDecided, gold2.FastLoss, gold2.LossRate = 90, 0.005, 0.005
	gold2.DeliveredBytes = 2 << 20

	makeBad := func(loss float64) *LaneCC {
		c := NewLaneCC(20, 400, 0, now)
		c.SRTT, c.MinRTT = 205*time.Millisecond, 205*time.Millisecond
		c.BtlBw, c.PacingRate, c.LastDelivBW = 3*1e6, 8*1e6, 3*1e6
		c.FastDecided, c.FastLoss, c.LossRate, c.RandomLoss = 40, loss, loss, loss
		c.FecRatio = 0.40
		c.DeliveredBytes = 128 << 10
		return c
	}
	bad1, bad2, bad3, bad4 := makeBad(0.48), makeBad(0.55), makeBad(0.62), makeBad(0.50)

	snaps := []LaneSnapshot{
		{LaneID: 1, Active: true, Idle: false, Age: 5 * time.Second, LastAckAge: 50 * time.Millisecond, CC: gold1},
		{LaneID: 2, Active: true, Idle: false, Age: 5 * time.Second, LastAckAge: 50 * time.Millisecond, CC: gold2},
		{LaneID: 3, Active: true, Idle: false, Age: 2 * time.Second, LastAckAge: 50 * time.Millisecond, CC: bad1},
		{LaneID: 4, Active: true, Idle: false, Age: 2 * time.Second, LastAckAge: 50 * time.Millisecond, CC: bad2},
		{LaneID: 5, Active: true, Idle: false, Age: 2 * time.Second, LastAckAge: 50 * time.Millisecond, CC: bad3},
		{LaneID: 6, Active: true, Idle: false, Age: 2 * time.Second, LastAckAge: 50 * time.Millisecond, CC: bad4},
	}
	dec := Coordinate(snaps, 400*1e6/8)
	if dec.RotateLaneID != 5 || !dec.RotateECMP || dec.RotateQoS {
		t.Fatalf("expected worst ECMP lane 5 rotated with RotateECMP=true RotateQoS=false, got %+v", dec)
	}
	if gold1.Quarantined || gold2.Quarantined {
		t.Fatal("gold 0%-loss winner lanes must NEVER be quarantined")
	}
	if !bad1.Quarantined || !bad2.Quarantined || !bad3.Quarantined || !bad4.Quarantined {
		t.Fatal("all 4 high-loss ECMP outlier lanes must be quarantined while clean winners exist")
	}
	if dec.RecommendedFec > 0.05 {
		t.Fatalf("quarantined bad ECMP lanes polluted RecommendedFec: got %.2f (want ~0)", dec.RecommendedFec)
	}

	// Verify Clean-Lane-First scheduling in pickSendLane prefers gold1/gold2 over bad ECMP lanes!
	_, srvID := testIdentities(t, "ecmp-pick")
	sc, err := NewSessionCrypto(srvID, true, CipherAES128GCM, 99, make([]byte, 32), [12]byte{})
	if err != nil {
		t.Fatal(err)
	}
	sess := NewSession(context.Background(), true, sc, SessionOptions{Lanes: 4, InitialMbps: 80, MaxMbps: 400})
	defer sess.Close()
	lGold := sess.AddLane(1, 1001, nil, netip.MustParseAddrPort("127.0.0.1:41001"), false, SocketCaps{}, laneActive)
	lBad := sess.AddLane(2, 1002, nil, netip.MustParseAddrPort("127.0.0.1:41002"), false, SocketCaps{}, laneActive)
	sess.stateMu.Lock()
	lGold.cc = gold1
	lGold.cc.NextSend = now
	lBad.cc = bad3
	// Even if bad lane has an earlier NextSend, Clean-Lane-First MUST pick lGold!
	lBad.cc.NextSend = now.Add(-10 * time.Millisecond)
	lGold.lastRxNano.Store(now.UnixNano())
	lBad.lastRxNano.Store(now.UnixNano())
	sess.stateMu.Unlock()

	if p, _ := sess.pickSendLane(now, false, false); p == nil || p.id != 1 {
		t.Fatalf("pickSendLane(bulk) failed to prefer clean gold lane 1 over quarantined 62%%-loss lane 2")
	}
	if p, _ := sess.pickSendLane(now, false, true); p == nil || p.id != 1 {
		t.Fatalf("pickSendLane(lowLatency) failed to prefer clean gold lane 1 over 62%%-loss lane 2")
	}

	// Verify FecEncoder multi-tail repairs (TailRepairsNeeded) even when steady-state ratio == 0!
	enc := NewFecEncoderWithWindow(0.0, 12)
	for i := range 6 {
		enc.AddSource([]byte(fmt.Sprintf("interactive-chunk-%d", i)))
	}
	if !enc.TailRepairsNeeded(2) {
		t.Fatal("expected TailRepairsNeeded(2)=true before tail repairs sent")
	}
	if _, _, _, _, ok := enc.BuildRepair(1200); !ok {
		t.Fatal("first tail BuildRepair failed")
	}
	if !enc.TailRepairsNeeded(2) {
		t.Fatal("expected TailRepairsNeeded(2)=true after 1st of 2 tail repairs")
	}
	if _, _, _, _, ok := enc.BuildRepair(1200); !ok {
		t.Fatal("second tail BuildRepair failed")
	}
	if enc.TailRepairsNeeded(2) {
		t.Fatal("expected TailRepairsNeeded(2)=false after both tail repairs emitted")
	}
}

// 12. Disjoint-Stripe RLNC Codec, Compact Systematic Gauss-Jordan Solve, 2-way GF256, and Receiver-Driven HARQ.
func TestRill3_DisjointStripeRLNC_And_HARQ(t *testing.T) {
	// Subtest A: gfMulAdd2Kernel & gfMulAdd4Kernel exact parity with scalar GF(256) across edge lengths.
	for _, n := range []int{0, 1, 15, 31, 32, 33, 64, 1395} {
		src := make([]byte, n)
		var b [4][]byte
		for i := range 4 {
			b[i] = make([]byte, n)
			_, _ = rand.Read(b[i])
		}
		_, _ = rand.Read(src)
		g0, g1 := append([]byte(nil), b[0]...), append([]byte(nil), b[1]...)
		w0, w1 := append([]byte(nil), b[0]...), append([]byte(nil), b[1]...)
		c0, c1, c2, c3 := byte(0x57), byte(0xC3), byte(0x9A), byte(0x2E)
		gfMulAdd2Kernel(g0, g1, src, c0, c1)
		gfMulAdd(w0, src, c0)
		gfMulAdd(w1, src, c1)
		if !bytes.Equal(g0, w0) || !bytes.Equal(g1, w1) {
			t.Fatalf("gfMulAdd2Kernel mismatch at len=%d", n)
		}
		q0, q1, q2, q3 := append([]byte(nil), b[0]...), append([]byte(nil), b[1]...), append([]byte(nil), b[2]...), append([]byte(nil), b[3]...)
		r2, r3 := append([]byte(nil), b[2]...), append([]byte(nil), b[3]...)
		gfMulAdd4Kernel(q0, q1, q2, q3, src, c0, c1, c2, c3)
		gfMulAdd(r2, src, c2)
		gfMulAdd(r3, src, c3)
		if !bytes.Equal(q0, w0) || !bytes.Equal(q1, w1) || !bytes.Equal(q2, r2) || !bytes.Equal(q3, r3) {
			t.Fatalf("gfMulAdd4Kernel mismatch at len=%d", n)
		}
	}

	// Subtest B: Full 64-pkt stripe with 10 missing (including burst + last packet!) -> HARQ solve + Skip test!
	enc := NewStripeEncoder(StripeMaxK, false)
	defer enc.Close()
	dec := NewStripeDecoder(false)
	defer dec.Close()

	now := time.Now()
	orig := make([][]byte, StripeMaxK)
	dropped := map[int]bool{
		0: true, 7: true, 8: true, 9: true, 10: true, 25: true, 40: true,
		55: true, 62: true, 63: true,
	}
	var gotCount int
	recovered := make(map[string]bool)
	for i := range StripeMaxK {
		body := make([]byte, 300+(i*13)%900)
		_, _ = rand.Read(body)
		orig[i] = body
		sid, idx, isLast, closed := enc.AddSource(body, false, now)
		if sid != 1 || int(idx) != i {
			t.Fatalf("unexpected stripe (%d, %d)", sid, idx)
		}
		if i == StripeMaxK-1 && (!isLast || closed != 1) {
			t.Fatalf("expected final source to close stripe 1: isLast=%v closed=%d", isLast, closed)
		}
		if !dropped[i] {
			if !dec.OnSource(sid, idx, isLast, body, now, func([]byte) {}) {
				t.Fatalf("expected fresh source %d", i)
			}
			gotCount++
		}
	}
	if gotCount != StripeMaxK-len(dropped) {
		t.Fatalf("gotCount=%d", gotCount)
	}
	// Emit 8 repairs first (short by 2 of the 10 dropped!) -> receiver must emit HARQ NACK for missing=2!
	var recList [][]byte
	onRec := func(b []byte) {
		cp := append([]byte(nil), b...)
		recList = append(recList, cp)
		recovered[string(cp)] = true
	}
	emitted := enc.BuildRepairs(1, 8, fecSlotSize, now, func(count uint8, seed uint16, repair []byte) {
		dec.OnRepair(1, count, seed, repair, now, onRec)
	})
	if emitted != 8 || len(recList) != 0 {
		t.Fatalf("expected 8 repairs and 0 premature recoveries, got emitted=%d rec=%d", emitted, len(recList))
	}
	cum, hi, nacks, ok := dec.SnapshotStatus(now.Add(100*time.Millisecond), 180*time.Millisecond)
	if !ok || cum != 0 || hi != 1 || len(nacks) != 1 || nacks[0].StripeID != 1 || nacks[0].Missing != 2 {
		t.Fatalf("unexpected HARQ NACK: ok=%v cum=%d hi=%d nacks=%+v", ok, cum, hi, nacks)
	}
	// Top up with 2 fresh linearly independent HARQ repairs -> solves ALL 10 missing packets!
	enc.BuildRepairs(1, 2, fecSlotSize, now.Add(60*time.Millisecond), func(count uint8, seed uint16, repair []byte) {
		dec.OnRepair(1, count, seed, repair, now.Add(60*time.Millisecond), onRec)
	})
	if len(recList) != len(dropped) {
		t.Fatalf("HARQ top-up recovered %d/%d dropped symbols", len(recList), len(dropped))
	}
	for idx := range dropped {
		if !recovered[string(orig[idx])] {
			t.Fatalf("missing dropped symbol idx=%d after HARQ solve", idx)
		}
	}
	cum2, _, nacks2, ok2 := dec.SnapshotStatus(now.Add(70*time.Millisecond), 180*time.Millisecond)
	if !ok2 || cum2 != 1 || len(nacks2) != 0 {
		t.Fatalf("expected cumDone=1 with 0 nacks after completion, got ok=%v cum=%d nacks=%+v", ok2, cum2, nacks2)
	}
	// Regression test: if FrameStripeAck(cumDone=1) was dropped and sender's PTO resends a repair for stripe 1,
	// OnRepair MUST re-arm dirty so receiver immediately replies with cumDone=1 (never infinite PTO loop!).
	if !dec.OnRepair(1, StripeMaxK, 999, []byte{0, 10, 1, 2, 3, 4}, now.Add(130*time.Millisecond), onRec) {
		t.Fatal("stale PTO repair on already-completed stripe failed to re-trigger FrameStripeAck(cumDone)")
	}
	cum3, _, _, ok3 := dec.SnapshotStatus(now.Add(130*time.Millisecond), 180*time.Millisecond)
	if !ok3 || cum3 != 1 {
		t.Fatalf("expected re-triggered cumDone=1, got ok=%v cum=%d", ok3, cum3)
	}
	// Regression test: OnSkip advances cumDone cleanly over a retired/rescued stripe!
	if !dec.OnSkip(2, now.Add(140*time.Millisecond)) {
		t.Fatal("OnSkip failed to mark skipped stripe 2 complete")
	}
	cum4, _, _, ok4 := dec.SnapshotStatus(now.Add(140*time.Millisecond), 180*time.Millisecond)
	if !ok4 || cum4 != 2 {
		t.Fatalf("expected cumDone=2 after OnSkip(2), got ok=%v cum=%d", ok4, cum4)
	}
	// Verify two-zone repair sizing: lean body < tail zone for K=64 at 11% loss.
	bodyR := CalcStripeRepairsZone(StripeMaxK, 0.11, false, false)
	tailR := CalcStripeRepairsZone(StripeMaxK, 0.11, false, true)
	if bodyR >= tailR || bodyR < 10 || tailR < 15 {
		t.Fatalf("unexpected two-zone repair counts: body=%d tail=%d", bodyR, tailR)
	}
	enc.AckCum(cum2)
	if enc.InflightStripes() != 0 {
		t.Fatalf("expected 0 inflight stripes after AckCum(1), got %d", enc.InflightStripes())
	}

	// Subtest C: Wire framing round-trip for FrameStripeSource, FrameStripeRepair, FrameStripeAck.
	var wire []byte
	wire = AppendStripeSource(wire, 42, 7, StripeFlagFast|StripeFlagLast, []byte("hello-stripe"))
	wire = AppendStripeRepair(wire, 42, 8, StripeFlagFast, 0x1234, []byte{0, 12, 1, 2, 3, 4})
	wire = AppendStripeAck(wire, StripeFlagFast, 41, 45, []StripeNack{{StripeID: 42, Missing: 2}, {StripeID: 43, Missing: StripeMissUnknown}})
	var frames []Frame
	if err := ParseFrames(wire, func(f Frame) error { frames = append(frames, f); return nil }); err != nil {
		t.Fatalf("ParseFrames stripe wire failed: %v", err)
	}
	if len(frames) != 3 ||
		frames[0].Type != FrameStripeSource || frames[0].StripeID != 42 || frames[0].StripeIdx != 7 || string(frames[0].FecBody) != "hello-stripe" ||
		frames[1].Type != FrameStripeRepair || frames[1].StripeCount != 8 || frames[1].FecSeed != 0x1234 ||
		frames[2].Type != FrameStripeAck || frames[2].StripeCumDone != 41 || len(frames[2].StripeNacks) != 2 || frames[2].StripeNacks[1].Missing != StripeMissUnknown {
		t.Fatalf("stripe frame round-trip mismatch: %+v", frames)
	}
}

func TestRill3_MTUGuard_StripeInflightCap_And_BufferbloatDrain(t *testing.T) {
	now := time.Now()

	// 1. StripeEncoder inflight cap (prevents stream OOO overflow deadlock & bounds server RAM).
	enc := NewStripeEncoder(StripeMaxK, false)
	payload := make([]byte, 200)
	for i := range StripeMaxBulkInflight {
		if !enc.CanAccept() {
			t.Fatalf("expected CanAccept=true before reaching cap at stripe %d", i+1)
		}
		enc.AddSource(payload, true, now)
	}
	if enc.InflightStripes() != StripeMaxBulkInflight {
		t.Fatalf("expected %d inflight stripes, got %d", StripeMaxBulkInflight, enc.InflightStripes())
	}
	if enc.CanAccept() {
		t.Fatalf("expected CanAccept=false at StripeMaxBulkInflight=%d", StripeMaxBulkInflight)
	}
	enc.AckCum(1)
	if !enc.CanAccept() || enc.InflightStripes() != StripeMaxBulkInflight-1 {
		t.Fatalf("expected CanAccept=true after AckCum(1), got can=%v inflight=%d", enc.CanAccept(), enc.InflightStripes())
	}

	// 2. Cross-lane-skew HARQ grace: fast repair arriving before slower sibling lane finishes
	// delivering bulk sources (>8 missing or final source K-1 not yet received) must NOT trigger
	// premature 45ms HARQ NACKs, whereas once K-1 arrives with <=8 missing it triggers promptly.
	enc2 := NewStripeEncoder(StripeMaxK, false)
	dec2 := NewStripeDecoder(false)
	var srcs [StripeMaxK][]byte
	for i := range StripeMaxK {
		b := make([]byte, 120)
		b[0] = byte(i + 1)
		srcs[i] = b
		enc2.AddSource(b, false, now)
	}
	// Deliver only 40 sources (indices 0..39, missing 24 incl. final source 63) + 1 repair on a fast lane.
	for i := range 40 {
		dec2.OnSource(1, uint8(i), false, srcs[i], now, func([]byte) {})
	}
	enc2.BuildRepairs(1, 1, fecSlotSize, now, func(count uint8, seed uint16, repair []byte) {
		dec2.OnRepair(1, count, seed, repair, now, func([]byte) {})
	})
	// At +50ms (below 70-115ms skew-safe bulk grace), receiver must wait for slower sibling lanes!
	if _, _, nacks, _ := dec2.SnapshotStatus(now.Add(50*time.Millisecond), 180*time.Millisecond); len(nacks) != 0 {
		t.Fatalf("expected 0 premature HARQ NACKs at +50ms during cross-lane skew, got %+v", nacks)
	}
	// Now deliver sources 40..57 and final source 63 (5 missing + 1 repair = 4 missing <= 8, K-1 present).
	for i := 40; i <= 57; i++ {
		dec2.OnSource(1, uint8(i), false, srcs[i], now.Add(20*time.Millisecond), func([]byte) {})
	}
	dec2.OnSource(1, StripeMaxK-1, true, srcs[StripeMaxK-1], now.Add(20*time.Millisecond), func([]byte) {})
	if _, _, nacks, ok := dec2.SnapshotStatus(now.Add(52*time.Millisecond), 180*time.Millisecond); !ok || len(nacks) != 1 || nacks[0].Missing != 4 {
		t.Fatalf("expected prompt HARQ NACK(missing=4) once tail arrived with <=8 missing, got ok=%v nacks=%+v", ok, nacks)
	}

	// 3. LaneCC bufferbloat CCDrain: high standing queue + overflow loss must enter CCDrain,
	// decay RandomLoss (breaking 1/(1-p) feedback runaway!), hold pacing below BtlBw while
	// effQ stays elevated, and exit cleanly to CCProbeBW once effQ drains below qLow/2.
	baseT := now
	cc := NewLaneCC(40, 200, 0, baseT) // 40 Mbps initial, 200 Mbps ceiling
	cc.SessionHighBw = true
	cc.MinRTT = cc.MinRTTFilter.Update(180*time.Millisecond, baseT)
	cc.SRTT = 180 * time.Millisecond
	cc.LatestRTT = 180 * time.Millisecond
	cc.BtlBw = 4_000_000 // 32 Mbps delivered ceiling on this lane
	cc.bwFilter.Reset(cc.BtlBw, 0)
	cc.PacingRate = 8_000_000
	cc.RandomLoss = 0.25
	// Inject high standing queue (effQ = 120ms >> qHigh=60ms) with 30% overflow loss and flat 32 Mbps delivery.
	cc.SRTT = 300 * time.Millisecond
	cc.LatestRTT = 300 * time.Millisecond
	cc.QueueDelay = 120 * time.Millisecond
	cc.roundStart = baseT
	cc.roundSentBytes = 1_600_000
	cc.roundAckBytes = 800_000
	cc.roundAckPkts = 400
	cc.roundLostPkts = 180
	cc.OnRoundTick(baseT.Add(200*time.Millisecond), false)
	if cc.State != CCDrain {
		t.Fatalf("expected CCDrain on standing bufferbloat (effQ=120ms), got %s", cc.State)
	}
	if cc.RandomLoss >= 0.20 {
		t.Fatalf("expected RandomLoss decay during bufferbloat drain, got %.3f", cc.RandomLoss)
	}
	if cc.PacingRate >= cc.BtlBw {
		t.Fatalf("expected CCDrain PacingRate < BtlBw (%.0f), got %.0f", cc.BtlBw, cc.PacingRate)
	}
	// While queue remains bloated (+190ms, still within 2*rtt=360ms drain window), stay in CCDrain and keep decaying RandomLoss.
	prevRand := cc.RandomLoss
	cc.roundSentBytes = 900_000
	cc.roundAckBytes = 750_000
	cc.roundAckPkts = 300
	cc.roundLostPkts = 60
	cc.OnRoundTick(baseT.Add(390*time.Millisecond), false)
	if cc.State != CCDrain {
		t.Fatalf("expected to remain in CCDrain while effQ stays bloated, got %s", cc.State)
	}
	if cc.RandomLoss >= prevRand {
		t.Fatalf("expected continued RandomLoss decay in CCDrain: prev=%.3f now=%.3f", prevRand, cc.RandomLoss)
	}
	// Once queue drains (QueueDelay <= qLow/2 = 15ms), exit CCDrain cleanly into CCProbeBW.
	cc.SRTT = 185 * time.Millisecond
	cc.LatestRTT = 182 * time.Millisecond
	cc.QueueDelay = 5 * time.Millisecond
	cc.roundSentBytes = 800_000
	cc.roundAckBytes = 780_000
	cc.roundAckPkts = 300
	cc.roundLostPkts = 2
	cc.OnRoundTick(baseT.Add(580*time.Millisecond), false)
	if cc.State != CCProbeBW {
		t.Fatalf("expected clean exit from CCDrain -> CCProbeBW once queue drained, got %s", cc.State)
	}

	// 4. DPLPMTUD verified-MTU blackhole guard in Session.processAckFrame:
	// congestion drops of 100 large packets with 0 small-packet ACKs must NOT drop verified MTU 1437 -> 1200,
	// whereas 12 small-packet ACKs alongside 96+ consecutive large losses MUST drop MTU to 1200.
	laneCC := NewLaneCC(40, 200, 0, now)
	lane := newLaneState(1, 0, nil, netip.AddrPort{}, false, SocketCaps{}, laneCC, laneActive, now)
	lane.probedWide = true
	lane.probedMid = true
	lane.mtu.Store(1437)
	sess := &Session{
		epoch: now,
		lanes: []*laneState{lane},
		opts:  SessionOptions{DisableFec: true},
	}
	recordSent := func(size int) uint64 {
		pn := lane.nextPktNum
		lane.nextPktNum++
		lane.storeSent(sentSlot{
			meta: SentPktMeta{
				PktNum: pn,
				SentAt: now,
				Bytes:  size,
			},
		})
		return pn
	}
	// Send 100 large packets (1..100) followed by 3 large packets (101..103) and ACK only 103.
	// Pkt-threshold marks 1..100 lost (100 consecutive large losses, smallAckSinceLarge == 0).
	for range 103 {
		recordSent(1437)
	}
	sess.processAckFrame(Frame{
		Type:         FrameAck,
		LaneID:       1,
		LargestAcked: 103,
	}, now.Add(50*time.Millisecond))
	if got := int(lane.mtu.Load()); got != 1437 {
		t.Fatalf("verified MTU dropped to %d on pure congestion loss (smallAckSinceLarge=0)", got)
	}
	// Now simulate a genuine mid-session path-MTU blackhole: 12 small packets (<=1200B) get ACKed,
	// while 96 consecutive large packets drop before a final small packet is ACKed.
	for range 12 {
		pn := recordSent(1100)
		sess.processAckFrame(Frame{
			Type:         FrameAck,
			LaneID:       1,
			LargestAcked: pn,
		}, now.Add(80*time.Millisecond))
	}
	for range 96 {
		recordSent(1437)
	}
	// Add 3 small packets so largestAcked >= lastLarge + packetLossThreshold (3).
	recordSent(1100)
	recordSent(1100)
	finalSmall := recordSent(1100)
	sess.processAckFrame(Frame{
		Type:         FrameAck,
		LaneID:       1,
		LargestAcked: finalSmall,
	}, now.Add(120*time.Millisecond))
	if got := int(lane.mtu.Load()); got != MinSafeDatagram {
		t.Fatalf("expected genuine MTU blackhole (12+ small ACKs, 96+ large drops) to fall back to %d, got %d", MinSafeDatagram, got)
	}
}
