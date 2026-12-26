package rill

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// --- Genuine Kernel TLS 1.3 REALITY Rail (Zero Root, Zero Stateful-Firewall Tell) ---
//
// Unlike fake-TCP, Rail B rides over a genuine OS kernel TCP connection with a genuine
// Chrome TLS 1.3 ClientHello (carrying ML-KEM-768 + X25519 + Ed25519 Static-DH ECH payload).
// - Strangers / active probers: raw ClientHello + stream are transparently spliced to a real
//   HTTPS site (RealityFallbackAddr), showing the real certificate and real webpage!
// - Authorized Rill clients: receive a genuine TLS 1.3 ServerHello (0x11ec ct||ephS) +
//   ChangeCipherSpec + ApplicationData(SealedReply), then carry Rill encrypted data frames
//   inside standard TLS 1.3 ApplicationData records (0x17 0x03 0x03 len).
// - Supports BOTH standalone session creation (when UDP is 100% blocked) AND HybridFlagPathJoin
//   attachment to an active UDP session for true cross-protocol UDP + REALITY TCP aggregation!

const (
	tlsRecChangeCipherSpec byte = 0x14
	tlsRecHandshake        byte = 0x16
	tlsRecApplicationData  byte = 0x17
	tlsMaxRecordPayload         = 16384
)

func writeTLSRecord(w io.Writer, recType byte, body []byte) error {
	var hdr [5]byte
	hdr[0] = recType
	hdr[1], hdr[2] = 0x03, 0x03
	be.PutUint16(hdr[3:5], uint16(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

func readTLSRecord(r io.Reader) (recType byte, rawRecord []byte, body []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, nil, err
	}
	rlen := int(be.Uint16(hdr[3:5]))
	if hdr[1] != 0x03 || rlen == 0 || rlen > tlsMaxRecordPayload+256 {
		return 0, nil, nil, errWire
	}
	raw := make([]byte, 5+rlen)
	copy(raw[:5], hdr[:])
	if _, err := io.ReadFull(r, raw[5:]); err != nil {
		return 0, nil, nil, err
	}
	return hdr[0], raw, raw[5:], nil
}

// ServeRealityTCP accepts incoming TCP connections on ln:
// - Authenticated Rill clients either open a standalone PQ session or attach a TCP rail
//   to an existing UDP session (cross-protocol aggregation!).
// - Any unrecognized TLS / HTTP / probe connection is transparently relayed to fallbackAddr
//   (or silently closed if fallbackAddr is empty).
func (s *Server) ServeRealityTCP(ln net.Listener, fallbackAddr string) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleRealityTCPConn(conn, fallbackAddr)
	}
}

func (s *Server) handleRealityTCPConn(conn net.Conn, fallbackAddr string) {
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	recType, rawRec, body, err := readTLSRecord(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	relayFallback := func() {
		defer conn.Close()
		if fallbackAddr == "" {
			return
		}
		up, derr := net.DialTimeout("tcp", fallbackAddr, 5*time.Second)
		if derr != nil {
			return
		}
		defer up.Close()
		if _, werr := up.Write(rawRec); werr != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(up, conn)
			if tc, ok := up.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(conn, up)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		wg.Wait()
	}

	if recType != tlsRecHandshake {
		relayFallback()
		return
	}
	ch, perr := ParseChromeTLSClientHello(body)
	if perr != nil || len(ch.EK) != HybridKEMEKSize || len(ch.EphC) != HybridX25519Size || !isValidECHPayloadLen(len(ch.ECHPayload)) {
		relayFallback()
		return
	}
	hi, peerID, oerr := s.peerRegistry().OpenHybridInit(ch.ECHPayload, ch.EphC, ch.EK)
	if oerr != nil || !s.acceptHybridEph(hi.ClientPub) {
		relayFallback()
		return
	}

	srvEphem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		_ = conn.Close()
		return
	}

	var sess *Session
	var lane *laneState
	var cipherID byte
	var sessionID, laneToken uint64
	var laneID uint32

	var writeMu sync.Mutex
	sendTLS := func(pkt []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeTLSRecord(conn, tlsRecApplicationData, pkt)
	}
	closeConn := func() { _ = conn.Close() }

	isV6 := false
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}

	if hi.Flags&HybridFlagPathJoin != 0 && hi.SessionID != 0 {
		// Cross-protocol aggregation: attach this genuine kernel TLS 1.3 TCP rail to an existing UDP session!
		v, ok := s.sessions.Load(hi.SessionID)
		if !ok {
			relayFallback()
			return
		}
		sess = v.(*Session)
		if !sess.acceptJoinSeq(hi.JoinSeq) {
			relayFallback()
			return
		}
		cipherID = sess.crypto.cipherID
		sessionID = hi.SessionID
		laneID = hi.LaneID
		if laneID == 0 {
			sess.stateMu.Lock()
			laneID = sess.nextLaneID
			sess.nextLaneID++
			sess.stateMu.Unlock()
		}
		laneToken = hi.LaneToken
		if laneToken == 0 {
			laneToken = randomUint64()
		}
		lane = sess.AddRail(laneID, laneToken, isV6, WideProbeDatagram, sendTLS, closeConn)
	} else {
		// Standalone PQ session over REALITY TCP (100% operational even when UDP is completely blocked!).
		cliPub, err := ecdh.X25519().NewPublicKey(hi.ClientPub[:])
		if err != nil {
			_ = conn.Close()
			return
		}
		xShared, err := srvEphem.ECDH(cliPub)
		if err != nil {
			_ = conn.Close()
			return
		}
		cipherID = PreferredCipher(hi.Cipher)
		sessionID = randomUint64()
		laneToken = randomUint64()
		laneID = 1

		padTarget := 2400 + int(randomUint32()%1200)
		sealedReply, ct, pqShared, err := peerID.SealHybridReply(hi, srvEphem, cipherID, HybridFlagPQ, sessionID, laneID, laneToken, hi.JoinSeq, padTarget)
		if err != nil {
			_ = conn.Close()
			return
		}
		master, salt, err := DeriveHybridMasterSecret(peerID, xShared, pqShared, hi.ClientPub[:], srvEphem.PublicKey().Bytes(), hi.EK[:], ct)
		if err != nil {
			_ = conn.Close()
			return
		}
		sc, err := NewSessionCrypto(peerID, true, cipherID, sessionID, master, salt)
		if err != nil {
			_ = conn.Close()
			return
		}
		sess = s.spawnSession(sc, CoverRaw, int(hi.Lanes))
		lane = sess.AddRail(laneID, laneToken, isV6, WideProbeDatagram, sendTLS, closeConn)
		sess.Start()

		if err := writeRealityServerFlight(conn, ch.SessionID, ch.Suite, ct, srvEphem.PublicKey().Bytes(), sealedReply, ch.HasPSK); err != nil {
			sess.Close()
			_ = conn.Close()
			return
		}
		s.serveRealityRailReadLoop(conn, sess, lane)
		return
	}

	// PathJoin reply flight.
	padTarget := 196 + int(randomUint32()%96)
	sealedReply, ct, _, err := peerID.SealHybridReply(hi, srvEphem, cipherID, HybridFlagPQ|HybridFlagPathJoin, sessionID, laneID, laneToken, hi.JoinSeq, padTarget)
	if err != nil {
		_ = conn.Close()
		return
	}
	if err := writeRealityServerFlight(conn, ch.SessionID, ch.Suite, ct, srvEphem.PublicKey().Bytes(), sealedReply, true); err != nil {
		_ = conn.Close()
		return
	}
	s.serveRealityRailReadLoop(conn, sess, lane)
}

func writeRealityServerFlight(conn net.Conn, sessionID []byte, suite uint16, ct, ephS, sealedReply []byte, acceptPSK bool) error {
	shBytes, err := BuildChromeTLSServerHello(sessionID, suite, ct, ephS, acceptPSK)
	if err != nil {
		return err
	}
	if err := writeTLSRecord(conn, tlsRecHandshake, shBytes); err != nil {
		return err
	}
	if err := writeTLSRecord(conn, tlsRecChangeCipherSpec, []byte{0x01}); err != nil {
		return err
	}
	return writeTLSRecord(conn, tlsRecApplicationData, sealedReply)
}

func (s *Server) serveRealityRailReadLoop(conn net.Conn, sess *Session, lane *laneState) {
	defer func() {
		_ = conn.Close()
		sess.retireLaneLocal(lane.id, 100*time.Millisecond)
	}()
	for {
		if sess.Context().Err() != nil {
			return
		}
		recType, _, body, err := readTLSRecord(conn)
		if err != nil {
			return
		}
		if recType == tlsRecChangeCipherSpec {
			continue // optional browser client CCS + Finished
		}
		if recType != tlsRecApplicationData || len(body) < WireOverhead {
			continue
		}
		var hdr [WireHeaderLen]byte
		switch sess.opts.Cover {
		case CoverMimicQUIC:
			if tok, ok := ParseQUICShortHeaderToken(body); ok && tok == lane.token {
				sess.HandleDataDatagramCovered(lane, CoverMimicQUIC, body, nil, netip.AddrPort{})
				continue
			}
		case CoverWebRTC:
			if tok, ok := ParseWebRTCDataToken(body); ok && tok == lane.token {
				sess.HandleDataDatagramCovered(lane, CoverWebRTC, body, nil, netip.AddrPort{})
				continue
			}
		}
		if sess.crypto.id.UnmaskHeaderInto(body, &hdr) && hdr[8]&0xF0 == PktTypeData && be.Uint64(hdr[0:8]) == lane.token {
			sess.HandleDataDatagramCovered(lane, CoverRaw, body, &hdr, netip.AddrPort{})
		}
	}
}

// DialRealitySession establishes a standalone post-quantum Rill session over genuine kernel TLS 1.3 REALITY
// (used automatically when UDP is blocked or when -tcp-rail always is selected).
func (c *Client) DialRealitySession(addr string) (*Session, error) {
	conn, err := c.dialer.DialContext(c.ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	ephem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	cipherID := PreferredCipher(c.Options.Cipher)
	echPayload, err := c.Identity.SealHybridInit(ephem, dk, cipherID, byte(c.Options.Lanes), HybridFlagPQ, 0, 1, 0, 1, 0)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	chBytes, err := BuildChromeTLSClientHello(c.Options.MimicServerName, ephem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes(), echPayload, false, false, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := writeTLSRecord(conn, tlsRecHandshake, chBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}
	hr, pqShared, err := readRealityServerFlight(conn, c.Identity, ephem.PublicKey().Bytes(), dk)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Send browser-like CCS + random Finished record so wire looks identical to Chrome TLS 1.3!
	_ = writeTLSRecord(conn, tlsRecChangeCipherSpec, []byte{0x01})
	var fakeFin [53]byte
	_, _ = rand.Read(fakeFin[:])
	_ = writeTLSRecord(conn, tlsRecApplicationData, fakeFin[:])
	_ = conn.SetDeadline(time.Time{})

	srvPub, err := ecdh.X25519().NewPublicKey(hr.ServerPub[:])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	xShared, err := ephem.ECDH(srvPub)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	master, salt, err := DeriveHybridMasterSecret(c.Identity, xShared, pqShared, ephem.PublicKey().Bytes(), hr.ServerPub[:], dk.EncapsulationKey().Bytes(), hr.CT[:])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sc, err := NewSessionCrypto(c.Identity, false, hr.Cipher, hr.SessionID, master, salt)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	opts := c.Options
	opts.Cover = CoverRaw
	sess := NewSession(c.ctx, false, sc, opts)
	sess.dialClientUDP = c.dialUDP
	sess.onDatagram = c.dispatchServerDatagram

	isV6 := false
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}
	var writeMu sync.Mutex
	sendTLS := func(pkt []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeTLSRecord(conn, tlsRecApplicationData, pkt)
	}
	lane := sess.AddRail(hr.LaneID, hr.LaneToken, isV6, WideProbeDatagram, sendTLS, func() { _ = conn.Close() })
	go clientRealityReadLoop(conn, sess, lane)
	sess.Start()
	return sess, nil
}

// AttachRealityRail joins a genuine kernel TLS 1.3 REALITY TCP rail onto an EXISTING UDP Session,
// enabling simultaneous cross-protocol UDP + TCP bandwidth aggregation and seamless UDP-block survival!
func (c *Client) AttachRealityRail(sess *Session, addr string) (*laneState, error) {
	if sess == nil || sess.Context().Err() != nil {
		return nil, errSessionClosed
	}
	conn, err := c.dialer.DialContext(sess.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	ephem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sess.stateMu.Lock()
	laneID := sess.nextLaneID
	sess.nextLaneID++
	sess.stateMu.Unlock()
	laneToken := randomUint64()
	joinSeq := sess.nextJoinSeq.Add(1)

	echPayload, err := c.Identity.SealHybridInit(ephem, dk, sess.crypto.cipherID, byte(sess.opts.Lanes), HybridFlagPQ|HybridFlagPathJoin, sess.crypto.sessionID, laneID, laneToken, joinSeq, 0)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	chBytes, err := BuildChromeTLSClientHello(c.Options.MimicServerName, ephem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes(), echPayload, false, true, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := writeTLSRecord(conn, tlsRecHandshake, chBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}
	hr, _, err := readRealityServerFlight(conn, c.Identity, ephem.PublicKey().Bytes(), dk)
	if err != nil || hr.SessionID != sess.crypto.sessionID {
		_ = conn.Close()
		return nil, errors.Join(errCrypto, err)
	}
	_ = writeTLSRecord(conn, tlsRecChangeCipherSpec, []byte{0x01})
	_ = conn.SetDeadline(time.Time{})

	isV6 := false
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}
	var writeMu sync.Mutex
	sendTLS := func(pkt []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeTLSRecord(conn, tlsRecApplicationData, pkt)
	}
	lane := sess.AddRail(hr.LaneID, hr.LaneToken, isV6, WideProbeDatagram, sendTLS, func() { _ = conn.Close() })
	go clientRealityReadLoop(conn, sess, lane)
	return lane, nil
}

func readRealityServerFlight(conn net.Conn, id *Identity, ephC []byte, dk *mlkem.DecapsulationKey768) (HybridReply, []byte, error) {
	rt1, _, shBody, err := readTLSRecord(conn)
	if err != nil || rt1 != tlsRecHandshake {
		return HybridReply{}, nil, errCrypto
	}
	_, ct, ephS, err := ParseChromeTLSServerHello(shBody)
	if err != nil {
		return HybridReply{}, nil, err
	}
	for range 6 {
		rt, _, body, err := readTLSRecord(conn)
		if err != nil {
			return HybridReply{}, nil, err
		}
		if rt == tlsRecChangeCipherSpec {
			continue
		}
		if rt == tlsRecApplicationData {
			return id.OpenHybridReply(body, ephC, ephS, ct, dk)
		}
	}
	return HybridReply{}, nil, errCrypto
}

func clientRealityReadLoop(conn net.Conn, sess *Session, lane *laneState) {
	defer func() {
		_ = conn.Close()
		sess.retireLaneLocal(lane.id, 100*time.Millisecond)
	}()
	for {
		if sess.Context().Err() != nil {
			return
		}
		recType, _, body, err := readTLSRecord(conn)
		if err != nil {
			return
		}
		if recType != tlsRecApplicationData || len(body) < WireOverhead {
			continue
		}
		sess.HandleClientDatagram(lane, body)
	}
}
