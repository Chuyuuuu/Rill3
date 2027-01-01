package rill

import (
	"bufio"
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// --- Standard Go crypto/tls TLS 1.3 TCP Rail (X25519MLKEM768 + ExportKeyingMaterial + 16 KiB Record Coalescing) ---
//
// Replaces hand-rolled TLS ClientHello/ServerHello/Record crafting with Go's standard library
// crypto/tls (TLS 1.3 + X25519MLKEM768 hybrid PQ key exchange + RFC 8446 ExportKeyingMaterial
// peer authentication). Data frames are length-prefixed ([2B len | 4B pktNum | Rill frames])
// and coalesced through a 16 KiB buffered writer so crypto/tls emits standard 4–16 KiB TLS 1.3
// ApplicationData records instead of 1440B TLS-in-TLS single-datagram records.

const (
	stdTLSWriteBufSize = 16384
	stdTLSTxQueueCap   = 64 // bounded queue: data pauses at <16 (~22 KiB), leaving 48 slots for urgent control/ACKs
	stdTLSTxDataLimit  = 16
)

func buildStdTCPServerTLSConfig(id *Identity, sni string) (*stdtls.Config, error) {
	der, err := id.serverCertDER(sni)
	if err != nil {
		return nil, err
	}
	cert := stdtls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  id.LocalPriv,
	}
	return &stdtls.Config{
		Certificates:           []stdtls.Certificate{cert},
		MinVersion:             stdtls.VersionTLS13,
		MaxVersion:             stdtls.VersionTLS13,
		NextProtos:             []string{"h2", "http/1.1"},
		CurvePreferences:       []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519},
		ClientAuth:             stdtls.NoClientCert,
		SessionTicketsDisabled: true,
	}, nil
}

func buildStdTCPClientTLSConfig(id *Identity, sni string) *stdtls.Config {
	if sni == "" {
		sni = DefaultRealitySNI
	}
	peerPub := id.PeerPub
	return &stdtls.Config{
		ServerName:             sni,
		MinVersion:             stdtls.VersionTLS13,
		MaxVersion:             stdtls.VersionTLS13,
		NextProtos:             []string{"h2", "http/1.1"},
		CurvePreferences:       []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519},
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, // Standard pinned Ed25519 verification in VerifyPeerCertificate
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedEd25519Cert(peerPub, rawCerts)
		},
	}
}

// tlsRailPump coalesces outbound Rill frames into standard 4-16 KiB TLS 1.3 ApplicationData records.
type tlsRailPump struct {
	conn      *stdtls.Conn
	lane      *laneState
	sess      *Session
	txCh      chan quicTxBuf
	done      chan struct{}
	closeOnce sync.Once
}

func newTLSRailPump(conn *stdtls.Conn, sess *Session, lane *laneState) *tlsRailPump {
	return &tlsRailPump{
		conn: conn,
		lane: lane,
		sess: sess,
		txCh: make(chan quicTxBuf, stdTLSTxQueueCap),
		done: make(chan struct{}),
	}
}

func (p *tlsRailPump) start() {
	go p.txLoop()
	go p.rxLoop()
}

func (p *tlsRailPump) canSend() bool {
	select {
	case <-p.done:
		return false
	default:
	}
	return len(p.txCh) < stdTLSTxDataLimit
}

func (p *tlsRailPump) send(pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > MaxWireDatagram {
		return errWire
	}
	select {
	case <-p.done:
		return errSessionClosed
	default:
	}
	wb := getWireBuf()
	n := copy(wb[:], pkt)
	select {
	case p.txCh <- quicTxBuf{buf: wb, n: n}:
		return nil
	case <-p.done:
		putWireBuf(wb)
		return errSessionClosed
	default:
		putWireBuf(wb)
		return errTxQueueFull
	}
}

func (p *tlsRailPump) txLoop() {
	bw := bufio.NewWriterSize(p.conn, stdTLSWriteBufSize)
	var lenHdr [2]byte
	for {
		var first quicTxBuf
		select {
		case <-p.done:
			p.drainTxPool()
			return
		case first = <-p.txCh:
		}
		writeOne := func(item quicTxBuf) error {
			be.PutUint16(lenHdr[:], uint16(item.n))
			_, e1 := bw.Write(lenHdr[:])
			_, e2 := bw.Write(item.buf[:item.n])
			putWireBuf(item.buf)
			if e1 != nil {
				return e1
			}
			return e2
		}
		wasFull := len(p.txCh) >= stdTLSTxDataLimit-1
		if err := writeOne(first); err != nil {
			p.close()
			p.drainTxPool()
			return
		}
		// Drain immediately queued packets into the 16 KiB buffer so crypto/tls writes full TLS 1.3 records.
	drainLoop:
		for bw.Buffered() < stdTLSWriteBufSize-MaxWireDatagram-2 {
			select {
			case next := <-p.txCh:
				if err := writeOne(next); err != nil {
					p.close()
					p.drainTxPool()
					return
				}
			default:
				break drainLoop
			}
		}
		if err := bw.Flush(); err != nil {
			p.close()
			p.drainTxPool()
			return
		}
		if wasFull && p.sess != nil {
			p.sess.wakeTX()
		}
	}
}

func (p *tlsRailPump) drainTxPool() {
	for {
		select {
		case item := <-p.txCh:
			putWireBuf(item.buf)
		default:
			return
		}
	}
}

func (p *tlsRailPump) rxLoop() {
	defer func() {
		p.close()
		if p.sess != nil && p.lane != nil {
			p.sess.onRailClosed(p.lane.id)
		}
	}()
	br := bufio.NewReaderSize(p.conn, 32<<10)
	var lenHdr [2]byte
	var buf [MaxWireDatagram]byte
	for {
		if p.sess.Context().Err() != nil {
			return
		}
		if _, err := io.ReadFull(br, lenHdr[:]); err != nil {
			return
		}
		n := int(be.Uint16(lenHdr[:]))
		if n < StdPlainHdrLen || n > MaxWireDatagram {
			return
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return
		}
		p.sess.HandlePlainDatagram(p.lane, buf[:n])
	}
}

func (p *tlsRailPump) close() {
	p.closeOnce.Do(func() {
		close(p.done)
		if p.conn != nil {
			_ = p.conn.Close()
		}
	})
}

// ServeRealityTCP accepts standard Go crypto/tls TLS 1.3 TCP connections on ln:
//   - Authenticated Rill clients (ExportKeyingMaterial + Ed25519) open a standalone session
//     or attach a TCP rail to an existing QUIC session for cross-protocol aggregation.
//   - Unauthenticated clients / active probes are transparently forwarded to fallbackAddr
//     (or closed cleanly if fallbackAddr is empty).
func (s *Server) ServeRealityTCP(ln net.Listener, fallbackAddr string) error {
	s.ensureRuntimeInit()
	id := s.primaryIdentity()
	if id == nil {
		return errors.New("rill reality server requires Identity or Peers")
	}
	if s.Options.Cover.IsUPGen() {
		return s.serveUPGenTCP(ln)
	}
	if s.useMasqueTCP() {
		return s.serveMasqueTCP(ln, fallbackAddr)
	}
	cp, err := s.getCertProvider()
	if err != nil {
		return err
	}
	tlsConf := cp.buildTCPTLSConfig()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleStdTCPConn(conn, tlsConf, fallbackAddr)
	}
}

func spliceWithPrefix(client net.Conn, prefix []byte, fallbackAddr string) {
	if fallbackAddr == "" {
		_ = client.Close()
		return
	}
	up, err := net.DialTimeout("tcp", fallbackAddr, 5*time.Second)
	if err != nil {
		_ = client.Close()
		return
	}
	splicePreDialedConn(client, up, prefix, nil)
}

func splicePreDialedConn(client, up net.Conn, clientPrefix, upPrefix []byte) {
	defer client.Close()
	defer up.Close()
	if len(clientPrefix) > 0 {
		if _, err := up.Write(clientPrefix); err != nil {
			return
		}
	}
	if len(upPrefix) > 0 {
		if _, err := client.Write(upPrefix); err != nil {
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, client)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, up)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = client.Close()
	}()
	wg.Wait()
}

type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (s *Server) handleStdTCPConn(rawConn net.Conn, tlsConf *stdtls.Config, fallbackAddr string) {
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))

	// Peek first byte: non-TLS probes (e.g. plain HTTP) forward immediately to fallbackAddr.
	br := bufio.NewReaderSize(rawConn, 4096)
	first, err := br.Peek(1)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	if first[0] != 0x16 {
		_ = rawConn.SetDeadline(time.Time{})
		spliceWithPrefix(&prefixedConn{Conn: rawConn, r: br}, nil, fallbackAddr)
		return
	}

	tlsConn := stdtls.Server(&prefixedConn{Conn: rawConn, r: br}, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}

	// Read first 4 decrypted bytes to distinguish authenticated Rill ("RL3T") from active HTTPS probes.
	var magic [4]byte
	if _, err := io.ReadFull(tlsConn, magic[:]); err != nil {
		_ = tlsConn.Close()
		return
	}
	if magic != stdAuthMagicTCP {
		_ = tlsConn.SetDeadline(time.Time{})
		spliceWithPrefix(tlsConn, magic[:], fallbackAddr)
		return
	}

	var reqRaw [stdAuthReqLen]byte
	copy(reqRaw[0:4], magic[:])
	if _, err := io.ReadFull(tlsConn, reqRaw[4:]); err != nil {
		_ = tlsConn.Close()
		return
	}
	var entryID uint16
	if ec, ok := rawConn.(interface{ EntryID() uint16 }); ok {
		entryID = ec.EntryID()
	}
	s.handleStdTCPAuthReq(rawConn, tlsConn, reqRaw, entryID, fallbackAddr)
}

func (s *Server) handleStdTCPLegacyStream(rawConn net.Conn, tlsConn *stdtls.Conn, br *bufio.Reader, entryID uint16, fallbackAddr string) {
	_ = tlsConn.SetDeadline(time.Now().Add(6 * time.Second))
	var reqRaw [stdAuthReqLen]byte
	if _, err := io.ReadFull(br, reqRaw[:]); err != nil {
		_ = tlsConn.Close()
		return
	}
	s.handleStdTCPAuthReq(rawConn, tlsConn, reqRaw, entryID, fallbackAddr)
}

func (s *Server) handleStdTCPAuthReq(rawConn net.Conn, tlsConn *stdtls.Conn, reqRaw [stdAuthReqLen]byte, entryID uint16, fallbackAddr string) {
	state := tlsConn.ConnectionState()
	if state.DidResume {
		_ = tlsConn.Close()
		return
	}
	req, verr := verifyStdAuthReq(stdAuthMagicTCP, s.peerRegistry(), state.ExportKeyingMaterial, reqRaw[:])
	if verr != nil {
		_ = tlsConn.SetDeadline(time.Time{})
		spliceWithPrefix(tlsConn, reqRaw[:], fallbackAddr)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	isV6 := false
	if ta, ok := rawConn.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}

	sess, laneID := s.admitStdSession(req)
	if sess == nil {
		_ = tlsConn.Close()
		return
	}

	pump := newTLSRailPump(tlsConn, sess, nil)
	lane := sess.AddPlainRailWithEntry(laneID, randomUint64(), isV6, entryID, 0, WideProbeDatagram, pump.send, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		return
	}
	pump.lane = lane

	resp := encodeStdAuthResp(0, req.Flags, sess.sessionID, lane.id)
	if _, err := tlsConn.Write(resp[:]); err != nil {
		sess.removeUnconfirmedLane(lane)
		pump.close()
		if !req.isJoin() {
			sess.Close()
		}
		return
	}
	pump.start()
}

func (c *Client) dialTCPForIface(ctx context.Context, addr, ifaceName string) (net.Conn, error) {
	return c.dialTCPBoundToIface(ctx, addr, ifaceName)
}

// DialRealitySession establishes a standalone post-quantum Rill session over standard Go
// crypto/tls TLS 1.3 (X25519MLKEM768) or HTTP/2 HTTPT when UDP is blocked or -tcp-rail always is selected.
func (c *Client) DialRealitySession(addr string) (*Session, error) {
	if c.Options.Cover.IsUPGen() {
		return c.dialUPGenTCPSession(addr)
	}
	cands := c.buildTCPDialCandidates(addr, 0)
	if len(cands) == 0 {
		return nil, errors.New("rill: no TCP endpoint configured")
	}
	if c.Options.Cover.IsMasque() {
		var (
			picked laneDialTarget
			resp   stdAuthResp
			pump   *h2RailPump
			isV6   bool
			err    error
		)
		for _, cand := range cands {
			resp, pump, isV6, err = c.dialMasqueTCP(c.ctx, cand.endpoint, cand.sni, cand.masquePath, cand.ifaceName, 0, 0, 1, 1)
			if err == nil {
				picked = cand
				break
			}
		}
		if err != nil {
			return nil, err
		}
		opts := c.Options
		if !opts.Cover.IsMasque() {
			opts.Cover = CoverMasque
		}
		sess := NewPlainSession(c.ctx, false, resp.SessionID, opts)
		sess.onDatagram = c.dispatchServerDatagram
		pump.sess = sess
		lane := sess.AddPlainRailWithEntry(resp.LaneID, randomUint64(), isV6, picked.entryID, picked.ifaceID, WideProbeDatagram, pump.send, pump.canSend, pump.close)
		if lane == nil {
			pump.close()
			sess.Close()
			return nil, errSessionClosed
		}
		pump.lane = lane
		pump.start()
		sess.Start()
		return sess, nil
	}
	target := cands[0]
	rawConn, err := c.dialTCPBoundToIface(c.ctx, target.endpoint, target.ifaceName)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := stdtls.Client(rawConn, buildStdTCPClientTLSConfig(c.Identity, c.Options.MimicServerName))
	_ = tlsConn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	state := tlsConn.ConnectionState()
	if state.DidResume {
		_ = tlsConn.Close()
		return nil, errCrypto
	}
	reqBytes, err := buildStdAuthReq(stdAuthMagicTCP, c.Identity, state.ExportKeyingMaterial, 0, byte(c.Options.Lanes), 0, 1, 1)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if _, err := tlsConn.Write(reqBytes[:]); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	var respRaw [stdAuthRespLen]byte
	if _, err := io.ReadFull(tlsConn, respRaw[:]); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	resp, err := decodeStdAuthResp(respRaw[:])
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})

	opts := c.Options
	opts.Cover = CoverStdQUIC
	sess := NewPlainSession(c.ctx, false, resp.SessionID, opts)
	sess.onDatagram = c.dispatchServerDatagram

	isV6 := false
	if ta, ok := rawConn.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}
	pump := newTLSRailPump(tlsConn, sess, nil)
	lane := sess.AddPlainRail(resp.LaneID, randomUint64(), isV6, WideProbeDatagram, pump.send, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		sess.Close()
		return nil, errSessionClosed
	}
	pump.lane = lane
	pump.start()
	sess.Start()
	return sess, nil
}

// AttachRealityRail joins a standard Go crypto/tls TLS 1.3 TCP rail onto an existing QUIC Session,
// enabling simultaneous cross-protocol QUIC + TLS-TCP bandwidth aggregation and UDP-block survival.
func (c *Client) AttachRealityRail(sess *Session, addr string) (*laneState, error) {
	if sess == nil || sess.Context().Err() != nil {
		return nil, errSessionClosed
	}
	if c.Options.Cover.IsUPGen() {
		return c.attachUPGenTCPRail(sess, addr)
	}
	cands := c.buildTCPDialCandidates(addr, -1)
	if len(cands) == 0 {
		return nil, errors.New("rill: no TCP endpoint configured")
	}
	if c.Options.Cover.IsMasque() {
		sess.stateMu.Lock()
		laneID := sess.nextLaneID
		sess.nextLaneID++
		sess.stateMu.Unlock()
		joinSeq := sess.nextJoinSeq.Add(1)
		var (
			picked laneDialTarget
			resp   stdAuthResp
			pump   *h2RailPump
			isV6   bool
			err    error
		)
		for _, cand := range cands {
			resp, pump, isV6, err = c.dialMasqueTCP(sess.Context(), cand.endpoint, cand.sni, cand.masquePath, cand.ifaceName, stdAuthFlagPathJoin, sess.sessionID, laneID, joinSeq)
			if err == nil {
				picked = cand
				break
			}
		}
		if err != nil {
			return nil, err
		}
		if resp.SessionID != sess.sessionID {
			pump.close()
			return nil, errCrypto
		}
		pump.sess = sess
		lane := sess.AddPlainRailWithEntry(resp.LaneID, randomUint64(), isV6, picked.entryID, picked.ifaceID, WideProbeDatagram, pump.send, pump.canSend, pump.close)
		if lane == nil {
			pump.close()
			return nil, errSessionClosed
		}
		pump.lane = lane
		pump.start()
		return lane, nil
	}
	target := cands[0]
	rawConn, err := c.dialTCPBoundToIface(sess.Context(), target.endpoint, target.ifaceName)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := stdtls.Client(rawConn, buildStdTCPClientTLSConfig(c.Identity, c.Options.MimicServerName))
	_ = tlsConn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	sess.stateMu.Lock()
	laneID := sess.nextLaneID
	sess.nextLaneID++
	sess.stateMu.Unlock()
	joinSeq := sess.nextJoinSeq.Add(1)

	state := tlsConn.ConnectionState()
	if state.DidResume {
		_ = tlsConn.Close()
		return nil, errCrypto
	}
	reqBytes, err := buildStdAuthReq(stdAuthMagicTCP, c.Identity, state.ExportKeyingMaterial, stdAuthFlagPathJoin, byte(sess.opts.Lanes), sess.sessionID, laneID, joinSeq)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if _, err := tlsConn.Write(reqBytes[:]); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	var respRaw [stdAuthRespLen]byte
	if _, err := io.ReadFull(tlsConn, respRaw[:]); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	resp, err := decodeStdAuthResp(respRaw[:])
	if err != nil || resp.SessionID != sess.sessionID {
		_ = tlsConn.Close()
		return nil, errors.Join(errCrypto, err)
	}
	_ = tlsConn.SetDeadline(time.Time{})

	isV6 := false
	if ta, ok := rawConn.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}
	pump := newTLSRailPump(tlsConn, sess, nil)
	lane := sess.AddPlainRail(resp.LaneID, randomUint64(), isV6, WideProbeDatagram, pump.send, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		return nil, errSessionClosed
	}
	pump.lane = lane
	pump.start()
	return lane, nil
}
