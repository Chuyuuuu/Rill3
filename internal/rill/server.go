package rill

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
)

var randReader = rand.Reader

const fixtureAddr = "127.0.0.1:38479"

type laneBinding struct {
	session *Session
	lane    *laneState
}

type serverUDPFlow struct {
	sock       *net.UDPConn
	lastActive time.Time
}

// Server listens on one or more UDP ports (with optional SO_REUSEPORT multi-worker scaling)
// and optional genuine kernel TLS 1.3 REALITY TCP listener, serving Rill v2/v3 multiplexed sessions.
type Server struct {
	Identity     *Identity
	Peers        *MultiIdentity  // Optional multi-user isolated key ring (falls back to Identity)
	Options      SessionOptions
	Fixture      bool
	OriginBuffer int
	OriginFamily int
	FallbackAddr string          // Optional UDP fallback target (e.g. real HTTP/3 site or local Caddy/Nginx)
	SiteProfile  SiteQUICProfile // Optional learned HTTP/3 site profile for MimicQUIC responses

	// Custom dialer hook (mainly for testing); defaults to Server.dialOrigin.
	DialFunc func(ctx context.Context, addr string) (net.Conn, error)

	// O(1) hot-path dispatch maps.
	laneTokens sync.Map // uint64 token -> laneBinding
	sessions   sync.Map // uint64 sessionID -> *Session

	// Handshake anti-replay caches (6-minute window).
	saltMu        sync.Mutex
	salts         map[[12]byte]time.Time
	hybridEphMu   sync.Mutex
	seenHybridEph map[[32]byte]time.Time

	lifeMu         sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	closed         bool
	fallback       atomic.Pointer[FallbackRelay]
	mimicAcceptor  atomic.Pointer[MimicQUICAcceptor]
	quicListeners  []*quic.Listener
	quicTransports []*quic.Transport
}

func (s *Server) peerRegistry() *MultiIdentity {
	if s.Peers != nil {
		return s.Peers
	}
	return NewMultiIdentity(s.Identity)
}

func (s *Server) primaryIdentity() *Identity {
	if s.Identity != nil {
		return s.Identity
	}
	if s.Peers != nil {
		if ps := s.Peers.Peers(); len(ps) > 0 {
			return ps[0].ID
		}
	}
	return nil
}

func (s *Server) acceptHybridEph(eph [32]byte) bool {
	now := time.Now()
	s.hybridEphMu.Lock()
	defer s.hybridEphMu.Unlock()
	if s.seenHybridEph == nil {
		s.seenHybridEph = make(map[[32]byte]time.Time)
	}
	if _, exists := s.seenHybridEph[eph]; exists {
		return false
	}
	if len(s.seenHybridEph) > 4096 {
		for k, at := range s.seenHybridEph {
			if now.Sub(at) > 6*time.Minute {
				delete(s.seenHybridEph, k)
			}
		}
	}
	s.seenHybridEph[eph] = now
	return true
}

func (s *Server) ensureRuntimeInit() {
	s.lifeMu.Lock()
	s.Options.normalize()
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	if s.mimicAcceptor.Load() == nil {
		s.mimicAcceptor.Store(NewMimicQUICAcceptor(s.peerRegistry()))
	}
	s.lifeMu.Unlock()
}

func (s *Server) spawnPlainSession(sessionID uint64, coverMode CoverMode, reqLanes int) *Session {
	s.ensureRuntimeInit()
	opts := s.Options
	opts.Cover = coverMode
	if reqLanes >= 1 && reqLanes <= maxActiveLanes {
		opts.Lanes = reqLanes
	}
	sess := NewPlainSession(s.ctx, true, sessionID, opts)
	udpFlows := &serverUDPTable{
		server: s,
		sess:   sess,
		flows:  make(map[uint32]*serverUDPFlow),
	}
	sess.onRegister = func(tok uint64, se *Session, l *laneState) {
		s.laneTokens.Store(tok, laneBinding{session: se, lane: l})
	}
	sess.onUnregister = func(tok uint64) {
		s.laneTokens.Delete(tok)
	}
	sess.onStreamOpen = func(st *Stream, addr string) {
		s.serveStream(sess, st, addr)
	}
	sess.onDatagram = udpFlows.handleDatagram

	s.sessions.Store(sessionID, sess)
	go func() {
		<-sess.Context().Done()
		s.sessions.Delete(sessionID)
		udpFlows.closeAll()
	}()
	return sess
}

func (s *Server) spawnSession(sc *SessionCrypto, coverMode CoverMode, reqLanes int) *Session {
	s.ensureRuntimeInit()
	opts := s.Options
	opts.Cover = coverMode
	if reqLanes >= 1 && reqLanes <= maxActiveLanes {
		opts.Lanes = reqLanes
	}
	sess := NewSession(s.ctx, true, sc, opts)
	udpFlows := &serverUDPTable{
		server: s,
		sess:   sess,
		flows:  make(map[uint32]*serverUDPFlow),
	}
	sess.onRegister = func(tok uint64, se *Session, l *laneState) {
		s.laneTokens.Store(tok, laneBinding{session: se, lane: l})
	}
	sess.onUnregister = func(tok uint64) {
		s.laneTokens.Delete(tok)
	}
	sess.onStreamOpen = func(st *Stream, addr string) {
		s.serveStream(sess, st, addr)
	}
	sess.onDatagram = udpFlows.handleDatagram

	s.sessions.Store(sc.sessionID, sess)
	go func() {
		<-sess.Context().Done()
		s.sessions.Delete(sc.sessionID)
		udpFlows.closeAll()
	}()
	return sess
}

func (s *Server) Serve(sockets ...*net.UDPConn) error {
	if len(sockets) == 0 {
		return errors.New("rillv2 server requires at least one UDP socket")
	}
	s.Options.normalize()
	if s.Options.Cover.IsStandardQUIC() {
		return s.serveStdQUIC(sockets...)
	}
	var fb *FallbackRelay
	if s.FallbackAddr != "" {
		var err error
		fb, err = NewFallbackRelay(s.FallbackAddr)
		if err != nil {
			return fmt.Errorf("fallback %q: %w", s.FallbackAddr, err)
		}
	}
	s.lifeMu.Lock()
	if s.closed {
		s.lifeMu.Unlock()
		if fb != nil {
			fb.Close()
		}
		return nil
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.fallback.Store(fb)
	s.mimicAcceptor.Store(NewMimicQUICAcceptor(s.peerRegistry()))
	cancel := s.cancel
	s.lifeMu.Unlock()
	defer func() {
		cancel()
		if fb != nil {
			fb.Close()
		}
	}()
	s.saltMu.Lock()
	s.salts = make(map[[12]byte]time.Time)
	s.saltMu.Unlock()

	var wg sync.WaitGroup
	for _, u := range sockets {
		addr, ok := u.LocalAddr().(*net.UDPAddr)
		isV6 := ok && addr.IP.To4() == nil
		caps := ConfigureUDPSocket(u, isV6, true)
		wg.Add(1)
		go func(sock *net.UDPConn, c SocketCaps) {
			defer wg.Done()
			ReadUDPLoop(sock, true, c, func(pkt []byte, from netip.AddrPort) {
				s.onPacket(sock, c, pkt, from)
			})
		}(u, caps)
	}
	wg.Wait()
	return nil
}

func (s *Server) Close() {
	s.lifeMu.Lock()
	s.closed = true
	cancel := s.cancel
	fb := s.fallback.Swap(nil)
	qlns := s.quicListeners
	qtrs := s.quicTransports
	s.quicListeners = nil
	s.quicTransports = nil
	s.lifeMu.Unlock()
	// Close active sessions BEFORE tearing down listeners/UDP sockets so fast1RTT
	// lanes can emit RFC 9000 CONNECTION_CLOSE packets cleanly onto the live socket.
	s.sessions.Range(func(_, v any) bool {
		v.(*Session).Close()
		return true
	})
	if cancel != nil {
		cancel()
	}
	for _, ln := range qlns {
		_ = ln.Close()
	}
	for _, tr := range qtrs {
		_ = tr.Close()
	}
	if fb != nil {
		fb.Close()
	}
}

func (s *Server) onPacket(sock *net.UDPConn, caps SocketCaps, pkt []byte, from netip.AddrPort) {
	// 1. Hot-path O(1) QUIC 1-RTT Short Header data packets (unmasked 8-byte DCID = laneToken).
	if tok, ok := ParseQUICShortHeaderToken(pkt); ok {
		if v, exists := s.laneTokens.Load(tok); exists {
			b := v.(laneBinding)
			b.session.HandleDataDatagramCovered(b.lane, CoverMimicQUIC, pkt, nil, from)
			return
		}
	}

	// 2. Hot-path O(1) WebRTC SRTP/RTP data packets (SSRC||CSRC[0] = laneToken).
	if tok, ok := ParseWebRTCDataToken(pkt); ok {
		if v, exists := s.laneTokens.Load(tok); exists {
			b := v.(laneBinding)
			b.session.HandleDataDatagramCovered(b.lane, CoverWebRTC, pkt, nil, from)
			return
		}
	}

	// 3. Covered control / handshake packets (DTLS 1.2 Record for CoverWebRTC).
	if s.Identity != nil {
		if raw, coverMode, ok := s.Identity.UnwrapControlCover(pkt); ok {
			var hdr [WireHeaderLen]byte
			if s.Identity.UnmaskHeaderInto(raw, &hdr) {
				switch hdr[8] & 0xF0 {
				case PktTypeClientHello:
					if s.handleClientHello(sock, caps, raw, &hdr, from, coverMode) {
						return
					}
				case PktTypeLaneJoin:
					if s.handleLaneJoin(sock, caps, raw, &hdr, from, coverMode) {
						return
					}
				}
			}
			if fb := s.fallback.Load(); fb != nil {
				fb.HandlePacket(sock, from, pkt)
			}
			return
		}
	}

	// 3b. True RFC 9001 Chrome QUIC v1 Initial handshake (TLS 1.3 + ML-KEM-768 + ECH)!
	if len(pkt) >= quicMinInitialSize && pkt[0]&0xF0 == 0xC0 &&
		pkt[1] == 0x00 && pkt[2] == 0x00 && pkt[3] == 0x00 && pkt[4] == 0x01 {
		if acc := s.mimicAcceptor.Load(); acc != nil {
			res := acc.Offer(from, pkt)
			switch res.Verdict {
			case MimicWait:
				return
			case MimicRepeat:
				for _, d := range res.Cached {
					_, _ = sock.WriteToUDPAddrPort(d, from)
				}
				return
			case MimicAuthenticated:
				if s.handleMimicQUICInit(sock, caps, from, res) {
					return
				}
				// Fall through to fallback on internal failure.
			case MimicNotOurs:
				if fb := s.fallback.Load(); fb != nil {
					for _, h := range res.Held {
						fb.HandlePacket(sock, from, h)
					}
				}
				return
			}
		}
	}

	// 4. Raw masked Rill v2 packets (CoverRaw).
	var hdr [WireHeaderLen]byte
	if s.Identity != nil && s.Identity.UnmaskHeaderInto(pkt, &hdr) {
		switch hdr[8] & 0xF0 {
		case PktTypeData:
			token := be.Uint64(hdr[0:8])
			if v, ok := s.laneTokens.Load(token); ok {
				b := v.(laneBinding)
				b.session.HandleDataDatagramCovered(b.lane, CoverRaw, pkt, &hdr, from)
				return
			}
		case PktTypeClientHello:
			if s.handleClientHello(sock, caps, pkt, &hdr, from, CoverRaw) {
				return
			}
		case PktTypeLaneJoin:
			if s.handleLaneJoin(sock, caps, pkt, &hdr, from, CoverRaw) {
				return
			}
		}
	}

	// 5. Unrecognized / active probe / replayed packet -> transparent HTTP/3 fallback or silent drop!
	if fb := s.fallback.Load(); fb != nil {
		fb.HandlePacket(sock, from, pkt)
	}
}

func (s *Server) acceptSalt(salt [12]byte) bool {
	now := time.Now()
	s.saltMu.Lock()
	defer s.saltMu.Unlock()
	if _, exists := s.salts[salt]; exists {
		return false
	}
	if len(s.salts) > 2048 {
		for k, at := range s.salts {
			if now.Sub(at) > 6*time.Minute {
				delete(s.salts, k)
			}
		}
	}
	s.salts[salt] = now
	return true
}

func (s *Server) handleClientHello(sock *net.UDPConn, caps SocketCaps, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort, coverMode CoverMode) bool {
	ch, err := s.Identity.OpenClientHello(pkt, hdr)
	if err != nil {
		return false // Silent drop / fallback!
	}
	if !s.acceptSalt(ch.Salt) {
		return false
	}
	cliPub, err := ecdh.X25519().NewPublicKey(ch.ClientPub[:])
	if err != nil {
		return false
	}
	srvEphem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		return false
	}
	shared, err := srvEphem.ECDH(cliPub)
	if err != nil {
		return false
	}
	cipherID := PreferredCipher(ch.Cipher)
	sessionID := randomUint64()
	laneToken := randomUint64()

	sc, err := NewSessionCrypto(s.Identity, true, cipherID, sessionID, shared, ch.Salt)
	if err != nil {
		return false
	}

	sess := s.spawnSession(sc, coverMode, int(ch.Lanes))

	isV6 := from.Addr().Unmap().Is6()
	sess.AddLane(1, laneToken, sock, from, isV6, caps, laneActive)
	sess.Start()

	wire := getWireBuf()
	defer putWireBuf(wire)
	shPkt, err := s.Identity.SealServerHello(wire[:], ch, srvEphem, cipherID, sessionID, laneToken)
	if err != nil {
		sess.Close()
		return false
	}
	outPkt, err := s.Identity.WrapControlCover(coverMode, shPkt, true)
	if err != nil {
		sess.Close()
		return false
	}
	_, _ = sock.WriteToUDPAddrPort(outPkt, from)
	return true
}

func (s *Server) handleMimicQUICInit(sock *net.UDPConn, caps SocketCaps, from netip.AddrPort, res MimicResult) bool {
	hi := res.Init
	peerID := res.PeerID
	srvEphem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		return false
	}
	prof := s.SiteProfile
	if prof.HandshakeSize < 256 || prof.HandshakeSize > MaxWireDatagram {
		prof.HandshakeSize = quicMimicDatagramSize
	}
	if prof.Suite == 0 {
		prof.Suite = defaultSiteProfile().Suite
	}
	padTarget := prof.HandshakeSize - quicHsHdrLen
	isV6 := from.Addr().Unmap().Is6()

	if hi.Flags&HybridFlagPathJoin != 0 && hi.SessionID != 0 {
		// 0-RTT Chrome QUIC sibling/rotated lane join on an existing session!
		v, ok := s.sessions.Load(hi.SessionID)
		if !ok {
			return false
		}
		sess := v.(*Session)
		if !sess.AcceptLaneJoin(hi.LaneID, hi.LaneToken, hi.JoinSeq, sock, from, isV6, caps) {
			return false
		}
		sealedReply, ct, _, err := peerID.SealHybridReply(hi, srvEphem, sess.crypto.cipherID, HybridFlagPQ|HybridFlagPathJoin, hi.SessionID, hi.LaneID, hi.LaneToken, hi.JoinSeq, padTarget)
		if err != nil {
			return false
		}
		flight, err := BuildMimicQUICServerFlight(peerID, res.DCID, hi.LaneToken, res.ClientCH.SessionID, res.ClientCH.Suite, ct, srvEphem.PublicKey().Bytes(), sealedReply, true, prof)
		if err != nil {
			return false
		}
		out := flight
		if acc := s.mimicAcceptor.Load(); acc != nil {
			out = acc.CacheAnswer(from, res.DCID, flight)
		}
		for _, d := range out {
			_, _ = sock.WriteToUDPAddrPort(d, from)
		}
		return true
	}

	// New 1-RTT Post-Quantum (Ed25519 + X25519 + ML-KEM-768) MimicQUIC session!
	cliPub, err := ecdh.X25519().NewPublicKey(hi.ClientPub[:])
	if err != nil {
		return false
	}
	xShared, err := srvEphem.ECDH(cliPub)
	if err != nil {
		return false
	}
	cipherID := PreferredCipher(hi.Cipher)
	sessionID := randomUint64()
	laneToken := randomUint64()

	sealedReply, ct, pqShared, err := peerID.SealHybridReply(hi, srvEphem, cipherID, HybridFlagPQ, sessionID, 1, laneToken, hi.JoinSeq, padTarget)
	if err != nil {
		return false
	}
	master, salt, err := DeriveHybridMasterSecret(peerID, xShared, pqShared, hi.ClientPub[:], srvEphem.PublicKey().Bytes(), hi.EK[:], ct)
	if err != nil {
		return false
	}
	sc, err := NewSessionCrypto(peerID, true, cipherID, sessionID, master, salt)
	if err != nil {
		return false
	}
	sess := s.spawnSession(sc, CoverMimicQUIC, int(hi.Lanes))
	sess.AddLane(1, laneToken, sock, from, isV6, caps, laneActive)
	sess.Start()

	flight, err := BuildMimicQUICServerFlight(peerID, res.DCID, laneToken, res.ClientCH.SessionID, res.ClientCH.Suite, ct, srvEphem.PublicKey().Bytes(), sealedReply, res.ClientCH.HasPSK, prof)
	if err != nil {
		sess.Close()
		return false
	}
	out := flight
	if acc := s.mimicAcceptor.Load(); acc != nil {
		out = acc.CacheAnswer(from, res.DCID, flight)
	}
	for _, d := range out {
		_, _ = sock.WriteToUDPAddrPort(d, from)
	}
	return true
}

func (s *Server) handleLaneJoin(sock *net.UDPConn, caps SocketCaps, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort, coverMode CoverMode) bool {
	sessionID := be.Uint64(hdr[0:8])
	v, ok := s.sessions.Load(sessionID)
	if !ok {
		return false // Silent drop / fallback
	}
	sess := v.(*Session)
	if sess.opts.Cover != coverMode {
		return false
	}
	laneID, laneToken, joinSeq, err := sess.crypto.OpenLaneCtrl(pkt, hdr)
	if err != nil || laneID == 0 || laneToken == 0 {
		return false
	}
	isV6 := from.Addr().Unmap().Is6()
	// Strict anti-replay (joinSeq) + anti-hijack: reject replayed LaneJoin or active lane overwrite silently!
	if !sess.AcceptLaneJoin(laneID, laneToken, joinSeq, sock, from, isV6, caps) {
		return false
	}

	wire := getWireBuf()
	defer putWireBuf(wire)
	ackPkt, err := sess.crypto.SealLaneCtrl(wire[:], PktTypeLaneAck, laneID, laneToken, joinSeq, randomUint32())
	if err != nil {
		return false
	}
	outPkt, err := s.Identity.WrapControlCover(coverMode, ackPkt, false)
	if err != nil {
		return false
	}
	_, _ = sock.WriteToUDPAddrPort(outPkt, from)
	return true
}

func (s *Server) serveStream(sess *Session, st *Stream, target string) {
	dial := s.DialFunc
	if dial == nil {
		dial = s.dialOrigin
	}
	ctx, cancel := context.WithTimeout(st.ctx, 8*time.Second)
	app, err := dial(ctx, target)
	cancel()
	if err != nil {
		sess.queueControl(txItem{kind: FrameStreamAccept, streamID: st.id, status: 5})
		st.Reset(5)
		return
	}
	defer app.Close()
	defer st.Close()
	sess.queueControl(txItem{kind: FrameStreamAccept, streamID: st.id, status: 0})
	_ = st.BridgeConn(app)
}

// --- Outbound Security Filter & Origin Dialer ---

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func allowedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func (s *Server) dialOrigin(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	if s.Fixture && addr == fixtureAddr {
		return d.DialContext(ctx, "tcp4", fixtureAddr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return nil, errWire
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, errWire
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var primary, other []netip.Addr
	for _, ip := range ips {
		if !allowedIP(ip) {
			continue
		}
		ip = ip.Unmap()
		if s.OriginFamily == 0 || ip.Is4() == (s.OriginFamily == 4) {
			primary = append(primary, ip)
		} else {
			other = append(other, ip)
		}
	}
	routes := append(primary, other...)
	for _, ip := range routes {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c, e := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
		if e == nil {
			if s.OriginBuffer > 0 {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetReadBuffer(s.OriginBuffer)
				}
			}
			return c, nil
		}
		err = e
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("destination denied")
}

// --- Server-Side UDP ASSOCIATE Outbound Relay ---

type serverUDPTable struct {
	server *Server
	sess   *Session
	mu     sync.Mutex
	flows  map[uint32]*serverUDPFlow
}

func (t *serverUDPTable) handleDatagram(flowID uint32, target string, payload []byte) {
	ap, err := t.resolveUDPTarget(target)
	if err != nil {
		return
	}
	t.mu.Lock()
	flow := t.flows[flowID]
	if flow == nil {
		if len(t.flows) >= 128 {
			t.mu.Unlock()
			return
		}
		netw := "udp4"
		if ap.Addr().Is6() {
			netw = "udp6"
		}
		u, err := net.ListenUDP(netw, nil)
		if err != nil {
			t.mu.Unlock()
			return
		}
		flow = &serverUDPFlow{sock: u, lastActive: time.Now()}
		t.flows[flowID] = flow
		go t.readLoop(flowID, flow)
	}
	flow.lastActive = time.Now()
	sock := flow.sock
	t.mu.Unlock()

	_, _ = sock.WriteToUDPAddrPort(payload, ap)
}

func (t *serverUDPTable) resolveUDPTarget(target string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, errWire
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !allowedIP(ip) && !(t.server.Fixture && ip.IsLoopback()) {
			return netip.AddrPort{}, errWire
		}
		return netip.AddrPortFrom(ip, uint16(port)), nil
	}
	ctx, cancel := context.WithTimeout(t.sess.Context(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, errWire
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if allowedIP(ip) || (t.server.Fixture && ip.IsLoopback()) {
			return netip.AddrPortFrom(ip, uint16(port)), nil
		}
	}
	return netip.AddrPort{}, errWire
}

func (t *serverUDPTable) readLoop(flowID uint32, flow *serverUDPFlow) {
	defer func() {
		_ = flow.sock.Close()
		t.mu.Lock()
		delete(t.flows, flowID)
		t.mu.Unlock()
	}()
	var buf [2048]byte
	for {
		_ = flow.sock.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, from, err := flow.sock.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		if n > maxDatagramPayload {
			continue
		}
		t.mu.Lock()
		flow.lastActive = time.Now()
		t.mu.Unlock()
		if err := t.sess.SendDatagram(flowID, from.String(), buf[:n]); err != nil {
			return
		}
	}
}

func (t *serverUDPTable) closeAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, f := range t.flows {
		_ = f.sock.Close()
		delete(t.flows, id)
	}
}

// ListenUDPServers creates UDP listeners across all ports in spec (supporting SO_REUSEPORT,
// comma-separated bind addresses for multi-homed IPv4+IPv6 hosts, and -dual wildcard binding).
func ListenUDPServers(listenAddr, portSpec string, workers int, dual bool) ([]*net.UDPConn, error) {
	type bindTarget struct {
		network string
		host    string
	}
	var targets []bindTarget
	basePort := 0
	for _, rawAddr := range strings.Split(listenAddr, ",") {
		rawAddr = strings.TrimSpace(rawAddr)
		if rawAddr == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(rawAddr)
		if err != nil {
			return nil, err
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 0 || p > 65535 {
			return nil, errWire
		}
		if basePort == 0 {
			basePort = p
		}
		if host == "" {
			targets = append(targets, bindTarget{network: "udp4", host: "0.0.0.0"}, bindTarget{network: "udp6", host: "::"})
		} else if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().Is6() {
			targets = append(targets, bindTarget{network: "udp6", host: host})
		} else {
			targets = append(targets, bindTarget{network: "udp4", host: host})
		}
	}
	if len(targets) == 0 {
		return nil, errWire
	}
	if dual && len(targets) == 1 && targets[0].network == "udp4" {
		targets = append(targets, bindTarget{network: "udp6", host: "::"})
	}
	ports, err := ParsePortSpec(portSpec)
	if err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		ports = []uint16{uint16(basePort)}
	}
	if workers < 1 {
		workers = 1
	}
	reuse := workers > 1
	var sockets []*net.UDPConn
	for _, tgt := range targets {
		for _, p := range ports {
			addr := net.JoinHostPort(tgt.host, strconv.Itoa(int(p)))
			for range workers {
				u, err := listenUDPPlatform(tgt.network, addr, reuse)
				if err != nil {
					for _, s := range sockets {
						_ = s.Close()
					}
					return nil, err
				}
				sockets = append(sockets, u)
			}
		}
	}
	if len(sockets) > 0 {
		stackDesc := targets[0].network
		if len(targets) > 1 {
			stackDesc = "dual-stack udp4+udp6"
		}
		log.Printf("Rill/2 pure-UDP server listening (%s) on %d port(s) (%d socket(s))", stackDesc, len(ports), len(sockets))
	}
	return sockets, nil
}
