package rill

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/metacubex/mlkem"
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
	OriginBuffer    int
	OriginFamily    int
	FallbackAddr    string            // Optional UDP fallback target (e.g. real HTTP/3 site or local Caddy/Nginx)
	TLS             TLSServerConfig   // Optional genuine CA PEM / built-in ACME TLS 1.3 certificate config
	WebFallback     WebFallbackConfig // Legitimate HTTP/3 & HTTP/2 fallback site served to unauthenticated probes
	MasquePath      string            // Optional explicit HTTP/3 MASQUE / HTTP/2 HTTPT secret path
	RealityDest     string            // Optional donor HTTP/3+HTTPS host:port for bare-IP REALITY transparent L4 forwarding
	AllowLegacyAuth bool              // Allow legacy raw RL3Q/RL3T auth alongside HTTP/3 MASQUE / HTTP/2 HTTPT

	// Custom dialer hook (mainly for testing); defaults to Server.dialOrigin.
	DialFunc func(ctx context.Context, addr string) (net.Conn, error)

	// O(1) hot-path dispatch maps.
	laneTokens sync.Map // uint64 token -> laneBinding
	sessions   sync.Map // uint64 sessionID -> *Session

	// Handshake anti-replay cache (6-minute window).
	saltMu sync.Mutex
	salts  map[[12]byte]time.Time

	lifeMu         sync.RWMutex
	ctx            context.Context
	cancel         context.CancelFunc
	closed         bool
	fallback       atomic.Pointer[FallbackRelay]
	certMu         sync.Mutex
	certProv       *certProvider
	donorMu        sync.Mutex
	donorProbed    bool
	donorProf      *realityDonorProfile
	realityMu      sync.Mutex
	quicGate       *quicRealityGate
	tcpGate        *tcpRealityGate
	quicListeners  []*quic.Listener
	quicTransports []*quic.Transport
	upgenDrainOnce sync.Once
	upgenDrainSem  chan struct{}
}

func (s *Server) effectiveRealityDest() string {
	if d := strings.TrimSpace(s.RealityDest); d != "" {
		return d
	}
	return strings.TrimSpace(s.FallbackAddr)
}

func (s *Server) useRealityGate() bool {
	return s.Options.Cover.IsReality() && !s.TLS.HasRealCert()
}

func (s *Server) getQuicRealityGate() (*quicRealityGate, error) {
	if !s.useRealityGate() {
		return nil, nil
	}
	s.realityMu.Lock()
	defer s.realityMu.Unlock()
	if s.quicGate != nil {
		return s.quicGate, nil
	}
	var fb *FallbackRelay
	if dest := s.effectiveRealityDest(); dest != "" {
		var err error
		fb, err = NewFallbackRelay(dest)
		if err != nil {
			return nil, fmt.Errorf("reality donor UDP fallback %q: %w", dest, err)
		}
	}
	s.quicGate = newQuicRealityGate(collectServerRealityKnockKeys(s.peerRegistry()), fb)
	return s.quicGate, nil
}

func (s *Server) getTCPRealityGate() *tcpRealityGate {
	if !s.useRealityGate() {
		return nil
	}
	s.realityMu.Lock()
	defer s.realityMu.Unlock()
	if s.tcpGate != nil {
		return s.tcpGate
	}
	s.tcpGate = newTCPRealityGate(collectServerRealityKnockKeys(s.peerRegistry()))
	return s.tcpGate
}

func (s *Server) getRealityDonorProfile() *realityDonorProfile {
	if !s.useRealityGate() {
		return nil
	}
	s.donorMu.Lock()
	defer s.donorMu.Unlock()
	if s.donorProbed {
		return s.donorProf
	}
	s.donorProbed = true
	dest := s.effectiveRealityDest()
	if dest == "" {
		s.donorProf = &realityDonorProfile{}
		return s.donorProf
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	prof := probeDonorProfile(ctx, dest, s.Options.MimicServerName)
	prof.logCompatibilityWarnings(dest)
	s.donorProf = prof
	return prof
}

func (s *Server) getCertProvider() (*certProvider, error) {
	var donorProf *realityDonorProfile
	if s.useRealityGate() {
		donorProf = s.getRealityDonorProfile()
	}
	s.certMu.Lock()
	defer s.certMu.Unlock()
	if s.certProv != nil {
		return s.certProv, nil
	}
	tlsCfg := s.TLS
	id := s.primaryIdentity()
	if s.useRealityGate() && id != nil {
		if tlsCfg.RealityCertPad == 0 {
			tlsCfg.RealityCertPad = donorProf.effectiveCertLen(id.LocalPub)
		}
		if !tlsCfg.RealityEmitSessionTicket {
			tlsCfg.RealityEmitSessionTicket = donorProf.effectiveEmitSessionTickets()
		}
	}
	cp, err := newCertProvider(tlsCfg, id, s.Options.MimicServerName)
	if err != nil {
		return nil, err
	}
	s.certProv = cp
	return cp, nil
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

func (s *Server) ensureRuntimeInit() {
	s.lifeMu.Lock()
	s.Options.normalize()
	// 只允许启动监听时新建上下文。并发的 TCP、UDP 监听共用当前生命周期。
	if s.ctx == nil || (!s.closed && s.ctx.Err() != nil) {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	s.lifeMu.Unlock()
}

// 监听退出也会取消全部子会话。与创建、加入共用 lifeMu，让取消和准入有明确的先后顺序。
func (s *Server) cancelRuntime() {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}

// 标准 QUIC 和 TCP 共用准入逻辑。创建不占用序号，加入成功后挂接或响应失败也不退回序号。
func (s *Server) admitStdSession(req stdAuthReq) (*Session, uint32) {
	if !req.isJoin() {
		cm := CoverStdQUIC
		if s.Options.Cover.IsReality() {
			cm = CoverReality
		} else if s.Options.Cover.IsMasque() || s.useMasqueQUIC() {
			cm = CoverMasque
		}
		sess := s.spawnSession(randomUint64(), nil, req.clientKey, cm, int(req.Lanes))
		if sess == nil {
			return nil, 0
		}
		sess.Start()
		return sess, 1
	}
	v, ok := s.sessions.Load(req.SessionID)
	if !ok {
		return nil, 0
	}
	sess := v.(*Session)
	if !s.acceptStdJoin(sess, req) {
		return nil, 0
	}
	return sess, req.LaneID // 零值由挂接通道时在 stateMu 下分配。
}

func (s *Server) acceptStdJoin(sess *Session, req stdAuthReq) bool {
	sess.joinReplayMu.Lock()
	defer sess.joinReplayMu.Unlock()
	s.lifeMu.RLock()
	defer s.lifeMu.RUnlock()

	// 首次查表只取得候选实例。与关闭及移除串行，先复核归属和存活，再更新共享窗口。
	current, _ := s.sessions.Load(req.SessionID)
	if current != sess || sess.owner != req.clientKey || s.closed || s.ctx.Err() != nil || sess.ctx.Err() != nil {
		return false
	}
	return sess.joinReplay.Accept(req.JoinSeq)
}

func (s *Server) spawnSession(sessionID uint64, sc *SessionCrypto, owner clientPublicKey, coverMode CoverMode, reqLanes int) *Session {
	s.lifeMu.RLock()
	if s.closed || s.ctx == nil || s.ctx.Err() != nil {
		s.lifeMu.RUnlock()
		return nil
	}
	opts := s.Options
	opts.Cover = coverMode
	if reqLanes >= 1 && reqLanes <= maxActiveLanes {
		opts.Lanes = reqLanes
	}
	sess := newSessionInternal(s.ctx, true, sessionID, sc, opts)
	sess.owner = owner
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

	_, loaded := s.sessions.LoadOrStore(sessionID, sess)
	s.lifeMu.RUnlock()
	if loaded {
		sess.Close()
		return nil
	}
	go func() {
		<-sess.Context().Done()
		sess.joinReplayMu.Lock()
		s.sessions.CompareAndDelete(sessionID, sess)
		sess.joinReplayMu.Unlock()
		udpFlows.closeAll()
	}()
	return sess
}

func (s *Server) Serve(sockets ...*net.UDPConn) error {
	if len(sockets) == 0 {
		return errors.New("rill server requires at least one UDP socket")
	}
	s.ensureRuntimeInit()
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
	s.fallback.Store(fb)
	s.lifeMu.Unlock()
	defer func() {
		s.cancelRuntime()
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
	fb := s.fallback.Swap(nil)
	qlns := s.quicListeners
	qtrs := s.quicTransports
	s.quicListeners = nil
	s.quicTransports = nil
	s.lifeMu.Unlock()
	s.realityMu.Lock()
	qg := s.quicGate
	s.quicGate = nil
	s.tcpGate = nil
	s.realityMu.Unlock()
	if qg != nil {
		qg.Close()
	}
	// Close active sessions BEFORE tearing down listeners/UDP sockets so fast1RTT
	// lanes can emit RFC 9000 CONNECTION_CLOSE packets cleanly onto the live socket.
	s.sessions.Range(func(_, v any) bool {
		v.(*Session).Close()
		return true
	})
	s.cancelRuntime()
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
	peers := s.peerRegistry().Peers()

	// 0. Hot-path O(1) UPGen data & PQ upgrade packets (per-peer ObfsKey-derived DataPrefix + tag-masked header).
	if s.Options.Cover == CoverUPGen {
		for _, pe := range peers {
			if pe == nil || pe.ID == nil {
				continue
			}
			if tok, ok := pe.ID.ParseUPGenDataToken(pkt); ok {
				if v, exists := s.laneTokens.Load(tok); exists {
					b := v.(laneBinding)
					b.session.HandleDataDatagramCovered(b.lane, CoverUPGen, pkt, nil, from)
					return
				}
			}
		}
		if len(pkt) >= 1200 {
			var pqHdr [WireHeaderLen]byte
			for _, pe := range peers {
				if pe == nil || pe.ID == nil {
					continue
				}
				if pe.ID.UnmaskUPGenPQHeader(pkt, &pqHdr) && pqHdr[8]&0xF0 == PktTypePQClientKey {
					if s.handleUPGenUDPPQUpgrade(pe.ID, sock, pkt, &pqHdr, from) {
						return
					}
				}
			}
		}
	}

	// 1. Hot-path O(1) WebRTC SRTP/RTP data packets (SSRC||CSRC[0] = laneToken).
	if tok, ok := ParseWebRTCDataToken(pkt); ok {
		if v, exists := s.laneTokens.Load(tok); exists {
			b := v.(laneBinding)
			b.session.HandleDataDatagramCovered(b.lane, CoverWebRTC, pkt, nil, from)
			return
		}
	}

	// 2. Covered control / handshake packets (UPGen PSF or DTLS 1.2 Record for CoverWebRTC).
	for _, pe := range peers {
		if pe == nil || pe.ID == nil {
			continue
		}
		if raw, coverMode, ok := pe.ID.UnwrapControlCover(pkt); ok {
			var hdr [WireHeaderLen]byte
			if pe.ID.UnmaskHeaderInto(raw, &hdr) {
				switch hdr[8] & 0xF0 {
				case PktTypeClientHello:
					if s.handleClientHelloForID(pe.ID, sock, caps, raw, &hdr, from, coverMode) {
						return
					}
				case PktTypeLaneJoin:
					if s.handleLaneJoinForID(pe.ID, sock, caps, raw, &hdr, from, coverMode) {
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

	// 3. Masked raw Rill v2 packets (CoverRaw).
	var hdr [WireHeaderLen]byte
	for _, pe := range peers {
		if pe == nil || pe.ID == nil || !pe.ID.UnmaskHeaderInto(pkt, &hdr) {
			continue
		}
		switch hdr[8] & 0xF0 {
		case PktTypeData:
			token := be.Uint64(hdr[0:8])
			if v, ok := s.laneTokens.Load(token); ok {
				b := v.(laneBinding)
				b.session.HandleDataDatagramCovered(b.lane, CoverRaw, pkt, &hdr, from)
				return
			}
		case PktTypeClientHello:
			if s.handleClientHelloForID(pe.ID, sock, caps, pkt, &hdr, from, CoverRaw) {
				return
			}
		case PktTypeLaneJoin:
			if s.handleLaneJoinForID(pe.ID, sock, caps, pkt, &hdr, from, CoverRaw) {
				return
			}
		}
	}

	// 5. Unrecognized / active probe / replayed packet -> transparent HTTP/3 fallback or silent drop!
	if fb := s.fallback.Load(); fb != nil {
		fb.HandlePacket(sock, from, pkt)
	}
}

func (s *Server) handleUPGenUDPPQUpgrade(id *Identity, sock *net.UDPConn, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort) bool {
	sessionID := be.Uint64(hdr[0:8])
	v, ok := s.sessions.Load(sessionID)
	if !ok {
		return false
	}
	sess := v.(*Session)
	if sess.opts.Cover != CoverUPGen || sess.crypto == nil || sess.crypto.id != id {
		return false
	}
	ekBytes, err := sess.crypto.OpenUPGenPQPacket(pkt, hdr)
	if err != nil || len(ekBytes) != mlkem.EncapsulationKeySize768 {
		return false
	}

	normFrom := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	nonceSalt := be.Uint32(hdr[9:13])
	ekHash := sha256.Sum256(ekBytes)

	sess.crypto.pqMu.Lock()
	defer sess.crypto.pqMu.Unlock()

	// Bind PQ upgrade strictly to the original ClientHello / handshake peer.
	if sess.crypto.pqPeer.IsValid() && sess.crypto.pqPeer != normFrom {
		return false
	}
	// Reject exact byte-for-byte nonceSalt replays even from the same peer within the retry window.
	// Legitimate client retries in performUPGenUDPPQUpgrade always mint a fresh randomUint32() salt.
	for i := range sess.crypto.pqSeenCount {
		if sess.crypto.pqSeenSalts[i] == nonceSalt {
			return false
		}
	}
	if sess.crypto.pqDone {
		if len(sess.crypto.pqReplyCT) == 0 ||
			sess.crypto.pqRetries >= upgenPQMaxRetries ||
			time.Since(sess.crypto.pqDoneAt) > upgenPQRetryWindow ||
			ekHash != sess.crypto.pqEKHash {
			if len(sess.crypto.pqReplyCT) > 0 {
				clear(sess.crypto.pqReplyCT)
				sess.crypto.pqReplyCT = nil
				sess.crypto.pqReplyActive.Store(false)
			}
			return false
		}
		if sess.crypto.pqSeenCount < len(sess.crypto.pqSeenSalts) {
			sess.crypto.pqSeenSalts[sess.crypto.pqSeenCount] = nonceSalt
			sess.crypto.pqSeenCount++
		}
		sess.crypto.pqRetries++
		_, _ = sock.WriteToUDPAddrPort(sess.crypto.pqReplyCT, from)
		return true
	}
	encapKey, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return false
	}
	mlkemSS, mlkemCT := encapKey.Encapsulate()
	var replyBuf [MaxWireDatagram]byte
	replyPkt, err := sess.crypto.SealUPGenPQPacket(replyBuf[:], PktTypePQServerCT, randomUint32(), mlkemCT)
	if err != nil {
		return false
	}
	if err := sess.crypto.UpgradePQ(mlkemSS); err != nil {
		return false
	}
	sess.crypto.pqPeer = normFrom
	sess.crypto.pqDoneAt = time.Now()
	sess.crypto.pqEKHash = ekHash
	sess.crypto.pqSeenSalts[0] = nonceSalt
	sess.crypto.pqSeenCount = 1
	sess.crypto.pqReplyCT = append([]byte(nil), replyPkt...)
	sess.crypto.pqDone = true
	sess.crypto.pqReplyActive.Store(true)
	_, _ = sock.WriteToUDPAddrPort(sess.crypto.pqReplyCT, from)
	return true
}

func (s *Server) acceptSalt(salt [12]byte) bool {
	now := time.Now()
	s.saltMu.Lock()
	defer s.saltMu.Unlock()
	if s.salts == nil {
		s.salts = make(map[[12]byte]time.Time, 64)
	}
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

func (s *Server) handleClientHelloForID(id *Identity, sock *net.UDPConn, caps SocketCaps, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort, coverMode CoverMode) bool {
	ch, err := id.OpenClientHello(pkt, hdr)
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

	sc, err := NewSessionCrypto(id, true, cipherID, sessionID, shared, ch.Salt)
	if err != nil {
		return false
	}
	if coverMode == CoverUPGen {
		sc.SetPQExpectedPeer(from)
	}

	sess := s.spawnSession(sessionID, sc, clientPublicKey(id.PeerPub), coverMode, int(ch.Lanes))
	if sess == nil {
		return false
	}

	isV6 := from.Addr().Unmap().Is6()
	sess.AddLane(1, laneToken, sock, from, isV6, caps, laneActive)
	sess.Start()

	wire := getWireBuf()
	defer putWireBuf(wire)
	shPkt, err := id.SealServerHello(wire[:], ch, srvEphem, cipherID, sessionID, laneToken)
	if err != nil {
		sess.Close()
		return false
	}
	outPkt, err := id.WrapControlCover(coverMode, shPkt, true)
	if err != nil {
		sess.Close()
		return false
	}
	_, _ = sock.WriteToUDPAddrPort(outPkt, from)
	return true
}

func (s *Server) handleLaneJoinForID(id *Identity, sock *net.UDPConn, caps SocketCaps, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort, coverMode CoverMode) bool {
	sessionID := be.Uint64(hdr[0:8])
	v, ok := s.sessions.Load(sessionID)
	if !ok {
		return false // Silent drop / fallback
	}
	sess := v.(*Session)
	if sess.opts.Cover != coverMode || sess.crypto == nil || sess.crypto.id != id {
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
	outPkt, err := id.WrapControlCover(coverMode, ackPkt, false)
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
		log.Printf("Rill pure-UDP server listening (%s) on %d port(s) (%d socket(s))", stackDesc, len(ports), len(sockets))
	}
	return sockets, nil
}
