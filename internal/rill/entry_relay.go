package rill

import (
	"context"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
	mtls "github.com/metacubex/tls"
	"golang.org/x/crypto/chacha20poly1305"
)

// Zero-knowledge Multi-Entry Relay <-> Rill Core authenticated backhaul (TrafficSliver-Net model).
//
// Security properties:
//   - Entry Relays hold NO Rill Ed25519 master keys and NO outer TLS private keys.
//   - Compromising a single Entry Relay exposes only the encrypted subtrace of lanes routed
//     through that Entry, never user payloads, destination domains, or sibling Entry subtraces.
//   - Entry <-> Core backhaul frames are authenticated & encrypted with ChaCha20-Poly1305
//     derived from RelayPSK so unauthenticated Internet scanners cannot spoof Core ingress.
//   - Core tags every admitted lane with its EntryID so PathFabric isolates congestion control
//     per Entry ASN and Phase-1 TrafficSliver splitting disperses across distinct Entry ASNs.

var (
	relayUDPMagic = [4]byte{'R', 'L', '4', 'E'}
	relayTCPMagic = [4]byte{'R', 'L', '4', 'T'}
)

const (
	relayNonceLen     = chacha20poly1305.NonceSize // 12 bytes
	relayInnerHdrLen  = 22                         // entryID(2) + flags(1) + rsv(1) + ip(16) + port(2)
	relayUDPPrefixLen = 4 + relayNonceLen          // magic(4) + nonce(12)
	relayTCPFrameLen  = 4 + relayNonceLen + relayInnerHdrLen + chacha20poly1305.Overhead
	relayMaxBackhaul  = 2048
)

func deriveRelayAEAD(psk string) (cipher.AEAD, error) {
	if strings.TrimSpace(psk) == "" {
		return nil, errors.New("rill relay: non-empty relay PSK is required")
	}
	key, err := hkdf.Key(sha256.New, []byte(psk), []byte("rill4-relay-backhaul-v1"), "chacha20poly1305", chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

func encodeRelayInnerHeader(dst []byte, entryID uint16, clientAP netip.AddrPort) {
	be.PutUint16(dst[0:2], entryID)
	addr := clientAP.Addr().Unmap()
	if addr.Is6() {
		dst[2] = 1
		a16 := addr.As16()
		copy(dst[4:20], a16[:])
	} else {
		dst[2] = 0
		clear(dst[4:20])
		a4 := addr.As4()
		copy(dst[16:20], a4[:])
	}
	dst[3] = 0
	be.PutUint16(dst[20:22], clientAP.Port())
}

func decodeRelayInnerHeader(src []byte) (entryID uint16, clientAP netip.AddrPort, ok bool) {
	if len(src) < relayInnerHdrLen {
		return 0, netip.AddrPort{}, false
	}
	entryID = be.Uint16(src[0:2])
	if entryID == 0 {
		return 0, netip.AddrPort{}, false
	}
	port := be.Uint16(src[20:22])
	var addr netip.Addr
	if src[2]&1 != 0 {
		var a16 [16]byte
		copy(a16[:], src[4:20])
		addr = netip.AddrFrom16(a16).Unmap()
	} else {
		var a4 [4]byte
		copy(a4[:], src[16:20])
		addr = netip.AddrFrom4(a4)
	}
	return entryID, netip.AddrPortFrom(addr, port), true
}

func sealRelayUDPPacket(aead cipher.AEAD, dst []byte, entryID uint16, dir byte, bootByte byte, seq uint64, clientAP netip.AddrPort, payload []byte) ([]byte, error) {
	need := relayUDPPrefixLen + relayInnerHdrLen + len(payload) + aead.Overhead()
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:relayUDPPrefixLen]
	}
	copy(dst[0:4], relayUDPMagic[:])
	be.PutUint16(dst[4:6], entryID)
	dst[6] = dir
	dst[7] = bootByte
	be.PutUint64(dst[8:16], seq)

	var plainBuf [relayMaxBackhaul]byte
	var plain []byte
	if relayInnerHdrLen+len(payload) <= len(plainBuf) {
		plain = plainBuf[:relayInnerHdrLen+len(payload)]
	} else {
		plain = make([]byte, relayInnerHdrLen+len(payload))
	}
	encodeRelayInnerHeader(plain[:relayInnerHdrLen], entryID, clientAP)
	copy(plain[relayInnerHdrLen:], payload)

	out := aead.Seal(dst[:relayUDPPrefixLen], dst[4:16], plain, dst[0:16])
	return out, nil
}

func openRelayUDPPacket(aead cipher.AEAD, dst, raw []byte) (entryID uint16, clientAP netip.AddrPort, payload []byte, ok bool) {
	if len(raw) < relayUDPPrefixLen+relayInnerHdrLen+aead.Overhead() {
		return 0, netip.AddrPort{}, nil, false
	}
	if raw[0] != relayUDPMagic[0] || raw[1] != relayUDPMagic[1] || raw[2] != relayUDPMagic[2] || raw[3] != relayUDPMagic[3] {
		return 0, netip.AddrPort{}, nil, false
	}
	plain, err := aead.Open(dst[:0], raw[4:16], raw[relayUDPPrefixLen:], raw[0:16])
	if err != nil {
		return 0, netip.AddrPort{}, nil, false
	}
	eid, ap, valid := decodeRelayInnerHeader(plain)
	if !valid {
		return 0, netip.AddrPort{}, nil, false
	}
	// Ensure nonce entryID matches authenticated header entryID.
	if be.Uint16(raw[4:6]) != eid {
		return 0, netip.AddrPort{}, nil, false
	}
	return eid, ap, plain[relayInnerHdrLen:], true
}

// --- Zero-Knowledge Edge Entry Relay ---

// EntryRelayConfig configures a stateless/zero-knowledge edge Entry Relay forwarding
// public UDP (QUIC/HTTP3) and/or TCP (HTTPS/HTTP2) client lanes to a backend Rill Core.
type EntryRelayConfig struct {
	EntryID     uint16 // Unique non-zero Entry identifier (1..65535)
	RelayPSK    string // Shared backhaul authentication & encryption key with Rill Core
	CoreUDPAddr string // Backend Rill Core UDP ingress address (e.g. "core.internal:9443")
	CoreTCPAddr string // Backend Rill Core TCP ingress address (e.g. "core.internal:9444")
}

// EntryRelay runs on an edge node (distinct ASN/IP) and forwards encrypted client lanes
// over an AEAD-authenticated backhaul to a shared backend Rill Core.
type EntryRelay struct {
	cfg      EntryRelayConfig
	aead     cipher.AEAD
	bootByte byte
	txSeq    atomic.Uint64
	tcpSeq   atomic.Uint64
}

// NewEntryRelay validates cfg and initializes an EntryRelay.
func NewEntryRelay(cfg EntryRelayConfig) (*EntryRelay, error) {
	if cfg.EntryID == 0 {
		return nil, errors.New("rill relay: EntryID must be in 1..65535")
	}
	aead, err := deriveRelayAEAD(cfg.RelayPSK)
	if err != nil {
		return nil, err
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	return &EntryRelay{
		cfg:      cfg,
		aead:     aead,
		bootByte: b[0],
	}, nil
}

// ServeUDP forwards public client UDP datagrams (QUIC/HTTP3) received on publicSock to CoreUDPAddr,
// and forwards authenticated backhaul replies from Core back to the exact client UDP endpoint.
func (r *EntryRelay) ServeUDP(ctx context.Context, publicSock *net.UDPConn) error {
	if strings.TrimSpace(r.cfg.CoreUDPAddr) == "" {
		return errors.New("rill relay: CoreUDPAddr is required for UDP forwarding")
	}
	coreAddr, err := net.ResolveUDPAddr("udp", r.cfg.CoreUDPAddr)
	if err != nil {
		return fmt.Errorf("resolve core UDP ingress %q: %w", r.cfg.CoreUDPAddr, err)
	}
	backhaul, err := net.DialUDP("udp", nil, coreAddr)
	if err != nil {
		return fmt.Errorf("dial core UDP ingress %q: %w", r.cfg.CoreUDPAddr, err)
	}
	tuneStdQUICSocket(publicSock)
	tuneStdQUICSocket(backhaul)

	go func() {
		<-ctx.Done()
		_ = publicSock.Close()
		_ = backhaul.Close()
	}()

	errCh := make(chan error, 2)

	// Public client -> Core backhaul.
	go func() {
		var rxBuf [relayMaxBackhaul]byte
		var txBuf [relayMaxBackhaul + 64]byte
		for {
			n, from, rerr := publicSock.ReadFromUDPAddrPort(rxBuf[:])
			if rerr != nil {
				errCh <- rerr
				return
			}
			if n == 0 {
				continue
			}
			seq := r.txSeq.Add(1)
			pkt, serr := sealRelayUDPPacket(r.aead, txBuf[:0], r.cfg.EntryID, 0, r.bootByte, seq, from, rxBuf[:n])
			if serr != nil {
				continue
			}
			_, _ = backhaul.Write(pkt)
		}
	}()

	// Core backhaul -> Public client.
	go func() {
		var rxBuf [relayMaxBackhaul + 64]byte
		var plainBuf [relayMaxBackhaul]byte
		for {
			n, rerr := backhaul.Read(rxBuf[:])
			if rerr != nil {
				errCh <- rerr
				return
			}
			eid, clientAP, payload, ok := openRelayUDPPacket(r.aead, plainBuf[:0], rxBuf[:n])
			if !ok || eid != r.cfg.EntryID || len(payload) == 0 {
				continue
			}
			_, _ = publicSock.WriteToUDPAddrPort(payload, clientAP)
		}
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

// ServeTCP accepts public TLS 1.3 / HTTP/2 client TCP connections on publicLn, prepends an
// AEAD-authenticated Entry metadata preamble to CoreTCPAddr, and splices raw ciphertext bytes.
func (r *EntryRelay) ServeTCP(ctx context.Context, publicLn net.Listener) error {
	if strings.TrimSpace(r.cfg.CoreTCPAddr) == "" {
		return errors.New("rill relay: CoreTCPAddr is required for TCP forwarding")
	}
	go func() {
		<-ctx.Done()
		_ = publicLn.Close()
	}()
	for {
		cliConn, err := publicLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go r.handleTCPClient(ctx, cliConn)
	}
}

func (r *EntryRelay) handleTCPClient(ctx context.Context, cliConn net.Conn) {
	defer cliConn.Close()
	if tc, ok := cliConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	coreConn, err := d.DialContext(ctx, "tcp", r.cfg.CoreTCPAddr)
	if err != nil {
		return
	}
	defer coreConn.Close()
	if tc, ok := coreConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	var clientAP netip.AddrPort
	if ta, ok := cliConn.RemoteAddr().(*net.TCPAddr); ok {
		clientAP = ta.AddrPort()
	}
	if !clientAP.IsValid() {
		clientAP = netip.MustParseAddrPort("0.0.0.0:0")
	}

	var preamble [relayTCPFrameLen]byte
	copy(preamble[0:4], relayTCPMagic[:])
	be.PutUint16(preamble[4:6], r.cfg.EntryID)
	preamble[6] = 2 // TCP preamble direction tag
	preamble[7] = r.bootByte
	be.PutUint64(preamble[8:16], r.tcpSeq.Add(1))
	var inner [relayInnerHdrLen]byte
	encodeRelayInnerHeader(inner[:], r.cfg.EntryID, clientAP)
	r.aead.Seal(preamble[16:16], preamble[4:16], inner[:], preamble[0:16])

	_ = coreConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := coreConn.Write(preamble[:]); err != nil {
		return
	}
	_ = coreConn.SetWriteDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(coreConn, cliConn)
		if tc, ok := coreConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(cliConn, coreConn)
		if tc, ok := cliConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// --- Backend Rill Core Multi-Entry Ingress ---

// coreIngressPeerAddr uniquely identifies a client lane arriving through Entry Relay entryID.
type coreIngressPeerAddr struct {
	entryID  uint16
	clientAP netip.AddrPort
}

func (a coreIngressPeerAddr) Network() string { return "udp" }
func (a coreIngressPeerAddr) String() string {
	return fmt.Sprintf("e%d:%s", a.entryID, a.clientAP.String())
}
func (a coreIngressPeerAddr) EntryID() uint16                { return a.entryID }
func (a coreIngressPeerAddr) ClientAddrPort() netip.AddrPort { return a.clientAP }

// coreIngressPacketConn adapts an authenticated multi-entry UDP backhaul socket into a
// standard net.PacketConn consumed directly by quic.Transport + HTTP/3 MASQUE on Rill Core.
type coreIngressPacketConn struct {
	sock        *net.UDPConn
	aead        cipher.AEAD
	bootByte    byte
	txSeq       atomic.Uint64
	realityGate *quicRealityGate

	relayMu   sync.RWMutex
	relayAddr map[uint16]netip.AddrPort
}

func newCoreIngressPacketConn(sock *net.UDPConn, relayPSK string) (*coreIngressPacketConn, error) {
	aead, err := deriveRelayAEAD(relayPSK)
	if err != nil {
		return nil, err
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	tuneStdQUICSocket(sock)
	return &coreIngressPacketConn{
		sock:      sock,
		aead:      aead,
		bootByte:  b[0],
		relayAddr: make(map[uint16]netip.AddrPort, 8),
	}, nil
}

func (c *coreIngressPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var raw [relayMaxBackhaul + 64]byte
	var plain [relayMaxBackhaul]byte
	for {
		n, from, err := c.sock.ReadFromUDPAddrPort(raw[:])
		if err != nil {
			return 0, nil, err
		}
		eid, clientAP, payload, ok := openRelayUDPPacket(c.aead, plain[:0], raw[:n])
		if !ok || len(payload) == 0 {
			continue
		}
		c.relayMu.RLock()
		cur := c.relayAddr[eid]
		c.relayMu.RUnlock()
		if cur != from {
			c.relayMu.Lock()
			c.relayAddr[eid] = from
			c.relayMu.Unlock()
		}
		if c.realityGate != nil {
			sendBack := func(out []byte, to netip.AddrPort) {
				_, _ = c.WriteTo(out, coreIngressPeerAddr{entryID: eid, clientAP: to})
			}
			if c.realityGate.InterceptPacketFunc(sendBack, payload, clientAP) {
				continue
			}
		}
		copied := copy(p, payload)
		return copied, coreIngressPeerAddr{entryID: eid, clientAP: clientAP}, nil
	}
}

func (c *coreIngressPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	peer, ok := addr.(coreIngressPeerAddr)
	if !ok {
		return 0, errors.New("rill core ingress: invalid peer address type")
	}
	c.relayMu.RLock()
	relayAP := c.relayAddr[peer.entryID]
	c.relayMu.RUnlock()
	if !relayAP.IsValid() {
		return 0, errors.New("rill core ingress: unknown entry relay address")
	}
	var txBuf [relayMaxBackhaul + 64]byte
	seq := c.txSeq.Add(1)
	sealed, err := sealRelayUDPPacket(c.aead, txBuf[:0], peer.entryID, 1, c.bootByte, seq, peer.clientAP, p)
	if err != nil {
		return 0, err
	}
	if _, err := c.sock.WriteToUDPAddrPort(sealed, relayAP); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *coreIngressPacketConn) Close() error                       { return c.sock.Close() }
func (c *coreIngressPacketConn) LocalAddr() net.Addr                { return c.sock.LocalAddr() }
func (c *coreIngressPacketConn) SetDeadline(t time.Time) error      { return c.sock.SetDeadline(t) }
func (c *coreIngressPacketConn) SetReadDeadline(t time.Time) error  { return c.sock.SetReadDeadline(t) }
func (c *coreIngressPacketConn) SetWriteDeadline(t time.Time) error { return c.sock.SetWriteDeadline(t) }

// ServeCoreIngressUDP accepts authenticated multi-entry UDP backhaul traffic on sock and
// feeds all Entry Relays into Rill Core's unified Session table (supporting both HTTP/3 MASQUE
// and standard QUIC with per-Entry BottleneckGroup isolation).
func (s *Server) ServeCoreIngressUDP(sock *net.UDPConn, relayPSK string) error {
	s.ensureRuntimeInit()
	id := s.primaryIdentity()
	if id == nil {
		return errors.New("rill server requires Identity or Peers")
	}
	ic, err := newCoreIngressPacketConn(sock, relayPSK)
	if err != nil {
		return err
	}
	defer ic.Close()
	if qGate, gerr := s.getQuicRealityGate(); gerr != nil {
		return gerr
	} else if qGate != nil {
		ic.realityGate = qGate
	}

	cp, err := s.getCertProvider()
	if err != nil {
		return err
	}
	if err := cp.StartACMEHTTP(s.ctx); err != nil {
		return err
	}
	tlsConf := cp.buildQUICTLSConfig()
	quicConf := defaultStdQUICConfig()
	// Account for 50B backhaul encapsulation overhead so encapsulated packets never fragment on 1500B links.
	quicConf.InitialPacketSize = 1232
	quicConf.DisablePathMTUDiscovery = true

	tr := &quic.Transport{Conn: ic, ConnectionIDLength: stdQUICServerConnIDLen}
	ln, err := tr.Listen(tlsConf, quicConf)
	if err != nil {
		_ = tr.Close()
		return fmt.Errorf("core ingress quic listen: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = tr.Close()
	}()

	var masqueSrv *masqueQUICServer
	if s.useMasqueQUIC() {
		masqueSrv = newMasqueQUICServer(s)
	}

	ctx := s.ctx
	for {
		conn, aerr := ln.Accept(ctx)
		if aerr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return aerr
		}
		var eid uint16
		var isV6 bool
		if peer, ok := conn.RemoteAddr().(coreIngressPeerAddr); ok {
			eid = peer.entryID
			isV6 = peer.clientAP.Addr().Unmap().Is6()
		}
		if masqueSrv != nil {
			go masqueSrv.serveConn(ctx, conn, nil, isV6, eid)
		} else {
			go s.handleCoreIngressLegacyQUICConn(ctx, conn, eid, isV6)
		}
	}
}

func (s *Server) handleCoreIngressLegacyQUICConn(ctx context.Context, conn *quic.Conn, entryID uint16, isV6 bool) {
	cubicMode := strings.EqualFold(s.Options.QuicCC, "cubic")
	var qcc *rillQuicCC
	if !cubicMode {
		qcc = newRillQuicCC()
		conn.SetCongestionControl(qcc)
	}
	authCtx, authCancel := context.WithTimeout(ctx, 5*time.Second)
	str, err := conn.AcceptStream(authCtx)
	authCancel()
	if err != nil {
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	_ = str.SetDeadline(time.Now().Add(5 * time.Second))

	var raw [stdAuthReqLen]byte
	if _, err := io.ReadFull(str, raw[:]); err != nil {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	tlsState := conn.ConnectionState().TLS
	if tlsState.DidResume {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	req, verr := verifyStdAuthReq(stdAuthMagicQUIC, s.peerRegistry(), tlsState.ExportKeyingMaterial, raw[:])
	if verr != nil {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	if req.Flags&stdAuthFlagFast1RTT != 0 {
		var discard [stdFast1RTTMetaLen]byte
		if _, merr := io.ReadFull(str, discard[:]); merr != nil {
			_ = str.Close()
			_ = conn.CloseWithError(h3ErrNoError, "")
			return
		}
	}

	var remoteAP netip.AddrPort
	if peer, ok := conn.RemoteAddr().(coreIngressPeerAddr); ok {
		remoteAP = peer.clientAP
	}
	sess, laneID := s.admitStdSession(req)
	if sess == nil {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	pump := newQuicLanePump(conn, nil, nil, sess, nil, cubicMode)
	lane := sess.AddStdQUICLaneWithEntry(laneID, randomUint64(), remoteAP, isV6, entryID, 0, 1232, pump.send, pump.sendBatch, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		_ = str.Close()
		return
	}
	pump.lane = lane
	if qcc != nil {
		qcc.attachLane(lane)
		seedLaneSRTTFromQCC(sess, lane, qcc)
	}
	pump.start()

	respFlags := req.Flags &^ stdAuthFlagFast1RTT
	resp := encodeStdAuthResp(0, respFlags, sess.sessionID, lane.id)
	if _, werr := str.Write(resp[:]); werr != nil {
		sess.removeUnconfirmedLane(lane)
		pump.close()
		if !req.isJoin() {
			sess.Close()
		}
		return
	}
	_ = str.Close()
}

type coreIngressTCPConn struct {
	net.Conn
	entryID  uint16
	clientAP netip.AddrPort
}

func (c *coreIngressTCPConn) EntryID() uint16 { return c.entryID }
func (c *coreIngressTCPConn) RemoteAddr() net.Addr {
	if c.clientAP.IsValid() {
		return net.TCPAddrFromAddrPort(c.clientAP)
	}
	return c.Conn.RemoteAddr()
}

type coreIngressTCPListener struct {
	ln   net.Listener
	aead cipher.AEAD
}

func (l *coreIngressTCPListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			return nil, err
		}
		if tc, ok := raw.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
		var preamble [relayTCPFrameLen]byte
		if _, err := io.ReadFull(raw, preamble[:]); err != nil {
			_ = raw.Close()
			continue
		}
		_ = raw.SetReadDeadline(time.Time{})
		if preamble[0] != relayTCPMagic[0] || preamble[1] != relayTCPMagic[1] || preamble[2] != relayTCPMagic[2] || preamble[3] != relayTCPMagic[3] {
			_ = raw.Close()
			continue
		}
		var plainBuf [relayInnerHdrLen]byte
		plain, oerr := l.aead.Open(plainBuf[:0], preamble[4:16], preamble[16:], preamble[0:16])
		if oerr != nil {
			_ = raw.Close()
			continue
		}
		eid, clientAP, valid := decodeRelayInnerHeader(plain)
		if !valid || be.Uint16(preamble[4:6]) != eid {
			_ = raw.Close()
			continue
		}
		return &coreIngressTCPConn{Conn: raw, entryID: eid, clientAP: clientAP}, nil
	}
}

func (l *coreIngressTCPListener) Close() error   { return l.ln.Close() }
func (l *coreIngressTCPListener) Addr() net.Addr { return l.ln.Addr() }

// ServeCoreIngressTCP wraps a TCP listener to authenticate multi-entry Entry Relay preambles
// and serves them through Rill Core's standard ServeRealityTCP (HTTP/2 HTTPT or legacy TLS).
func (s *Server) ServeCoreIngressTCP(ln net.Listener, relayPSK, fallbackAddr string) error {
	aead, err := deriveRelayAEAD(relayPSK)
	if err != nil {
		return err
	}
	return s.ServeRealityTCP(&coreIngressTCPListener{ln: ln, aead: aead}, fallbackAddr)
}

var _ *mtls.Config // keep mtls import explicit if needed
