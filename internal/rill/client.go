package rill

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mlkem"
)

// ParsePortSpec parses port lists like "2053", "2053,2054,2055", or "20000-20031".
func ParsePortSpec(spec string) ([]uint16, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	var out []uint16
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, e1 := strconv.Atoi(strings.TrimSpace(a))
			hi, e2 := strconv.Atoi(strings.TrimSpace(b))
			if e1 != nil || e2 != nil || lo < 1 || hi > 65535 || lo > hi || hi-lo > 4096 {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				out = append(out, uint16(p))
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			out = append(out, uint16(p))
		}
	}
	return out, nil
}

// Client provides a local SOCKS5 TCP CONNECT + UDP ASSOCIATE (and optional HTTP/HTTPS
// mixed-port) proxy backed by a persistent multi-lane Rill v2/v3 tunnel (UDP + optional REALITY TCP).
type Client struct {
	Identity    *Identity
	Server      string          // host:port (primary IPv4 or IPv6 UDP server address)
	Alternate   string          // optional second-family host:port for simultaneous IPv4+IPv6 dual-stack lanes
	RealityAddr string          // optional genuine kernel TLS 1.3 REALITY / HTTP2 TCP endpoint
	Entries     []EntryEndpoint // optional multi-entry edge endpoints (distinct ASNs/IPs -> shared Rill Core)
	TCPMode     string          // "off", "auto" (default), or "always" when RealityAddr/Entry.Reality is set
	Options     SessionOptions
	Mixed       bool // when true, auto-detect SOCKS5 and HTTP/HTTPS on the same listener port
	AllowLAN    bool // when true, permit binding non-loopback listen addresses

	// Optional platform socket-binding hook (e.g. Android VpnService Network.bindSocket via SCM_RIGHTS).
	BindSocketFunc func(iface string, network string, fd uintptr) error

	dialer        net.Dialer
	ctx           context.Context
	cancel        context.CancelFunc
	closed        bool
	mu            sync.Mutex
	session       *Session
	dialing       *clientDial
	dynInterfaces []string
	laneDialSeq   atomic.Uint32

	// Short-TTL cache for dynamic primary physical uplink interface discovery (TUN bypass).
	bypassMu         sync.Mutex
	bypassCacheV4    string
	bypassCacheV4At  time.Time
	bypassCacheV6    string
	bypassCacheV6At  time.Time
	proxyTunCacheVal bool
	proxyTunCacheAt  time.Time

	// Active SOCKS5 UDP ASSOCIATE local relays keyed by flowID.
	udpMu    sync.RWMutex
	udpFlows map[uint32]*clientUDPRelay
	nextFlow atomic.Uint32
}

type clientDial struct {
	done    chan struct{}
	session *Session
	err     error
}

type clientUDPRelay struct {
	sock       *net.UDPConn
	onDatagram func(sourceAddr string, payload []byte)
	mu         sync.Mutex
	clientAddr netip.AddrPort
}

func (c *Client) Serve(l net.Listener) error {
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok || (!c.AllowLAN && !addr.IP.IsLoopback()) {
		return errors.New("proxy listener must be loopback unless AllowLAN is set")
	}
	c.Options.normalize()
	if ifaces := c.effectiveInterfaces(); len(ifaces) == 1 && c.BindSocketFunc == nil {
		if err := bindInterface(&c.dialer, ifaces[0]); err != nil {
			return err
		}
	}
	c.dialer.Timeout = 6 * time.Second
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	ownedCtx := false
	if c.ctx == nil {
		c.ctx, c.cancel = context.WithCancel(context.Background())
		ownedCtx = true
	}
	cancel := c.cancel
	c.mu.Unlock()
	if ownedCtx {
		defer cancel()
	}
	c.udpMu.Lock()
	if c.udpFlows == nil {
		c.udpFlows = make(map[uint32]*clientUDPRelay)
	}
	c.udpMu.Unlock()

	// Pre-warm the persistent pure-UDP multi-lane tunnel immediately on startup!
	go func() {
		_, _ = c.getSession()
	}()

	for {
		conn, err := l.Accept()
		if err != nil {
			if ownedCtx {
				c.Close()
			}
			return err
		}
		go func(app net.Conn) {
			defer app.Close()
			if c.Mixed {
				_ = c.handleMixed(app)
				return
			}
			_ = c.handleSocks(app)
		}(conn)
	}
}

func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	cancel := c.cancel
	s := c.session
	c.session = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if s != nil {
		s.Close()
	}
}

const bypassIfaceCacheTTL = 3 * time.Second

func (c *Client) shouldAutoBypassTUN() bool {
	if c.BindSocketFunc != nil {
		return false
	}
	if c.Options.AutoBypassTUN {
		return true
	}
	now := time.Now()
	c.bypassMu.Lock()
	if !c.proxyTunCacheAt.IsZero() && now.Sub(c.proxyTunCacheAt) < bypassIfaceCacheTTL {
		v := c.proxyTunCacheVal
		c.bypassMu.Unlock()
		return v
	}
	c.bypassMu.Unlock()

	active := IsProxyTunActive()
	c.bypassMu.Lock()
	c.proxyTunCacheVal = active
	c.proxyTunCacheAt = time.Now()
	c.bypassMu.Unlock()
	return active
}

func (c *Client) cachedPrimaryPhysicalIface(isV6 bool) string {
	now := time.Now()
	c.bypassMu.Lock()
	if isV6 {
		if !c.bypassCacheV6At.IsZero() && now.Sub(c.bypassCacheV6At) < bypassIfaceCacheTTL {
			v := c.bypassCacheV6
			c.bypassMu.Unlock()
			return v
		}
	} else {
		if !c.bypassCacheV4At.IsZero() && now.Sub(c.bypassCacheV4At) < bypassIfaceCacheTTL {
			v := c.bypassCacheV4
			c.bypassMu.Unlock()
			return v
		}
	}
	c.bypassMu.Unlock()

	found := DiscoverPrimaryPhysicalInterface(isV6)
	c.bypassMu.Lock()
	if isV6 {
		c.bypassCacheV6 = found
		c.bypassCacheV6At = time.Now()
	} else {
		c.bypassCacheV4 = found
		c.bypassCacheV4At = time.Now()
	}
	c.bypassMu.Unlock()
	return found
}

func (c *Client) invalidateBypassIfaceCache() {
	c.bypassMu.Lock()
	c.bypassCacheV4 = ""
	c.bypassCacheV4At = time.Time{}
	c.bypassCacheV6 = ""
	c.bypassCacheV6At = time.Time{}
	c.proxyTunCacheAt = time.Time{}
	c.bypassMu.Unlock()
}

// effectiveBypassIface returns the interface to bind for an outbound upstream socket.
// Explicit per-entry/per-node/multihome interface pinning always wins; otherwise, for
// public internet endpoints when TUN bypass is active, returns the primary physical NIC.
func (c *Client) effectiveBypassIface(targetIP netip.Addr, explicitIface string) string {
	if s := strings.TrimSpace(explicitIface); s != "" {
		return s
	}
	if c.BindSocketFunc != nil {
		return ""
	}
	if targetIP.IsValid() && !isPublicRoutableAddr(targetIP) {
		return ""
	}
	if !c.shouldAutoBypassTUN() {
		return ""
	}
	return c.cachedPrimaryPhysicalIface(targetIP.Is6())
}

func (c *Client) resolveTarget(endpoint string, portOverride uint16) (netip.AddrPort, bool, error) {
	return c.resolveTargetForFamily(endpoint, portOverride, 0)
}

func (c *Client) resolveTargetForFamily(endpoint string, portOverride uint16, preferFamily int) (netip.AddrPort, bool, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, false, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return netip.AddrPort{}, false, errWire
	}
	if portOverride != 0 {
		portNum = int(portOverride)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return netip.AddrPortFrom(ip, uint16(portNum)), ip.Is6(), nil
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	network := "ip4"
	if preferFamily == 6 {
		network = "ip6"
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
	if (err != nil || len(ips) == 0) && preferFamily == 0 {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	realIPs := filterRealTargetIPsForFamily(ips, preferFamily)
	if len(realIPs) == 0 && (len(ips) > 0 || c.shouldAutoBypassTUN()) {
		// System resolver either returned a Fake-IP (198.18.x.x / fdfe:dcba:9876::x) or failed
		// while a proxy TUN was switching DNS; resolve directly over the physical uplink NIC.
		if bypassIPs, berr := resolveHostBypassTUNFamily(ctx, host, preferFamily); berr == nil && len(bypassIPs) > 0 {
			realIPs = bypassIPs
			err = nil
		}
	}
	if len(realIPs) == 0 {
		if err != nil {
			return netip.AddrPort{}, false, err
		}
		return netip.AddrPort{}, false, fmt.Errorf("no real IP resolved for %s", host)
	}
	ip := realIPs[0].Unmap()
	return netip.AddrPortFrom(ip, uint16(portNum)), ip.Is6(), nil
}

func filterRealTargetIPsForFamily(ips []netip.Addr, preferFamily int) []netip.Addr {
	realIPs := filterRealTargetIPs(ips)
	if preferFamily == 0 || len(realIPs) == 0 {
		return realIPs
	}
	wantV6 := preferFamily == 6
	out := make([]netip.Addr, 0, len(realIPs))
	for _, ip := range realIPs {
		if ip.Is6() == wantV6 {
			out = append(out, ip)
		}
	}
	return out
}

func (c *Client) dialEndpoint(endpoint string, portOverride uint16) (*net.UDPConn, netip.AddrPort, bool, SocketCaps, error) {
	return c.dialEndpointForFamily(endpoint, portOverride, 0)
}

func (c *Client) dialEndpointForFamily(endpoint string, portOverride uint16, preferFamily int) (*net.UDPConn, netip.AddrPort, bool, SocketCaps, error) {
	remote, isV6, err := c.resolveTargetForFamily(endpoint, portOverride, preferFamily)
	if err != nil {
		return nil, netip.AddrPort{}, false, SocketCaps{}, err
	}
	network := "udp4"
	if isV6 {
		network = "udp6"
	}
	explicitIface := strings.TrimSpace(c.Options.Interface)
	effIface := c.effectiveBypassIface(remote.Addr(), explicitIface)
	autoBypass := explicitIface == "" && effIface != ""
	var conn net.Conn
	if autoBypass {
		d := net.Dialer{Timeout: 6 * time.Second}
		if berr := bindInterface(&d, effIface); berr == nil {
			conn, err = d.DialContext(c.ctx, network, remote.String())
			if err != nil {
				c.invalidateBypassIfaceCache()
				conn, err = c.dialer.DialContext(c.ctx, network, remote.String())
			}
		} else {
			c.invalidateBypassIfaceCache()
			conn, err = c.dialer.DialContext(c.ctx, network, remote.String())
		}
	} else {
		conn, err = c.dialer.DialContext(c.ctx, network, remote.String())
	}
	if err != nil {
		return nil, netip.AddrPort{}, false, SocketCaps{}, err
	}
	u := conn.(*net.UDPConn)
	caps := ConfigureUDPSocket(u, isV6, c.Options.Stats)
	return u, remote, isV6, caps, nil
}

func endpointFamily(endpoint string) int {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return 0
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return 0
	}
	if ip.Unmap().Is6() {
		return 6
	}
	return 4
}

func entryEndpointFamilies(server, alternate string) (srvFam, altFam int) {
	srvFam = endpointFamily(server)
	altFam = endpointFamily(alternate)
	if server != "" && alternate != "" {
		if srvFam == 0 && altFam == 6 {
			srvFam = 4
		} else if srvFam == 0 && altFam == 4 {
			srvFam = 6
		} else if altFam == 0 && srvFam == 6 {
			altFam = 4
		} else if altFam == 0 && srvFam == 4 {
			altFam = 6
		}
	}
	return srvFam, altFam
}

// dialUDP dials a sibling/rotated lane, balancing IPv4 and IPv6 when dual-stack is configured.
func (c *Client) dialUDP(portOverride uint16, preferFamily int) (*net.UDPConn, netip.AddrPort, bool, SocketCaps, error) {
	primary, fallback := c.Server, c.Alternate
	srvFam, altFam := entryEndpointFamilies(c.Server, c.Alternate)
	primFam, fbFam := srvFam, altFam
	if c.Alternate != "" {
		switch {
		case preferFamily != 0 && altFam == preferFamily && srvFam != preferFamily:
			primary, fallback = c.Alternate, c.Server
			primFam, fbFam = altFam, srvFam
		case preferFamily != 0 && srvFam == preferFamily:
			primary, fallback = c.Server, c.Alternate
			primFam, fbFam = srvFam, altFam
		case c.laneDialSeq.Add(1)%2 == 1:
			primary, fallback = c.Alternate, c.Server
			primFam, fbFam = altFam, srvFam
		}
	}
	u, remote, isV6, caps, err := c.dialEndpointForFamily(primary, portOverride, primFam)
	if err != nil && fallback != "" {
		return c.dialEndpointForFamily(fallback, portOverride, fbFam)
	}
	return u, remote, isV6, caps, err
}

// getSession returns the active persistent pure-UDP session or performs a 1-RTT UDP handshake.
func (c *Client) getSession() (*Session, error) {
	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return nil, errSessionClosed
	}
	if c.session != nil && c.session.Context().Err() == nil {
		s := c.session
		c.mu.Unlock()
		return s, nil
	}
	if d := c.dialing; d != nil {
		c.mu.Unlock()
		select {
		case <-d.done:
			return d.session, d.err
		case <-c.ctx.Done():
			return nil, errSessionClosed
		}
	}
	d := &clientDial{done: make(chan struct{})}
	c.dialing = d
	c.mu.Unlock()

	s, err := c.handshakeSession()

	c.mu.Lock()
	c.dialing = nil
	if err == nil {
		c.session = s
		d.session = s
	} else {
		d.err = err
	}
	close(d.done)
	c.mu.Unlock()
	return s, err
}

func (c *Client) handshakeSession() (*Session, error) {
	hasUDP := len(c.buildUDPDialCandidates(0, 0)) > 0
	hasTCP := len(c.buildTCPDialCandidates(c.RealityAddr, 0)) > 0

	// Standalone REALITY / HTTP2 TCP mode when no UDP server is configured.
	if !hasUDP && hasTCP {
		return c.DialRealitySession(c.RealityAddr)
	}

	// Standard RFC 9000/9001/9221 quic-go + Go crypto/tls TLS 1.3 (X25519MLKEM768) stack
	// (including HTTP/3 MASQUE + HTTP/2 HTTPT).
	if c.Options.Cover.IsStandardQUIC() {
		hasTCPFallback := hasTCP && !strings.EqualFold(c.TCPMode, "off")
		attempts := 6
		attemptTimeout := 4 * time.Second
		if hasTCPFallback {
			// Bound total QUIC wait to ~4s when TLS TCP fallback is configured (accounting for
			// dual-stack Server+Alternate dialing inside each attempt) so high-RTT QUIC nodes
			// complete handshakes cleanly while still leaving headroom for TCP rail takeover.
			if c.Alternate != "" || len(c.Entries) > 1 {
				attempts = 1
				attemptTimeout = 2 * time.Second
			} else {
				attempts = 2
				attemptTimeout = 2 * time.Second
			}
		} else if c.Options.Cover == CoverAuto {
			attempts = 3
		}
		sess, err := c.handshakeStdQUIC(attempts, attemptTimeout)
		if err == nil {
			c.maybeStartRealityRail(sess)
			return sess, nil
		}
		if hasTCPFallback {
			return c.DialRealitySession(c.RealityAddr)
		}
		return nil, err
	}

	ephem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		return nil, err
	}
	cipherID := PreferredCipher(c.Options.Cipher)

	pickEndpointAndPort := func(attempt int) (string, uint16) {
		ep := c.Server
		if c.Alternate != "" && attempt%2 == 1 {
			ep = c.Alternate
		}
		var port uint16
		if n := len(c.Options.ServerPorts); n > 0 {
			port = c.Options.ServerPorts[int(randomUint32()%uint32(n))]
		}
		return ep, port
	}

	pickCoverForAttempt := func(attempt int) CoverMode {
		if c.Options.Cover != CoverAuto {
			return c.Options.Cover
		}
		// Auto-cover survival ladder (after MimicQUIC): WebRTC DTLS/SRTP (0..1) -> Raw (2..3).
		if attempt < 2 {
			return CoverWebRTC
		}
		return CoverRaw
	}

	var respBuf [MaxWireDatagram]byte
	var sh ServerHello
	var matchedSalt [12]byte
	var matchedCover CoverMode
	var sock *net.UDPConn
	var remote netip.AddrPort
	var isV6 bool
	var caps SocketCaps
	gotSH := false

	type sentAttempt struct {
		salt  [12]byte
		cover CoverMode
	}
	var sentSalts []sentAttempt
	var chBuf [MaxWireDatagram]byte
	maxAttempts := 6
	if c.Options.Cover == CoverAuto {
		maxAttempts = 4
	}
	for attempt := range maxAttempts {
		if c.ctx.Err() != nil {
			if sock != nil {
				_ = sock.Close()
			}
			return nil, c.ctx.Err()
		}
		attemptCover := pickCoverForAttempt(attempt)
		// Dial fresh endpoint/port on attempt 0 or whenever rotating endpoint/port/cover on retry.
		if sock == nil || attempt >= 2 {
			if sock != nil {
				_ = sock.Close()
				sock = nil
				sentSalts = sentSalts[:0]
			}
			ep, port := pickEndpointAndPort(attempt)
			sck, rem, v6, cp, derr := c.dialEndpoint(ep, port)
			if derr != nil && c.Alternate != "" {
				fb := c.Alternate
				if ep == c.Alternate {
					fb = c.Server
				}
				sck, rem, v6, cp, derr = c.dialEndpoint(fb, port)
			}
			if derr != nil {
				continue
			}
			sock, remote, isV6, caps = sck, rem, v6, cp
		}

		// Always seal a fresh anti-replay salt per attempt so a lost ServerHello
		// never causes retries to be silently rejected by the server's salt replay filter!
		rawCH, salt, serr := c.Identity.SealClientHelloMin(chBuf[:], ephem, cipherID, byte(c.Options.Lanes), 0)
		if serr != nil {
			_ = sock.Close()
			return nil, serr
		}
		chPkt, cerr := c.Identity.WrapControlCover(attemptCover, rawCH, true)
		if cerr != nil {
			_ = sock.Close()
			return nil, cerr
		}
		sentSalts = append(sentSalts, sentAttempt{salt: salt, cover: attemptCover})

		if _, werr := sock.Write(chPkt); werr != nil {
			_ = sock.Close()
			sock = nil
			continue
		}
		wait := time.Duration(350+attempt*120) * time.Millisecond
		_ = sock.SetReadDeadline(time.Now().Add(wait))
		for {
			n, rerr := sock.Read(respBuf[:])
			if rerr != nil {
				break
			}
			rawResp := respBuf[:n]
			respCover := CoverRaw
			if unwrapped, cm, ok := c.Identity.UnwrapControlCover(rawResp); ok {
				rawResp = unwrapped
				respCover = cm
			}
			var hdr [WireHeaderLen]byte
			if !c.Identity.UnmaskHeaderInto(rawResp, &hdr) || hdr[8]&0xF0 != PktTypeServerHello {
				continue
			}
			for i := len(sentSalts) - 1; i >= 0; i-- {
				if sentSalts[i].cover != respCover {
					continue
				}
				parsed, oerr := c.Identity.OpenServerHello(rawResp, &hdr, sentSalts[i].salt, ephem.PublicKey().Bytes())
				if oerr == nil {
					sh = parsed
					matchedSalt = sentSalts[i].salt
					matchedCover = respCover
					gotSH = true
					break
				}
			}
			if gotSH {
				break
			}
		}
		if gotSH {
			break
		}
	}
	if !gotSH || sock == nil {
		if sock != nil {
			_ = sock.Close()
		}
		if c.RealityAddr != "" && !strings.EqualFold(c.TCPMode, "off") {
			return c.DialRealitySession(c.RealityAddr)
		}
		return nil, errHandshakeTimeout
	}
	_ = sock.SetReadDeadline(time.Time{})

	srvPub, err := ecdh.X25519().NewPublicKey(sh.ServerPub[:])
	if err != nil {
		_ = sock.Close()
		return nil, err
	}
	shared, err := ephem.ECDH(srvPub)
	if err != nil {
		_ = sock.Close()
		return nil, err
	}
	sc, err := NewSessionCrypto(c.Identity, false, sh.Cipher, sh.SessionID, shared, matchedSalt)
	if err != nil {
		_ = sock.Close()
		return nil, err
	}

	// UPGen UDP: upgrade session keys with ephemeral ML-KEM-768 hybrid post-quantum exchange
	// BEFORE transmitting any user payload (fits in single <1252B UDP packet per direction).
	if matchedCover == CoverUPGen {
		if err := c.performUPGenUDPPQUpgrade(sock, sc); err != nil {
			_ = sock.Close()
			if c.RealityAddr != "" && !strings.EqualFold(c.TCPMode, "off") {
				return c.DialRealitySession(c.RealityAddr)
			}
			return nil, err
		}
	}

	opts := c.Options
	opts.Cover = matchedCover
	opts.HasAlternate = c.Alternate != ""
	if len(opts.ServerPorts) == 0 {
		opts.ServerPorts = []uint16{remote.Port()}
	}
	sess := NewSession(c.ctx, false, sc, opts)
	sess.dialClientUDP = c.dialUDP
	sess.onDatagram = c.dispatchServerDatagram

	lane1 := sess.AddLane(1, sh.LaneToken, sock, remote, isV6, caps, laneActive)
	go ReadUDPLoop(sock, false, caps, func(pkt []byte, _ netip.AddrPort) {
		sess.HandleClientDatagram(lane1, pkt)
	})
	sess.Start()
	sess.SpawnClientSiblingLanes()
	c.maybeStartRealityRail(sess)
	return sess, nil
}

func (c *Client) performUPGenUDPPQUpgrade(sock *net.UDPConn, sc *SessionCrypto) error {
	var mlkemSeed [mlkem.SeedSize]byte
	if _, err := io.ReadFull(randReader, mlkemSeed[:]); err != nil {
		return err
	}
	dk, err := mlkem.NewDecapsulationKey768(mlkemSeed[:])
	if err != nil {
		return err
	}
	ekBytes := dk.Encapsulator().Bytes()

	var txBuf [MaxWireDatagram]byte
	var rxBuf [MaxWireDatagram]byte
	for attempt := range 5 {
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		pkt, serr := sc.SealUPGenPQPacket(txBuf[:], PktTypePQClientKey, randomUint32(), ekBytes)
		if serr != nil {
			return serr
		}
		if _, werr := sock.Write(pkt); werr != nil {
			return werr
		}
		wait := time.Duration(300+attempt*120) * time.Millisecond
		_ = sock.SetReadDeadline(time.Now().Add(wait))
		for {
			n, rerr := sock.Read(rxBuf[:])
			if rerr != nil {
				break
			}
			var hdr [WireHeaderLen]byte
			if !sc.id.UnmaskUPGenPQHeader(rxBuf[:n], &hdr) {
				continue
			}
			if hdr[8]&0xF0 != PktTypePQServerCT || be.Uint64(hdr[0:8]) != sc.sessionID {
				continue
			}
			ct, oerr := sc.OpenUPGenPQPacket(rxBuf[:n], &hdr)
			if oerr != nil || len(ct) != mlkem.CiphertextSize768 {
				continue
			}
			mlkemSS, derr := dk.Decapsulate(ct)
			if derr != nil {
				return derr
			}
			_ = sock.SetReadDeadline(time.Time{})
			return sc.UpgradePQ(mlkemSS)
		}
	}
	_ = sock.SetReadDeadline(time.Time{})
	return errHandshakeTimeout
}

const (
	tcpRailDefaultMinHold     = 25 * time.Second
	tcpRailDefaultIdleRetire  = 45 * time.Second
	tcpRailDefaultTickPeriod  = 500 * time.Millisecond
)

type tcpRailHealthSnapshot struct {
	hasTCP           bool
	udpActive        int
	udpBlackholeAll  bool
	udpAllLossy      bool // all active UDP lanes have max(txLoss, rxLoss) >= 0.15, CCDrain, or Degraded
	udpAllQueued     bool // active traffic + all active UDP lanes have QueueDelay >= max(80ms, 0.8*MinRTT)
	udpMildThrottled bool // active traffic + aggregate UDP rate severely throttled with congestion evidence
	udpLoadedHealthy bool // >=1 active UDP lane carried real traffic recently with low loss & low queue
	udpDialFailing   bool // >=2 consecutive UDP lane dial failures
	peerQoSHint      byte // FrameQoSHint received from server (QoSHintWantTCP | QoSHintUDPDegraded)
	hasActiveStreams bool
	udpRateBps       float64
	tcpRateBps       float64
	tcpUnderperforms bool // TCP itself is clearly slower/worse than healthy active UDP
}

// tcpRailAutoController governs -tcp-rail auto attachment and hysteresis-protected retirement.
// Separated from socket I/O so every transition (mild policing, downlink hint, min-hold anti-ping-pong,
// loaded-recovery retirement, idle reclamation) can be deterministically verified in unit tests.
type tcpRailAutoController struct {
	minHold        time.Duration
	idleRetire     time.Duration
	tickPeriod     time.Duration
	degradedTicks  int
	recoveredTicks int
	idleTicks      int
	uselessTicks   int
	backoff        time.Duration
	nextTryAt      time.Time
	tcpAttachedAt  time.Time
	peakUDPRateBps float64
}

func newTCPRailAutoController() *tcpRailAutoController {
	return &tcpRailAutoController{
		minHold:    tcpRailDefaultMinHold,
		idleRetire: tcpRailDefaultIdleRetire,
		tickPeriod: tcpRailDefaultTickPeriod,
		backoff:    time.Second,
	}
}

func (ctrl *tcpRailAutoController) onAttachSucceeded(now time.Time) {
	ctrl.tcpAttachedAt = now
	ctrl.degradedTicks = 0
	ctrl.recoveredTicks = 0
	ctrl.idleTicks = 0
	ctrl.uselessTicks = 0
	ctrl.backoff = time.Second
	ctrl.nextTryAt = time.Time{}
}

func (ctrl *tcpRailAutoController) onAttachFailed(now time.Time) {
	ctrl.nextTryAt = now.Add(ctrl.backoff)
	ctrl.backoff = min(ctrl.backoff*2, 16*time.Second)
	ctrl.degradedTicks = 0
}

func (ctrl *tcpRailAutoController) step(now time.Time, snap tcpRailHealthSnapshot) (wantAttach, wantRetire bool) {
	if snap.udpRateBps > ctrl.peakUDPRateBps && !snap.udpAllLossy && !snap.udpAllQueued {
		ctrl.peakUDPRateBps = snap.udpRateBps
	}

	if snap.hasTCP {
		ctrl.degradedTicks = 0
		ctrl.backoff = time.Second
		if ctrl.tcpAttachedAt.IsZero() {
			ctrl.tcpAttachedAt = now
		}

		// 1. Idle reclamation: once all streams are gone and session stays idle, retire temporary TCP.
		if !snap.hasActiveStreams && snap.udpActive >= 1 && !snap.udpBlackholeAll {
			ctrl.idleTicks++
			needIdle := max(1, int(ctrl.idleRetire/ctrl.tickPeriod))
			if ctrl.idleTicks >= needIdle {
				ctrl.idleTicks = 0
				ctrl.recoveredTicks = 0
				ctrl.uselessTicks = 0
				return false, true
			}
		} else {
			ctrl.idleTicks = 0
		}

		// 2. Minimum hold window prevents 5s empty-UDP ping-pong oscillation immediately after attach.
		if now.Sub(ctrl.tcpAttachedAt) < ctrl.minHold {
			ctrl.recoveredTicks = 0
			ctrl.uselessTicks = 0
			return false, false
		}

		// 3. Loaded-recovery retirement: retire TCP only when server cleared QoSHint AND at least one
		// UDP lane proved healthy while actually carrying live traffic (never on empty idle UDP!).
		hintClear := snap.peerQoSHint&(QoSHintWantTCP|QoSHintUDPDegraded) == 0
		if hintClear && snap.udpLoadedHealthy && !snap.udpBlackholeAll && !snap.udpAllLossy && !snap.udpAllQueued {
			ctrl.recoveredTicks++
			if ctrl.recoveredTicks >= 20 { // 10s sustained loaded UDP health
				ctrl.recoveredTicks = 0
				ctrl.uselessTicks = 0
				return false, true
			}
		} else {
			ctrl.recoveredTicks = 0
		}

		// 4. Gain-failure retirement: if TCP itself is materially slower than live UDP
		// (e.g. CUBIC collapse on a 10-20% random-loss link while UDP cruises cleanly),
		// step down even when peerQoSHint or baseline random loss is present!
		if snap.tcpUnderperforms && snap.udpActive >= 1 && !snap.udpBlackholeAll {
			ctrl.uselessTicks++
			if ctrl.uselessTicks >= 20 { // 10s sustained TCP underperformance
				ctrl.uselessTicks = 0
				ctrl.nextTryAt = now.Add(30 * time.Second)
				return false, true
			}
		} else {
			ctrl.uselessTicks = 0
		}
		return false, false
	}

	ctrl.recoveredTicks = 0
	ctrl.idleTicks = 0
	ctrl.uselessTicks = 0
	ctrl.tcpAttachedAt = time.Time{}

	urgentTrigger := snap.udpActive == 0 || snap.udpBlackholeAll || snap.udpDialFailing ||
		snap.peerQoSHint&(QoSHintWantTCP|QoSHintUDPDegraded) != 0
	switch {
	case urgentTrigger:
		ctrl.degradedTicks += 2 // 0.5-1.0s fast attach on blackhole, dial failure, or server HintWantTCP
	case snap.udpAllLossy:
		ctrl.degradedTicks++ // 2.0s (4 ticks) on sustained >=15% tx/rx loss or CCDrain
	case snap.udpAllQueued || snap.udpMildThrottled:
		ctrl.degradedTicks++ // 3.0s (6 ticks) on sustained queuing or mild token-bucket policing
	default:
		if ctrl.degradedTicks > 0 {
			ctrl.degradedTicks--
		}
	}

	needTicks := 6
	if urgentTrigger {
		needTicks = 2
	} else if snap.udpAllLossy {
		needTicks = 4
	}
	if ctrl.degradedTicks >= needTicks && (ctrl.nextTryAt.IsZero() || !now.Before(ctrl.nextTryAt)) {
		return true, false
	}
	return false, false
}

func (c *Client) maybeStartRealityRail(sess *Session) {
	if sess == nil || len(c.buildTCPDialCandidates(c.RealityAddr, 0)) == 0 || strings.EqualFold(c.TCPMode, "off") {
		return
	}
	if strings.EqualFold(c.TCPMode, "always") {
		go func() {
			_, _ = c.AttachRealityRail(sess, c.RealityAddr)
		}()
		return
	}
	// "auto" mode: continuously monitor bidirectional UDP health (blackholes, tx+rx loss, queuing,
	// mild token-bucket policing, UDP dial failures, and server FrameQoSHint advisories) and attach
	// a TLS 1.3 TCP rail on degradation, retiring it only after min-hold + loaded UDP recovery or idle.
	go func() {
		ctrl := newTCPRailAutoController()
		tick := time.NewTicker(ctrl.tickPeriod)
		defer tick.Stop()
		var prevUDPBytes uint64
		var prevTCPBytes uint64
		prevSampleAt := time.Now()
		for {
			select {
			case <-sess.Context().Done():
				return
			case now := <-tick.C:
				dt := max(0.1, now.Sub(prevSampleAt).Seconds())
				prevSampleAt = now

				sess.stateMu.Lock()
				var tcpLaneID uint32
				var curUDPBytes, curTCPBytes uint64
				udpActive := 0
				udpObserved := 0
				blackholeCnt := 0
				lossyCnt := 0
				queuedCnt := 0
				preThrottledCnt := 0
				loadedHealthy := false
				anyMildEvidence := false
				var deadUDP []*laneState
				for _, l := range sess.lanes {
					if l.phase != laneActive {
						continue
					}
					if l.isTCP {
						tcpLaneID = l.id
						curTCPBytes += l.txBytes.Load() + l.rxBytes.Load()
						continue
					}
					udpActive++
					lBytes := l.txBytes.Load() + l.rxBytes.Load()
					curUDPBytes += lBytes
					lastRxNs := l.lastRxNano.Load()
					// Only count genuinely unacknowledged ack-eliciting packets in flight
					// (standalone FrameAck/FramePong/MTU probes increment nextPktNum without
					// expecting an ACK and must NEVER false-trigger stalledBlackhole while idle!).
					var oldestUnackAge time.Duration
					if l.cc != nil && l.cc.Inflight > 0 {
						for pn := l.oldestUnacked; pn < l.nextPktNum; pn++ {
							slot := l.getSent(pn)
							if slot == nil || slot.meta.Acked || slot.meta.Lost {
								continue
							}
							if !slot.meta.SentAt.IsZero() {
								oldestUnackAge = now.Sub(slot.meta.SentAt)
							}
							break
						}
					}
					noReplyBlackhole := l.cc != nil && l.cc.Inflight > 0 && l.rxBytes.Load() == 0 && oldestUnackAge >= time.Second
					stalledBlackhole := oldestUnackAge >= 2500*time.Millisecond && (lastRxNs == 0 || now.Sub(time.Unix(0, lastRxNs)) >= 2500*time.Millisecond)
					if noReplyBlackhole || stalledBlackhole || l.ptoBlackholes > 0 {
						deadUDP = append(deadUDP, l)
						udpObserved++
						blackholeCnt++
						lossyCnt++
						queuedCnt++
						continue
					}

					g := sess.fabric.GroupFor(l)
					txLoss := l.cc.EffectiveLoss()
					rxDec := l.rxDecidedPkts.Load()
					rxLoss := 0.0
					if rxDec >= 16 {
						rxLoss = l.rxLossRate()
					}
					biLoss := max(txLoss, rxLoss)
					qDelay := l.cc.EffectiveQueueDelay()
					grpDegraded := g != nil && g.Degraded
					fastStochastic := l.cc.MinRTT >= 40*time.Millisecond && !grpDegraded &&
						l.cc.State != CCDrain && !l.cc.Quarantined && qDelay < 45*time.Millisecond &&
						(l.cc.LastDelivBW >= 1500*1024 || l.rxRateBps() >= 1500*1024)
					hasSample := l.cc.FastDecided >= 8 || rxDec >= 16 || l.cc.State == CCDrain || grpDegraded
					if hasSample {
						udpObserved++
						if (!fastStochastic && biLoss >= 0.15) || l.cc.State == CCDrain || grpDegraded {
							lossyCnt++
						}
						if l.cc.MinRTT > 0 && qDelay >= max(80*time.Millisecond, l.cc.MinRTT*4/5) {
							queuedCnt++
						}
						if !fastStochastic && (biLoss >= 0.06 || (qDelay >= 60*time.Millisecond && biLoss >= 0.03)) {
							preThrottledCnt++
						}
					}
					if !fastStochastic && (biLoss >= 0.03 || qDelay >= 40*time.Millisecond) {
						anyMildEvidence = true
					}

					// Check whether this UDP lane is genuinely healthy while carrying live traffic.
					recentActivity := (!l.cc.LastSentAt.IsZero() && now.Sub(l.cc.LastSentAt) < 1500*time.Millisecond) ||
						(lastRxNs != 0 && now.Sub(time.Unix(0, lastRxNs)) < 1500*time.Millisecond)
					if recentActivity && !grpDegraded && l.cc.State != CCDrain && !l.cc.Quarantined &&
						(biLoss < 0.05 || fastStochastic) && qDelay < 40*time.Millisecond && (l.cc.LastDelivBW >= 128*1024 || l.rxRateBps() >= 128*1024) {
						loadedHealthy = true
					}
				}
				sess.streamMu.RLock()
				hasActiveStreams := len(sess.streams) > 0
				sess.streamMu.RUnlock()
				sess.stateMu.Unlock()

				var udpDeltaBytes, tcpDeltaBytes uint64
				if curUDPBytes >= prevUDPBytes {
					udpDeltaBytes = curUDPBytes - prevUDPBytes
				}
				if curTCPBytes >= prevTCPBytes {
					tcpDeltaBytes = curTCPBytes - prevTCPBytes
				}
				prevUDPBytes = curUDPBytes
				prevTCPBytes = curTCPBytes
				udpRateBps := float64(udpDeltaBytes) / dt
				tcpRateBps := float64(tcpDeltaBytes) / dt

				if udpDeltaBytes < 16*1024 && tcpLaneID != 0 {
					// If UDP barely carried bytes in this interval while TCP is active, do not
					// mistake empty/idle UDP for loaded recovery!
					loadedHealthy = false
				}

				mildThrottled := false
				if hasActiveStreams && udpActive > 0 && anyMildEvidence && udpDeltaBytes > 0 {
					if ctrl.peakUDPRateBps >= 1500*1024 && udpRateBps < min(ctrl.peakUDPRateBps*0.25, 1500*1024) {
						mildThrottled = true
					} else if udpObserved > 0 && preThrottledCnt == udpObserved && udpRateBps <= 1200*1024 {
						// Pre-throttled UDP from session start (~3-10 Mbps with sustained loss/queuing).
						mildThrottled = true
					}
				}

				snap := tcpRailHealthSnapshot{
					hasTCP:           tcpLaneID != 0,
					udpActive:        udpActive,
					udpBlackholeAll:  udpActive > 0 && blackholeCnt == udpActive,
					udpAllLossy:      udpObserved > 0 && lossyCnt == udpObserved,
					udpAllQueued:     hasActiveStreams && udpObserved > 0 && queuedCnt == udpObserved,
					udpMildThrottled: mildThrottled,
					udpLoadedHealthy: loadedHealthy,
					udpDialFailing:   sess.udpDialFailStreak.Load() >= 2,
					peerQoSHint:      byte(sess.peerQoSHint.Load()),
					hasActiveStreams: hasActiveStreams,
					udpRateBps:       udpRateBps,
					tcpRateBps:       tcpRateBps,
					tcpUnderperforms: tcpLaneID != 0 && hasActiveStreams && udpActive > 0 && udpRateBps >= 256*1024 && udpRateBps > tcpRateBps*1.5,
				}

				wantAttach, wantRetire := ctrl.step(now, snap)
				if wantRetire && tcpLaneID != 0 {
					sess.retireLane(tcpLaneID)
					continue
				}
				if wantAttach {
					if _, err := c.AttachRealityRail(sess, c.RealityAddr); err == nil {
						ctrl.onAttachSucceeded(now)
						sess.udpDialFailStreak.Store(0)
						// Drain completely blackholed UDP lanes so PTO & new streams immediately
						// flow over the healthy REALITY TLS 1.3 TCP rail instead of stalling.
						if len(deadUDP) > 0 {
							sess.stateMu.Lock()
							for _, dl := range deadUDP {
								if dl.phase == laneActive && dl.rxBytes.Load() == 0 {
									dl.phase = laneDraining
								}
							}
							sess.stateMu.Unlock()
							sess.wakeTX()
						}
					} else {
						ctrl.onAttachFailed(now)
					}
				}
			}
		}
	}()
}

func (c *Client) handleSocks(app net.Conn) error {
	_ = app.SetDeadline(time.Now().Add(20 * time.Second))
	req, err := readSocksRequest(app)
	if err != nil {
		return err
	}
	if req.cmd == socksCmdUDPAssociate {
		_ = app.SetDeadline(time.Time{})
		return c.handleUDPAssociate(app)
	}
	sess, err := c.getSession()
	if err != nil {
		_ = writeSocksReply(app, 5, netip.AddrPort{})
		return err
	}

	// Optional 0-RTT FastOpen (disabled by default): when explicitly enabled, reply SOCKS5 OK
	// immediately and coalesce the first app write into FrameStreamOpen. By default, wait for
	// remote StreamAccept below so SOCKS5 clients observe real upstream connect status and latency.
	if c.Options.FastOpen {
		if err := writeSocksReply(app, 0, netip.AddrPort{}); err != nil {
			return err
		}
		var initBuf [900]byte
		_ = app.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
		n, rerr := app.Read(initBuf[:])
		_ = app.SetDeadline(time.Time{})
		if rerr != nil {
			var ne net.Error
			if !errors.As(rerr, &ne) || !ne.Timeout() {
				if n == 0 {
					return rerr
				}
			}
		}
		st, err := sess.OpenStream(req.target, initBuf[:n])
		if err != nil {
			return err
		}
		defer st.Close()
		return st.BridgeConn(app)
	}

	// Strict SOCKS5 open: wait for server's StreamAccept before replying to SOCKS5 client.
	st, err := sess.OpenStream(req.target, nil)
	if err != nil {
		_ = writeSocksReply(app, 5, netip.AddrPort{})
		return err
	}
	defer st.Close()
	waitCtx, cancel := context.WithTimeout(c.ctx, 12*time.Second)
	err = st.WaitAccept(waitCtx)
	cancel()
	if err != nil {
		_ = writeSocksReply(app, 5, netip.AddrPort{})
		return err
	}
	if err := writeSocksReply(app, 0, netip.AddrPort{}); err != nil {
		return err
	}
	_ = app.SetDeadline(time.Time{})
	return st.BridgeConn(app)
}

func (c *Client) handleUDPAssociate(ctrlConn net.Conn) error {
	sess, err := c.getSession()
	if err != nil {
		_ = writeSocksReply(ctrlConn, 5, netip.AddrPort{})
		return err
	}
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = writeSocksReply(ctrlConn, 5, netip.AddrPort{})
		return err
	}
	defer u.Close()
	bindAddr := u.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := writeSocksReply(ctrlConn, 0, bindAddr); err != nil {
		return err
	}

	flowID := c.nextFlow.Add(1)
	relay := &clientUDPRelay{sock: u}
	c.udpMu.Lock()
	c.udpFlows[flowID] = relay
	c.udpMu.Unlock()
	defer func() {
		c.udpMu.Lock()
		delete(c.udpFlows, flowID)
		c.udpMu.Unlock()
	}()

	// Close UDP relay when the SOCKS5 TCP control connection terminates (per RFC 1928).
	go func() {
		var tmp [16]byte
		for {
			if _, rerr := ctrlConn.Read(tmp[:]); rerr != nil {
				_ = u.Close()
				return
			}
		}
	}()

	var buf [2048]byte
	for {
		n, from, err := u.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return nil
		}
		target, payload, perr := ParseSocksUDP(buf[:n])
		if perr != nil || len(payload) > maxDatagramPayload {
			continue
		}
		relay.mu.Lock()
		relay.clientAddr = from
		relay.mu.Unlock()
		_ = sess.SendDatagram(flowID, target, payload)
	}
}

func (c *Client) dispatchServerDatagram(flowID uint32, sourceAddr string, payload []byte) {
	c.udpMu.RLock()
	relay := c.udpFlows[flowID]
	c.udpMu.RUnlock()
	if relay == nil {
		return
	}
	if relay.onDatagram != nil {
		relay.onDatagram(sourceAddr, payload)
		return
	}
	relay.mu.Lock()
	cliAddr := relay.clientAddr
	relay.mu.Unlock()
	if !cliAddr.IsValid() {
		return
	}
	pkt, err := BuildSocksUDP(make([]byte, 0, 32+len(payload)), sourceAddr, payload)
	if err != nil {
		return
	}
	_, _ = relay.sock.WriteToUDPAddrPort(pkt, cliAddr)
}
