package rill

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

type fastQUICHandler func(rillPktNum uint64, rillPlain []byte, isClose bool, from netip.AddrPort, localIP netip.Addr)

type fastQUICEntry struct {
	crypto  *fastQUICCrypto
	handler fastQUICHandler
}

// fastQUICTable holds a lock-free copy-on-write DCID lookup table that can be shared across
// multiple SO_REUSEPORT server sockets of the same IP family so client CGNAT port rebinding
// never blackholes a fast1RTT lane if the new 4-tuple hashes to a different worker socket.
type fastQUICTable struct {
	mu     sync.Mutex
	byDCID atomic.Pointer[map[[stdFast1RTTCIDLen]byte]*fastQUICEntry]
}

func newFastQUICTable() *fastQUICTable {
	t := &fastQUICTable{}
	empty := make(map[[stdFast1RTTCIDLen]byte]*fastQUICEntry)
	t.byDCID.Store(&empty)
	return t
}

// TryRegister inserts dcid only when absent so a second connection cannot overwrite
// an active fast1RTT lane.
func (t *fastQUICTable) TryRegister(dcid [stdFast1RTTCIDLen]byte, fc *fastQUICCrypto, h fastQUICHandler) (*fastQUICEntry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.byDCID.Load()
	if _, exists := old[dcid]; exists {
		return nil, false
	}
	entry := &fastQUICEntry{crypto: fc, handler: h}
	next := make(map[[stdFast1RTTCIDLen]byte]*fastQUICEntry, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	next[dcid] = entry
	t.byDCID.Store(&next)
	return entry, true
}

func (t *fastQUICTable) Register(dcid [stdFast1RTTCIDLen]byte, fc *fastQUICCrypto, h fastQUICHandler) {
	_, _ = t.TryRegister(dcid, fc, h)
}

// UnregisterEntry deletes dcid only if the currently registered pointer matches entry.
func (t *fastQUICTable) UnregisterEntry(dcid [stdFast1RTTCIDLen]byte, entry *fastQUICEntry) {
	if entry == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.byDCID.Load()
	if old[dcid] != entry {
		return
	}
	next := make(map[[stdFast1RTTCIDLen]byte]*fastQUICEntry, len(old)-1)
	for k, v := range old {
		if k != dcid {
			next[k] = v
		}
	}
	t.byDCID.Store(&next)
}

func (t *fastQUICTable) Unregister(dcid [stdFast1RTTCIDLen]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.byDCID.Load()
	if _, ok := old[dcid]; !ok {
		return
	}
	next := make(map[[stdFast1RTTCIDLen]byte]*fastQUICEntry, len(old))
	for k, v := range old {
		if k != dcid {
			next[k] = v
		}
	}
	t.byDCID.Store(&next)
}

func (t *fastQUICTable) Lookup(dcid [stdFast1RTTCIDLen]byte) *fastQUICEntry {
	tbl := t.byDCID.Load()
	if tbl == nil || len(*tbl) == 0 {
		return nil
	}
	return (*tbl)[dcid]
}

type suppressPeerDCID struct {
	peer netip.AddrPort
	dcid [stdFast1RTTCIDLen]byte
}

func normalizePeerAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func udpAddrToNormalizedAddrPort(addr *net.UDPAddr) netip.AddrPort {
	if addr == nil || addr.Zone != "" {
		return netip.AddrPort{}
	}
	if ip4 := addr.IP.To4(); ip4 != nil {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip4)), uint16(addr.Port))
	}
	if len(addr.IP) == net.IPv6len {
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(addr.IP)).Unmap(), uint16(addr.Port))
	}
	return netip.AddrPort{}
}

// stdQUICMuxConn wraps *net.UDPConn for quic-go's OOBCapablePacketConn (and batchConn on
// Unix/Linux). It passes all Initial, Handshake, TLS 1.3, Stream 0 auth, probe, and
// -quic-cc cubic packets straight to quic-go, while intercepting authenticated 1-RTT
// fast-path packets (pn >= stdFast1RTTStartPN) right at the socket layer with zero copy
// and zero per-packet heap allocations.
type stdQUICMuxConn struct {
	*net.UDPConn

	isServer bool
	hasGRO   bool
	caps     SocketCaps

	// Lock-free copy-on-write lookup tables (mutated only on lane join/close).
	tableMu     sync.Mutex
	fastTable   *fastQUICTable
	suppressMap atomic.Pointer[map[suppressPeerDCID]int]
	suppressAll atomic.Bool

	// Per-socket single-reader-goroutine scratch arrays so shared fastTable dispatch is 0-alloc & race-free.
	rxNonce [12]byte
	rxMask  [16]byte

	// Client-side handshake CID observation (set during quic-go handshake before auth stream).
	cidMu          sync.Mutex
	obsClientDCID  [stdFast1RTTCIDLen]byte
	obsServerDCID  [stdFast1RTTCIDLen]byte
	hasObsCIDs     bool

	// Server-side per-peer destination IP observation (IP_PKTINFO / IPV6_PKTINFO) so
	// multi-homed / SLAAC servers reply from the exact IP address the client dialed.
	peerLocalMu sync.Mutex
	peerLocal   map[netip.AddrPort]netip.Addr

	// Platform-specific RX state (e.g., Linux UDP_GRO 64 KiB buffer).
	rxState muxConnRXState
}

func (m *stdQUICMuxConn) rememberPeerLocalIP(ap netip.AddrPort, localIP netip.Addr) {
	if !m.isServer || !ap.IsValid() || !localIP.IsValid() {
		return
	}
	localIP = localIP.Unmap()
	m.peerLocalMu.Lock()
	if m.peerLocal == nil {
		m.peerLocal = make(map[netip.AddrPort]netip.Addr, 32)
	} else if len(m.peerLocal) >= 4096 {
		clear(m.peerLocal)
	}
	m.peerLocal[ap] = localIP
	m.peerLocalMu.Unlock()
}

func (m *stdQUICMuxConn) PeerLocalIP(ap netip.AddrPort) netip.Addr {
	if !m.isServer || !ap.IsValid() {
		return netip.Addr{}
	}
	m.peerLocalMu.Lock()
	ip := m.peerLocal[ap]
	m.peerLocalMu.Unlock()
	return ip
}

func (m *stdQUICMuxConn) forgetPeerLocalIP(ap netip.AddrPort) {
	if !m.isServer || !ap.IsValid() {
		return
	}
	m.peerLocalMu.Lock()
	delete(m.peerLocal, ap)
	m.peerLocalMu.Unlock()
}

func newStdQUICMuxConn(u *net.UDPConn, isServer, isV6 bool) *stdQUICMuxConn {
	return newStdQUICMuxConnWithTable(u, isServer, isV6, nil)
}

func newStdQUICMuxConnWithTable(u *net.UDPConn, isServer, isV6 bool, shared *fastQUICTable) *stdQUICMuxConn {
	if shared == nil {
		shared = newFastQUICTable()
	}
	m := &stdQUICMuxConn{
		UDPConn:   u,
		isServer:  isServer,
		fastTable: shared,
	}
	emptySup := make(map[suppressPeerDCID]int)
	m.suppressMap.Store(&emptySup)
	m.initPlatformRX(isV6)
	return m
}

func (m *stdQUICMuxConn) TryRegisterFast(dcid [stdFast1RTTCIDLen]byte, fc *fastQUICCrypto, h fastQUICHandler) (*fastQUICEntry, bool) {
	return m.fastTable.TryRegister(dcid, fc, h)
}

func (m *stdQUICMuxConn) RegisterFast(dcid [stdFast1RTTCIDLen]byte, fc *fastQUICCrypto, h fastQUICHandler) {
	m.fastTable.Register(dcid, fc, h)
}

func (m *stdQUICMuxConn) UnregisterFastEntry(dcid [stdFast1RTTCIDLen]byte, entry *fastQUICEntry) {
	m.fastTable.UnregisterEntry(dcid, entry)
}

func (m *stdQUICMuxConn) UnregisterFast(dcid [stdFast1RTTCIDLen]byte) {
	m.fastTable.Unregister(dcid)
}

func (m *stdQUICMuxConn) SuppressOutgoingPeerDCID(peer netip.AddrPort, dcid [stdFast1RTTCIDLen]byte) {
	peer = normalizePeerAddrPort(peer)
	if !peer.IsValid() {
		return
	}
	key := suppressPeerDCID{peer: peer, dcid: dcid}
	m.tableMu.Lock()
	defer m.tableMu.Unlock()
	old := *m.suppressMap.Load()
	next := make(map[suppressPeerDCID]int, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	next[key]++
	m.suppressMap.Store(&next)
}

func (m *stdQUICMuxConn) UnsuppressOutgoingPeerDCID(peer netip.AddrPort, dcid [stdFast1RTTCIDLen]byte) {
	peer = normalizePeerAddrPort(peer)
	if !peer.IsValid() {
		return
	}
	key := suppressPeerDCID{peer: peer, dcid: dcid}
	m.tableMu.Lock()
	defer m.tableMu.Unlock()
	old := *m.suppressMap.Load()
	cnt, ok := old[key]
	if !ok {
		return
	}
	next := make(map[suppressPeerDCID]int, len(old))
	for k, v := range old {
		if k != key {
			next[k] = v
		} else if cnt > 1 {
			next[k] = cnt - 1
		}
	}
	m.suppressMap.Store(&next)
}

func (m *stdQUICMuxConn) SuppressAllWrites() {
	m.suppressAll.Store(true)
}

func (m *stdQUICMuxConn) ObservedClientHandshakeCIDs() (clientDCID, serverDCID [stdFast1RTTCIDLen]byte, ok bool) {
	m.cidMu.Lock()
	defer m.cidMu.Unlock()
	return m.obsClientDCID, m.obsServerDCID, m.hasObsCIDs
}

// observeInboundCIDs inspects Server->Client QUIC v1 Long Header packets during handshake
// to record the exact 4-byte ClientDCID and ServerDCID negotiated by quic-go.
func (m *stdQUICMuxConn) observeInboundCIDs(raw []byte) {
	if m.isServer || len(raw) < 7 || raw[0]&0x80 == 0 {
		return
	}
	// Require QUIC v1 (0x00000001) so Version Negotiation packets are ignored.
	if raw[1] != 0 || raw[2] != 0 || raw[3] != 0 || raw[4] != 1 {
		return
	}
	dlen := int(raw[5])
	if 6+dlen >= len(raw) {
		return
	}
	slen := int(raw[6+dlen])
	if dlen != stdFast1RTTCIDLen || slen != stdFast1RTTCIDLen || 7+dlen+slen > len(raw) {
		return
	}
	m.cidMu.Lock()
	copy(m.obsClientDCID[:], raw[6:6+dlen])
	copy(m.obsServerDCID[:], raw[7+dlen:7+dlen+slen])
	m.hasObsCIDs = true
	m.cidMu.Unlock()
}

// tryDispatchFast inspects a received UDP datagram. If it is a fast1RTT Short Header
// packet (pn >= startPN) matching a registered 4-byte DCID, it decrypts in-place and
// dispatches directly to the Rill Session, returning true (so quic-go never sees it).
func (m *stdQUICMuxConn) tryDispatchFast(raw []byte, from netip.AddrPort, localIP netip.Addr) bool {
	if len(raw) < 1+stdFast1RTTCIDLen+4+16 {
		return false
	}
	if raw[0]&0x80 != 0 {
		if !m.isServer {
			m.observeInboundCIDs(raw)
		}
		return false
	}
	var dcid [stdFast1RTTCIDLen]byte
	copy(dcid[:], raw[1:1+stdFast1RTTCIDLen])
	entry := m.fastTable.Lookup(dcid)
	if entry == nil {
		return false
	}
	rillPN, rillPlain, isFast, isClose, ok := entry.crypto.OpenDatagramWithScratch(raw, &m.rxNonce, &m.rxMask)
	if !isFast {
		return false
	}
	if ok && (len(rillPlain) > 0 || isClose) {
		entry.handler(rillPN, rillPlain, isClose, from, localIP)
	}
	return true
}

func (m *stdQUICMuxConn) shouldSuppressWrite(b []byte, peer netip.AddrPort) bool {
	if m.suppressAll.Load() {
		return true
	}
	peer = normalizePeerAddrPort(peer)
	if !peer.IsValid() || len(b) < 1+stdFast1RTTCIDLen || b[0]&0x80 != 0 {
		return false
	}
	sup := m.suppressMap.Load()
	if sup == nil || len(*sup) == 0 {
		return false
	}
	var dcid [stdFast1RTTCIDLen]byte
	copy(dcid[:], b[1:1+stdFast1RTTCIDLen])
	return (*sup)[suppressPeerDCID{peer: peer, dcid: dcid}] > 0
}

// WriteMsgUDP overrides *net.UDPConn.WriteMsgUDP to suppress bootstrap quic-go
// CONNECTION_CLOSE writes for handed-off lanes and avoid *net.UDPAddr -> Sockaddr allocs.
func (m *stdQUICMuxConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	peer := udpAddrToNormalizedAddrPort(addr)
	if m.shouldSuppressWrite(b, peer) {
		return len(b), len(oob), nil
	}
	if !peer.IsValid() {
		return m.UDPConn.WriteMsgUDP(b, oob, addr)
	}
	return m.UDPConn.WriteMsgUDPAddrPort(b, oob, peer)
}

func (m *stdQUICMuxConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	var peer netip.AddrPort
	if ua, ok := addr.(*net.UDPAddr); ok {
		peer = udpAddrToNormalizedAddrPort(ua)
	}
	if m.shouldSuppressWrite(b, peer) {
		return len(b), nil
	}
	return m.UDPConn.WriteTo(b, addr)
}

func (m *stdQUICMuxConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, ap, err := m.UDPConn.ReadFromUDPAddrPort(b)
		if err != nil {
			return 0, nil, err
		}
		if n > 0 && m.tryDispatchFast(b[:n], ap, netip.Addr{}) {
			continue
		}
		return n, net.UDPAddrFromAddrPort(ap), nil
	}
}

func (m *stdQUICMuxConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	for {
		n, oobn, flags, ap, err := m.UDPConn.ReadMsgUDPAddrPort(b, oob)
		if err != nil {
			return 0, 0, 0, nil, err
		}
		if n > 0 && m.tryDispatchFast(b[:n], ap, netip.Addr{}) {
			continue
		}
		return n, oobn, flags, net.UDPAddrFromAddrPort(ap), nil
	}
}
