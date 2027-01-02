package rill

import (
	"math/bits"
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

// fastQUICTable holds a lock-free copy-on-write DCID lookup table supporting arbitrary
// RFC 9000 server CID lengths (4..20 bytes) so REALITY servers can mirror any donor's
// QUIC SCID length without breaking zero-alloc O(1) Fast1RTT dispatch or CGNAT migration.
type fastQUICTable struct {
	mu      sync.Mutex
	byDCID  atomic.Pointer[map[cidKey]*fastQUICEntry]
	lenMask atomic.Uint32
}

func newFastQUICTable() *fastQUICTable {
	t := &fastQUICTable{}
	empty := make(map[cidKey]*fastQUICEntry)
	t.byDCID.Store(&empty)
	return t
}

// TryRegisterKey inserts dcid (4..20 bytes) only when absent so a second connection
// cannot overwrite an active fast1RTT lane.
func (t *fastQUICTable) TryRegisterKey(dcid cidKey, fc *fastQUICCrypto, h fastQUICHandler) (*fastQUICEntry, bool) {
	if dcid.n < 4 || dcid.n > 20 {
		return nil, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.byDCID.Load()
	if _, exists := old[dcid]; exists {
		return nil, false
	}
	entry := &fastQUICEntry{crypto: fc, handler: h}
	next := make(map[cidKey]*fastQUICEntry, len(old)+1)
	var mask uint32
	for k, v := range old {
		next[k] = v
		mask |= 1 << k.n
	}
	next[dcid] = entry
	mask |= 1 << dcid.n
	t.byDCID.Store(&next)
	t.lenMask.Store(mask)
	return entry, true
}

// TryRegister inserts a 4-byte dcid only when absent (legacy wrapper around TryRegisterKey).
func (t *fastQUICTable) TryRegister(dcid [stdFast1RTTCIDLen]byte, fc *fastQUICCrypto, h fastQUICHandler) (*fastQUICEntry, bool) {
	return t.TryRegisterKey(makeCIDKey(dcid[:]), fc, h)
}

// UnregisterKeyEntry deletes dcid only if the currently registered pointer matches entry.
func (t *fastQUICTable) UnregisterKeyEntry(dcid cidKey, entry *fastQUICEntry) {
	if entry == nil || dcid.n < 4 || dcid.n > 20 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	old := *t.byDCID.Load()
	if old[dcid] != entry {
		return
	}
	next := make(map[cidKey]*fastQUICEntry, len(old)-1)
	var mask uint32
	for k, v := range old {
		if k != dcid {
			next[k] = v
			mask |= 1 << k.n
		}
	}
	t.byDCID.Store(&next)
	t.lenMask.Store(mask)
}

// UnregisterEntry deletes a 4-byte dcid only if the registered pointer matches entry.
func (t *fastQUICTable) UnregisterEntry(dcid [stdFast1RTTCIDLen]byte, entry *fastQUICEntry) {
	t.UnregisterKeyEntry(makeCIDKey(dcid[:]), entry)
}

func (t *fastQUICTable) LenMask() uint32 {
	if t == nil {
		return 0
	}
	return t.lenMask.Load()
}

func (t *fastQUICTable) LookupKey(dcid cidKey) *fastQUICEntry {
	tbl := t.byDCID.Load()
	if tbl == nil || len(*tbl) == 0 {
		return nil
	}
	return (*tbl)[dcid]
}

func (t *fastQUICTable) Lookup(dcid [stdFast1RTTCIDLen]byte) *fastQUICEntry {
	return t.LookupKey(makeCIDKey(dcid[:]))
}

type suppressPeerDCID struct {
	peer netip.AddrPort
	dcid cidKey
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

type queuedQUICPkt struct {
	data    []byte
	from    netip.AddrPort
	localIP netip.Addr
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
	tableMu         sync.Mutex
	fastTable       *fastQUICTable
	suppressMap     atomic.Pointer[map[suppressPeerDCID]int]
	suppressLenMask atomic.Uint32
	suppressAll     atomic.Bool

	// Per-socket single-reader-goroutine scratch arrays so shared fastTable dispatch is 0-alloc & race-free.
	rxNonce [12]byte
	rxMask  [16]byte
	rxAAD   [1 + 20 + 4]byte

	// Client-side handshake CID observation (set during quic-go handshake before auth stream).
	cidMu         sync.Mutex
	obsClientDCID cidKey
	obsServerDCID cidKey
	hasObsCIDs    bool

	// Server-side per-peer destination IP observation (IP_PKTINFO / IPV6_PKTINFO) so
	// multi-homed / SLAAC servers reply from the exact IP address the client dialed.
	peerLocalMu sync.Mutex
	peerLocal   map[netip.AddrPort]netip.Addr

	// Optional QUIC-REALITY pre-handshake knock gate (active when Cover==CoverReality && no real CA cert).
	realityGate  *quicRealityGate
	hasRealityQ  atomic.Bool
	realityQMu   sync.Mutex
	realityQueue []queuedQUICPkt

	// Platform-specific RX state (e.g., Linux UDP_GRO 64 KiB buffer).
	rxState muxConnRXState
}

func (m *stdQUICMuxConn) enqueueRealityPkts(pkts [][]byte, from netip.AddrPort, localIP netip.Addr) {
	if len(pkts) == 0 {
		return
	}
	m.realityQMu.Lock()
	for _, p := range pkts {
		m.realityQueue = append(m.realityQueue, queuedQUICPkt{
			data:    p,
			from:    from,
			localIP: localIP,
		})
	}
	m.hasRealityQ.Store(true)
	m.realityQMu.Unlock()
}

func (m *stdQUICMuxConn) popRealityPkt() (queuedQUICPkt, bool) {
	if !m.hasRealityQ.Load() {
		return queuedQUICPkt{}, false
	}
	m.realityQMu.Lock()
	if len(m.realityQueue) == 0 {
		m.hasRealityQ.Store(false)
		m.realityQMu.Unlock()
		return queuedQUICPkt{}, false
	}
	p := m.realityQueue[0]
	copy(m.realityQueue, m.realityQueue[1:])
	m.realityQueue[len(m.realityQueue)-1] = queuedQUICPkt{}
	m.realityQueue = m.realityQueue[:len(m.realityQueue)-1]
	if len(m.realityQueue) == 0 {
		m.hasRealityQ.Store(false)
	}
	m.realityQMu.Unlock()
	return p, true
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

func (m *stdQUICMuxConn) TryRegisterFastKey(dcid cidKey, fc *fastQUICCrypto, h fastQUICHandler) (*fastQUICEntry, bool) {
	return m.fastTable.TryRegisterKey(dcid, fc, h)
}

func (m *stdQUICMuxConn) UnregisterFastKeyEntry(dcid cidKey, entry *fastQUICEntry) {
	m.fastTable.UnregisterKeyEntry(dcid, entry)
}

func (m *stdQUICMuxConn) TryRegisterFast(dcid [stdFast1RTTCIDLen]byte, fc *fastQUICCrypto, h fastQUICHandler) (*fastQUICEntry, bool) {
	return m.fastTable.TryRegister(dcid, fc, h)
}

func (m *stdQUICMuxConn) UnregisterFastEntry(dcid [stdFast1RTTCIDLen]byte, entry *fastQUICEntry) {
	m.fastTable.UnregisterEntry(dcid, entry)
}

func (m *stdQUICMuxConn) SuppressOutgoingPeerDCID(peer netip.AddrPort, dcid [stdFast1RTTCIDLen]byte) {
	m.SuppressOutgoingPeerDCIDKey(peer, makeCIDKey(dcid[:]))
}

func (m *stdQUICMuxConn) SuppressOutgoingPeerDCIDKey(peer netip.AddrPort, dcid cidKey) {
	peer = normalizePeerAddrPort(peer)
	if !peer.IsValid() || dcid.n == 0 || dcid.n > 20 {
		return
	}
	key := suppressPeerDCID{peer: peer, dcid: dcid}
	m.tableMu.Lock()
	defer m.tableMu.Unlock()
	old := *m.suppressMap.Load()
	next := make(map[suppressPeerDCID]int, len(old)+1)
	var mask uint32
	for k, v := range old {
		next[k] = v
		mask |= 1 << k.dcid.n
	}
	next[key]++
	mask |= 1 << dcid.n
	m.suppressMap.Store(&next)
	m.suppressLenMask.Store(mask)
}

func (m *stdQUICMuxConn) UnsuppressOutgoingPeerDCID(peer netip.AddrPort, dcid [stdFast1RTTCIDLen]byte) {
	m.UnsuppressOutgoingPeerDCIDKey(peer, makeCIDKey(dcid[:]))
}

func (m *stdQUICMuxConn) UnsuppressOutgoingPeerDCIDKey(peer netip.AddrPort, dcid cidKey) {
	peer = normalizePeerAddrPort(peer)
	if !peer.IsValid() || dcid.n == 0 || dcid.n > 20 {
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
	var mask uint32
	for k, v := range old {
		if k != key {
			next[k] = v
			mask |= 1 << k.dcid.n
		} else if cnt > 1 {
			next[k] = cnt - 1
			mask |= 1 << k.dcid.n
		}
	}
	m.suppressMap.Store(&next)
	m.suppressLenMask.Store(mask)
}

func (m *stdQUICMuxConn) SuppressAllWrites() {
	m.suppressAll.Store(true)
}

func (m *stdQUICMuxConn) ObservedClientHandshakeCIDs() (clientDCID, serverDCID [stdFast1RTTCIDLen]byte, ok bool) {
	m.cidMu.Lock()
	defer m.cidMu.Unlock()
	if !m.hasObsCIDs || m.obsClientDCID.n != stdFast1RTTCIDLen || m.obsServerDCID.n != stdFast1RTTCIDLen {
		return clientDCID, serverDCID, false
	}
	copy(clientDCID[:], m.obsClientDCID.raw[:stdFast1RTTCIDLen])
	copy(serverDCID[:], m.obsServerDCID.raw[:stdFast1RTTCIDLen])
	return clientDCID, serverDCID, true
}

func (m *stdQUICMuxConn) ObservedClientHandshakeCIDsVar() (clientDCID, serverDCID []byte, ok bool) {
	m.cidMu.Lock()
	defer m.cidMu.Unlock()
	if !m.hasObsCIDs || m.obsClientDCID.n < 4 || m.obsClientDCID.n > 20 || m.obsServerDCID.n < 4 || m.obsServerDCID.n > 20 {
		return nil, nil, false
	}
	cOut := make([]byte, m.obsClientDCID.n)
	copy(cOut, m.obsClientDCID.raw[:m.obsClientDCID.n])
	sOut := make([]byte, m.obsServerDCID.n)
	copy(sOut, m.obsServerDCID.raw[:m.obsServerDCID.n])
	return cOut, sOut, true
}

// observeInboundCIDs inspects Server->Client QUIC v1 Long Header packets during handshake
// to record the exact ClientDCID (4..20B) and ServerDCID (4..20B) negotiated by quic-go.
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
	if dlen < 4 || dlen > 20 || slen < 4 || slen > 20 || 7+dlen+slen > len(raw) {
		return
	}
	m.cidMu.Lock()
	m.obsClientDCID = makeCIDKey(raw[6 : 6+dlen])
	m.obsServerDCID = makeCIDKey(raw[7+dlen : 7+dlen+slen])
	m.hasObsCIDs = true
	m.cidMu.Unlock()
}

// tryDispatchFast inspects a received UDP datagram. If it is a fast1RTT Short Header
// packet (pn >= startPN) matching a registered server DCID (4..20B), it decrypts in-place and
// dispatches directly to the Rill Session, returning true (so quic-go never sees it).
// When QUIC-REALITY gating is enabled on the server, unauthenticated or replayed packets
// are intercepted here BEFORE quic-go sees them and transparently forwarded to the donor H3 site.
func (m *stdQUICMuxConn) tryDispatchFast(raw []byte, from netip.AddrPort, localIP netip.Addr) bool {
	if len(raw) >= 1+4+4+16 {
		if raw[0]&0x80 != 0 {
			if !m.isServer {
				m.observeInboundCIDs(raw)
			}
		} else {
			for mask := m.fastTable.LenMask(); mask != 0; mask &= mask - 1 {
				cidLen := bits.TrailingZeros32(mask)
				if len(raw) < 1+cidLen+4+16 {
					continue
				}
				if entry := m.fastTable.LookupKey(makeCIDKey(raw[1 : 1+cidLen])); entry != nil {
					rillPN, rillPlain, isFast, isClose, ok := entry.crypto.OpenDatagramWithScratch(raw, &m.rxNonce, &m.rxMask, &m.rxAAD)
					if isFast {
						if ok && (len(rillPlain) > 0 || isClose) {
							entry.handler(rillPN, rillPlain, isClose, from, localIP)
						}
						return true
					}
				}
			}
		}
	}
	if m.isServer && m.realityGate != nil {
		deliver, intercepted := m.realityGate.InspectPacket(m.UDPConn, raw, from)
		if intercepted {
			return true
		}
		if len(deliver) > 0 {
			m.enqueueRealityPkts(deliver, from, localIP)
			return true
		}
	}
	return false
}

func (m *stdQUICMuxConn) shouldSuppressWrite(b []byte, peer netip.AddrPort) bool {
	if m.suppressAll.Load() {
		return true
	}
	peer = normalizePeerAddrPort(peer)
	if !peer.IsValid() || len(b) < 5 || b[0]&0x80 != 0 {
		return false
	}
	mask := m.suppressLenMask.Load()
	if mask == 0 {
		return false
	}
	sup := m.suppressMap.Load()
	if sup == nil || len(*sup) == 0 {
		return false
	}
	for mBits := mask; mBits != 0; mBits &= mBits - 1 {
		cidLen := bits.TrailingZeros32(mBits)
		if 1+cidLen <= len(b) && (*sup)[suppressPeerDCID{peer: peer, dcid: makeCIDKey(b[1 : 1+cidLen])}] > 0 {
			return true
		}
	}
	return false
}

// WriteMsgUDP overrides *net.UDPConn.WriteMsgUDP to suppress bootstrap quic-go
// CONNECTION_CLOSE writes for handed-off lanes and avoid *net.UDPAddr -> Sockaddr allocs.
func (m *stdQUICMuxConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	peer := udpAddrToNormalizedAddrPort(addr)
	if m.shouldSuppressWrite(b, peer) {
		return len(b), len(oob), nil
	}
	if m.isServer && m.realityGate != nil && len(b) >= 7 && b[0]&0x80 != 0 {
		m.realityGate.ObserveServerOutbound(peer, b)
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
	if m.isServer && m.realityGate != nil && len(b) >= 7 && b[0]&0x80 != 0 {
		m.realityGate.ObserveServerOutbound(peer, b)
	}
	return m.UDPConn.WriteTo(b, addr)
}

func (m *stdQUICMuxConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		if q, ok := m.popRealityPkt(); ok {
			if m.isServer && q.localIP.IsValid() {
				m.rememberPeerLocalIP(q.from, q.localIP)
			}
			n := copy(b, q.data)
			return n, net.UDPAddrFromAddrPort(q.from), nil
		}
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
		if q, ok := m.popRealityPkt(); ok {
			if m.isServer && q.localIP.IsValid() {
				m.rememberPeerLocalIP(q.from, q.localIP)
			}
			n := copy(b, q.data)
			return n, 0, 0, net.UDPAddrFromAddrPort(q.from), nil
		}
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
