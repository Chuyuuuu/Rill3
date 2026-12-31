package rill

import (
	"math/bits"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	fallbackSessionCap  = 2048
	fallbackSessionTTL  = 45 * time.Second
	fallbackDNSRefresh  = 5 * time.Minute
	fallbackAmpRatio    = 3        // RFC 9000 Section 8.1 3x pre-validation limit
	fallbackQueuePkts   = 32       // per-flow FIFO ring capacity while unverified
	fallbackQueueBytes  = 48 << 10 // 48 KiB byte ceiling for deferred backend packets
	fallbackCIDMinBytes = 8        // RFC 9000 Section 8.1 >= 64-bit unpredictable server CID
	fallbackCIDCap      = 12       // distinct CID tracking cap per unverified peer
)

const (
	cidRoleClient  uint8 = 1
	cidRoleBackend uint8 = 2
)

type cidKey struct {
	n   uint8
	raw [20]byte
}

func makeCIDKey(b []byte) cidKey {
	var k cidKey
	k.n = uint8(copy(k.raw[:], b))
	return k
}

// pendingRing is a bounded circular FIFO buffer of backend datagrams awaiting
// amplification credit or peer address verification.
type pendingRing struct {
	slots [fallbackQueuePkts][]byte
	head  int
	count int
	bytes int
}

func (q *pendingRing) push(pkt []byte) bool {
	if q.count >= fallbackQueuePkts || q.bytes+len(pkt) > fallbackQueueBytes {
		return false
	}
	idx := (q.head + q.count) % fallbackQueuePkts
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	q.slots[idx] = cp
	q.count++
	q.bytes += len(pkt)
	return true
}

func (q *pendingRing) peek() []byte {
	if q.count == 0 {
		return nil
	}
	return q.slots[q.head]
}

func (q *pendingRing) pop() []byte {
	if q.count == 0 {
		return nil
	}
	pkt := q.slots[q.head]
	q.slots[q.head] = nil
	q.head = (q.head + 1) % fallbackQueuePkts
	q.count--
	q.bytes -= len(pkt)
	return pkt
}

func (q *pendingRing) clear() {
	for i := 0; i < q.count; i++ {
		q.slots[(q.head+i)%fallbackQueuePkts] = nil
	}
	q.head = 0
	q.count = 0
	q.bytes = 0
}

// parseQUICLongHeaderCIDs parses RFC 9000 Section 17.2 Long Header version, DCID, and SCID.
func parseQUICLongHeaderCIDs(pkt []byte) (version uint32, dcid, scid []byte, ok bool) {
	if len(pkt) < 7 || pkt[0]&0x80 == 0 {
		return 0, nil, nil, false
	}
	version = be.Uint32(pkt[1:5])
	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen >= len(pkt) {
		return 0, nil, nil, false
	}
	dcid = pkt[pos : pos+dcidLen]
	pos += dcidLen
	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(pkt) {
		return 0, nil, nil, false
	}
	scid = pkt[pos : pos+scidLen]
	return version, dcid, scid, true
}

type udpFallbackFlow struct {
	peer     netip.AddrPort
	upstream *net.UDPConn

	mu             sync.Mutex
	txCredit       int64
	verified       bool
	cidCapExceeded bool
	cidRoles       map[cidKey]uint8
	backendLenMask uint32
	queue          pendingRing
}

func (fl *udpFallbackFlow) markVerifiedLocked() {
	fl.verified = true
	fl.cidRoles = nil
	fl.backendLenMask = 0
}

// onClientDatagram credits the flow's pre-verification byte ledger, checks whether
// the client proved reachability by targeting a backend-issued >=8B QUIC SCID,
// and drains any queued backend replies that now fit within the budget.
func (fl *udpFallbackFlow) onClientDatagram(pkt []byte) (verifiedNow bool, flushed [][]byte, sentBytes uint64) {
	fl.mu.Lock()
	defer fl.mu.Unlock()

	if !fl.verified {
		fl.txCredit += int64(len(pkt)) * fallbackAmpRatio
		if len(pkt) > 0 {
			if pkt[0]&0x80 == 0 {
				// Short Header: match DCID against backend-issued CID lengths in O(distinct lengths).
				for mask := fl.backendLenMask; mask != 0; mask &= mask - 1 {
					cidLen := bits.TrailingZeros32(mask)
					if 1+cidLen <= len(pkt) && fl.cidRoles[makeCIDKey(pkt[1:1+cidLen])] == cidRoleBackend {
						fl.markVerifiedLocked()
						verifiedNow = true
						break
					}
				}
			} else if ver, dcid, _, ok := parseQUICLongHeaderCIDs(pkt); ok && ver != 0 {
				k := makeCIDKey(dcid)
				if fl.cidRoles[k] == cidRoleBackend {
					fl.markVerifiedLocked()
					verifiedNow = true
				} else if fl.cidRoles[k] == 0 {
					if fl.cidRoles == nil {
						fl.cidRoles = make(map[cidKey]uint8, 4)
					}
					if len(fl.cidRoles) < fallbackCIDCap {
						fl.cidRoles[k] = cidRoleClient
					} else {
						fl.cidCapExceeded = true
					}
				}
			}
		}
	}

	for fl.queue.count > 0 {
		next := fl.queue.peek()
		if !fl.verified {
			if int64(len(next)) > fl.txCredit {
				break
			}
			fl.txCredit -= int64(len(next))
		}
		pktOut := fl.queue.pop()
		sentBytes += uint64(len(pktOut))
		flushed = append(flushed, pktOut)
	}
	return verifiedNow, flushed, sentBytes
}

// onBackendDatagram records unpredictable (>=8B) non-Version-Negotiation backend SCIDs
// and decides whether pkt may be forwarded immediately, deferred, or dropped.
func (fl *udpFallbackFlow) onBackendDatagram(pkt []byte) (sendNow bool, queued bool) {
	fl.mu.Lock()
	defer fl.mu.Unlock()

	if !fl.verified && !fl.cidCapExceeded {
		// Reject version == 0 (RFC 9000 Section 17.2.1 Version Negotiation echoes client CIDs).
		if ver, _, scid, ok := parseQUICLongHeaderCIDs(pkt); ok && ver != 0 && len(scid) >= fallbackCIDMinBytes {
			k := makeCIDKey(scid)
			if fl.cidRoles == nil {
				fl.cidRoles = make(map[cidKey]uint8, 4)
			}
			if fl.cidRoles[k] == 0 && len(fl.cidRoles) < fallbackCIDCap {
				fl.cidRoles[k] = cidRoleBackend
				fl.backendLenMask |= uint32(1) << uint(len(scid))
			}
		}
	}

	if fl.verified {
		return true, false
	}
	if int64(len(pkt)) <= fl.txCredit {
		fl.txCredit -= int64(len(pkt))
		return true, false
	}
	if fl.queue.push(pkt) {
		return false, true
	}
	return false, false
}

// FallbackStats reports anti-amplification and address-verification counters for observability and tests.
type FallbackStats struct {
	Flows     uint64
	SentBytes uint64
	HeldPkts  uint64
	Dropped   uint64
	Validated uint64
}

// FallbackRelay transparently forwards unrecognized UDP packets (e.g., QUIC/HTTP3 or DTLS
// handshakes) to a backend UDP endpoint while enforcing RFC 9000 Section 8.1 3x anti-amplification
// until the sender proves address ownership.
type FallbackRelay struct {
	targetAddr string
	isLiteral  bool

	mu         sync.RWMutex
	target     netip.AddrPort
	resolvedAt time.Time
	closed     bool
	flows      map[netip.AddrPort]*udpFallbackFlow

	flowsTotal     atomic.Uint64
	sentBytes      atomic.Uint64
	heldPkts       atomic.Uint64
	droppedPkts    atomic.Uint64
	validatedTotal atomic.Uint64
}

func NewFallbackRelay(addr string) (*FallbackRelay, error) {
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	ap := uaddr.AddrPort()
	if !ap.IsValid() {
		return nil, errWire
	}
	isLit := false
	if host, _, herr := net.SplitHostPort(addr); herr == nil && net.ParseIP(host) != nil {
		isLit = true
	}
	return &FallbackRelay{
		targetAddr: addr,
		isLiteral:  isLit,
		target:     netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()),
		resolvedAt: time.Now(),
		flows:      make(map[netip.AddrPort]*udpFallbackFlow),
	}, nil
}

func (f *FallbackRelay) currentTarget() netip.AddrPort {
	f.mu.RLock()
	cur := f.target
	stale := !f.isLiteral && time.Since(f.resolvedAt) >= fallbackDNSRefresh
	f.mu.RUnlock()
	if !stale {
		return cur
	}
	uaddr, err := net.ResolveUDPAddr("udp", f.targetAddr)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolvedAt = time.Now()
	if err == nil {
		if ap := uaddr.AddrPort(); ap.IsValid() {
			f.target = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
	}
	return f.target
}

func (f *FallbackRelay) Stats() FallbackStats {
	return FallbackStats{
		Flows:     f.flowsTotal.Load(),
		SentBytes: f.sentBytes.Load(),
		HeldPkts:  f.heldPkts.Load(),
		Dropped:   f.droppedPkts.Load(),
		Validated: f.validatedTotal.Load(),
	}
}

// isFallbackSessionStart permits opening a new UDP NAT mapping for valid QUIC Long Header
// packets (>= 1200B, including v1/v2 Initial and RFC 9000 §6 Version Negotiation probes with
// unknown/GREASE non-zero versions) or DTLS Handshake records (>= 64B).
func isFallbackSessionStart(pkt []byte) bool {
	if len(pkt) >= quicMinInitialSize && pkt[0]&0x80 != 0 {
		ver := be.Uint32(pkt[1:5])
		if ver != 0 {
			return true
		}
	}
	if len(pkt) >= 64 && pkt[0] == 0x16 && pkt[1] == 0xFE {
		return true
	}
	return false
}

func (f *FallbackRelay) getOrCreateFlow(sendBack func([]byte, netip.AddrPort), clientAddr netip.AddrPort, pkt []byte) *udpFallbackFlow {
	f.mu.RLock()
	if f.closed {
		f.mu.RUnlock()
		return nil
	}
	fl := f.flows[clientAddr]
	f.mu.RUnlock()
	if fl != nil {
		return fl
	}

	if !isFallbackSessionStart(pkt) {
		return nil
	}

	target := f.currentTarget()

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	if fl = f.flows[clientAddr]; fl != nil {
		f.mu.Unlock()
		return fl
	}
	if len(f.flows) >= fallbackSessionCap {
		f.mu.Unlock()
		return nil
	}
	netw := "udp4"
	if target.Addr().Is6() {
		netw = "udp6"
	}
	conn, err := net.DialUDP(netw, nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		f.mu.Unlock()
		return nil
	}
	fl = &udpFallbackFlow{
		peer:     clientAddr,
		upstream: conn,
	}
	f.flows[clientAddr] = fl
	f.flowsTotal.Add(1)
	f.mu.Unlock()

	go f.pumpUpstream(sendBack, fl)
	return fl
}

// HandlePacket forwards an unrecognized UDP datagram to the fallback backend and
// releases any deferred backend replies now allowed by the RFC 9000 3x budget.
func (f *FallbackRelay) HandlePacket(frontSock *net.UDPConn, clientAddr netip.AddrPort, pkt []byte) {
	if frontSock == nil {
		return
	}
	f.HandlePacketFunc(func(out []byte, to netip.AddrPort) {
		_, _ = frontSock.WriteToUDPAddrPort(out, to)
	}, clientAddr, pkt)
}

// HandlePacketFunc is like HandlePacket but accepts an arbitrary reply writer (e.g. for
// multi-entry CoreIngressPacketConn backhaul forwarding).
func (f *FallbackRelay) HandlePacketFunc(sendBack func([]byte, netip.AddrPort), clientAddr netip.AddrPort, pkt []byte) {
	if f == nil || sendBack == nil || !clientAddr.IsValid() || len(pkt) == 0 {
		return
	}
	fl := f.getOrCreateFlow(sendBack, clientAddr, pkt)
	if fl == nil {
		return
	}

	verifiedNow, flushed, sentBytes := fl.onClientDatagram(pkt)
	if verifiedNow {
		f.validatedTotal.Add(1)
	}
	if sentBytes > 0 {
		f.sentBytes.Add(sentBytes)
	}
	for _, out := range flushed {
		sendBack(out, clientAddr)
	}
	_, _ = fl.upstream.Write(pkt)
}

func (f *FallbackRelay) pumpUpstream(sendBack func([]byte, netip.AddrPort), fl *udpFallbackFlow) {
	defer func() {
		_ = fl.upstream.Close()
		fl.mu.Lock()
		fl.queue.clear()
		fl.mu.Unlock()
		f.mu.Lock()
		if cur, ok := f.flows[fl.peer]; ok && cur == fl {
			delete(f.flows, fl.peer)
		}
		f.mu.Unlock()
	}()

	var buf [4096]byte
	for {
		_ = fl.upstream.SetReadDeadline(time.Now().Add(fallbackSessionTTL))
		n, err := fl.upstream.Read(buf[:])
		if err != nil {
			return
		}
		f.mu.RLock()
		closed := f.closed
		f.mu.RUnlock()
		if closed {
			return
		}
		pkt := buf[:n]
		sendNow, queued := fl.onBackendDatagram(pkt)
		switch {
		case sendNow:
			f.sentBytes.Add(uint64(n))
			sendBack(pkt, fl.peer)
		case queued:
			f.heldPkts.Add(1)
		default:
			f.droppedPkts.Add(1)
		}
	}
}

func (f *FallbackRelay) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.closed = true
	active := make([]*udpFallbackFlow, 0, len(f.flows))
	for k, fl := range f.flows {
		active = append(active, fl)
		delete(f.flows, k)
	}
	f.mu.Unlock()
	for _, fl := range active {
		_ = fl.upstream.Close()
	}
}
