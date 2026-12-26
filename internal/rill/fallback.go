package rill

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	fallbackMaxClients  = 4096
	fallbackIdleTTL     = 30 * time.Second
	fallbackAmpFactor   = 3        // RFC 9000 Section 8.1 mandatory 3x anti-amplification limit
	fallbackMaxHeld     = 64 << 10 // max held backend bytes awaiting address validation
	fallbackMinValidCID = 8        // RFC 9000 >= 64-bit unpredictable server CID for address validation
	fallbackMaxCIDs     = 4
)

type fallbackEntry struct {
	backend     *net.UDPConn
	lastAct     time.Time
	ampRecv     uint64
	ampSent     uint64
	validated   bool
	tooManyCIDs bool
	ownCIDs     [][]byte
	siteCIDs    [][]byte
	held        [][]byte
	heldBytes   int
}

func (e *fallbackEntry) ampRoom() uint64 {
	lim := e.ampRecv * fallbackAmpFactor
	if e.ampSent >= lim {
		return 0
	}
	return lim - e.ampSent
}

func (e *fallbackEntry) tryConsume(n int) bool {
	if e.validated {
		e.ampSent += uint64(n)
		return true
	}
	if uint64(n) > e.ampRoom() {
		return false
	}
	e.ampSent += uint64(n)
	return true
}

func hasByteSlice(set [][]byte, v []byte) bool {
	for _, s := range set {
		if bytes.Equal(s, v) {
			return true
		}
	}
	return false
}

// extractQUICLongCIDs parses DCID and SCID from an RFC 9000 Long Header packet.
func extractQUICLongCIDs(b []byte) (dcid, scid []byte, ok bool) {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return nil, nil, false
	}
	dlen := int(b[5])
	if dlen > 20 || len(b) < 6+dlen+1 {
		return nil, nil, false
	}
	dcid = b[6 : 6+dlen]
	slen := int(b[6+dlen])
	if slen > 20 || len(b) < 7+dlen+slen {
		return nil, nil, false
	}
	return dcid, b[7+dlen : 7+dlen+slen], true
}

// observeClient checks whether a prober packet validates its source address by addressing
// a >=8B unpredictable SCID previously issued by the real backend HTTP/3 site.
func (e *fallbackEntry) observeClient(pkt []byte) {
	if e.validated || len(pkt) == 0 {
		return
	}
	// Short Header: DCID sits directly at pkt[1:1+len(c)].
	if pkt[0]&0x80 == 0 {
		for _, c := range e.siteCIDs {
			if len(pkt) > len(c) && bytes.Equal(pkt[1:1+len(c)], c) {
				e.validated = true
				e.siteCIDs, e.ownCIDs = nil, nil
				return
			}
		}
		return
	}
	dcid, _, ok := extractQUICLongCIDs(pkt)
	if !ok {
		return
	}
	if hasByteSlice(e.siteCIDs, dcid) {
		e.validated = true
		e.siteCIDs, e.ownCIDs = nil, nil
		return
	}
	if !hasByteSlice(e.ownCIDs, dcid) {
		if len(e.ownCIDs) >= fallbackMaxCIDs {
			e.tooManyCIDs = true
			return
		}
		e.ownCIDs = append(e.ownCIDs, append([]byte(nil), dcid...))
	}
}

// observeSite records >=8B SCIDs emitted by the backend HTTP/3 server so we know when the
// prober proves reachability at its claimed IP address.
func (e *fallbackEntry) observeSite(pkt []byte) {
	if e.validated || e.tooManyCIDs {
		return
	}
	_, scid, ok := extractQUICLongCIDs(pkt)
	if !ok || len(scid) < fallbackMinValidCID {
		return
	}
	if hasByteSlice(e.ownCIDs, scid) || hasByteSlice(e.siteCIDs, scid) || len(e.siteCIDs) >= fallbackMaxCIDs {
		return
	}
	e.siteCIDs = append(e.siteCIDs, append([]byte(nil), scid...))
}

// FallbackStats exposes anti-amplification and address-validation counters for observability/tests.
type FallbackStats struct {
	Flows     uint64
	SentBytes uint64
	HeldPkts  uint64
	Dropped   uint64
	Validated uint64
}

// FallbackRelay transparently forwards unrecognized UDP packets (e.g., genuine browser HTTP/3
// or active QUIC/DTLS probers) to a real backend HTTP/3 or DTLS server on the same port.
// Enforces RFC 9000 Section 8.1 strict 3x anti-amplification until prober address validation!
type FallbackRelay struct {
	target netip.AddrPort

	mu      sync.Mutex
	closed  bool
	entries map[netip.AddrPort]*fallbackEntry
	stats   FallbackStats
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
	return &FallbackRelay{
		target:  netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()),
		entries: make(map[netip.AddrPort]*fallbackEntry),
	}, nil
}

func (f *FallbackRelay) Stats() FallbackStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats
}

// isValidFallbackTrigger prevents UDP reflection/amplification by only opening new NAT
// sessions for packets that match valid QUIC Initial (>= 1200B) or DTLS Handshake (>= 64B).
func isValidFallbackTrigger(pkt []byte) bool {
	// RFC 9000 QUIC v1 / RFC 9369 QUIC v2 Long Header Initial (>= 1200B mandatory minimum).
	if len(pkt) >= quicMinInitialSize && pkt[0]&0xC0 == 0xC0 {
		ver := be.Uint32(pkt[1:5])
		if ver == 0x00000001 || ver == 0x6b3343cf {
			return true
		}
	}
	// RFC 6347 DTLS 1.0/1.2/1.3 Handshake ClientHello (>= 64B).
	if len(pkt) >= 64 && pkt[0] == 0x16 && pkt[1] == 0xFE {
		return true
	}
	return false
}

// HandlePacket forwards an unrecognized UDP datagram to the fallback HTTP/3 / DTLS backend
// and relays backend replies back through frontSock within RFC 9000 3x amplification bounds.
func (f *FallbackRelay) HandlePacket(frontSock *net.UDPConn, clientAddr netip.AddrPort, pkt []byte) {
	if f == nil || frontSock == nil || !clientAddr.IsValid() || len(pkt) == 0 {
		return
	}
	now := time.Now()
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	entry := f.entries[clientAddr]
	if entry == nil {
		if !isValidFallbackTrigger(pkt) || len(f.entries) >= fallbackMaxClients {
			f.mu.Unlock()
			return
		}
		netw := "udp4"
		if f.target.Addr().Is6() {
			netw = "udp6"
		}
		conn, err := net.DialUDP(netw, nil, net.UDPAddrFromAddrPort(f.target))
		if err != nil {
			f.mu.Unlock()
			return
		}
		entry = &fallbackEntry{backend: conn, lastAct: now}
		f.entries[clientAddr] = entry
		f.stats.Flows++
		go f.relayBack(frontSock, clientAddr, entry)
	} else {
		entry.lastAct = now
	}
	entry.ampRecv += uint64(len(pkt))
	wasVal := entry.validated
	entry.observeClient(pkt)
	if !wasVal && entry.validated {
		f.stats.Validated++
	}
	// Release any held backend packets now permitted by increased quota or address validation!
	var release [][]byte
	for len(entry.held) > 0 && entry.tryConsume(len(entry.held[0])) {
		d := entry.held[0]
		entry.held = entry.held[1:]
		entry.heldBytes -= len(d)
		f.stats.SentBytes += uint64(len(d))
		release = append(release, d)
	}
	backend := entry.backend
	f.mu.Unlock()

	for _, d := range release {
		_, _ = frontSock.WriteToUDPAddrPort(d, clientAddr)
	}
	_, _ = backend.Write(pkt)
}

func (f *FallbackRelay) relayBack(frontSock *net.UDPConn, clientAddr netip.AddrPort, entry *fallbackEntry) {
	defer func() {
		_ = entry.backend.Close()
		f.mu.Lock()
		if cur, ok := f.entries[clientAddr]; ok && cur == entry {
			delete(f.entries, clientAddr)
		}
		f.mu.Unlock()
	}()
	var buf [4096]byte
	for {
		_ = entry.backend.SetReadDeadline(time.Now().Add(fallbackIdleTTL))
		n, err := entry.backend.Read(buf[:])
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			return
		}
		entry.lastAct = time.Now()
		entry.observeSite(buf[:n])
		canSend := entry.tryConsume(n)
		if canSend {
			f.stats.SentBytes += uint64(n)
		} else if entry.heldBytes+n <= fallbackMaxHeld {
			cp := append([]byte(nil), buf[:n]...)
			entry.held = append(entry.held, cp)
			entry.heldBytes += n
			f.stats.HeldPkts++
		} else {
			f.stats.Dropped++
		}
		f.mu.Unlock()
		if canSend {
			_, _ = frontSock.WriteToUDPAddrPort(buf[:n], clientAddr)
		}
	}
}

func (f *FallbackRelay) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.closed = true
	entries := make([]*fallbackEntry, 0, len(f.entries))
	for k, e := range f.entries {
		entries = append(entries, e)
		delete(f.entries, k)
	}
	f.mu.Unlock()
	for _, e := range entries {
		_ = e.backend.Close()
	}
}
