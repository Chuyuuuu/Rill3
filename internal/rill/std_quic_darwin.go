//go:build darwin || freebsd

package rill

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
)

type muxConnRXState struct {
	buf      []byte
	oob      []byte
	lastAP   netip.AddrPort
	lastAddr *net.UDPAddr
}

func (m *stdQUICMuxConn) initPlatformRX(isV6 bool) {
	m.caps = configurePlatformSocket(m.UDPConn, isV6)
	m.rxState.buf = make([]byte, 4096)
	m.rxState.oob = make([]byte, 256)
}

func (m *stdQUICMuxConn) cachedUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	if ap == m.rxState.lastAP && m.rxState.lastAddr != nil {
		return m.rxState.lastAddr
	}
	ua := net.UDPAddrFromAddrPort(ap)
	m.rxState.lastAP = ap
	m.rxState.lastAddr = ua
	return ua
}

// ReadBatch satisfies quic-go's unexported batchConn interface on macOS/FreeBSD.
func (m *stdQUICMuxConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	st := &m.rxState
	for {
		if cnt := m.drainRealityQueueToBatch(ms); cnt > 0 {
			return cnt, nil
		}
		n, oobn, _, ap, err := m.UDPConn.ReadMsgUDPAddrPort(st.buf, st.oob)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		if m.tryDispatchFast(st.buf[:n], ap, netip.Addr{}) {
			continue
		}
		ms[0].N = copy(ms[0].Buffers[0], st.buf[:n])
		ms[0].Addr = m.cachedUDPAddr(ap)
		if oobn > 0 && len(ms[0].OOB) >= oobn {
			copy(ms[0].OOB, st.oob[:oobn])
			ms[0].NN = oobn
		} else {
			ms[0].NN = 0
		}
		return 1, nil
	}
}

func (m *stdQUICMuxConn) drainRealityQueueToBatch(ms []ipv4.Message) int {
	count := 0
	for count < len(ms) {
		q, ok := m.popRealityPkt()
		if !ok {
			break
		}
		ms[count].N = copy(ms[count].Buffers[0], q.data)
		ms[count].Addr = m.cachedUDPAddr(q.from)
		ms[count].NN = 0
		count++
	}
	return count
}

func clearClientExtraSockOpts(*net.UDPConn, bool) {}
