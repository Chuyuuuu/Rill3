//go:build linux

package rill

import (
	"encoding/binary"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

type muxConnRXState struct {
	groBuf        []byte
	groOOB        []byte
	cleanOOB      []byte
	cleanLen      int
	pendingLen    int
	pendingOff    int
	pendingSeg    int
	pendingAP     netip.AddrPort
	lastAP        netip.AddrPort
	lastAddr      *net.UDPAddr
	fallbackBatch *ipv4.PacketConn
}

func (m *stdQUICMuxConn) initPlatformRX(isV6 bool) {
	m.caps = configurePlatformSocket(m.UDPConn, isV6)
	m.hasGRO = m.caps.HasGRO
	if m.hasGRO {
		m.rxState.groBuf = make([]byte, 64*1024)
		m.rxState.groOOB = make([]byte, 256)
		m.rxState.cleanOOB = make([]byte, 256)
	} else {
		m.rxState.groBuf = make([]byte, 4096)
		m.rxState.groOOB = make([]byte, 256)
		m.rxState.cleanOOB = make([]byte, 256)
	}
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

// ReadBatch satisfies quic-go's unexported batchConn interface on Linux.
// Fast 1-RTT packets are decrypted and dispatched directly out of the 64 KiB UDP_GRO
// buffer (zero copy, zero alloc, native readGROLoop speed); all handshake/auth/cubic
// packets are delivered intact to quic-go.
func (m *stdQUICMuxConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	st := &m.rxState
	if st.pendingOff < st.pendingLen {
		if n := m.drainPendingToQuicGo(ms); n > 0 {
			return n, nil
		}
	}

	for {
		n, oobn, _, ap, err := m.UDPConn.ReadMsgUDPAddrPort(st.groBuf, st.groOOB)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		segSize := 0
		if m.hasGRO {
			segSize = m.filterGROControl(st.groOOB[:oobn])
		} else {
			st.cleanLen = copy(st.cleanOOB, st.groOOB[:oobn])
		}
		if segSize <= 0 || segSize >= n {
			if m.tryDispatchFast(st.groBuf[:n], ap) {
				continue
			}
			ms[0].N = copy(ms[0].Buffers[0], st.groBuf[:n])
			ms[0].Addr = m.cachedUDPAddr(ap)
			if st.cleanLen > 0 && len(ms[0].OOB) >= st.cleanLen {
				copy(ms[0].OOB, st.cleanOOB[:st.cleanLen])
				ms[0].NN = st.cleanLen
			} else {
				ms[0].NN = 0
			}
			return 1, nil
		}

		// Coalesced Linux UDP_GRO super-datagram: dispatch fast1RTT segments directly in-place
		// and collect any non-fast segments for quic-go!
		st.pendingLen = n
		st.pendingOff = 0
		st.pendingSeg = segSize
		st.pendingAP = ap
		if cnt := m.drainPendingToQuicGo(ms); cnt > 0 {
			return cnt, nil
		}
	}
}

func (m *stdQUICMuxConn) drainPendingToQuicGo(ms []ipv4.Message) int {
	st := &m.rxState
	count := 0
	var addr *net.UDPAddr
	for count < len(ms) && st.pendingOff < st.pendingLen {
		end := st.pendingOff + st.pendingSeg
		if end > st.pendingLen {
			end = st.pendingLen
		}
		seg := st.groBuf[st.pendingOff:end]
		st.pendingOff = end
		if m.tryDispatchFast(seg, st.pendingAP) {
			continue
		}
		if addr == nil {
			addr = m.cachedUDPAddr(st.pendingAP)
		}
		ms[count].N = copy(ms[count].Buffers[0], seg)
		ms[count].Addr = addr
		if st.cleanLen > 0 && len(ms[count].OOB) >= st.cleanLen {
			copy(ms[count].OOB, st.cleanOOB[:st.cleanLen])
			ms[count].NN = st.cleanLen
		} else {
			ms[count].NN = 0
		}
		count++
	}
	if st.pendingOff >= st.pendingLen {
		st.pendingOff = 0
		st.pendingLen = 0
	}
	return count
}

func (m *stdQUICMuxConn) filterGROControl(oob []byte) int {
	st := &m.rxState
	st.cleanLen = 0
	if len(oob) == 0 {
		return 0
	}
	segSize := 0
	rem := oob
	for len(rem) > 0 {
		hdr, body, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			break
		}
		rawLen := len(rem) - len(next)
		if hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_GRO {
			if len(body) >= 2 {
				segSize = int(binary.NativeEndian.Uint16(body[:2]))
			}
		} else if st.cleanLen+rawLen <= len(st.cleanOOB) {
			copy(st.cleanOOB[st.cleanLen:], rem[:rawLen])
			st.cleanLen += rawLen
		}
		rem = next
	}
	return segSize
}

// clearClientExtraSockOpts disables IP_RECVTOS / IP_PKTINFO cmsgs that quic-go's newConn
// enabled during the TLS 1.3 handshake so the client's fast1RTT ReadUDPLoop receives only
// UDP_GRO cmsgs with zero wasted kernel cmsg formatting.
func clearClientExtraSockOpts(u *net.UDPConn, isV6 bool) {
	if u == nil {
		return
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		if isV6 {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 0)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 0)
		} else {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 0)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 0)
		}
	})
}
