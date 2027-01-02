//go:build linux

package rill

import (
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const (
	serverGROBatchCount = 8
	serverRawBatchCount = 16
	muxOOBSize          = 256
)

type muxConnRXState struct {
	groBuf         []byte
	groOOB         []byte
	cleanOOB       []byte
	cleanLen       int
	pendingBuf     []byte
	pendingOOB     []byte
	pendingLen     int
	pendingOff     int
	pendingSeg     int
	pendingAP      netip.AddrPort
	pendingLocalIP netip.Addr
	lastAP         netip.AddrPort
	lastAddr       *net.UDPAddr

	// Server-side recvmmsg batch state (drains up to 8 GRO super-datagrams / 16 multi-lane packets per syscall).
	rawConn     syscall.RawConn
	noMmsg      bool
	mmsgBatch   int
	mmsgBufs    [][]byte
	mmsgOOBs    [][muxOOBSize]byte
	mmsgAddrs   []unix.RawSockaddrInet6
	mmsgIovs    []unix.Iovec
	mmsgHdrs    []mmsghdrLinux
	mmsgNext    int
	mmsgCount   int
	mmsgResetN  int
	mmsgReadN   int
	mmsgErrno   unix.Errno
	readMmsgFn  func(uintptr) bool
}

func (m *stdQUICMuxConn) initPlatformRX(isV6 bool) {
	m.caps = configurePlatformSocket(m.UDPConn, isV6)
	if m.isServer {
		enableServerPktInfo(m.UDPConn, isV6)
	}
	m.hasGRO = m.caps.HasGRO
	bufSz := 4096
	if m.hasGRO {
		bufSz = 64 * 1024
	}
	m.rxState.groBuf = make([]byte, bufSz)
	m.rxState.groOOB = make([]byte, muxOOBSize)
	m.rxState.cleanOOB = make([]byte, muxOOBSize)

	if m.isServer {
		if raw, err := m.UDPConn.SyscallConn(); err == nil {
			cnt := serverRawBatchCount
			if m.hasGRO {
				cnt = serverGROBatchCount
			}
			st := &m.rxState
			st.rawConn = raw
			st.mmsgBatch = cnt
			st.mmsgBufs = make([][]byte, cnt)
			for i := range cnt {
				st.mmsgBufs[i] = make([]byte, bufSz)
			}
			st.mmsgOOBs = make([][muxOOBSize]byte, cnt)
			st.mmsgAddrs = make([]unix.RawSockaddrInet6, cnt)
			st.mmsgIovs = make([]unix.Iovec, cnt)
			st.mmsgHdrs = make([]mmsghdrLinux, cnt)
			for i := range cnt {
				st.mmsgIovs[i].Base = &st.mmsgBufs[i][0]
				st.mmsgIovs[i].SetLen(len(st.mmsgBufs[i]))
			}
			st.mmsgResetN = cnt
			st.readMmsgFn = st.doRecvMmsg
		}
	}
}

func (st *muxConnRXState) doRecvMmsg(fd uintptr) bool {
	for {
		r1, _, e := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&st.mmsgHdrs[0])), uintptr(st.mmsgBatch), unix.MSG_DONTWAIT, 0, 0)
		runtime.KeepAlive(st)
		if e == unix.EINTR {
			continue
		}
		st.mmsgReadN, st.mmsgErrno = int(r1), e
		return e != unix.EAGAIN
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
// buffer (zero copy, zero alloc); on the server, recvmmsg drains packets across all
// client lanes in a single syscall; all handshake/auth/cubic packets are delivered
// intact to quic-go in exact arrival order.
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
	if st.mmsgNext < st.mmsgCount {
		if n := m.drainServerMmsgToQuicGo(ms); n > 0 {
			return n, nil
		}
	}

	for {
		if m.hasRealityQ.Load() {
			if cnt := m.drainRealityQueueToBatch(ms); cnt > 0 {
				return cnt, nil
			}
		}
		if st.rawConn != nil && !st.noMmsg {
			cnt, err := m.readServerMmsg(ms)
			if err != nil {
				return 0, err
			}
			if cnt > 0 {
				return cnt, nil
			}
			if !st.noMmsg {
				continue
			}
		}

		n, oobn, _, ap, err := m.UDPConn.ReadMsgUDPAddrPort(st.groBuf, st.groOOB)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		oob := st.groOOB[:oobn]
		segSize, localIP := m.scanControlMessages(oob)
		if segSize <= 0 || segSize >= n {
			if m.tryDispatchFast(st.groBuf[:n], ap, localIP) {
				continue
			}
			if m.isServer && localIP.IsValid() {
				m.rememberPeerLocalIP(ap, localIP)
			}
			ms[0].N = copy(ms[0].Buffers[0], st.groBuf[:n])
			ms[0].Addr = m.cachedUDPAddr(ap)
			m.copyCleanOOB(&ms[0], oob)
			return 1, nil
		}

		// Coalesced Linux UDP_GRO super-datagram: dispatch fast1RTT segments directly in-place
		// and collect any non-fast segments for quic-go!
		st.pendingBuf = st.groBuf
		st.pendingOOB = oob
		st.pendingLen = n
		st.pendingOff = 0
		st.pendingSeg = segSize
		st.pendingAP = ap
		st.pendingLocalIP = localIP
		st.cleanLen = -1
		if cnt := m.drainPendingToQuicGo(ms); cnt > 0 {
			return cnt, nil
		}
	}
}

func (m *stdQUICMuxConn) readServerMmsg(ms []ipv4.Message) (int, error) {
	st := &m.rxState
	resetN := st.mmsgResetN
	if resetN > st.mmsgBatch {
		resetN = st.mmsgBatch
	}
	for i := range resetN {
		st.mmsgHdrs[i].Hdr = unix.Msghdr{
			Name:    (*byte)(unsafe.Pointer(&st.mmsgAddrs[i])),
			Namelen: unix.SizeofSockaddrInet6,
			Iov:     &st.mmsgIovs[i],
			Iovlen:  1,
			Control: &st.mmsgOOBs[i][0],
		}
		st.mmsgHdrs[i].Hdr.SetControllen(muxOOBSize)
		st.mmsgHdrs[i].Len = 0
	}
	st.mmsgResetN = 0
	err := st.rawConn.Read(st.readMmsgFn)
	if err != nil {
		return 0, err
	}
	n, errno := st.mmsgReadN, st.mmsgErrno
	if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP {
		st.noMmsg = true
		return 0, nil
	}
	if errno != 0 {
		return 0, errno
	}
	if n <= 0 {
		return 0, nil
	}
	st.mmsgResetN = n
	st.mmsgNext = 0
	st.mmsgCount = n
	return m.drainServerMmsgToQuicGo(ms), nil
}

func (m *stdQUICMuxConn) drainServerMmsgToQuicGo(ms []ipv4.Message) int {
	st := &m.rxState
	count := 0
	for count < len(ms) && st.mmsgNext < st.mmsgCount {
		i := st.mmsgNext
		st.mmsgNext++
		hdr := &st.mmsgHdrs[i]
		msgLen := int(hdr.Len)
		if msgLen <= 0 || hdr.Hdr.Flags&unix.MSG_TRUNC != 0 {
			continue
		}
		ap, ok := parseRawSockaddr(&st.mmsgAddrs[i], hdr.Hdr.Namelen)
		if !ok {
			continue
		}
		oobLen := min(int(hdr.Hdr.Controllen), muxOOBSize)
		oob := st.mmsgOOBs[i][:oobLen]
		segSize, localIP := m.scanControlMessages(oob)
		buf := st.mmsgBufs[i]
		if segSize <= 0 || segSize >= msgLen {
			if m.tryDispatchFast(buf[:msgLen], ap, localIP) {
				continue
			}
			if localIP.IsValid() {
				m.rememberPeerLocalIP(ap, localIP)
			}
			ms[count].N = copy(ms[count].Buffers[0], buf[:msgLen])
			ms[count].Addr = m.cachedUDPAddr(ap)
			m.copyCleanOOB(&ms[count], oob)
			count++
			continue
		}
		// Coalesced UDP_GRO super-datagram inside recvmmsg batch.
		st.pendingBuf = buf
		st.pendingOOB = oob
		st.pendingLen = msgLen
		st.pendingOff = 0
		st.pendingSeg = segSize
		st.pendingAP = ap
		st.pendingLocalIP = localIP
		st.cleanLen = -1
		added := m.drainPendingToQuicGo(ms[count:])
		count += added
		if st.pendingOff < st.pendingLen {
			break
		}
	}
	if st.mmsgNext >= st.mmsgCount {
		st.mmsgNext = 0
		st.mmsgCount = 0
	}
	return count
}

func (m *stdQUICMuxConn) drainRealityQueueToBatch(ms []ipv4.Message) int {
	count := 0
	for count < len(ms) {
		q, ok := m.popRealityPkt()
		if !ok {
			break
		}
		if m.isServer && q.localIP.IsValid() {
			m.rememberPeerLocalIP(q.from, q.localIP)
		}
		ms[count].N = copy(ms[count].Buffers[0], q.data)
		ms[count].Addr = m.cachedUDPAddr(q.from)
		ms[count].NN = 0
		count++
	}
	return count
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
		seg := st.pendingBuf[st.pendingOff:end]
		st.pendingOff = end
		if m.tryDispatchFast(seg, st.pendingAP, st.pendingLocalIP) {
			continue
		}
		if m.isServer && st.pendingLocalIP.IsValid() {
			m.rememberPeerLocalIP(st.pendingAP, st.pendingLocalIP)
		}
		if addr == nil {
			addr = m.cachedUDPAddr(st.pendingAP)
		}
		if st.cleanLen < 0 {
			st.cleanLen = m.buildCleanOOB(st.pendingOOB)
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
		st.pendingBuf = nil
		st.pendingOOB = nil
	}
	return count
}

// scanControlMessages extracts Linux UDP_GRO segment size and server IP_PKTINFO/IPV6_PKTINFO
// in a single zero-allocation pointer walk without copying OOB bytes on the Fast1RTT hot path.
func (m *stdQUICMuxConn) scanControlMessages(oob []byte) (int, netip.Addr) {
	if len(oob) == 0 {
		return 0, netip.Addr{}
	}
	dataOff := unix.CmsgLen(0)
	const align = int(unsafe.Sizeof(uintptr(0)))
	segSize := 0
	var localIP netip.Addr
	off := 0
	for off+unix.SizeofCmsghdr <= len(oob) {
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[off]))
		clen := int(hdr.Len)
		if clen < unix.SizeofCmsghdr || off+clen > len(oob) {
			break
		}
		if m.hasGRO && hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_GRO && clen >= dataOff+2 {
			segSize = int(binary.NativeEndian.Uint16(oob[off+dataOff : off+dataOff+2]))
		} else if m.isServer && !localIP.IsValid() {
			if hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO && clen >= dataOff+unix.SizeofInet4Pktinfo {
				pi := (*unix.Inet4Pktinfo)(unsafe.Pointer(&oob[off+dataOff]))
				localIP = netip.AddrFrom4(pi.Spec_dst)
			} else if hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_PKTINFO && clen >= dataOff+unix.SizeofInet6Pktinfo {
				pi := (*unix.Inet6Pktinfo)(unsafe.Pointer(&oob[off+dataOff]))
				localIP = netip.AddrFrom16(pi.Addr).Unmap()
			}
		}
		step := (clen + align - 1) &^ (align - 1)
		if step <= 0 {
			break
		}
		off += step
	}
	return segSize, localIP
}

func (m *stdQUICMuxConn) buildCleanOOB(oob []byte) int {
	st := &m.rxState
	if len(oob) == 0 {
		return 0
	}
	const align = int(unsafe.Sizeof(uintptr(0)))
	outLen := 0
	off := 0
	for off+unix.SizeofCmsghdr <= len(oob) {
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[off]))
		clen := int(hdr.Len)
		if clen < unix.SizeofCmsghdr || off+clen > len(oob) {
			break
		}
		step := (clen + align - 1) &^ (align - 1)
		if step <= 0 {
			break
		}
		rawEnd := min(len(oob), off+step)
		if !(m.hasGRO && hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_GRO) {
			rawLen := rawEnd - off
			if outLen+rawLen <= len(st.cleanOOB) {
				copy(st.cleanOOB[outLen:], oob[off:rawEnd])
				outLen += rawLen
			}
		}
		off += step
	}
	return outLen
}

func (m *stdQUICMuxConn) copyCleanOOB(dst *ipv4.Message, oob []byte) {
	if len(oob) == 0 || len(dst.OOB) == 0 {
		dst.NN = 0
		return
	}
	n := m.buildCleanOOB(oob)
	if n > 0 && len(dst.OOB) >= n {
		copy(dst.OOB, m.rxState.cleanOOB[:n])
		dst.NN = n
	} else {
		dst.NN = 0
	}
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
