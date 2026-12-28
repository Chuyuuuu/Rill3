//go:build linux

package rill

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func platformSleep(d time.Duration) { time.Sleep(d) }

func platformShortSleep(d time.Duration) {
	req := unix.NsecToTimespec(d.Nanoseconds())
	for {
		var left unix.Timespec
		if err := unix.Nanosleep(&req, &left); err != unix.EINTR {
			return
		}
		req = left
	}
}

func bindInterface(d *net.Dialer, name string) error {
	if name == "" {
		return nil
	}
	if _, err := net.InterfaceByName(name); err != nil {
		return err
	}
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) {
			e = unix.BindToDevice(int(fd), name)
		}); err != nil {
			return err
		}
		return e
	}
	return nil
}

func listenUDPPlatform(network, addr string, reusePort bool) (*net.UDPConn, error) {
	lc := net.ListenConfig{}
	if reusePort || network == "udp6" {
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			var e error
			if err := c.Control(func(fd uintptr) {
				if network == "udp6" {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
				}
				if reusePort {
					e = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				}
			}); err != nil {
				return err
			}
			return e
		}
	}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func configurePlatformSocket(u *net.UDPConn, isV6 bool) SocketCaps {
	var caps SocketCaps
	caps.HasBatch = true
	raw, err := u.SyscallConn()
	if err != nil {
		return caps
	}
	caps.outq = newSocketBacklog(u, raw)
	_ = raw.Control(func(fd uintptr) {
		if isV6 {
			if unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO) == nil {
				caps.DontFragment = true
			}
		} else {
			if unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO) == nil {
				caps.DontFragment = true
			}
		}
		if v, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF); e == nil {
			caps.RecvBufBytes = v / 2 // Linux reports 2x actual usable space
		}
		// Probe UDP GRO (Linux 5.0+)
		if unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) == nil {
			caps.HasGRO = true
		}
		// Probe UDP GSO support (Linux 4.18+)
		if _, e := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT); e == nil {
			caps.HasGSO = true
		}
		// Only enable SO_TXTIME when UDP GSO is unavailable; with GSO we pace compact GSO
		// super-packets directly in userspace without tripping qdisc fq flow_limit/horizon drops!
		if !caps.HasGSO {
			tx := sockTxtimeLinux{Clockid: unix.CLOCK_MONOTONIC, Flags: 0}
			if _, _, errno := unix.Syscall6(unix.SYS_SETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_TXTIME, uintptr(unsafe.Pointer(&tx)), unsafe.Sizeof(tx), 0); errno == 0 {
				caps.HasTxTime = true
			}
			runtime.KeepAlive(&tx)
		}
	})
	return caps
}

// RawConn.Control 保证读取期间描述符仍属于此 socket。回调由采样锁串行调用。
func newSocketBacklog(u *net.UDPConn, raw syscall.RawConn) *socketBacklog {
	var n int
	var err error
	read := func(fd uintptr) { n, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ) }
	return &socketBacklog{socket: u, read: func() int64 {
		if raw.Control(read) != nil || err != nil || n < 0 {
			return -1
		}
		return int64(n)
	}}
}

func enableServerPktInfo(u *net.UDPConn, isV6 bool) {
	if u == nil {
		return
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		if isV6 {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		} else {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		}
	})
}

func encodePktInfoCmsg(dst []byte, ip netip.Addr) int {
	if !ip.IsValid() {
		return 0
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return 0
	}
	if ip.Is4() {
		need := unix.CmsgSpace(unix.SizeofInet4Pktinfo)
		if len(dst) < need {
			return 0
		}
		clear(dst[:need])
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&dst[0]))
		hdr.Level = unix.IPPROTO_IP
		hdr.Type = unix.IP_PKTINFO
		hdr.SetLen(unix.CmsgLen(unix.SizeofInet4Pktinfo))
		pi := (*unix.Inet4Pktinfo)(unsafe.Pointer(&dst[unix.CmsgLen(0)]))
		pi.Spec_dst = ip.As4()
		return need
	}
	if ip.Is6() {
		need := unix.CmsgSpace(unix.SizeofInet6Pktinfo)
		if len(dst) < need {
			return 0
		}
		clear(dst[:need])
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&dst[0]))
		hdr.Level = unix.IPPROTO_IPV6
		hdr.Type = unix.IPV6_PKTINFO
		hdr.SetLen(unix.CmsgLen(unix.SizeofInet6Pktinfo))
		pi := (*unix.Inet6Pktinfo)(unsafe.Pointer(&dst[unix.CmsgLen(0)]))
		pi.Addr = ip.As16()
		return need
	}
	return 0
}

type sockTxtimeLinux struct {
	Clockid int32
	Flags   uint32
}

type mmsghdrLinux struct {
	Hdr unix.Msghdr
	Len uint32
}

func readPlatformLoop(u *net.UDPConn, server bool, caps SocketCaps, handle PacketHandler) bool {
	if caps.HasGRO {
		if readGROLoop(u, server, handle) {
			return true
		}
	}
	return readMmsgLoop(u, server, handle)
}

func readGROLoop(u *net.UDPConn, server bool, handle PacketHandler) bool {
	buf := make([]byte, 64*1024)
	oob := make([]byte, 256)
	for {
		n, oobn, _, addr, err := u.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if !server || isClosedErr(err) {
				return true
			}
			continue
		}
		segSize := parseGROSegmentSize(oob[:oobn])
		if segSize <= 0 || segSize >= n {
			if n >= FastQUICWireOverhead && n <= MaxWireDatagram {
				handle(buf[:n], addr)
			}
			continue
		}
		for off := 0; off < n; off += segSize {
			end := min(off+segSize, n)
			if end-off >= FastQUICWireOverhead && end-off <= MaxWireDatagram {
				handle(buf[off:end], addr)
			}
		}
	}
}

func parseGROSegmentSize(oob []byte) int {
	// Zero-allocation cmsg scan (eliminates heap slice allocation on every Linux UDP_GRO read!).
	dataOff := unix.CmsgLen(0)
	const align = int(unsafe.Sizeof(uintptr(0)))
	off := 0
	for off+unix.SizeofCmsghdr <= len(oob) {
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[off]))
		clen := int(hdr.Len)
		if clen < unix.SizeofCmsghdr || off+clen > len(oob) {
			break
		}
		if hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_GRO && clen >= dataOff+2 {
			return int(binary.NativeEndian.Uint16(oob[off+dataOff : off+dataOff+2]))
		}
		step := (clen + align - 1) &^ (align - 1)
		if step <= 0 {
			break
		}
		off += step
	}
	return 0
}

func readMmsgLoop(u *net.UDPConn, server bool, handle PacketHandler) bool {
	raw, err := u.SyscallConn()
	if err != nil {
		return false
	}
	var (
		msgs  [BatchMax]mmsghdrLinux
		iovs  [BatchMax]unix.Iovec
		addrs [BatchMax]unix.RawSockaddrInet6
		bufs  [BatchMax][MaxWireDatagram + 1]byte
	)
	var nameLen uint32
	if server {
		nameLen = unix.SizeofSockaddrInet6
	}
	for {
		for i := range BatchMax {
			iovs[i].Base = &bufs[i][0]
			iovs[i].SetLen(len(bufs[i]))
			msgs[i].Hdr = unix.Msghdr{Iov: &iovs[i], Iovlen: 1}
			if nameLen != 0 {
				msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&addrs[i]))
				msgs[i].Hdr.Namelen = nameLen
			}
		}
		var n int
		var errno unix.Errno
		err = raw.Read(func(fd uintptr) bool {
			for {
				r1, _, e := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&msgs[0])), BatchMax, unix.MSG_DONTWAIT, 0, 0)
				runtime.KeepAlive(&msgs)
				if e == unix.EINTR {
					continue
				}
				n, errno = int(r1), e
				return e != unix.EAGAIN
			}
		})
		if err != nil {
			return isClosedErr(err) || !server
		}
		if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP {
			return false
		}
		if errno != 0 {
			if !server {
				return true
			}
			continue
		}
		for i := range n {
			m := &msgs[i]
			if m.Hdr.Flags&unix.MSG_TRUNC != 0 || m.Len < FastQUICWireOverhead || m.Len > MaxWireDatagram {
				continue
			}
			var ap netip.AddrPort
			if server {
				var ok bool
				if ap, ok = parseRawSockaddr(&addrs[i], m.Hdr.Namelen); !ok {
					continue
				}
			}
			handle(bufs[i][:m.Len], ap)
		}
	}
}

func parseRawSockaddr(sa *unix.RawSockaddrInet6, namelen uint32) (netip.AddrPort, bool) {
	port := be.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
	switch sa.Family {
	case unix.AF_INET:
		if namelen < unix.SizeofSockaddrInet4 {
			return netip.AddrPort{}, false
		}
		ip := netip.AddrFrom4((*unix.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr)
		return netip.AddrPortFrom(ip, port), true
	case unix.AF_INET6:
		if namelen < unix.SizeofSockaddrInet6 {
			return netip.AddrPort{}, false
		}
		ip := netip.AddrFrom16(sa.Addr)
		if sa.Scope_id != 0 {
			zone := strconv.Itoa(int(sa.Scope_id))
			if itf, err := net.InterfaceByIndex(int(sa.Scope_id)); err == nil {
				zone = itf.Name
			}
			ip = ip.WithZone(zone)
		}
		return netip.AddrPortFrom(ip, port), true
	default:
		return netip.AddrPort{}, false
	}
}

// 每次同步 Write 独占一套描述符。只复用内核参数，报文仍由调用方持有。
type sendmmsgBatch struct {
	msgs  [BatchMax]mmsghdrLinux
	iovs  [BatchMax]unix.Iovec
	addrs [BatchMax]unix.RawSockaddrInet6
	cmsgs [BatchMax][96]byte
	write func(uintptr) bool
	count int
	n     int
	errno unix.Errno
}

var sendmmsgPool = sync.Pool{New: func() any {
	b := new(sendmmsgBatch)
	b.write = b.submit
	return b
}}

func (b *sendmmsgBatch) submit(fd uintptr) bool {
	for {
		r1, _, e := unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&b.msgs[0])), uintptr(b.count), unix.MSG_DONTWAIT, 0, 0)
		runtime.KeepAlive(b)
		if e == unix.EINTR {
			continue
		}
		b.n, b.errno = int(r1), e
		return e != unix.EAGAIN
	}
}

func (b *sendmmsgBatch) release(used int) {
	// 包括短提交和提前返回，均不得将调用方的载荷引用带回池中。
	clear(b.iovs[:used])
	clear(b.addrs[:used])
	clear(b.cmsgs[:used])
	sendmmsgPool.Put(b)
}

func writePlatformBatch(u *net.UDPConn, server bool, caps SocketCaps, pkts []TxPacket) (int, bool, error) {
	// Path 1: UDP_SEGMENT (GSO) when >= 2 packets target same destination with matching segment size
	// (last packet may be smaller or equal, per kernel UDP_SEGMENT spec).
	if caps.HasGSO && len(pkts) >= 2 && canUseGSO(server, pkts) {
		if n, err := writeGSO(u, server, pkts); err == nil {
			return n, true, nil
		}
	}
	// Path 2: sendmmsg batch syscall (up to BatchMax packets per syscall).
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, false, nil
	}
	b := sendmmsgPool.Get().(*sendmmsgBatch)
	defer b.release(min(len(pkts), BatchMax))
	msgs, iovs, addrs, cmsgs := &b.msgs, &b.iovs, &b.addrs, &b.cmsgs
	sent := 0
	for sent < len(pkts) {
		chunk := pkts[sent:min(sent+BatchMax, len(pkts))]
		var hasPktInfo bool
		for i, p := range chunk {
			iovs[i].Base = &p.Data[0]
			iovs[i].SetLen(len(p.Data))
			msgs[i] = mmsghdrLinux{Hdr: unix.Msghdr{Iov: &iovs[i], Iovlen: 1}}
			if server && p.To.IsValid() {
				ip := p.To.Addr()
				if ip.Is4() {
					*(*unix.RawSockaddrInet4)(unsafe.Pointer(&addrs[i])) = unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: ip.As4()}
					msgs[i].Hdr.Namelen = unix.SizeofSockaddrInet4
				} else if ip.Zone() == "" {
					addrs[i] = unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: ip.As16()}
					msgs[i].Hdr.Namelen = unix.SizeofSockaddrInet6
				} else {
					return sent, false, nil
				}
				be.PutUint16((*[2]byte)(unsafe.Pointer(&addrs[i].Port))[:], p.To.Port())
				msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&addrs[i]))
			}
			cmsgOff := 0
			if server && p.LocalIP.IsValid() {
				if piLen := encodePktInfoCmsg(cmsgs[i][cmsgOff:], p.LocalIP); piLen > 0 {
					cmsgOff += piLen
					hasPktInfo = true
				}
			}
			if caps.HasTxTime && !p.TxTime.IsZero() {
				if txLen := encodeTxTimeCmsg(cmsgs[i][cmsgOff:], p.TxTime); txLen > 0 {
					cmsgOff += txLen
				}
			}
			if cmsgOff > 0 {
				msgs[i].Hdr.Control = &cmsgs[i][0]
				msgs[i].Hdr.SetControllen(cmsgOff)
			}
		}
		b.count = len(chunk)
		err = raw.Write(b.write)
		if err != nil {
			return sent, true, err
		}
		n, errno := b.n, b.errno
		if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP || (hasPktInfo && (errno == unix.EINVAL || errno == unix.EADDRNOTAVAIL)) {
			return sent, false, nil
		}
		if errno != 0 {
			return sent, true, errno
		}
		sent += n
		if n < len(chunk) {
			break
		}
	}
	return sent, true, nil
}

func canUseGSO(server bool, pkts []TxPacket) bool {
	segLen := len(pkts[0].Data)
	if segLen == 0 || segLen > MaxWireDatagram {
		return false
	}
	dest := pkts[0].To
	localIP := pkts[0].LocalIP
	total := 0
	for i, p := range pkts {
		if server && (p.To != dest || p.LocalIP != localIP) {
			return false
		}
		if i < len(pkts)-1 && len(p.Data) != segLen {
			return false
		}
		if i == len(pkts)-1 && (len(p.Data) == 0 || len(p.Data) > segLen) {
			return false
		}
		total += len(p.Data)
		if total > 60*1024 {
			return false
		}
	}
	return true
}

var gsoBufPool = sync.Pool{New: func() any { return new([64 * 1024]byte) }}

func writeGSO(u *net.UDPConn, server bool, pkts []TxPacket) (int, error) {
	segSize := uint16(len(pkts[0].Data))
	pooled := gsoBufPool.Get().(*[64 * 1024]byte)
	defer gsoBufPool.Put(pooled)
	buf := pooled[:0]
	for _, p := range pkts {
		buf = append(buf, p.Data...)
	}
	var oobArr [96]byte
	segSpace := unix.CmsgSpace(2)
	clear(oobArr[:segSpace])
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oobArr[0]))
	hdr.Level = unix.IPPROTO_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oobArr[unix.CmsgLen(0):], segSize)
	oobLen := segSpace
	if server && pkts[0].LocalIP.IsValid() {
		oobLen += encodePktInfoCmsg(oobArr[oobLen:], pkts[0].LocalIP)
	}
	oob := oobArr[:oobLen]

	var err error
	if server {
		_, _, err = u.WriteMsgUDPAddrPort(buf, oob, pkts[0].To)
	} else {
		_, _, err = u.WriteMsgUDPAddrPort(buf, oob, netip.AddrPort{})
	}
	if err != nil {
		return 0, err
	}
	return len(pkts), nil
}

func encodeTxTimeCmsg(dst []byte, at time.Time) int {
	need := unix.CmsgSpace(8)
	if len(dst) < need {
		return 0
	}
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	nowMono := uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
	delta := time.Until(at)
	if delta < 0 {
		delta = 0
	}
	txNS := nowMono + uint64(delta.Nanoseconds())
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&dst[0]))
	hdr.Level = unix.SOL_SOCKET
	hdr.Type = unix.SCM_TXTIME
	hdr.SetLen(unix.CmsgLen(8))
	binary.NativeEndian.PutUint64(dst[unix.CmsgLen(0):], txNS)
	return need
}
