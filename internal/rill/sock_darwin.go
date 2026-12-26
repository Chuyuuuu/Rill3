//go:build darwin

package rill

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const darwinIPDontFrag = 28 // IP_DONTFRAG on macOS XNU

func platformSleep(d time.Duration)      { time.Sleep(d) }
func platformShortSleep(d time.Duration) { time.Sleep(d / 2) }

func bindInterface(d *net.Dialer, name string) error {
	if name == "" {
		return nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	d.Control = func(network, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) {
			if network == "tcp6" || network == "udp6" {
				e = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
			} else {
				e = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			}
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
	raw, err := u.SyscallConn()
	if err != nil {
		return caps
	}
	_ = raw.Control(func(fd uintptr) {
		if isV6 {
			if unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1) == nil {
				caps.DontFragment = true
			}
		} else {
			if unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, darwinIPDontFrag, 1) == nil {
				caps.DontFragment = true
			}
		}
		if v, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF); e == nil {
			caps.RecvBufBytes = v
		}
		if v, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF); e == nil {
			caps.SendBufBytes = v
		}
	})
	return caps
}

func readPlatformLoop(_ *net.UDPConn, _ bool, _ SocketCaps, _ PacketHandler) bool { return false }

func writePlatformBatch(_ *net.UDPConn, _ bool, _ SocketCaps, _ []TxPacket) (int, bool, error) {
	return 0, false, nil
}
