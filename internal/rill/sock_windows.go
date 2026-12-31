//go:build windows

package rill

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	winIPUnicastIf   = 31 // IP_UNICAST_IF (expects network-byte-order interface index)
	winIPv6UnicastIf = 31 // IPV6_UNICAST_IF (expects host-byte-order interface index)
)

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
	idx := uint32(iface.Index)
	// IP_UNICAST_IF takes the interface index in network byte order inside a 4-byte DWORD.
	var beBytes [4]byte
	binary.BigEndian.PutUint32(beBytes[:], idx)
	v4Opt := int(binary.LittleEndian.Uint32(beBytes[:]))
	v6Opt := int(idx)

	d.Control = func(network, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			if network == "tcp6" || network == "udp6" {
				e = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, winIPv6UnicastIf, v6Opt)
			} else {
				e = windows.SetsockoptInt(h, windows.IPPROTO_IP, winIPUnicastIf, v4Opt)
			}
		}); err != nil {
			return err
		}
		return e
	}
	return nil
}

func listenUDPPlatform(network, addr string, _ bool) (*net.UDPConn, error) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func configurePlatformSocket(_ *net.UDPConn, _ bool) SocketCaps { return SocketCaps{} }

func readPlatformLoop(_ *net.UDPConn, _ bool, _ SocketCaps, _ PacketHandler) bool { return false }

func writePlatformBatch(_ *net.UDPConn, _ bool, _ SocketCaps, _ []TxPacket) (int, bool, error) {
	return 0, false, nil
}
