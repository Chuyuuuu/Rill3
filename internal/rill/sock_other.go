//go:build !linux && !darwin && !windows

package rill

import (
	"context"
	"net"
	"syscall"
	"time"
)

func platformSleep(d time.Duration)      { time.Sleep(d) }
func platformShortSleep(d time.Duration) { time.Sleep(d / 2) }

func bindInterface(_ *net.Dialer, name string) error {
	if name == "" {
		return nil
	}
	return syscall.EPERM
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
