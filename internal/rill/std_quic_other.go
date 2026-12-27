//go:build !linux && !darwin && !freebsd

package rill

import "net"

type muxConnRXState struct{}

func (m *stdQUICMuxConn) initPlatformRX(isV6 bool) {
	m.caps = configurePlatformSocket(m.UDPConn, isV6)
}

func clearClientExtraSockOpts(*net.UDPConn, bool) {}
