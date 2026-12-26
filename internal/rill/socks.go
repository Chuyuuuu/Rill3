package rill

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
)

const (
	socksCmdConnect      byte = 1
	socksCmdUDPAssociate byte = 3
)

type socksReq struct {
	cmd    byte
	target string
}

func readSocksRequest(c net.Conn) (socksReq, error) {
	var b [264]byte
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return socksReq{}, err
	}
	if b[0] != 5 {
		return socksReq{}, errWire
	}
	n := int(b[1])
	if _, err := io.ReadFull(c, b[:n]); err != nil {
		return socksReq{}, err
	}
	noAuth := false
	for _, m := range b[:n] {
		if m == 0 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{5, 0xff})
		return socksReq{}, errWire
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return socksReq{}, err
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil {
		return socksReq{}, err
	}
	if b[0] != 5 || b[2] != 0 {
		_ = writeSocksReply(c, 7, netip.AddrPort{})
		return socksReq{}, errWire
	}
	cmd := b[1]
	if cmd != socksCmdConnect && cmd != socksCmdUDPAssociate {
		_ = writeSocksReply(c, 7, netip.AddrPort{})
		return socksReq{}, errWire
	}
	atyp := b[3]
	var host string
	switch atyp {
	case 1:
		if _, err := io.ReadFull(c, b[:6]); err != nil {
			return socksReq{}, err
		}
		host = net.IP(b[:4]).String()
		n = 4
	case 4:
		if _, err := io.ReadFull(c, b[:18]); err != nil {
			return socksReq{}, err
		}
		host = net.IP(b[:16]).String()
		n = 16
	case 3:
		if _, err := io.ReadFull(c, b[:1]); err != nil {
			return socksReq{}, err
		}
		n = int(b[0])
		if n == 0 {
			return socksReq{}, errWire
		}
		if _, err := io.ReadFull(c, b[:n+2]); err != nil {
			return socksReq{}, err
		}
		host = string(b[:n])
	default:
		_ = writeSocksReply(c, 8, netip.AddrPort{})
		return socksReq{}, errWire
	}
	port := strconv.Itoa(int(be.Uint16(b[n : n+2])))
	return socksReq{cmd: cmd, target: net.JoinHostPort(host, port)}, nil
}

func writeSocksReply(c net.Conn, code byte, bind netip.AddrPort) error {
	if !bind.IsValid() || bind.Addr().Unmap().Is4() {
		var rep [10]byte
		rep[0], rep[1], rep[3] = 5, code, 1
		if bind.IsValid() {
			ip4 := bind.Addr().Unmap().As4()
			copy(rep[4:8], ip4[:])
			be.PutUint16(rep[8:10], bind.Port())
		}
		_, err := c.Write(rep[:])
		return err
	}
	var rep [22]byte
	rep[0], rep[1], rep[3] = 5, code, 4
	ip6 := bind.Addr().Unmap().As16()
	copy(rep[4:20], ip6[:])
	be.PutUint16(rep[20:22], bind.Port())
	_, err := c.Write(rep[:])
	return err
}

// ParseSocksUDP parses an RFC 1928 SOCKS5 UDP datagram (FRAG must be 0).
func ParseSocksUDP(pkt []byte) (target string, payload []byte, err error) {
	if len(pkt) < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return "", nil, errors.New("invalid SOCKS5 UDP header")
	}
	atyp := pkt[3]
	pos := 4
	var host string
	switch atyp {
	case 1:
		if len(pkt) < pos+6 {
			return "", nil, errWire
		}
		host = net.IP(pkt[pos : pos+4]).String()
		pos += 4
	case 4:
		if len(pkt) < pos+18 {
			return "", nil, errWire
		}
		host = net.IP(pkt[pos : pos+16]).String()
		pos += 16
	case 3:
		if len(pkt) < pos+1 {
			return "", nil, errWire
		}
		dlen := int(pkt[pos])
		pos++
		if dlen == 0 || len(pkt) < pos+dlen+2 {
			return "", nil, errWire
		}
		host = string(pkt[pos : pos+dlen])
		pos += dlen
	default:
		return "", nil, errWire
	}
	port := be.Uint16(pkt[pos : pos+2])
	pos += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[pos:], nil
}

// BuildSocksUDP constructs an RFC 1928 SOCKS5 UDP datagram reply.
func BuildSocksUDP(dst []byte, source string, payload []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(source)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return nil, errWire
	}
	dst = append(dst, 0, 0, 0)
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			dst = append(dst, 1)
			a4 := ip.As4()
			dst = append(dst, a4[:]...)
		} else {
			dst = append(dst, 4)
			a16 := ip.As16()
			dst = append(dst, a16[:]...)
		}
	} else {
		if len(host) > 255 {
			return nil, errWire
		}
		dst = append(dst, 3, byte(len(host)))
		dst = append(dst, host...)
	}
	dst = be.AppendUint16(dst, uint16(p))
	dst = append(dst, payload...)
	return dst, nil
}
