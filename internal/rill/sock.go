package rill

import (
	"log"
	"net"
	"net/netip"
	"runtime"
	"time"
)

const (
	TargetSocketBuf = 16 << 20 // 16 MiB socket receive/send buffer
	BatchMax        = 40       // Up to 40x1440B = 57.6 KiB single Linux UDP_SEGMENT GSO super-packet!
)

// SocketCaps records kernel acceleration capabilities discovered on a UDP socket.
type SocketCaps struct {
	DontFragment bool
	RecvBufBytes int
	SendBufBytes int
	HasGRO       bool
	HasGSO       bool
	HasTxTime    bool
	HasBatch     bool
}

// TxPacket describes a single sealed datagram ready for batch or GSO transmission.
type TxPacket struct {
	Data    []byte
	To      netip.AddrPort // zero for connected client sockets
	LocalIP netip.Addr     // optional server reply source IP (Linux IP_PKTINFO / IPV6_PKTINFO)
	TxTime  time.Time      // optional kernel pacing timestamp (SO_TXTIME)
}

// PacketHandler processes an incoming UDP datagram. Buffer is reused immediately after return.
type PacketHandler func(pkt []byte, from netip.AddrPort)

// ConfigureUDPSocket enables IPv4/IPv6 DF bit, enlarges buffers to 8 MiB,
// verifies actual kernel buffer sizes, and probes Linux GSO/GRO/SO_TXTIME.
func ConfigureUDPSocket(u *net.UDPConn, isV6 bool, logWarn bool) SocketCaps {
	_ = u.SetReadBuffer(TargetSocketBuf)
	_ = u.SetWriteBuffer(TargetSocketBuf)
	caps := configurePlatformSocket(u, isV6)
	if logWarn && caps.RecvBufBytes > 0 && caps.RecvBufBytes < 2<<20 {
		log.Printf("rillv2: UDP receive buffer capped at %d KiB (recommend net.core.rmem_max >= 8388608)", caps.RecvBufBytes/1024)
	}
	return caps
}

// SmoothWait implements sub-millisecond accurate pacing without OS timer overshoot microbursts.
// Short waits (<120us) yield tightly so high-speed 200-500 Mbps streams do not fire 20-packet bursts.
func SmoothWait(target time.Time) {
	for {
		d := time.Until(target)
		if d <= 0 {
			return
		}
		if d > 1500*time.Microsecond {
			platformSleep(d - 500*time.Microsecond)
			continue
		}
		if d > 150*time.Microsecond {
			platformShortSleep(d)
			return
		}
		runtime.Gosched()
	}
}

// ReadUDPLoop uses platform-accelerated batch/GRO reads when available, falling back cleanly.
func ReadUDPLoop(u *net.UDPConn, server bool, caps SocketCaps, handle PacketHandler) {
	if readPlatformLoop(u, server, caps, handle) {
		return
	}
	useAddr := server || u.RemoteAddr() == nil
	var buf [MaxWireDatagram + 1]byte
	for {
		var (
			n    int
			addr netip.AddrPort
			err  error
		)
		if useAddr {
			n, addr, err = u.ReadFromUDPAddrPort(buf[:])
		} else {
			n, err = u.Read(buf[:])
		}
		if err != nil {
			if !server || isClosedErr(err) {
				return
			}
			continue
		}
		if n >= FastQUICWireOverhead && n <= MaxWireDatagram {
			handle(buf[:n], addr)
		}
	}
}

// WriteUDPBatch transmits a slice of sealed datagrams using GSO / sendmmsg on Linux
// or tight connected writes elsewhere.
func WriteUDPBatch(u *net.UDPConn, server bool, caps SocketCaps, pkts []TxPacket) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	useAddr := server || u.RemoteAddr() == nil
	hasLocalIP := useAddr && pkts[0].LocalIP.IsValid()
	if len(pkts) > 1 || hasLocalIP || (caps.HasTxTime && !pkts[0].TxTime.IsZero()) {
		if n, ok, err := writePlatformBatch(u, useAddr, caps, pkts); ok {
			return n, err
		}
	}
	sent := 0
	for i := range pkts {
		var err error
		if useAddr {
			_, err = u.WriteToUDPAddrPort(pkts[i].Data, pkts[i].To)
		} else {
			_, err = u.Write(pkts[i].Data)
		}
		if err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func isClosedErr(err error) bool {
	if err == nil {
		return false
	}
	return err == net.ErrClosed || isNetClosed(err)
}

func isNetClosed(err error) bool {
	for err != nil {
		if err == net.ErrClosed {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
