package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

const (
	tunNICID tcpip.NICID = 1
	tunMTU   uint32      = 1400
)

type tunStack struct {
	ctx        context.Context
	cancel     context.CancelFunc
	tunFile    *os.File
	ep         *channel.Endpoint
	stk        *stack.Stack
	engine     *AndroidEngine
	closeOnce  sync.Once
	closedFlag atomic.Bool
}

func startTunStack(parent context.Context, tunFile *os.File, eng *AndroidEngine, mtu uint32) (*tunStack, error) {
	if mtu < 1280 || mtu > 9000 {
		mtu = tunMTU
	}
	ctx, cancel := context.WithCancel(parent)
	ep := channel.New(256, mtu, "")

	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	// Configure lean mobile TCP buffers and SACK for snappy throughput under Android RAM constraints.
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 32 << 10, Default: 256 << 10, Max: 2 << 20}
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 32 << 10, Default: 256 << 10, Max: 2 << 20}
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)

	if err := stk.CreateNIC(tunNICID, ep); err != nil {
		cancel()
		ep.Close()
		return nil, fmt.Errorf("create gvisor NIC: %v", err)
	}
	if err := stk.SetPromiscuousMode(tunNICID, true); err != nil {
		cancel()
		stk.Close()
		return nil, fmt.Errorf("promiscuous mode: %v", err)
	}
	if err := stk.SetSpoofing(tunNICID, true); err != nil {
		cancel()
		stk.Close()
		return nil, fmt.Errorf("spoofing mode: %v", err)
	}
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunNICID},
		{Destination: header.IPv6EmptySubnet, NIC: tunNICID},
	})

	ts := &tunStack{
		ctx:     ctx,
		cancel:  cancel,
		tunFile: tunFile,
		ep:      ep,
		stk:     stk,
		engine:  eng,
	}

	// Register TCP forwarder -> Rill/4 multiplexed streams (or direct bypass).
	tcpFwd := tcp.NewForwarder(stk, 0, 512, ts.handleTCPForward)
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// Register UDP forwarder -> Smart DNS router + Rill/4 UDP datagram flows (or direct bypass).
	udpFwd := udp.NewForwarder(stk, ts.handleUDPForward)
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	go ts.readLoop()
	go ts.writeLoop()

	log.Printf("android TUN stack started (fd=%d mtu=%d)", tunFile.Fd(), mtu)
	return ts, nil
}

func (t *tunStack) Close() {
	t.closeOnce.Do(func() {
		t.closedFlag.Store(true)
		t.cancel()
		_ = t.tunFile.Close()
		t.ep.Close()
		t.stk.Close()
		log.Printf("android TUN stack stopped")
	})
}

func (t *tunStack) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, err := t.tunFile.Read(buf)
		if err != nil {
			if !t.closedFlag.Load() {
				log.Printf("TUN read ended: %v", err)
			}
			return
		}
		if n < 20 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(buf[:n]),
		})
		t.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func (t *tunStack) writeLoop() {
	for {
		pkt := t.ep.ReadContext(t.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		_, err := t.tunFile.Write(view.AsSlice())
		view.Release()
		pkt.DecRef()
		if err != nil {
			if !t.closedFlag.Load() {
				log.Printf("TUN write ended: %v", err)
			}
			return
		}
	}
}

func tcpipAddrToNetip(a tcpip.Address) netip.Addr {
	addr, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func (t *tunStack) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	dstPort := id.LocalPort
	if !dstIP.IsValid() || dstPort == 0 {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	ep.SocketOptions().SetKeepAlive(true)

	conn := gonet.NewTCPConn(&wq, ep)
	target := net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort)))

	go func() {
		defer conn.Close()
		mode, cli, remoteDNS := t.engine.routingSnapshot()

		// Intercept TCP DNS (port 53) and route to remote DNS over Rill/4.
		if dstPort == 53 && cli != nil {
			dnsTarget := normalizeDNSAddr(remoteDNS)
			st, derr := cli.DialStream(t.ctx, dnsTarget, nil)
			if derr == nil {
				defer st.Close()
				_ = st.BridgeConn(conn)
				return
			}
		}

		// Direct route for LAN and built-in direct IP rules (safe: VpnService excludes our own UID).
		if cli == nil || shouldBypassIP(mode, dstIP) {
			dialer := &net.Dialer{Timeout: 8 * time.Second}
			up, derr := dialer.DialContext(t.ctx, "tcp", target)
			if derr != nil {
				return
			}
			defer up.Close()
			t.bridgeDirectTCP(conn, up)
			return
		}

		// Snag first write within 2ms for 0-RTT FastOpen when enabled.
		var initData []byte
		if cli.Options.FastOpen {
			var initBuf [900]byte
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
			n, rerr := conn.Read(initBuf[:])
			_ = conn.SetReadDeadline(time.Time{})
			if n > 0 {
				initData = initBuf[:n]
			} else if rerr != nil {
				var ne net.Error
				if !errors.As(rerr, &ne) || !ne.Timeout() {
					return
				}
			}
		}

		st, derr := cli.DialStream(t.ctx, target, initData)
		if derr != nil {
			t.engine.logDialErrorRateLimited(target, derr)
			return
		}
		defer st.Close()
		_ = st.BridgeConn(conn)
	}()
}

func (t *tunStack) handleUDPForward(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	dstPort := id.LocalPort
	if !dstIP.IsValid() || dstPort == 0 {
		return false
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	conn := gonet.NewUDPConn(&wq, ep)
	target := net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort)))

	go func() {
		defer conn.Close()
		mode, cli, remoteDNS := t.engine.routingSnapshot()

		// Smart DNS handler: routes proxied DNS queries over the encrypted Rill/4 tunnel.
		if dstPort == 53 {
			t.handleDNSOverUDP(conn, mode, cli, remoteDNS)
			return
		}

		// Direct UDP for LAN and rule-matched destinations.
		if cli == nil || shouldBypassIP(mode, dstIP) {
			t.handleDirectUDP(conn, target)
			return
		}

		// Native Rill/4 UDP datagram flow (QUIC/HTTP3, gaming, VoIP, WebRTC).
		_, sendFn, closeFlow := cli.OpenUDPFlow(func(_ string, payload []byte) {
			_, _ = conn.Write(payload)
		})
		defer closeFlow()

		buf := make([]byte, 2048)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, rerr := conn.Read(buf)
			if rerr != nil {
				return
			}
			if n == 0 {
				continue
			}
			if serr := sendFn(target, buf[:n]); serr != nil {
				return
			}
		}
	}()
	return true
}

func (t *tunStack) handleDNSOverUDP(conn *gonet.UDPConn, mode routeMode, cli *rill.Client, remoteDNS string) {
	buf := make([]byte, 2048)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		qname := extractDNSQueryName(query)

		go func(q []byte, name string) {
			var resp []byte
			var qerr error
			if cli == nil || (mode == routeRule && isDirectDomain(name)) {
				resp, qerr = exchangeDirectUDP(t.ctx, t.engine.directDNSAddr(), q)
			} else {
				// Query remote DNS over Rill/4 TCP (RFC 1035 2-byte length prefix).
				resp, qerr = exchangeDNSOverRillTCP(t.ctx, cli, normalizeDNSAddr(remoteDNS), q)
			}
			if qerr == nil && len(resp) > 0 {
				_, _ = conn.Write(resp)
			}
		}(query, qname)
	}
}

func (t *tunStack) handleDirectUDP(conn *gonet.UDPConn, target string) {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	up, err := dialer.DialContext(t.ctx, "udp", target)
	if err != nil {
		return
	}
	defer up.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		rbuf := make([]byte, 2048)
		for {
			_ = up.SetReadDeadline(time.Now().Add(45 * time.Second))
			n, rerr := up.Read(rbuf)
			if rerr != nil {
				return
			}
			if _, werr := conn.Write(rbuf[:n]); werr != nil {
				return
			}
			t.engine.addDirectBytes(uint64(n), 0)
		}
	}()

	wbuf := make([]byte, 2048)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		n, rerr := conn.Read(wbuf)
		if rerr != nil {
			break
		}
		if _, werr := up.Write(wbuf[:n]); werr != nil {
			break
		}
		t.engine.addDirectBytes(0, uint64(n))
	}
	_ = up.Close()
	<-done
}

func exchangeDirectUDP(ctx context.Context, dnsServer string, query []byte) ([]byte, error) {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	c, err := dialer.DialContext(ctx, "udp", normalizeDNSAddr(dnsServer))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	resp := make([]byte, 2048)
	n, err := c.Read(resp)
	if err != nil {
		return nil, err
	}
	return resp[:n], nil
}

func exchangeDNSOverRillTCP(ctx context.Context, cli *rill.Client, dnsTarget string, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("dns query too large")
	}
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(query)))
	copy(framed[2:], query)

	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var st *rill.Stream
	var err error
	if cli.Options.FastOpen && len(framed) <= 900 {
		st, err = cli.DialStream(qctx, dnsTarget, framed)
	} else {
		st, err = cli.DialStream(qctx, dnsTarget, nil)
		if err == nil {
			_, err = st.Write(framed)
		}
	}
	if err != nil {
		if st != nil {
			st.Close()
		}
		return nil, err
	}
	defer st.Close()

	// Cancel stream on query timeout.
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-qctx.Done():
			st.Reset(4)
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	var lenBuf [2]byte
	if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rlen == 0 || rlen > 4096 {
		return nil, errors.New("invalid dns response length")
	}
	resp := make([]byte, rlen)
	if _, err := io.ReadFull(st, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func normalizeDNSAddr(addr string) string {
	addr = trimAddr(addr)
	if addr == "" {
		return "1.1.1.1:53"
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, "53")
}

func trimAddr(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

func (t *tunStack) bridgeDirectTCP(clientConn, remoteConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn, isDown bool) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				nw, werr := dst.Write(buf[:n])
				if nw > 0 {
					if isDown {
						t.engine.addDirectBytes(uint64(nw), 0)
					} else {
						t.engine.addDirectBytes(0, uint64(nw))
					}
				}
				if werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go cp(remoteConn, clientConn, false) // client -> remote (upload)
	go cp(clientConn, remoteConn, true)  // remote -> client (download)
	wg.Wait()
}
