//go:build linux

package rill

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func localMmsgSocket(t testing.TB) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	return u, u.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestSendmmsgBatchReuse(t *testing.T) {
	u, dst := localMmsgSocket(t)
	if err := u.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{BatchMax + 1, 2, 1} {
		pkts := make([]TxPacket, count)
		for i := range pkts {
			pkts[i] = TxPacket{To: dst, Data: []byte{byte(count), byte(i)}}
			if i%2 == 0 {
				pkts[i].LocalIP = dst.Addr()
			}
		}
		n, ok, err := writePlatformBatch(u, true, SocketCaps{}, pkts)
		if err != nil || !ok || n != count {
			t.Fatalf("wrote %d/%d packets, supported=%t, err=%v", n, count, ok, err)
		}
		for i := range pkts {
			var buf [3]byte
			n, from, err := u.ReadFromUDPAddrPort(buf[:])
			if err != nil || n != 2 || from != dst || buf[0] != byte(count) || buf[1] != byte(i) {
				t.Fatalf("packet %d/%d mismatched, err=%v", i, count, err)
			}
		}
	}
	// 需要平台回退时不能把已组装但尚未提交的报文计入已发送数。
	other := netip.AddrPortFrom(netip.IPv6Loopback().WithZone("test"), dst.Port())
	bad := []TxPacket{{To: dst, Data: []byte{1}}, {To: other, Data: []byte{2}}}
	if n, ok, err := writePlatformBatch(u, true, SocketCaps{}, bad); n != 0 || ok || err != nil {
		t.Fatalf("unexpected fallback: n=%d ok=%t err=%v", n, ok, err)
	}
}
