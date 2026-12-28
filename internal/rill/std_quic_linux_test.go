//go:build linux

package rill

import (
	"net/netip"
	"testing"
)

func TestLinuxPktInfoRoundTrip(t *testing.T) {
	mux := &stdQUICMuxConn{isServer: true}
	mux.rxState.cleanOOB = make([]byte, 256)

	for _, raw := range []string{"192.0.2.42", "2a01:7a7:2:3343::d53e:b45a"} {
		want := netip.MustParseAddr(raw)
		var buf [64]byte
		n := encodePktInfoCmsg(buf[:], want)
		if n == 0 {
			t.Fatalf("encodePktInfoCmsg(%v) returned 0", want)
		}
		_, got := mux.parseControlMessages(buf[:n])
		if got != want {
			t.Fatalf("parseControlMessages(%v) = %v, want %v", want, got, want)
		}
	}

	// Link-local and unspecified addresses must not emit a pinned PKTINFO cmsg.
	for _, skip := range []string{"0.0.0.0", "::", "fe80::1"} {
		var buf [64]byte
		if n := encodePktInfoCmsg(buf[:], netip.MustParseAddr(skip)); n != 0 {
			t.Fatalf("encodePktInfoCmsg(%s) = %d, want 0", skip, n)
		}
	}
}
