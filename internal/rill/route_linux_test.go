//go:build linux

package rill

import (
	"strings"
	"testing"
)

func TestParseLinuxDefaultRoutes(t *testing.T) {
	v4Table := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"utun0\t00000000\t010012C6\t0003\t0\t0\t10\t00000000\t0\t0\t0",
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0",
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0",
	}, "\n")
	if got := parseLinuxIPv4DefaultRoute(strings.NewReader(v4Table), nil); got != "eth0" {
		t.Fatalf("parseLinuxIPv4DefaultRoute = %q, want eth0", got)
	}

	v6Table := strings.Join([]string{
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 0000000a 00000000 00000000 00000003 tun0",
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000200 00000000 00000000 00000003 wlan0",
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000000 00000000 00000003 eth0",
	}, "\n")
	if got := parseLinuxIPv6DefaultRoute(strings.NewReader(v6Table), nil); got != "eth0" {
		t.Fatalf("parseLinuxIPv6DefaultRoute = %q, want eth0", got)
	}
}
