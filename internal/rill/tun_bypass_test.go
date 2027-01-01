package rill

import (
	"net/netip"
	"testing"
)

func TestPublicRoutableAndFakeIPFiltering(t *testing.T) {
	cases := []struct {
		ip     string
		public bool
		real   bool
	}{
		{"141.148.134.168", true, true},
		{"2603:c020:22:ec00:0:c8c9:61ea:c011", true, true},
		{"127.0.0.1", false, true},
		{"::1", false, true},
		{"192.168.1.1", false, true},
		{"10.120.120.8", false, true},
		{"fe80::1", false, true},
		{"198.18.0.1", false, false},
		{"198.19.255.254", false, false},
		{"172.19.0.1", false, false},
		{"fdfe:dcba:9876::1", false, false},
		{"2001:2::42", false, false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := isPublicRoutableAddr(addr); got != tc.public {
			t.Errorf("isPublicRoutableAddr(%s) = %v, want %v", tc.ip, got, tc.public)
		}
		filtered := filterRealTargetIPs([]netip.Addr{addr})
		if gotReal := len(filtered) == 1; gotReal != tc.real {
			t.Errorf("filterRealTargetIPs(%s) kept=%v, want %v", tc.ip, gotReal, tc.real)
		}
	}
}

func TestVirtualInterfaceNameFilteringForTUNBypass(t *testing.T) {
	for _, virt := range []string{
		"utun0", "utun7", "utun8", "bridge100", "vmenet0", "easytier0",
		"Mihomo", "Clash", "Wintun Userspace Tunnel", "sing-box", "tailscale0", "wg0",
	} {
		if !isVirtualMultihomeIfaceName(virt) {
			t.Errorf("expected virtual interface %q to be filtered", virt)
		}
	}
	for _, phys := range []string{"en0", "en1", "eth0", "wlan0", "Wi-Fi", "Ethernet"} {
		if isVirtualMultihomeIfaceName(phys) {
			t.Errorf("expected physical interface %q NOT to be filtered", phys)
		}
	}
}

func TestClientEffectiveBypassIfaceRules(t *testing.T) {
	pubV4 := netip.MustParseAddr("141.148.134.168")
	loopV4 := netip.MustParseAddr("127.0.0.1")
	privV4 := netip.MustParseAddr("192.168.1.10")

	c := &Client{Options: SessionOptions{AutoBypassTUN: true}}
	// Explicit interface always wins, even on private/loopback targets if caller asked for it.
	if got := c.effectiveBypassIface(pubV4, "eth9"); got != "eth9" {
		t.Fatalf("explicit interface: got %q, want eth9", got)
	}
	// Loopback and private targets must NEVER be forced onto a physical NIC by AutoBypassTUN.
	if got := c.effectiveBypassIface(loopV4, ""); got != "" {
		t.Fatalf("loopback must not auto-bypass: got %q", got)
	}
	if got := c.effectiveBypassIface(privV4, ""); got != "" {
		t.Fatalf("private LAN must not auto-bypass: got %q", got)
	}
	// Android BindSocketFunc takes over socket protection; AutoBypassTUN must yield.
	cAndroid := &Client{
		Options:        SessionOptions{AutoBypassTUN: true},
		BindSocketFunc: func(string, string, uintptr) error { return nil },
	}
	if got := cAndroid.effectiveBypassIface(pubV4, ""); got != "" {
		t.Fatalf("BindSocketFunc client must not auto-bypass: got %q", got)
	}
	// On a host with a physical uplink, AutoBypassTUN selects a non-virtual physical interface.
	primary := DiscoverPrimaryPhysicalInterface(false)
	if primary != "" {
		if isVirtualMultihomeIfaceName(primary) {
			t.Fatalf("DiscoverPrimaryPhysicalInterface(false) returned virtual interface %q", primary)
		}
		if got := c.effectiveBypassIface(pubV4, ""); got != primary {
			t.Fatalf("AutoBypassTUN public IPv4: got %q, want %q", got, primary)
		}
	}
}
