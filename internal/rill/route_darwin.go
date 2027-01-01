//go:build darwin

package rill

import (
	"net"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func isZeroIPv4Addr(a route.Addr) bool {
	if a == nil {
		return true
	}
	v4, ok := a.(*route.Inet4Addr)
	return ok && v4.IP == [4]byte{}
}

func isZeroIPv6Addr(a route.Addr) bool {
	if a == nil {
		return true
	}
	v6, ok := a.(*route.Inet6Addr)
	return ok && v6.IP == [16]byte{}
}

func isDefaultDarwinRoute(rm *route.RouteMessage, isV6 bool) bool {
	if rm == nil || len(rm.Addrs) <= unix.RTAX_DST {
		return false
	}
	dst := rm.Addrs[unix.RTAX_DST]
	if dst == nil {
		return false
	}
	var mask route.Addr
	if len(rm.Addrs) > unix.RTAX_NETMASK {
		mask = rm.Addrs[unix.RTAX_NETMASK]
	}
	if isV6 {
		if _, ok := dst.(*route.Inet6Addr); !ok {
			return false
		}
		return isZeroIPv6Addr(dst) && isZeroIPv6Addr(mask)
	}
	if _, ok := dst.(*route.Inet4Addr); !ok {
		return false
	}
	return isZeroIPv4Addr(dst) && isZeroIPv4Addr(mask)
}

// discoverDefaultPhysicalInterfaceOS inspects the Darwin kernel routing table (RIB)
// to locate the active non-virtual physical uplink carrying the default gateway.
// It prefers unscoped default routes and falls back to scoped physical default routes
// (RTF_IFSCOPE) so it keeps finding the real Wi-Fi/Ethernet NIC even when a TUN client
// replaces the unscoped default route with strict-route enabled.
func discoverDefaultPhysicalInterfaceOS(isV6 bool) string {
	rib, err := route.FetchRIB(syscall.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return ""
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return ""
	}
	scopedFallback := ""
	for _, msg := range msgs {
		rm, ok := msg.(*route.RouteMessage)
		if !ok || rm.Index <= 0 {
			continue
		}
		if rm.Flags&unix.RTF_UP == 0 || rm.Flags&unix.RTF_GATEWAY == 0 {
			continue
		}
		if !isDefaultDarwinRoute(rm, isV6) {
			continue
		}
		ifc, err := net.InterfaceByIndex(rm.Index)
		if err != nil || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualMultihomeIfaceName(ifc.Name) || !interfaceHasRoutableFamily(ifc, isV6) {
			continue
		}
		if rm.Flags&unix.RTF_IFSCOPE == 0 {
			return ifc.Name
		}
		if scopedFallback == "" {
			scopedFallback = ifc.Name
		}
	}
	return scopedFallback
}
