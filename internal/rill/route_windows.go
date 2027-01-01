//go:build windows

package rill

import (
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func discoverDefaultPhysicalInterfaceOS(isV6 bool) string {
	family := uint32(windows.AF_INET)
	if isV6 {
		family = windows.AF_INET6
	}
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER)
	bufLen := uint32(16384)
	var buf []byte
	for attempt := 0; attempt < 3; attempt++ {
		buf = make([]byte, bufLen)
		err := windows.GetAdaptersAddresses(family, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &bufLen)
		if err == nil {
			break
		}
		if err != syscall.ERROR_BUFFER_OVERFLOW {
			return ""
		}
	}
	if len(buf) == 0 {
		return ""
	}

	bestName := ""
	bestMetric := uint32(^uint32(0))
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp {
			continue
		}
		if aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || aa.IfType == windows.IF_TYPE_TUNNEL {
			continue
		}
		if aa.FirstGatewayAddress == nil {
			continue
		}
		desc := windows.UTF16PtrToString(aa.Description)
		friendly := windows.UTF16PtrToString(aa.FriendlyName)
		if isVirtualMultihomeIfaceName(friendly) || isVirtualMultihomeIfaceName(desc) {
			continue
		}
		ifIdx := int(aa.IfIndex)
		metric := aa.Ipv4Metric
		if isV6 {
			if aa.Ipv6IfIndex != 0 {
				ifIdx = int(aa.Ipv6IfIndex)
			}
			metric = aa.Ipv6Metric
		}
		if ifIdx <= 0 {
			continue
		}
		ifc, err := net.InterfaceByIndex(ifIdx)
		if err != nil || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualMultihomeIfaceName(ifc.Name) || !interfaceHasRoutableFamily(ifc, isV6) {
			continue
		}
		if bestName == "" || metric < bestMetric {
			bestName = ifc.Name
			bestMetric = metric
		}
	}
	return bestName
}
