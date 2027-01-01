//go:build linux

package rill

import (
	"bufio"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
)

func parseLinuxIPv4DefaultRoute(r io.Reader, eligible func(string) bool) string {
	sc := bufio.NewScanner(r)
	first := true
	bestName := ""
	bestMetric := int(^uint(0) >> 1)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		iface := fields[0]
		dst := fields[1]
		flagsHex := fields[3]
		metricStr := fields[6]
		mask := fields[7]
		if dst != "00000000" || mask != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || (flags&0x3) != 0x3 { // RTF_UP (0x1) | RTF_GATEWAY (0x2)
			continue
		}
		if isVirtualMultihomeIfaceName(iface) {
			continue
		}
		if eligible != nil && !eligible(iface) {
			continue
		}
		metric, err := strconv.Atoi(metricStr)
		if err != nil {
			metric = 0
		}
		if bestName == "" || metric < bestMetric {
			bestName = iface
			bestMetric = metric
		}
	}
	return bestName
}

func parseLinuxIPv6DefaultRoute(r io.Reader, eligible func(string) bool) string {
	sc := bufio.NewScanner(r)
	bestName := ""
	bestMetric := uint64(^uint64(0))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		dst := fields[0]
		dstPlen := fields[1]
		metricHex := fields[5]
		flagsHex := fields[8]
		iface := fields[9]
		if dst != "00000000000000000000000000000000" || dstPlen != "00" {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || (flags&0x1) == 0 { // RTF_UP
			continue
		}
		if isVirtualMultihomeIfaceName(iface) {
			continue
		}
		if eligible != nil && !eligible(iface) {
			continue
		}
		metric, err := strconv.ParseUint(metricHex, 16, 64)
		if err != nil {
			metric = 0
		}
		if bestName == "" || metric < bestMetric {
			bestName = iface
			bestMetric = metric
		}
	}
	return bestName
}

func discoverDefaultPhysicalInterfaceOS(isV6 bool) string {
	eligible := func(name string) bool {
		ifc, err := net.InterfaceByName(name)
		if err != nil || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			return false
		}
		return interfaceHasRoutableFamily(ifc, isV6)
	}
	if isV6 {
		f, err := os.Open("/proc/net/ipv6_route")
		if err != nil {
			return ""
		}
		defer f.Close()
		return parseLinuxIPv6DefaultRoute(f, eligible)
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseLinuxIPv4DefaultRoute(f, eligible)
}
