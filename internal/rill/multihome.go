package rill

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"
)

// EntryEndpoint describes a single edge Entry Relay (or direct server) reachable by a Client.
// Configuring multiple EntryEndpoints across distinct ASNs/IPs enables TrafficSliver-Net
// multi-entry splitting and hitless Make-Before-Break failover if any single Entry is blocked.
type EntryEndpoint struct {
	Server     string `json:"server,omitempty"`      // Primary UDP QUIC/HTTP3 endpoint (host:port)
	Alternate  string `json:"alternate,omitempty"`   // Optional second address family UDP endpoint
	Reality    string `json:"reality,omitempty"`     // Optional TCP HTTPS/HTTP2 endpoint
	SNI        string `json:"sni,omitempty"`         // Optional per-entry SNI override
	MasquePath string `json:"masque_path,omitempty"` // Optional per-entry secret MASQUE path override
	Interface  string `json:"interface,omitempty"`   // Optional pinned local egress interface for this entry
}

// ParseEntryList parses a compact comma-separated list of Entry endpoints (e.g.
// "entry1.example.com:443,entry2.example.com:443" or "1.2.3.4:443@cdn1.example.com").
func ParseEntryList(raw string) ([]EntryEndpoint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []EntryEndpoint
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		ep := EntryEndpoint{}
		addrPart := item
		if a, sniPart, ok := strings.Cut(item, "@"); ok {
			addrPart = strings.TrimSpace(a)
			ep.SNI = strings.TrimSpace(sniPart)
		}
		if _, _, err := net.SplitHostPort(addrPart); err != nil {
			return nil, fmt.Errorf("invalid entry endpoint %q: %w", item, err)
		}
		ep.Server = addrPart
		out = append(out, ep)
	}
	return out, nil
}

// FormatEntryList serializes EntryEndpoints back to compact URI/flag form.
func FormatEntryList(entries []EntryEndpoint) string {
	if len(entries) == 0 {
		return ""
	}
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		addr := strings.TrimSpace(e.Server)
		if addr == "" {
			addr = strings.TrimSpace(e.Reality)
		}
		if addr == "" {
			continue
		}
		if sni := strings.TrimSpace(e.SNI); sni != "" {
			parts = append(parts, addr+"@"+sni)
		} else {
			parts = append(parts, addr)
		}
	}
	return strings.Join(parts, ",")
}

// ParseInterfaceList parses a comma-separated interface list (e.g. "en0,pdp_ip0" or "wlan0,rmnet_data0").
func ParseInterfaceList(raw string) []string {
	var out []string
	seen := make(map[string]struct{}, 4)
	for _, part := range strings.Split(raw, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// MultihomeInterface describes a local routable network interface suitable for desktop/server
// multi-NIC TrafficSliver-Net lane dispersion (e.g. Ethernet + Wi-Fi, dual WAN, multi-NIC hosts).
type MultihomeInterface struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	IPv4  string `json:"ipv4,omitempty"`
	IPv6  string `json:"ipv6,omitempty"`
	MTU   int    `json:"mtu,omitempty"`
}

// Summary formats a compact label such as "en0 · 192.168.1.10" for GUI chips and logs.
func (m MultihomeInterface) Summary() string {
	switch {
	case m.IPv4 != "":
		return m.Name + " · " + m.IPv4
	case m.IPv6 != "":
		return m.Name + " · " + m.IPv6
	default:
		return m.Name
	}
}

// DiscoverMultihomeInterfaces enumerates active, routable local network interfaces on the host,
// filtering out loopback, link-local, fake-IP TUN, and common virtual/container bridges so GUI
// pickers and auto-multihome only propose genuine uplink NICs.
func DiscoverMultihomeInterfaces() []MultihomeInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]MultihomeInterface, 0, 4)
	for _, ifc := range ifaces {
		addrs, aerr := ifc.Addrs()
		if aerr != nil {
			continue
		}
		if mi, ok := filterMultihomeInterface(ifc.Name, ifc.Index, ifc.MTU, ifc.Flags, addrs); ok {
			out = append(out, mi)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		iV4 := out[i].IPv4 != ""
		jV4 := out[j].IPv4 != ""
		if iV4 != jV4 {
			return iV4
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func filterMultihomeInterface(name string, index, mtu int, flags net.Flags, addrs []net.Addr) (MultihomeInterface, bool) {
	if flags&net.FlagUp == 0 || flags&net.FlagLoopback != 0 {
		return MultihomeInterface{}, false
	}
	if isVirtualMultihomeIfaceName(name) {
		return MultihomeInterface{}, false
	}
	var v4, v6 string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		if isProxyTunReservedAddr(addr) {
			continue
		}
		if addr.Is4() && v4 == "" {
			v4 = addr.String()
		} else if addr.Is6() && v6 == "" {
			v6 = addr.String()
		}
	}
	if v4 == "" && v6 == "" {
		return MultihomeInterface{}, false
	}
	return MultihomeInterface{
		Name:  name,
		Index: index,
		IPv4:  v4,
		IPv6:  v6,
		MTU:   mtu,
	}, true
}

func isVirtualMultihomeIfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return true
	}
	for _, prefix := range []string{
		"lo", "utun", "awdl", "llw", "anpi", "ap", "bridge", "gif", "stf", "vmenet", "feth",
		"docker", "br-", "veth", "cni", "flannel", "kube", "virbr", "vmnet", "vboxnet",
		"tailscale", "zt", "wg", "tun", "tap", "clash", "mihomo", "meta", "sing", "easytier",
		"flclash", "verge", "surge", "stash", "ipsec", "nebula",
		"wintun", "vethernet", "npcap", "teredo", "isatap", "loopback",
	} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	for _, sub := range []string{
		"loopback", "wintun", "vmware", "virtualbox", "hyper-v", "tailscale", "wireguard",
		"zerotier", "easytier", "clash", "mihomo", "sing-box", "flclash", "openvpn",
		"tap-windows", "nordlynx", "mullvad", "trustagent",
	} {
		if strings.Contains(low, sub) {
			return true
		}
	}
	return false
}

var (
	fakeIPPrefix   = netip.MustParsePrefix("198.18.0.0/15")
	rillTunV4      = netip.MustParsePrefix("172.19.0.0/24")
	rillTunV6      = netip.MustParsePrefix("fdfe:dcba:9876::/48")
	mihomoFakeIPv6 = netip.MustParsePrefix("2001:2::/48")
)

func isProxyTunReservedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return fakeIPPrefix.Contains(addr) || rillTunV4.Contains(addr) || rillTunV6.Contains(addr) || mihomoFakeIPv6.Contains(addr)
}

func isPublicRoutableAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		isProxyTunReservedAddr(addr) {
		return false
	}
	return true
}

func interfaceHasRoutableFamily(ifc *net.Interface, isV6 bool) bool {
	if ifc == nil {
		return false
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is6() != isV6 || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
			isProxyTunReservedAddr(addr) {
			continue
		}
		return true
	}
	return false
}

// IsProxyTunActive reports whether a local proxy TUN interface (Mihomo / Clash Verge /
// FlClash / sing-box / Surge, identified by reserved Fake-IP / TUN subnets) is currently up.
func IsProxyTunActive() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aerr := ifc.Addrs()
		if aerr != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if ok && isProxyTunReservedAddr(addr) {
				return true
			}
		}
	}
	return false
}

// DiscoverPrimaryPhysicalInterface locates the active physical uplink NIC carrying the
// default route for the requested address family (falling back to discovered physical NICs).
// Used to bind Rill upstream sockets directly to the physical interface so proxy TUNs
// (Mihomo / Clash Verge / sing-box) never capture Rill's own tunnel traffic.
func DiscoverPrimaryPhysicalInterface(isV6 bool) string {
	if name := discoverDefaultPhysicalInterfaceOS(isV6); name != "" {
		return name
	}
	ifaces := DiscoverMultihomeInterfaces()
	for _, mi := range ifaces {
		if isV6 && mi.IPv6 != "" {
			return mi.Name
		}
		if !isV6 && mi.IPv4 != "" {
			return mi.Name
		}
	}
	return ""
}

func filterRealTargetIPs(ips []netip.Addr) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if !ip.IsValid() || isProxyTunReservedAddr(ip) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

// ResolveHostBypassTUN resolves host directly over the primary physical uplink interface,
// bypassing TUN dns-hijack / Fake-IP resolvers (198.18.0.0/15, fdfe:dcba:9876::/48).
func ResolveHostBypassTUN(ctx context.Context, host string, preferV4 bool) ([]netip.Addr, error) {
	if preferV4 {
		if ips, err := resolveHostBypassTUNFamily(ctx, host, 4); err == nil && len(ips) > 0 {
			return ips, nil
		}
	}
	return resolveHostBypassTUNFamily(ctx, host, 0)
}

func resolveHostBypassTUNFamily(ctx context.Context, host string, preferFamily int) ([]netip.Addr, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errWire
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	primaryIface := DiscoverPrimaryPhysicalInterface(false)
	servers := []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53"}
	network := "ip"
	if preferFamily == 4 {
		network = "ip4"
	} else if preferFamily == 6 {
		network = "ip6"
	}

	type dnsRes struct {
		ips []netip.Addr
		err error
	}
	resCh := make(chan dnsRes, len(servers))
	for _, srv := range servers {
		srv := srv
		go func() {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, netw, _ string) (net.Conn, error) {
					d := net.Dialer{Timeout: 1500 * time.Millisecond}
					if primaryIface != "" {
						_ = bindInterface(&d, primaryIface)
					}
					return d.DialContext(dctx, netw, srv)
				},
			}
			ips, err := r.LookupNetIP(dnsCtx, network, host)
			if (err != nil || len(ips) == 0) && preferFamily == 0 && network != "ip" {
				ips, err = r.LookupNetIP(dnsCtx, "ip", host)
			}
			if err == nil {
				ips = filterRealTargetIPsForFamily(ips, preferFamily)
			}
			resCh <- dnsRes{ips: ips, err: err}
		}()
	}

	var lastErr error
	for range servers {
		select {
		case res := <-resCh:
			if len(res.ips) > 0 {
				return res.ips, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-dnsCtx.Done():
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, dnsCtx.Err()
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("bypass-tun dns lookup returned no real IPs for %s", host)
}

type laneDialTarget struct {
	entryID      uint16
	ifaceID      uint16
	targetFamily int // 4, 6, or 0 (inferred complementary family when domain paired with literal IP)
	endpoint     string
	sni          string
	masquePath   string
	ifaceName    string
}

// effectiveInterfaces returns the normalized, deduplicated active egress interface list.
func (c *Client) effectiveInterfaces() []string {
	c.mu.Lock()
	dyn := append([]string(nil), c.dynInterfaces...)
	c.mu.Unlock()
	if len(dyn) > 0 {
		return dyn
	}
	var out []string
	seen := make(map[string]struct{}, 4)
	add := func(s string) {
		for _, name := range ParseInterfaceList(s) {
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				out = append(out, name)
			}
		}
	}
	for _, name := range c.Options.Interfaces {
		add(name)
	}
	add(c.Options.Interface)
	if len(out) == 1 && strings.EqualFold(out[0], "auto") {
		discovered := DiscoverMultihomeInterfaces()
		if len(discovered) < 2 {
			return nil
		}
		autoNames := make([]string, 0, len(discovered))
		for _, d := range discovered {
			autoNames = append(autoNames, d.Name)
		}
		return autoNames
	}
	return out
}

// SetInterfaces dynamically updates the client's multihoming egress interface pool (e.g. when
// Android brings up Wi-Fi + Cellular 5G simultaneously or loses one radio).
func (c *Client) SetInterfaces(ifaces []string) {
	cleaned := make([]string, 0, len(ifaces))
	seen := make(map[string]struct{}, len(ifaces))
	for _, raw := range ifaces {
		for _, name := range ParseInterfaceList(raw) {
			if _, dup := seen[name]; !dup {
				seen[name] = struct{}{}
				cleaned = append(cleaned, name)
			}
		}
	}
	c.mu.Lock()
	c.dynInterfaces = cleaned
	sess := c.session
	c.mu.Unlock()
	if sess != nil && len(cleaned) >= 2 {
		// Ensure sibling lanes can spread across newly added physical radios.
		sess.SpawnClientSiblingLanes()
	}
}

// effectiveEntries returns the normalized list of EntryEndpoints (synthesizing a single
// entry from legacy Server/Alternate/Reality fields when Entries is empty).
func (c *Client) effectiveEntries() []EntryEndpoint {
	if len(c.Entries) > 0 {
		out := make([]EntryEndpoint, 0, len(c.Entries))
		for _, e := range c.Entries {
			if strings.TrimSpace(e.Server) == "" && strings.TrimSpace(e.Alternate) == "" && strings.TrimSpace(e.Reality) == "" {
				continue
			}
			out = append(out, e)
		}
		if len(out) > 0 {
			return out
		}
	}
	if c.Server == "" && c.Alternate == "" && c.RealityAddr == "" {
		return nil
	}
	return []EntryEndpoint{{
		Server:     c.Server,
		Alternate:  c.Alternate,
		Reality:    c.RealityAddr,
		SNI:        c.Options.MimicServerName,
		MasquePath: c.Options.MasquePath,
	}}
}

// buildUDPDialCandidates constructs an ordered failover list of (Entry, Interface, Family)
// dial targets rotated by seq so consecutive lanes evenly cover every distinct Entry ASN and
// physical access interface.
func (c *Client) buildUDPDialCandidates(preferFamily int, seq int) []laneDialTarget {
	entries := c.effectiveEntries()
	if len(entries) == 0 {
		return nil
	}
	ifaces := c.effectiveInterfaces()
	multiEntry := len(entries) > 1
	multiIface := len(ifaces) > 1

	type epItem struct {
		addr string
		fam  int
	}
	var all []laneDialTarget
	for ei, ent := range entries {
		var eps []epItem
		if ent.Server != "" && ent.Alternate != "" {
			srvFam, altFam := entryEndpointFamilies(ent.Server, ent.Alternate)
			switch {
			case preferFamily != 0 && altFam == preferFamily && srvFam != preferFamily:
				eps = []epItem{{ent.Alternate, altFam}, {ent.Server, srvFam}}
			case preferFamily != 0 && srvFam == preferFamily:
				eps = []epItem{{ent.Server, srvFam}, {ent.Alternate, altFam}}
			default:
				eps = []epItem{{ent.Server, srvFam}, {ent.Alternate, altFam}}
			}
		} else if ent.Server != "" {
			eps = []epItem{{ent.Server, endpointFamily(ent.Server)}}
		} else if ent.Alternate != "" {
			eps = []epItem{{ent.Alternate, endpointFamily(ent.Alternate)}}
		}
		if len(eps) == 0 {
			continue
		}

		eid := uint16(0)
		if multiEntry {
			eid = uint16(ei + 1)
		}
		sni := strings.TrimSpace(ent.SNI)
		if sni == "" {
			sni = c.Options.MimicServerName
		}
		mpath := strings.TrimSpace(ent.MasquePath)
		if mpath == "" {
			mpath = c.Options.MasquePath
		}

		if ent.Interface != "" {
			iid := uint16(1)
			for idx, name := range ifaces {
				if name == ent.Interface {
					iid = uint16(idx + 1)
					break
				}
			}
			for _, ep := range eps {
				all = append(all, laneDialTarget{
					entryID: eid, ifaceID: iid, targetFamily: ep.fam, endpoint: ep.addr,
					sni: sni, masquePath: mpath, ifaceName: ent.Interface,
				})
			}
			continue
		}
		if len(ifaces) == 0 {
			for _, ep := range eps {
				all = append(all, laneDialTarget{
					entryID: eid, ifaceID: 0, targetFamily: ep.fam, endpoint: ep.addr,
					sni: sni, masquePath: mpath,
				})
			}
			continue
		}
		for ii, ifName := range ifaces {
			iid := uint16(0)
			if multiIface {
				iid = uint16(ii + 1)
			}
			for _, ep := range eps {
				all = append(all, laneDialTarget{
					entryID: eid, ifaceID: iid, targetFamily: ep.fam, endpoint: ep.addr,
					sni: sni, masquePath: mpath, ifaceName: ifName,
				})
			}
		}
	}
	if len(all) <= 1 {
		return all
	}
	if seq < 0 {
		seq = int(c.laneDialSeq.Add(1) - 1)
	}
	rotate := func(list []laneDialTarget) []laneDialTarget {
		if len(list) <= 1 {
			return list
		}
		shift := seq % len(list)
		if shift == 0 {
			return list
		}
		out := make([]laneDialTarget, len(list))
		copy(out, list[shift:])
		copy(out[len(list)-shift:], list[:shift])
		return out
	}
	// 当显式指定 preferFamily（如双栈补齐/轮换缺失地址族）时，只在同族候选中轮转，
	// 防止 seq 旋转把目标地址族翻到备用位置导致双栈退化成单栈。
	if preferFamily != 0 {
		preferred := make([]laneDialTarget, 0, len(all))
		fallback := make([]laneDialTarget, 0, len(all))
		for _, t := range all {
			fam := t.targetFamily
			if fam == 0 {
				fam = endpointFamily(t.endpoint)
			}
			if fam == preferFamily {
				preferred = append(preferred, t)
			} else {
				fallback = append(fallback, t)
			}
		}
		if len(preferred) > 0 {
			return append(rotate(preferred), rotate(fallback)...)
		}
	}
	return rotate(all)
}

// buildTCPDialCandidates returns ordered TCP/HTTP2 dial candidates across configured Entries & Interfaces.
func (c *Client) buildTCPDialCandidates(explicitAddr string, seq int) []laneDialTarget {
	ifaces := c.effectiveInterfaces()
	multiIface := len(ifaces) > 1
	entries := c.effectiveEntries()
	multiEntry := len(entries) > 1

	var all []laneDialTarget
	addTarget := func(eid uint16, addr, sni, mpath, pinnedIface string) {
		if addr == "" {
			return
		}
		if pinnedIface != "" {
			iid := uint16(1)
			for idx, n := range ifaces {
				if n == pinnedIface {
					iid = uint16(idx + 1)
					break
				}
			}
			all = append(all, laneDialTarget{
				entryID: eid, ifaceID: iid, endpoint: addr,
				sni: sni, masquePath: mpath, ifaceName: pinnedIface,
			})
			return
		}
		if len(ifaces) == 0 {
			all = append(all, laneDialTarget{
				entryID: eid, endpoint: addr, sni: sni, masquePath: mpath,
			})
			return
		}
		for ii, ifName := range ifaces {
			iid := uint16(0)
			if multiIface {
				iid = uint16(ii + 1)
			}
			all = append(all, laneDialTarget{
				entryID: eid, ifaceID: iid, endpoint: addr,
				sni: sni, masquePath: mpath, ifaceName: ifName,
			})
		}
	}

	for ei, ent := range entries {
		addr := strings.TrimSpace(ent.Reality)
		if addr == "" {
			continue
		}
		eid := uint16(0)
		if multiEntry {
			eid = uint16(ei + 1)
		}
		sni := strings.TrimSpace(ent.SNI)
		if sni == "" {
			sni = c.Options.MimicServerName
		}
		mpath := strings.TrimSpace(ent.MasquePath)
		if mpath == "" {
			mpath = c.Options.MasquePath
		}
		addTarget(eid, addr, sni, mpath, ent.Interface)
	}
	if len(all) == 0 && strings.TrimSpace(explicitAddr) != "" {
		addTarget(0, strings.TrimSpace(explicitAddr), c.Options.MimicServerName, c.Options.MasquePath, "")
	}
	if len(all) <= 1 {
		return all
	}
	if seq < 0 {
		seq = int(c.laneDialSeq.Add(1) - 1)
	}
	shift := seq % len(all)
	if shift == 0 {
		return all
	}
	rotated := make([]laneDialTarget, len(all))
	copy(rotated, all[shift:])
	copy(rotated[len(all)-shift:], all[:shift])
	return rotated
}

// resolveIfaceLocalIP finds a non-link-local unicast IP of the requested family on ifaceName.
// Used as an unprivileged fallback on Android/Linux when SO_BINDTODEVICE returns EPERM.
func resolveIfaceLocalIP(ifaceName string, isV6 bool) (netip.Addr, bool) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return netip.Addr{}, false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is6() != isV6 || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
			continue
		}
		return addr, true
	}
	return netip.Addr{}, false
}

// listenUDPBoundToIface opens a client UDP socket bound to ifaceName via:
//  1. Client.BindSocketFunc (e.g. Android VpnService Network.bindSocket via SCM_RIGHTS),
//  2. OS-native interface binding (Linux SO_BINDTODEVICE / macOS IP_BOUND_IF),
//  3. Local source-IP binding fallback when unprivileged SO_BINDTODEVICE returns EPERM/EACCES.
func (c *Client) listenUDPBoundToIface(isV6 bool, ifaceName string) (*net.UDPConn, error) {
	network := "udp4"
	bindAddr := "0.0.0.0:0"
	if isV6 {
		network = "udp6"
		bindAddr = "[::]:0"
	}
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		pc, err := (&net.ListenConfig{}).ListenPacket(c.ctx, network, bindAddr)
		if err != nil {
			return nil, err
		}
		u := pc.(*net.UDPConn)
		tuneStdQUICSocket(u)
		return u, nil
	}

	if c.BindSocketFunc != nil {
		lc := net.ListenConfig{
			Control: func(netw, _ string, raw syscall.RawConn) error {
				var bindErr error
				if err := raw.Control(func(fd uintptr) {
					bindErr = c.BindSocketFunc(ifaceName, netw, fd)
				}); err != nil {
					return err
				}
				return bindErr
			},
		}
		pc, err := lc.ListenPacket(c.ctx, network, bindAddr)
		if err == nil {
			u := pc.(*net.UDPConn)
			tuneStdQUICSocket(u)
			return u, nil
		}
		// Fall through to local-IP / OS bind if hook failed transiently.
	}

	d := net.Dialer{}
	if err := bindInterface(&d, ifaceName); err == nil {
		lc := net.ListenConfig{Control: d.Control}
		pc, lerr := lc.ListenPacket(c.ctx, network, bindAddr)
		if lerr == nil {
			u := pc.(*net.UDPConn)
			tuneStdQUICSocket(u)
			return u, nil
		}
		if !errors.Is(lerr, syscall.EPERM) && !errors.Is(lerr, syscall.EACCES) {
			return nil, lerr
		}
	}

	// Unprivileged source-IP fallback (works on Android/Linux without CAP_NET_RAW).
	if lip, ok := resolveIfaceLocalIP(ifaceName, isV6); ok {
		pc, lerr := (&net.ListenConfig{}).ListenPacket(c.ctx, network, netip.AddrPortFrom(lip, 0).String())
		if lerr == nil {
			u := pc.(*net.UDPConn)
			tuneStdQUICSocket(u)
			return u, nil
		}
	}
	return nil, fmt.Errorf("bind UDP socket to interface %q failed", ifaceName)
}

func (c *Client) dialTCPBoundToIface(ctx context.Context, addr, ifaceName string) (net.Conn, error) {
	explicitIface := strings.TrimSpace(ifaceName)
	dialAddr := addr
	var resolvedIP netip.Addr
	if remote, _, rerr := c.resolveTarget(addr, 0); rerr == nil && remote.IsValid() {
		dialAddr = remote.String()
		resolvedIP = remote.Addr()
	}
	effIface := c.effectiveBypassIface(resolvedIP, explicitIface)
	autoBypass := explicitIface == "" && effIface != ""
	if effIface == "" {
		return c.dialer.DialContext(ctx, "tcp", dialAddr)
	}
	if c.BindSocketFunc != nil {
		d := net.Dialer{
			Timeout: 6 * time.Second,
			Control: func(netw, _ string, raw syscall.RawConn) error {
				var bindErr error
				if err := raw.Control(func(fd uintptr) {
					bindErr = c.BindSocketFunc(effIface, netw, fd)
				}); err != nil {
					return err
				}
				return bindErr
			},
		}
		if conn, err := d.DialContext(ctx, "tcp", dialAddr); err == nil {
			return conn, nil
		}
	}
	d := net.Dialer{Timeout: 6 * time.Second}
	if err := bindInterface(&d, effIface); err == nil {
		conn, derr := d.DialContext(ctx, "tcp", dialAddr)
		if derr == nil {
			return conn, nil
		}
		if autoBypass {
			c.invalidateBypassIfaceCache()
			if fbConn, fbErr := c.dialer.DialContext(ctx, "tcp", dialAddr); fbErr == nil {
				return fbConn, nil
			}
			return nil, derr
		}
		if !errors.Is(derr, syscall.EPERM) && !errors.Is(derr, syscall.EACCES) {
			return nil, derr
		}
	}
	isV6 := resolvedIP.IsValid() && resolvedIP.Is6()
	if !resolvedIP.IsValid() {
		isV6 = endpointFamily(dialAddr) == 6
	}
	if lip, ok := resolveIfaceLocalIP(effIface, isV6); ok {
		ld := net.Dialer{
			Timeout:   6 * time.Second,
			LocalAddr: &net.TCPAddr{IP: lip.AsSlice()},
		}
		if conn, derr := ld.DialContext(ctx, "tcp", dialAddr); derr == nil {
			return conn, nil
		}
	}
	if autoBypass {
		c.invalidateBypassIfaceCache()
		return c.dialer.DialContext(ctx, "tcp", dialAddr)
	}
	return nil, fmt.Errorf("dial TCP %s via interface %q failed", addr, effIface)
}
