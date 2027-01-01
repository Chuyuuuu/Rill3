package gui

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

const defaultMihomoSubAddr = "127.0.0.1:18791"

type mihomoSubServer struct {
	addr string
	ln   net.Listener
	srv  *http.Server
}

func (m *AppManager) mihomoSubAddrLocked() string {
	addr := strings.TrimSpace(m.settings.MihomoSubAddr)
	if addr == "" {
		addr = defaultMihomoSubAddr
	}
	return addr
}

func (m *AppManager) startMihomoSubLocked() (string, error) {
	if m.mihomoSub != nil {
		return m.mihomoSub.addr, nil
	}
	want := m.mihomoSubAddrLocked()
	ln, err := net.Listen("tcp4", want)
	if err != nil {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return "", fmt.Errorf("启动本地订阅服务失败: %w", err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	serveFull := func(w http.ResponseWriter, r *http.Request) {
		yamlText, err := m.BuildMihomoSubscriptionYAML()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="Rill.yaml"`)
		w.Header().Set("Profile-Update-Interval", "1")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(yamlText))
	}
	mux.HandleFunc("/sub/mihomo.yaml", serveFull)
	mux.HandleFunc("/mihomo.yaml", serveFull)
	mux.HandleFunc("/sub/providers.yaml", func(w http.ResponseWriter, _ *http.Request) {
		yamlText, err := m.BuildMihomoProvidersYAML()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="Rill-providers.yaml"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(yamlText))
	})

	srv := &http.Server{Handler: mux}
	sub := &mihomoSubServer{
		addr: ln.Addr().String(),
		ln:   ln,
		srv:  srv,
	}
	m.mihomoSub = sub
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("mihomo subscription server stopped: %v", err)
		}
	}()
	log.Printf("mihomo local subscription ready: http://%s/sub/mihomo.yaml", sub.addr)
	return sub.addr, nil
}

func (m *AppManager) detachMihomoSubLocked() *mihomoSubServer {
	sub := m.mihomoSub
	m.mihomoSub = nil
	return sub
}

func closeMihomoSub(sub *mihomoSubServer) {
	if sub == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_ = sub.srv.Shutdown(ctx)
	_ = sub.ln.Close()
	log.Printf("mihomo local subscription stopped (%s)", sub.addr)
}

func (m *AppManager) StopMihomoSub() {
	m.opMu.Lock()
	m.mu.Lock()
	sub := m.detachMihomoSubLocked()
	m.mu.Unlock()
	closeMihomoSub(sub)
	m.opMu.Unlock()
	m.notifyChange()
}

// SetMihomoCompanion enables or disables silent companion mode for Mihomo-based apps
// (Clash Verge Rev, FlClash, Mihomo Party). When enabled, Rill starts all nodes on
// deterministic local SOCKS5 ports, turns off its own system proxy to prevent conflicts,
// and exposes a local loopback YAML subscription with automatic anti-loop & CN rules.
func (m *AppManager) SetMihomoCompanion(enable bool) error {
	m.opMu.Lock()
	m.mu.Lock()
	m.settings.MihomoCompanion = enable
	if m.settings.MihomoSubAddr == "" {
		m.settings.MihomoSubAddr = defaultMihomoSubAddr
	}
	if !enable {
		sub := m.detachMihomoSubLocked()
		m.savePrefsLocked()
		m.mu.Unlock()
		closeMihomoSub(sub)
		m.opMu.Unlock()
		m.notifyChange()
		return nil
	}

	if len(m.bundle.Nodes) == 0 {
		m.settings.MihomoCompanion = false
		m.mu.Unlock()
		m.opMu.Unlock()
		return fmt.Errorf("尚未配置任何节点，请先导入节点后再开启 Mihomo 伴侣模式")
	}

	// Ensure Clash Verge / FlClash owns System Proxy / TUN without conflict.
	needDisableProxy := m.sysProxyOn
	m.sysProxyOn = false
	m.settings.Mode = "all"
	if _, err := m.startMihomoSubLocked(); err != nil {
		m.settings.MihomoCompanion = false
		m.sysProxyOn = needDisableProxy
		m.mu.Unlock()
		m.opMu.Unlock()
		return err
	}
	m.savePrefsLocked()
	m.mu.Unlock()

	if needDisableProxy {
		_ = disableSystemProxy()
	}

	if err := m.connectOp("", "all"); err != nil {
		m.mu.Lock()
		sub := m.detachMihomoSubLocked()
		m.settings.MihomoCompanion = false
		m.savePrefsLocked()
		m.mu.Unlock()
		closeMihomoSub(sub)
		m.opMu.Unlock()
		m.notifyChange()
		return err
	}
	m.opMu.Unlock()
	m.notifyChange()
	return nil
}

// MihomoSubURLs returns the local subscription URL and pure-proxies provider URL.
func (m *AppManager) MihomoSubURLs() (subURL, providerURL string, running bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	addr := m.mihomoSubAddrLocked()
	if m.mihomoSub != nil {
		addr = m.mihomoSub.addr
		running = true
	}
	return fmt.Sprintf("http://%s/sub/mihomo.yaml", addr),
		fmt.Sprintf("http://%s/sub/providers.yaml", addr),
		running
}

// ImportToMihomo ensures Mihomo companion mode is live and triggers the system
// `clash://install-config` deep link so Clash Verge / FlClash imports Rill immediately.
func (m *AppManager) ImportToMihomo() (string, error) {
	m.mu.Lock()
	needStart := !m.settings.MihomoCompanion || m.mihomoSub == nil || !m.connected || m.settings.Mode != "all"
	m.mu.Unlock()
	if needStart {
		if err := m.SetMihomoCompanion(true); err != nil {
			return "", err
		}
	}
	subURL, _, _ := m.MihomoSubURLs()
	clashURI := "clash://install-config?url=" + url.QueryEscape(subURL) + "&name=Rill"
	if err := openSystemURL(clashURI); err != nil {
		return subURL, fmt.Errorf("唤起 Clash 客户端失败（可复制订阅链接手动导入）：%w", err)
	}
	log.Printf("triggered Mihomo one-click import -> %s", subURL)
	return subURL, nil
}

// resolveNodeListenMap computes deterministic, collision-free local listen addresses for
// every node in multi-node / Mihomo companion mode.
func resolveNodeListenMap(nodes map[string]rill.ClientConfig) map[string]string {
	names := sortedNames(nodes)
	out := make(map[string]string, len(names))
	used := make(map[string]bool, len(names))
	nextPort := 18781

	allocNext := func() string {
		for {
			cand := fmt.Sprintf("127.0.0.1:%d", nextPort)
			nextPort++
			if !used[cand] {
				used[cand] = true
				return cand
			}
		}
	}

	for _, name := range names {
		cfg := nodes[name]
		listen := strings.TrimSpace(cfg.Listen)
		if listen != "" {
			if _, port, err := net.SplitHostPort(listen); err == nil {
				if port == "0" {
					out[name] = listen
					continue
				}
				if !used[listen] {
					used[listen] = true
					out[name] = listen
					continue
				}
			}
		}
		out[name] = allocNext()
	}
	return out
}

type mihomoProxyEntry struct {
	Name   string
	Server string
	Port   int
}

type mihomoSnapshot struct {
	entries       []mihomoProxyEntry
	directDomains []string
	directIPRules []string
	excludeCIDRs  []string
}

func isMihomoPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	fakeV4 := netip.MustParsePrefix("198.18.0.0/15")
	tunV4 := netip.MustParsePrefix("172.19.0.0/24")
	tunV6 := netip.MustParsePrefix("fdfe:dcba:9876::/48")
	fakeV6 := netip.MustParsePrefix("2001:2::/48")
	if fakeV4.Contains(addr) || tunV4.Contains(addr) || tunV6.Contains(addr) || fakeV6.Contains(addr) {
		return false
	}
	return true
}

func defaultMihomoResolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return rill.ResolveHostBypassTUN(ctx, host, false)
}

func (m *AppManager) snapshotMihomoEntries() (mihomoSnapshot, error) {
	m.mu.Lock()
	if len(m.bundle.Nodes) == 0 {
		m.mu.Unlock()
		return mihomoSnapshot{}, fmt.Errorf("no Rill nodes configured")
	}

	names := sortedNames(m.bundle.Nodes)
	planned := resolveNodeListenMap(m.bundle.Nodes)
	resolveFn := m.mihomoResolveHost
	entries := make([]mihomoProxyEntry, 0, len(names))
	domainSet := make(map[string]struct{})
	ipRuleSet := make(map[string]struct{})
	excludeSet := make(map[string]struct{})

	addDirectIP := func(addr netip.Addr, includeExclude bool) {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsLoopback() {
			return
		}
		var cidr, rule string
		if addr.Is4() {
			cidr = addr.String() + "/32"
			rule = "IP-CIDR," + cidr + ",DIRECT,no-resolve"
		} else {
			cidr = addr.String() + "/128"
			rule = "IP-CIDR6," + cidr + ",DIRECT,no-resolve"
		}
		ipRuleSet[rule] = struct{}{}
		if includeExclude && isMihomoPublicIP(addr) {
			excludeSet[cidr] = struct{}{}
		}
	}

	addDirectHost := func(hostPort string) {
		hostPort = strings.TrimSpace(hostPort)
		if hostPort == "" {
			return
		}
		host, _, err := net.SplitHostPort(hostPort)
		if err != nil {
			host = strings.Trim(hostPort, "[]")
		}
		host = strings.TrimSpace(host)
		if host == "" {
			return
		}
		if addr, perr := netip.ParseAddr(host); perr == nil {
			addDirectIP(addr, true)
			return
		}
		domainSet[strings.ToLower(host)] = struct{}{}
	}

	for _, name := range names {
		cfg := m.bundle.Nodes[name]
		addDirectHost(cfg.Server)
		addDirectHost(cfg.Alternate)
		addDirectHost(cfg.Reality)
		for _, ent := range cfg.Entries {
			addDirectHost(ent.Server)
			addDirectHost(ent.Alternate)
			addDirectHost(ent.Reality)
		}

		listen := planned[name]
		if r, ok := m.runners[name]; ok && r.listen != "" {
			listen = r.listen
		}
		h, pStr, err := net.SplitHostPort(listen)
		if err != nil {
			continue
		}
		if h == "" || h == "0.0.0.0" || h == "::" {
			h = "127.0.0.1"
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p <= 0 {
			continue
		}
		entries = append(entries, mihomoProxyEntry{
			Name:   "Rill-" + sanitizeYAMLName(name),
			Server: h,
			Port:   p,
		})
	}
	m.mu.Unlock()

	if len(entries) == 0 {
		return mihomoSnapshot{}, fmt.Errorf("no valid local proxy ports")
	}

	domains := make([]string, 0, len(domainSet))
	for dom := range domainSet {
		domains = append(domains, dom)
	}
	sort.Strings(domains)

	// Concurrently resolve Rill upstream server domains outside m.mu (with a tight timeout)
	// so TUN mode has explicit IP-CIDR anti-loop rules and tun.route-exclude-address entries
	// even if DNS/Sniffer are overridden by a third-party client.
	if len(domains) > 0 {
		if resolveFn == nil {
			resolveFn = defaultMihomoResolveHost
		}
		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
		var wg sync.WaitGroup
		var resMu sync.Mutex
		for _, dom := range domains {
			dom := dom
			wg.Add(1)
			go func() {
				defer wg.Done()
				ips, err := resolveFn(ctx, dom)
				if err != nil || len(ips) == 0 {
					return
				}
				resMu.Lock()
				for _, ip := range ips {
					if isMihomoPublicIP(ip) {
						addDirectIP(ip, true)
					}
				}
				resMu.Unlock()
			}()
		}
		wg.Wait()
		cancel()
	}

	ipRules := make([]string, 0, len(ipRuleSet))
	for r := range ipRuleSet {
		ipRules = append(ipRules, r)
	}
	sort.Strings(ipRules)

	excludeCIDRs := make([]string, 0, len(excludeSet))
	for c := range excludeSet {
		excludeCIDRs = append(excludeCIDRs, c)
	}
	sort.Strings(excludeCIDRs)

	return mihomoSnapshot{
		entries:       entries,
		directDomains: domains,
		directIPRules: ipRules,
		excludeCIDRs:  excludeCIDRs,
	}, nil
}

func sanitizeYAMLName(s string) string {
	r := strings.NewReplacer(",", "-", ":", "-", "{", "", "}", "", "[", "", "]", "", "\"", "", "'", "", "\n", "", "\r", "")
	out := strings.TrimSpace(r.Replace(s))
	if out == "" {
		return "node"
	}
	return out
}

func mihomoAntiLoopProcesses() []string {
	base := []string{
		"Rill",
		"rill-gui",
		"rill-gui-windows-amd64.exe",
		"rill-gui-linux-amd64",
		"rill-gui-linux-arm64",
		"rill-tty-linux-amd64",
		"rill-tty-linux-arm64",
		"rill-client",
		"rill-cli-darwin-arm64",
		"rill-cli-darwin-amd64",
		"rill-cli-linux-amd64",
		"rill-cli-linux-arm64",
		"rill-cli-windows-amd64.exe",
	}
	seen := make(map[string]struct{}, len(base)+1)
	for _, p := range base {
		seen[p] = struct{}{}
	}
	if exe, err := os.Executable(); err == nil {
		name := strings.TrimSpace(filepath.Base(exe))
		if name != "" && !strings.HasSuffix(name, ".test") {
			if _, ok := seen[name]; !ok {
				base = append(base, name)
			}
		}
	}
	return base
}

// BuildMihomoProvidersYAML builds a pure `proxies:` YAML usable as a Mihomo proxy-provider.
func (m *AppManager) BuildMihomoProvidersYAML() (string, error) {
	snap, err := m.snapshotMihomoEntries()
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("proxies:\n")
	for _, e := range snap.entries {
		fmt.Fprintf(&sb, "  - { name: %q, type: socks5, server: %s, port: %d, udp: true }\n", e.Name, e.Server, e.Port)
	}
	return sb.String(), nil
}

// BuildMihomoSubscriptionYAML generates a ready-to-use Mihomo/Clash subscription with
// built-in Fake-IP DNS (without binding port 53 to avoid dnsmasq/systemd-resolved conflicts),
// TLS/HTTP/QUIC sniffer, Rill server anti-loop & TUN route-exclude-address rules, LAN/private
// direct rules, CN direct routing, and proxied HTTP/3 QUIC fallback to TCP.
func (m *AppManager) BuildMihomoSubscriptionYAML() (string, error) {
	snap, err := m.snapshotMihomoEntries()
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.WriteString("# Generated by Rill/4 Mihomo Companion\n")
	sb.WriteString("mode: rule\n")
	sb.WriteString("ipv6: true\n")
	sb.WriteString("log-level: info\n\n")

	// Built-in Fake-IP DNS so TUN mode works cleanly without DNS poisoning or host :53 conflicts.
	// Default dns.ipv6=false avoids Fake-IPv6 Happy Eyeballs racing on standalone Mihomo/FlClash
	// (proxied domains still resolve IPv4/IPv6 freely on the remote Rill server, and top-level
	// ipv6=true preserves literal IPv6 and Rill's dual-stack upstream lanes). Keep explicit ULA
	// fake-ip-range6 so clients that override dns.ipv6=true (e.g. Clash Verge with global IPv6 on)
	// stay on RFC 4193 ULA (lower RFC 6724 preference than IPv4) instead of falling back to 2001:2::/16.
	sb.WriteString("dns:\n")
	sb.WriteString("  enable: true\n")
	sb.WriteString("  ipv6: false\n")
	sb.WriteString("  enhanced-mode: fake-ip\n")
	sb.WriteString("  fake-ip-range: 198.18.0.1/16\n")
	sb.WriteString("  fake-ip-range6: fdfe:dcba:9876::1/64\n")
	sb.WriteString("  fake-ip-filter-mode: blacklist\n")
	sb.WriteString("  use-hosts: true\n")
	sb.WriteString("  use-system-hosts: true\n")
	sb.WriteString("  respect-rules: false\n")
	sb.WriteString("  fake-ip-filter:\n")
	for _, dom := range snap.directDomains {
		fmt.Fprintf(&sb, "    - %q\n", dom)
	}
	for _, pat := range []string{
		"*",
		"+.lan",
		"+.local",
		"+.localdomain",
		"+.localhost",
		"+.home.arpa",
		"+.arpa",
		"+.test",
		"+.example",
		"+.invalid",
		"+.direct",
		"+.orb.local",
		"+.docker.internal",
		"+.internal",
		"time.*.com",
		"ntp.*.com",
		"+.pool.ntp.org",
		"+.msftconnecttest.com",
		"+.msftncsi.com",
		"+.push.apple.com",
		"localhost.ptlogin2.qq.com",
		"localhost.sec.qq.com",
		"localhost.*.weixin.qq.com",
		"+.market.xiaomi.com",
		"Mijia Cloud",
		"stun.*.*",
		"stun.*.*.*",
		"+.stun.*.*",
		"+.stun.*.*.*",
		"+.stun.*.*.*.*",
		"+.stun.*.*.*.*.*",
	} {
		fmt.Fprintf(&sb, "    - %q\n", pat)
	}
	sb.WriteString("  default-nameserver:\n")
	sb.WriteString("    - 223.5.5.5\n")
	sb.WriteString("    - 119.29.29.29\n")
	sb.WriteString("    - 8.8.8.8\n")
	sb.WriteString("    - 1.1.1.1\n")
	sb.WriteString("  proxy-server-nameserver:\n")
	sb.WriteString("    - 223.5.5.5\n")
	sb.WriteString("    - 119.29.29.29\n")
	sb.WriteString("  direct-nameserver:\n")
	sb.WriteString("    - https://doh.pub/dns-query\n")
	sb.WriteString("    - https://dns.alidns.com/dns-query\n")
	sb.WriteString("    - 223.5.5.5\n")
	sb.WriteString("    - 119.29.29.29\n")
	sb.WriteString("  nameserver:\n")
	sb.WriteString("    - https://doh.pub/dns-query\n")
	sb.WriteString("    - https://dns.alidns.com/dns-query\n")
	sb.WriteString("  nameserver-policy:\n")
	for _, dom := range snap.directDomains {
		fmt.Fprintf(&sb, "    %q:\n", dom)
		sb.WriteString("      - 223.5.5.5\n")
		sb.WriteString("      - 119.29.29.29\n")
	}
	for _, localDom := range []string{
		"+.lan", "+.local", "+.localdomain", "+.localhost",
		"+.home.arpa", "+.test", "+.orb.local", "+.docker.internal", "+.internal",
	} {
		fmt.Fprintf(&sb, "    %q: system\n", localDom)
	}

	// Domain sniffer recovers hostnames for apps bypassing Fake-IP (e.g. browser DoH / direct IPs).
	sb.WriteString("\nsniffer:\n")
	sb.WriteString("  enable: true\n")
	sb.WriteString("  parse-pure-ip: true\n")
	sb.WriteString("  override-destination: true\n")
	sb.WriteString("  sniff:\n")
	sb.WriteString("    HTTP:\n")
	sb.WriteString("      ports: [80, 8080-8880]\n")
	sb.WriteString("      override-destination: true\n")
	sb.WriteString("    TLS:\n")
	sb.WriteString("      ports: [443, 8443]\n")
	sb.WriteString("    QUIC:\n")
	sb.WriteString("      ports: [443, 8443]\n")
	sb.WriteString("  skip-domain:\n")
	sb.WriteString("    - \"Mijia Cloud\"\n")
	sb.WriteString("    - \"+.push.apple.com\"\n")

	// Exclude Rill upstream server IPs from TUN auto-route so Rill's own encrypted lanes
	// never double-traverse TUN even on clients without socket-level interface binding.
	if len(snap.excludeCIDRs) > 0 {
		sb.WriteString("\ntun:\n")
		sb.WriteString("  route-exclude-address:\n")
		for _, cidr := range snap.excludeCIDRs {
			fmt.Fprintf(&sb, "    - %s\n", cidr)
		}
	}

	sb.WriteString("\nproxies:\n")
	for _, e := range snap.entries {
		fmt.Fprintf(&sb, "  - { name: %q, type: socks5, server: %s, port: %d, udp: true }\n", e.Name, e.Server, e.Port)
	}

	sb.WriteString("\nproxy-groups:\n")
	sb.WriteString("  - name: 节点选择\n")
	sb.WriteString("    type: select\n")
	sb.WriteString("    proxies:\n")
	sb.WriteString("      - 自动测速\n")
	sb.WriteString("      - 故障转移\n")
	for _, e := range snap.entries {
		fmt.Fprintf(&sb, "      - %q\n", e.Name)
	}
	sb.WriteString("      - DIRECT\n")

	sb.WriteString("  - name: 自动测速\n")
	sb.WriteString("    type: url-test\n")
	sb.WriteString("    url: https://www.gstatic.com/generate_204\n")
	sb.WriteString("    interval: 300\n")
	sb.WriteString("    tolerance: 50\n")
	sb.WriteString("    proxies:\n")
	for _, e := range snap.entries {
		fmt.Fprintf(&sb, "      - %q\n", e.Name)
	}

	sb.WriteString("  - name: 故障转移\n")
	sb.WriteString("    type: fallback\n")
	sb.WriteString("    url: https://www.gstatic.com/generate_204\n")
	sb.WriteString("    interval: 300\n")
	sb.WriteString("    proxies:\n")
	for _, e := range snap.entries {
		fmt.Fprintf(&sb, "      - %q\n", e.Name)
	}

	sb.WriteString("\nrules:\n")
	// 1) Anti-loop protection: bypass Rill processes & Rill upstream server endpoints even in TUN mode.
	sb.WriteString("  # Rill anti-loop rules (prevent TUN / system proxy loop)\n")
	for _, proc := range mihomoAntiLoopProcesses() {
		fmt.Fprintf(&sb, "  - PROCESS-NAME,%s,DIRECT\n", proc)
	}
	for _, dom := range snap.directDomains {
		fmt.Fprintf(&sb, "  - DOMAIN,%s,DIRECT\n", dom)
	}
	for _, rule := range snap.directIPRules {
		fmt.Fprintf(&sb, "  - %s\n", rule)
	}

	// 2) Drop non-DNS probes targeting the TUN gateway itself (e.g. WebRTC ICE), and keep LAN direct.
	sb.WriteString("  # Local & LAN direct\n")
	for _, r := range []string{
		"AND,((IP-CIDR,198.18.0.1/32,no-resolve),(NOT,((DST-PORT,53)))),REJECT",
		"AND,((IP-CIDR6,fdfe:dcba:9876::1/128,no-resolve),(NOT,((DST-PORT,53)))),REJECT",
		"DOMAIN-SUFFIX,local,DIRECT",
		"DOMAIN-SUFFIX,lan,DIRECT",
		"DOMAIN-SUFFIX,orb.local,DIRECT",
		"DOMAIN-SUFFIX,docker.internal,DIRECT",
		"DOMAIN-SUFFIX,internal,DIRECT",
		"DOMAIN-SUFFIX,test,DIRECT",
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
		"IP-CIDR6,::1/128,DIRECT,no-resolve",
		"IP-CIDR6,fc00::/7,DIRECT,no-resolve",
		"IP-CIDR6,fe80::/10,DIRECT,no-resolve",
	} {
		fmt.Fprintf(&sb, "  - %s\n", r)
	}

	// 3) Built-in domestic direct routing rules (matched before QUIC rejection and GeoIP).
	sb.WriteString("  # Direct routing rules\n")
	for _, dom := range []string{
		"cn", "baidu.com", "bdstatic.com", "bdimg.com",
		"qq.com", "gtimg.com", "qpic.cn", "weixin.qq.com", "wechat.com",
		"taobao.com", "tmall.com", "alicdn.com", "alipay.com", "alipayobjects.com", "aliyun.com", "aliyuncs.com",
		"jd.com", "360buyimg.com",
		"bilibili.com", "hdslb.com", "bilivideo.com",
		"zhihu.com", "zhimg.com",
		"douyin.com", "douyincdn.com", "douyinpic.com", "bytedance.com", "byteimg.com",
		"weibo.com", "163.com", "126.com", "126.net", "netease.com",
		"mi.com", "xiaomi.com", "mi-img.com", "huawei.com",
		"tencent.com", "meituan.com", "pinduoduo.com",
		"xiaohongshu.com", "xhscdn.com", "douban.com",
		"kuaishou.com", "iqiyi.com", "youku.com", "dingtalk.com",
		"csdn.net", "gitee.com",
	} {
		fmt.Fprintf(&sb, "  - DOMAIN-SUFFIX,%s,DIRECT\n", dom)
	}

	// 4) Reject non-domestic HTTP/3 QUIC (UDP/443) BEFORE overseas proxy rules and GEOIP,CN so
	// browsers cleanly fall back to HTTP/2 TCP instead of suffering QUIC-over-tunnel stalls or
	// hung UDP/443 packets to China-GGC Google edge IPs (e.g. fonts.gstatic.com -> 211.95.34.x).
	sb.WriteString("  # Avoid proxied/blackholed QUIC UDP/443 stalls (LAN & major CN sites already matched DIRECT above)\n")
	sb.WriteString("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n")

	// 5) Explicit overseas proxy rules BEFORE GEOIP,CN: prevents China DoH from misrouting
	// China-GGC Google domains (gstatic/googleapis/recaptcha/gvt/doubleclick/etc.) to DIRECT
	// and avoids blocking every uncached overseas domain on a local DoH round-trip.
	sb.WriteString("  # Overseas proxy rules (skip local DoH & prevent CN-GGC misrouting)\n")
	for _, dom := range []string{
		"google", "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
		"youtube.com", "youtu.be", "ytimg.com", "ggpht.com",
		"gvt1.com", "gvt2.com", "gvt3.com",
		"recaptcha.net", "doubleclick.net", "googlesyndication.com", "googletagmanager.com",
		"google-analytics.com", "2mdn.net", "gmail.com", "android.com", "chromium.org",
		"github.com", "githubusercontent.com", "githubassets.com",
		"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
		"claude.ai", "anthropic.com",
		"x.com", "twitter.com", "twimg.com", "t.co",
		"telegram.org", "t.me",
		"discord.com", "discordapp.com", "discordapp.net",
		"reddit.com", "redd.it",
		"wikipedia.org", "wikimedia.org",
		"facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com",
		"netflix.com", "nflxvideo.net", "spotify.com", "twitch.tv",
		"cloudflare.com", "speedtest.net", "ooklaserver.net",
		"jsdelivr.net", "npmjs.org", "pypi.org",
	} {
		fmt.Fprintf(&sb, "  - DOMAIN-SUFFIX,%s,节点选择\n", dom)
	}

	// 6) Fallback GeoIP direct rules for remaining domestic traffic.
	sb.WriteString("  - GEOIP,LAN,DIRECT,no-resolve\n")
	sb.WriteString("  - GEOIP,CN,DIRECT\n")

	// 7) Default routed traffic through Rill.
	sb.WriteString("  # Default proxy traffic via Rill\n")
	sb.WriteString("  - MATCH,节点选择\n")

	return sb.String(), nil
}
