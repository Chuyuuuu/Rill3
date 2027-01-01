package gui

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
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

func (m *AppManager) snapshotMihomoEntries() ([]mihomoProxyEntry, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.bundle.Nodes) == 0 {
		return nil, nil, fmt.Errorf("no Rill nodes configured")
	}

	names := sortedNames(m.bundle.Nodes)
	planned := resolveNodeListenMap(m.bundle.Nodes)
	entries := make([]mihomoProxyEntry, 0, len(names))
	directRulesSet := make(map[string]bool)
	var directRules []string

	addDirectHost := func(hostPort string) {
		hostPort = strings.TrimSpace(hostPort)
		if hostPort == "" {
			return
		}
		host, _, err := net.SplitHostPort(hostPort)
		if err != nil {
			host = strings.Trim(hostPort, "[]")
		}
		if host == "" {
			return
		}
		var rule string
		if addr, perr := netip.ParseAddr(host); perr == nil {
			addr = addr.Unmap()
			if addr.IsLoopback() {
				return
			}
			if addr.Is4() {
				rule = fmt.Sprintf("IP-CIDR,%s/32,DIRECT,no-resolve", addr.String())
			} else {
				rule = fmt.Sprintf("IP-CIDR6,%s/128,DIRECT,no-resolve", addr.String())
			}
		} else {
			rule = fmt.Sprintf("DOMAIN,%s,DIRECT", host)
		}
		if !directRulesSet[rule] {
			directRulesSet[rule] = true
			directRules = append(directRules, rule)
		}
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
	sort.Strings(directRules)
	if len(entries) == 0 {
		return nil, nil, fmt.Errorf("no valid local proxy ports")
	}
	return entries, directRules, nil
}

func sanitizeYAMLName(s string) string {
	r := strings.NewReplacer(",", "-", ":", "-", "{", "", "}", "", "[", "", "]", "", "\"", "", "'", "", "\n", "", "\r", "")
	out := strings.TrimSpace(r.Replace(s))
	if out == "" {
		return "node"
	}
	return out
}

// BuildMihomoProvidersYAML builds a pure `proxies:` YAML usable as a Mihomo proxy-provider.
func (m *AppManager) BuildMihomoProvidersYAML() (string, error) {
	entries, _, err := m.snapshotMihomoEntries()
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("proxies:\n")
	for _, e := range entries {
		fmt.Fprintf(&sb, "  - { name: %q, type: socks5, server: %s, port: %d, udp: true }\n", e.Name, e.Server, e.Port)
	}
	return sb.String(), nil
}

// BuildMihomoSubscriptionYAML generates a ready-to-use Mihomo/Clash subscription with
// automatic Rill server anti-loop rules, LAN/private direct rules, and built-in direct/proxy routing rules.
func (m *AppManager) BuildMihomoSubscriptionYAML() (string, error) {
	entries, directServerRules, err := m.snapshotMihomoEntries()
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.WriteString("# Generated by Rill/4 Mihomo Companion\n")
	sb.WriteString("mode: rule\n")
	sb.WriteString("ipv6: true\n")
	sb.WriteString("log-level: info\n\n")

	sb.WriteString("proxies:\n")
	for _, e := range entries {
		fmt.Fprintf(&sb, "  - { name: %q, type: socks5, server: %s, port: %d, udp: true }\n", e.Name, e.Server, e.Port)
	}

	sb.WriteString("\nproxy-groups:\n")
	sb.WriteString("  - name: 节点选择\n")
	sb.WriteString("    type: select\n")
	sb.WriteString("    proxies:\n")
	sb.WriteString("      - 自动测速\n")
	sb.WriteString("      - 故障转移\n")
	for _, e := range entries {
		fmt.Fprintf(&sb, "      - %q\n", e.Name)
	}
	sb.WriteString("      - DIRECT\n")

	sb.WriteString("  - name: 自动测速\n")
	sb.WriteString("    type: url-test\n")
	sb.WriteString("    url: https://www.gstatic.com/generate_204\n")
	sb.WriteString("    interval: 300\n")
	sb.WriteString("    tolerance: 50\n")
	sb.WriteString("    proxies:\n")
	for _, e := range entries {
		fmt.Fprintf(&sb, "      - %q\n", e.Name)
	}

	sb.WriteString("  - name: 故障转移\n")
	sb.WriteString("    type: fallback\n")
	sb.WriteString("    url: https://www.gstatic.com/generate_204\n")
	sb.WriteString("    interval: 300\n")
	sb.WriteString("    proxies:\n")
	for _, e := range entries {
		fmt.Fprintf(&sb, "      - %q\n", e.Name)
	}

	sb.WriteString("\nrules:\n")
	// 1) Anti-loop protection: bypass Rill processes & Rill upstream server endpoints even in TUN mode.
	sb.WriteString("  # Rill anti-loop rules (prevent TUN / system proxy loop)\n")
	for _, proc := range []string{
		"Rill",
		"rill-gui",
		"rill-gui-windows-amd64.exe",
		"rill-gui-linux-amd64",
		"rill-gui-linux-arm64",
		"rill-tty-linux-amd64",
		"rill-tty-linux-arm64",
	} {
		fmt.Fprintf(&sb, "  - PROCESS-NAME,%s,DIRECT\n", proc)
	}
	for _, rule := range directServerRules {
		fmt.Fprintf(&sb, "  - %s\n", rule)
	}

	// 2) Loopback & LAN direct rules.
	sb.WriteString("  # Local & LAN direct\n")
	for _, r := range []string{
		"DOMAIN-SUFFIX,local,DIRECT",
		"DOMAIN-SUFFIX,lan,DIRECT",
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

	// 3) Built-in direct routing rules.
	sb.WriteString("  # Direct routing rules\n")
	for _, dom := range []string{
		"cn", "baidu.com", "qq.com", "weixin.qq.com", "wechat.com",
		"taobao.com", "tmall.com", "jd.com", "alipay.com", "bilibili.com",
		"zhihu.com", "douyin.com", "bytedance.com", "weibo.com", "163.com",
		"126.com", "mi.com", "huawei.com", "aliyun.com", "tencent.com",
		"meituan.com", "pinduoduo.com", "xiaohongshu.com", "douban.com",
		"csdn.net", "gitee.com",
	} {
		fmt.Fprintf(&sb, "  - DOMAIN-SUFFIX,%s,DIRECT\n", dom)
	}
	sb.WriteString("  - GEOIP,LAN,DIRECT,no-resolve\n")
	sb.WriteString("  - GEOIP,CN,DIRECT,no-resolve\n")

	// 4) Default routed traffic through Rill.
	sb.WriteString("  # Default proxy traffic via Rill\n")
	sb.WriteString("  - MATCH,节点选择\n")

	return sb.String(), nil
}
