package gui

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

const (
	appVersion              = "Rill/4 Native"
	maxSubscriptionBytes    = 4 << 20 // 4 MiB max subscription response
	subscriptionHTTPTimeout = 15 * time.Second
)

// --- Ring-buffered live log sink ---

type logEntry struct {
	Time string `json:"time"`
	Msg  string `json:"msg"`
}

type logBuffer struct {
	mu       sync.Mutex
	entries  []logEntry
	max      int
	out      io.Writer
	onAppend func()
}

func newLogBuffer(max int, out io.Writer) *logBuffer {
	return &logBuffer{max: max, out: out}
}

func (b *logBuffer) Write(p []byte) (int, error) {
	if b.out != nil {
		_, _ = b.out.Write(p)
	}
	msg := strings.TrimRight(string(p), "\r\n")
	if msg != "" {
		b.mu.Lock()
		if len(b.entries) < b.max {
			b.entries = append(b.entries, logEntry{
				Time: time.Now().Format("15:04:05"),
				Msg:  msg,
			})
		} else if b.max > 0 {
			copy(b.entries, b.entries[1:])
			b.entries[b.max-1] = logEntry{
				Time: time.Now().Format("15:04:05"),
				Msg:  msg,
			}
		}
		fn := b.onAppend
		b.mu.Unlock()
		if fn != nil {
			fn()
		}
	}
	return len(p), nil
}

func (b *logBuffer) Snapshot() []logEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]logEntry, len(b.entries))
	copy(out, b.entries)
	return out
}

func (b *logBuffer) Clear() {
	b.mu.Lock()
	b.entries = nil
	fn := b.onAppend
	b.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// --- Running tunnel instance & telemetry history ---

type runningNode struct {
	name   string
	listen string
	ln     net.Listener
	cli    *rill.Client
	lastRx uint64
	lastTx uint64
}

type ratePoint struct {
	Ts       int64   `json:"ts"`
	DownMbps float64 `json:"down_mbps"`
	UpMbps   float64 `json:"up_mbps"`
}

type probeResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	EgressIP  string `json:"egress_ip,omitempty"`
	Error     string `json:"error,omitempty"`
	TestedAt  int64  `json:"tested_at"`
}

type AppSettings struct {
	Listen          string   `json:"listen"`
	AllowLAN        bool     `json:"allow_lan"`
	SocksOnly       bool     `json:"socks_only"`
	Mode            string   `json:"mode"` // "single" or "all"
	Multihome       bool     `json:"multihome,omitempty"`
	Interfaces      []string `json:"interfaces,omitempty"`
	MihomoCompanion bool     `json:"mihomo_companion,omitempty"`
	MihomoSubAddr   string   `json:"mihomo_sub_addr,omitempty"`
	SilentStart     bool     `json:"silent_start,omitempty"`
}

type AppManager struct {
	opMu          sync.Mutex // serializes connect/disconnect/sysproxy/mihomo lifecycle I/O (outer lock)
	mu            sync.Mutex // protects in-memory state only; never held across subprocess/network I/O
	configPath    string
	bundle        rill.ClientBundle
	settings      AppSettings
	localIfaces   []rill.MultihomeInterface
	darkTheme     *bool
	ignoredUpdate string
	connected     bool
	sysProxyOn    bool
	sysProxyErr   string
	mihomoSub     *mihomoSubServer
	runners       map[string]*runningNode
	probes        map[string]probeResult
	history       []ratePoint
	lastTxBytes   uint64
	lastRxBytes   uint64
	lastSample    time.Time
	downMbps      float64
	upMbps        float64
	traffic       *trafficStore
	logs          *logBuffer
	onChange          func()
	subHTTPClient     *http.Client
	mihomoResolveHost func(ctx context.Context, host string) ([]netip.Addr, error)
}

func newAppManager(cfgPath string, settings AppSettings, logs *logBuffer) *AppManager {
	m := &AppManager{
		configPath:  cfgPath,
		settings:    settings,
		localIfaces: rill.DiscoverMultihomeInterfaces(),
		runners:     make(map[string]*runningNode),
		probes:      make(map[string]probeResult),
		traffic:     loadTrafficStore(trafficStatsFilePath()),
		logs:        logs,
		bundle: rill.ClientBundle{
			Nodes: make(map[string]rill.ClientConfig),
		},
	}
	if cfgPath != "" {
		if b, err := rill.LoadClientBundle(cfgPath); err == nil {
			m.bundle = b
			if m.bundle.Nodes == nil {
				m.bundle.Nodes = make(map[string]rill.ClientConfig)
			}
			if m.bundle.Active == "" {
				names := sortedNames(m.bundle.Nodes)
				if len(names) > 0 {
					m.bundle.Active = names[0]
				}
			}
			log.Printf("loaded %d node(s) from %s (active=%s)", len(m.bundle.Nodes), cfgPath, m.bundle.Active)
		} else if !os.IsNotExist(err) {
			log.Printf("warning: failed to read %s: %v", cfgPath, err)
		}
	}
	return m
}

func (m *AppManager) SetOnChange(fn func()) {
	m.mu.Lock()
	m.onChange = fn
	m.mu.Unlock()
}

func (m *AppManager) SetOnLog(fn func()) {
	if m.logs != nil {
		m.logs.mu.Lock()
		m.logs.onAppend = fn
		m.logs.mu.Unlock()
	}
}

func (m *AppManager) notifyChange() {
	m.mu.Lock()
	fn := m.onChange
	m.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (m *AppManager) SetDarkThemePref(dark bool) {
	m.mu.Lock()
	v := dark
	m.darkTheme = &v
	m.savePrefsLocked()
	m.mu.Unlock()
}

func (m *AppManager) IgnoredUpdate() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.TrimSpace(m.ignoredUpdate)
}

func (m *AppManager) IgnoreUpdate(tag string) {
	m.mu.Lock()
	m.ignoredUpdate = strings.TrimSpace(tag)
	m.savePrefsLocked()
	m.mu.Unlock()
}

func (m *AppManager) activeHTTPProxyAddr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.connected || m.settings.SocksOnly {
		return ""
	}
	if r, ok := m.runners[m.bundle.Active]; ok && r.listen != "" {
		return r.listen
	}
	for _, r := range m.runners {
		if r.listen != "" {
			return r.listen
		}
	}
	return ""
}

func (m *AppManager) CheckUpdate(ctx context.Context, kind update.ClientKind) (*update.ReleaseInfo, error) {
	return update.Check(ctx, update.Options{
		Kind:           kind,
		CurrentVersion: update.CurrentVersion,
		ProxyAddr:      m.activeHTTPProxyAddr(),
	})
}

func (m *AppManager) startSampler(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if m.sampleRates(now) {
				m.notifyChange()
			}
		}
	}
}

func (m *AppManager) sampleRates(now time.Time) bool {
	m.mu.Lock()
	if !m.connected && m.downMbps == 0 && m.upMbps == 0 {
		m.lastSample = now
		m.mu.Unlock()
		return false
	}

	ts := m.traffic
	var totalTx, totalRx uint64
	var deltaTx, deltaRx uint64
	for name, r := range m.runners {
		snap := r.cli.Snapshot()
		// Measure application-layer goodput (excluding retransmits and framing/padding overhead).
		totalTx += snap.PayloadTxBytes
		totalRx += snap.PayloadRxBytes
		var nRx, nTx uint64
		if snap.PayloadRxBytes >= r.lastRx {
			nRx = snap.PayloadRxBytes - r.lastRx
		}
		if snap.PayloadTxBytes >= r.lastTx {
			nTx = snap.PayloadTxBytes - r.lastTx
		}
		r.lastRx = snap.PayloadRxBytes
		r.lastTx = snap.PayloadTxBytes
		deltaRx += nRx
		deltaTx += nTx
		if ts != nil && (nRx > 0 || nTx > 0) {
			ts.Record(now, name, nRx, nTx)
		}
	}

	var down, up float64
	if !m.lastSample.IsZero() && m.connected {
		dt := now.Sub(m.lastSample).Seconds()
		if dt > 0.1 {
			down = float64(deltaRx) * 8 / 1e6 / dt
			up = float64(deltaTx) * 8 / 1e6 / dt
		}
	}
	m.lastTxBytes = totalTx
	m.lastRxBytes = totalRx
	m.lastSample = now
	m.downMbps = round2(down)
	m.upMbps = round2(up)

	pt := ratePoint{
		Ts:       now.Unix(),
		DownMbps: m.downMbps,
		UpMbps:   m.upMbps,
	}
	if len(m.history) < 60 {
		m.history = append(m.history, pt)
	} else {
		copy(m.history, m.history[1:])
		m.history[59] = pt
	}
	connected := m.connected
	m.mu.Unlock()

	// Perform periodic JSON persistence outside m.mu so disk I/O or Windows AV scans
	// never stall UI frames, BuildState(), or Win32 tray message handling during speedtests.
	if ts != nil {
		_ = ts.SaveIfDirtyPeriodic(now, 30*time.Second)
	}
	return connected
}

func (m *AppManager) TrafficReport(rng TrafficRange) TrafficReport {
	m.mu.Lock()
	ts := m.traffic
	m.mu.Unlock()
	if ts == nil {
		return TrafficReport{Range: rng}
	}
	return ts.Query(time.Now(), rng)
}

func (m *AppManager) ClearTrafficStats() error {
	m.mu.Lock()
	ts := m.traffic
	m.mu.Unlock()
	if ts == nil {
		return nil
	}
	err := ts.Reset(time.Now())
	m.notifyChange()
	return err
}

func (m *AppManager) FlushTrafficStats() {
	m.mu.Lock()
	ts := m.traffic
	m.mu.Unlock()
	if ts != nil {
		_ = ts.SaveIfDirty(time.Now())
	}
}

func (m *AppManager) ensureConfigPathLocked() string {
	if m.configPath != "" {
		return m.configPath
	}
	dir := rillConfigDir()
	_ = os.MkdirAll(dir, 0700)
	m.configPath = filepath.Join(dir, "rill3-nodes.json")
	return m.configPath
}

func (m *AppManager) saveLocked() error {
	p := m.ensureConfigPathLocked()
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	if err := rill.SaveClientBundle(p, m.bundle); err != nil {
		return err
	}
	m.savePrefsLocked()
	return nil
}

func (m *AppManager) savePrefsLocked() {
	_ = saveGUIPrefs(guiPrefs{
		ConfigPath:    m.configPath,
		ActiveNode:    m.bundle.Active,
		DarkTheme:     m.darkTheme,
		IgnoredUpdate: m.ignoredUpdate,
		Settings:      m.settings,
	})
}

func (m *AppManager) RefreshLocalInterfaces() []rill.MultihomeInterface {
	found := rill.DiscoverMultihomeInterfaces()
	m.mu.Lock()
	m.localIfaces = found
	m.mu.Unlock()
	m.notifyChange()
	return found
}

func nodeDisplayEndpoint(cfg rill.ClientConfig) string {
	if s := strings.TrimSpace(cfg.Server); s != "" {
		return s
	}
	if s := strings.TrimSpace(cfg.Reality); s != "" {
		return s
	}
	for _, ent := range cfg.Entries {
		if s := strings.TrimSpace(ent.Server); s != "" {
			if len(cfg.Entries) > 1 {
				return fmt.Sprintf("%s (+%d entries)", s, len(cfg.Entries)-1)
			}
			return s
		}
		if s := strings.TrimSpace(ent.Reality); s != "" {
			if len(cfg.Entries) > 1 {
				return fmt.Sprintf("%s (+%d entries)", s, len(cfg.Entries)-1)
			}
			return s
		}
	}
	return ""
}

func resolveEffectiveInterfaces(cfg rill.ClientConfig, settings AppSettings) []string {
	if len(cfg.Interfaces) > 0 || strings.TrimSpace(cfg.Interface) != "" {
		return cfg.Interfaces
	}
	if !settings.Multihome {
		return nil
	}
	var cleaned []string
	seen := make(map[string]struct{}, len(settings.Interfaces))
	for _, raw := range settings.Interfaces {
		for _, name := range rill.ParseInterfaceList(raw) {
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				cleaned = append(cleaned, name)
			}
		}
	}
	if len(cleaned) > 0 {
		return cleaned
	}
	return []string{"auto"}
}

func validateBundle(b rill.ClientBundle) error {
	if len(b.Nodes) == 0 {
		return fmt.Errorf("配置文件中没有有效节点")
	}
	for name, cfg := range b.Nodes {
		if strings.TrimSpace(cfg.Server) == "" && strings.TrimSpace(cfg.Reality) == "" && len(cfg.Entries) == 0 {
			return fmt.Errorf("节点 %s 缺少 server / reality / entries 地址", name)
		}
		if _, err := rill.BuildClientIdentity(cfg); err != nil {
			return fmt.Errorf("节点 %s 密钥无效: %w", name, err)
		}
	}
	return nil
}

func parseBundleJSONBytes(raw []byte) (rill.ClientBundle, error) {
	var bundle rill.ClientBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return rill.ClientBundle{}, fmt.Errorf("JSON 解析失败: %w", err)
	}
	if len(bundle.Nodes) > 0 {
		if err := validateBundle(bundle); err != nil {
			return rill.ClientBundle{}, err
		}
		if _, ok := bundle.Nodes[bundle.Active]; !ok {
			bundle.Active = sortedNames(bundle.Nodes)[0]
		}
		return bundle, nil
	}
	var single rill.ClientConfig
	if err := json.Unmarshal(raw, &single); err != nil {
		return rill.ClientBundle{}, fmt.Errorf("JSON 解析失败: %w", err)
	}
	b := rill.ClientBundle{
		Active: "default",
		Nodes:  map[string]rill.ClientConfig{"default": single},
	}
	if err := validateBundle(b); err != nil {
		return rill.ClientBundle{}, err
	}
	return b, nil
}

func (m *AppManager) SwitchConfigFile(path string) error {
	p := expandHomePath(path)
	if p == "" {
		return fmt.Errorf("配置文件路径不能为空")
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	b, err := rill.LoadClientBundle(p)
	if err != nil {
		return fmt.Errorf("读取配置文件失败: %w", err)
	}
	if err := validateBundle(b); err != nil {
		return err
	}
	if _, ok := b.Nodes[b.Active]; !ok {
		b.Active = sortedNames(b.Nodes)[0]
	}

	m.mu.Lock()
	m.configPath = p
	m.bundle = b
	m.probes = make(map[string]probeResult)
	wasConn := m.connected
	mode := m.settings.Mode
	active := m.bundle.Active
	m.savePrefsLocked()
	m.mu.Unlock()

	log.Printf("switched config to %s (%d node(s), active=%s)", p, len(b.Nodes), active)
	if wasConn {
		err = m.Connect(active, mode)
		m.notifyChange()
		return err
	}
	m.notifyChange()
	return nil
}

func (m *AppManager) ApplyConfigJSON(filename, content string) (string, error) {
	b, err := parseBundleJSONBytes([]byte(content))
	if err != nil {
		return "", err
	}
	base := filepath.Base(strings.TrimSpace(filename))
	if base == "" || base == "." || base == "/" || base == `\` {
		base = "rill3-nodes.json"
	}
	if !strings.HasSuffix(strings.ToLower(base), ".json") {
		base += ".json"
	}
	dir := rillConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, base)
	if err := rill.SaveClientBundle(dst, b); err != nil {
		return "", err
	}
	if err := m.SwitchConfigFile(dst); err != nil {
		return "", err
	}
	return dst, nil
}

func (m *AppManager) startRunner(name string, cfg rill.ClientConfig, listenOverride string, allowLAN, socksOnly, autoBypassTUN bool, globalIfaces []string) (*runningNode, error) {
	applyDefaults(&cfg)
	if listenOverride != "" {
		cfg.Listen = listenOverride
	}
	if allowLAN {
		cfg.AllowLAN = true
	}
	mixed := !socksOnly
	if cfg.Mixed != nil && !socksOnly {
		mixed = *cfg.Mixed
	}

	if cfg.Server == "" && cfg.Reality == "" && len(cfg.Entries) == 0 {
		return nil, fmt.Errorf("节点 %s 缺少 server 或 reality 地址", name)
	}
	if cfg.Server != "" {
		if _, _, err := net.SplitHostPort(cfg.Server); err != nil {
			return nil, fmt.Errorf("节点 %s server 格式错误: %w", name, err)
		}
	}
	if cfg.Alternate != "" {
		if _, _, err := net.SplitHostPort(cfg.Alternate); err != nil {
			return nil, fmt.Errorf("节点 %s alternate 格式错误: %w", name, err)
		}
	}
	if cfg.Reality != "" {
		if _, _, err := net.SplitHostPort(cfg.Reality); err != nil {
			return nil, fmt.Errorf("节点 %s reality 格式错误: %w", name, err)
		}
	}

	cipherID, err := parseCipher(cfg.Cipher)
	if err != nil {
		return nil, err
	}
	coverMode, err := rill.ParseCoverMode(cfg.Cover)
	if err != nil {
		return nil, err
	}
	stealthLevel, err := rill.ParseStealthLevel(cfg.Stealth)
	if err != nil {
		return nil, err
	}
	handshakeSplitMode, err := rill.ParseHandshakeSplitMode(cfg.HandshakeSplit)
	if err != nil {
		return nil, err
	}
	parsedPorts, err := rill.ParsePortSpec(cfg.PortRange)
	if err != nil {
		return nil, err
	}
	var rotateDur time.Duration
	if cfg.Rotate != "" {
		rotateDur, err = time.ParseDuration(cfg.Rotate)
		if err != nil {
			return nil, fmt.Errorf("invalid rotate %q: %w", cfg.Rotate, err)
		}
	}
	id, err := rill.BuildClientIdentity(cfg)
	if err != nil {
		return nil, err
	}

	tcpNet := "tcp4"
	if ap, perr := netip.ParseAddrPort(cfg.Listen); perr == nil && ap.Addr().Unmap().Is6() {
		tcpNet = "tcp6"
	} else if host, _, herr := net.SplitHostPort(cfg.Listen); herr == nil && host == "" {
		tcpNet = "tcp"
	}
	ln, err := net.Listen(tcpNet, cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("监听 %s 失败: %w", cfg.Listen, err)
	}

	cli := &rill.Client{
		Identity:    id,
		Server:      cfg.Server,
		Alternate:   cfg.Alternate,
		RealityAddr: cfg.Reality,
		Entries:     cfg.Entries,
		TCPMode:     cfg.TCPMode,
		Mixed:       mixed,
		AllowLAN:    cfg.AllowLAN,
		Options: rill.SessionOptions{
			Lanes:           cfg.Lanes,
			InitialMbps:     cfg.InitialMbps,
			MaxMbps:         cfg.MaxMbps,
			TargetMbps:      cfg.TargetMbps,
			DisableRacing:   cfg.NoRacing,
			Cipher:          cipherID,
			Cover:           coverMode,
			Stealth:         stealthLevel,
			HandshakeSplit:  handshakeSplitMode,
			ElasticLanes:    cfg.Elastic,
			FastOpen:        cfg.FastOpen && !cfg.StrictOpen,
			RotateInterval:  rotateDur,
			MimicServerName: cfg.SNI,
			MasquePath:      cfg.MasquePath,
			TLSInsecure:     cfg.TLSInsecure,
			CAFile:          cfg.CAFile,
			Stats:           false,
			Interface:       cfg.Interface,
			Interfaces:      globalIfaces,
			AutoBypassTUN:   autoBypassTUN,
			ServerPorts:     parsedPorts,
		},
	}

	rn := &runningNode{
		name:   name,
		listen: ln.Addr().String(),
		ln:     ln,
		cli:    cli,
	}
	go func() {
		if err := cli.Serve(ln); err != nil && !isNetClosed(err) {
			log.Printf("[%s] serve stopped: %v", name, err)
		}
	}()
	log.Printf("[%s] connected on %s (server=%s cover=%s lanes=%d)",
		name, rn.listen, nodeDisplayEndpoint(cfg), coverMode, cfg.Lanes)
	return rn, nil
}

type trayStateSnapshot struct {
	Connected  bool
	SysProxyOn bool
	ActiveNode string
	Addr       string
	Mode       string
}

func (m *AppManager) traySnapshot() trayStateSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	addr := m.settings.Listen
	if r, ok := m.runners[m.bundle.Active]; ok && r.listen != "" {
		addr = r.listen
	} else {
		for _, r := range m.runners {
			if r.listen != "" {
				addr = r.listen
				break
			}
		}
	}
	if addr == "" {
		addr = "127.0.0.1:18780"
	}
	return trayStateSnapshot{
		Connected:  m.connected,
		SysProxyOn: m.sysProxyOn,
		ActiveNode: m.bundle.Active,
		Addr:       addr,
		Mode:       m.settings.Mode,
	}
}

type detachedRunners struct {
	runners         map[string]*runningNode
	disableSysProxy bool
	traffic         *trafficStore
	recordedAt      time.Time
}

func (m *AppManager) detachRunnersLocked(clearSysProxy bool) detachedRunners {
	now := time.Now()
	dr := detachedRunners{
		runners:         m.runners,
		disableSysProxy: clearSysProxy && m.sysProxyOn,
		traffic:         m.traffic,
		recordedAt:      now,
	}
	if dr.disableSysProxy {
		m.sysProxyOn = false
	}
	for name, r := range m.runners {
		if m.traffic != nil {
			snap := r.cli.Snapshot()
			var nRx, nTx uint64
			if snap.PayloadRxBytes >= r.lastRx {
				nRx = snap.PayloadRxBytes - r.lastRx
			}
			if snap.PayloadTxBytes >= r.lastTx {
				nTx = snap.PayloadTxBytes - r.lastTx
			}
			if nRx > 0 || nTx > 0 {
				m.traffic.Record(now, name, nRx, nTx)
			}
		}
	}
	m.runners = make(map[string]*runningNode)
	m.connected = false
	m.lastTxBytes = 0
	m.lastRxBytes = 0
	m.downMbps = 0
	m.upMbps = 0
	return dr
}

func closeDetachedRunners(dr detachedRunners) {
	if dr.disableSysProxy {
		if err := disableSystemProxy(); err != nil {
			log.Printf("disable system proxy warning: %v", err)
		}
	}
	for name, r := range dr.runners {
		_ = r.ln.Close()
		r.cli.Close()
		log.Printf("[%s] disconnected (%s)", name, r.listen)
	}
	if dr.traffic != nil && len(dr.runners) > 0 {
		_ = dr.traffic.SaveIfDirty(dr.recordedAt)
	}
}

func (m *AppManager) Connect(nodeName, mode string) error {
	m.opMu.Lock()
	err := m.connectOp(nodeName, mode)
	m.opMu.Unlock()
	m.notifyChange()
	return err
}

// connectOp runs the connect lifecycle with m.opMu already held, performing all
// listener teardown, socket binding, and system proxy updates outside m.mu so
// UI rendering and tray queries never block.
func (m *AppManager) connectOp(nodeName, mode string) error {
	type startTarget struct {
		name      string
		cfg       rill.ClientConfig
		listen    string
		effIfaces []string
	}

	m.mu.Lock()
	if len(m.bundle.Nodes) == 0 {
		m.mu.Unlock()
		return fmt.Errorf("尚未配置任何节点，请先导入 rill:// 链接或选择配置文件")
	}
	if mode == "single" || mode == "all" {
		m.settings.Mode = mode
	}
	if nodeName != "" {
		if _, ok := m.bundle.Nodes[nodeName]; !ok {
			m.mu.Unlock()
			return fmt.Errorf("节点 %q 不存在", nodeName)
		}
		m.bundle.Active = nodeName
		_ = m.saveLocked()
	}
	if m.bundle.Active == "" {
		m.bundle.Active = sortedNames(m.bundle.Nodes)[0]
	}

	wasSysProxy := m.sysProxyOn
	settings := m.settings
	var targets []startTarget
	if settings.Mode == "all" {
		names := sortedNames(m.bundle.Nodes)
		listenMap := resolveNodeListenMap(m.bundle.Nodes)
		targets = make([]startTarget, 0, len(names))
		for _, name := range names {
			cfg := m.bundle.Nodes[name]
			targets = append(targets, startTarget{
				name:      name,
				cfg:       cfg,
				listen:    listenMap[name],
				effIfaces: resolveEffectiveInterfaces(cfg, settings),
			})
		}
	} else {
		name := m.bundle.Active
		cfg := m.bundle.Nodes[name]
		listen := settings.Listen
		if listen == "" {
			listen = cfg.Listen
		}
		if listen == "" {
			listen = "127.0.0.1:18780"
		}
		targets = []startTarget{{
			name:      name,
			cfg:       cfg,
			listen:    listen,
			effIfaces: resolveEffectiveInterfaces(cfg, settings),
		}}
	}

	detached := m.detachRunnersLocked(false)
	m.mu.Unlock()

	closeDetachedRunners(detached)

	started := make(map[string]*runningNode, len(targets))
	for _, tgt := range targets {
		rn, err := m.startRunner(tgt.name, tgt.cfg, tgt.listen, settings.AllowLAN, settings.SocksOnly, settings.MihomoCompanion, tgt.effIfaces)
		if err != nil {
			for name, r := range started {
				_ = r.ln.Close()
				r.cli.Close()
				log.Printf("[%s] disconnected (%s)", name, r.listen)
			}
			if wasSysProxy {
				if derr := disableSystemProxy(); derr != nil {
					log.Printf("disable system proxy warning: %v", derr)
				}
				m.mu.Lock()
				m.sysProxyOn = false
				m.mu.Unlock()
			}
			return err
		}
		started[tgt.name] = rn
	}

	m.mu.Lock()
	m.runners = started
	m.connected = true
	host, port, hasProxy := m.activeProxyHostPortLocked()
	m.mu.Unlock()

	if wasSysProxy && hasProxy {
		spErr := enableSystemProxy(host, port)
		m.mu.Lock()
		if spErr != nil {
			m.sysProxyOn = false
			m.sysProxyErr = spErr.Error()
		} else {
			m.sysProxyOn = true
			m.sysProxyErr = ""
		}
		m.mu.Unlock()
	}
	return nil
}

func (m *AppManager) Disconnect() {
	m.opMu.Lock()
	m.mu.Lock()
	detached := m.detachRunnersLocked(true)
	m.mu.Unlock()
	closeDetachedRunners(detached)
	m.opMu.Unlock()
	m.notifyChange()
}

func (m *AppManager) SelectNode(name string) error {
	m.mu.Lock()
	_, ok := m.bundle.Nodes[name]
	wasConn := m.connected
	mode := m.settings.Mode
	if ok {
		m.bundle.Active = name
		_ = m.saveLocked()
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("节点 %q 不存在", name)
	}
	if wasConn && mode == "single" {
		return m.Connect(name, "single")
	}
	if wasConn && mode == "all" {
		m.opMu.Lock()
		m.mu.Lock()
		sysOn := m.sysProxyOn
		host, port, hasProxy := m.activeProxyHostPortLocked()
		m.mu.Unlock()
		if sysOn && hasProxy {
			_ = enableSystemProxy(host, port)
		}
		m.opMu.Unlock()
	}
	m.notifyChange()
	return nil
}

func (m *AppManager) SaveNode(oldName, name string, cfg rill.ClientConfig) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("节点名称不能为空")
	}
	if strings.TrimSpace(cfg.Server) == "" && strings.TrimSpace(cfg.Reality) == "" && len(cfg.Entries) == 0 {
		return fmt.Errorf("请填写服务器地址、REALITY 地址或多入口列表")
	}
	if _, err := rill.BuildClientIdentity(cfg); err != nil {
		return fmt.Errorf("密钥配置无效: %w", err)
	}
	m.mu.Lock()
	if oldName != "" && oldName != name {
		delete(m.bundle.Nodes, oldName)
		if m.bundle.Active == oldName {
			m.bundle.Active = name
		}
	}
	m.bundle.Nodes[name] = cfg
	if m.bundle.Active == "" {
		m.bundle.Active = name
	}
	err := m.saveLocked()
	wasConn := m.connected
	mode := m.settings.Mode
	active := m.bundle.Active
	m.mu.Unlock()
	if err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}
	log.Printf("saved node %q", name)
	if wasConn && (active == name || mode == "all") {
		return m.Connect(active, mode)
	}
	m.notifyChange()
	return nil
}

func (m *AppManager) DeleteNode(name string) error {
	m.opMu.Lock()
	m.mu.Lock()
	var detached detachedRunners
	if _, running := m.runners[name]; running {
		detached = m.detachRunnersLocked(true)
	}
	delete(m.bundle.Nodes, name)
	delete(m.probes, name)
	if m.bundle.Active == name {
		names := sortedNames(m.bundle.Nodes)
		if len(names) > 0 {
			m.bundle.Active = names[0]
		} else {
			m.bundle.Active = ""
		}
	}
	err := m.saveLocked()
	m.mu.Unlock()

	closeDetachedRunners(detached)
	m.opMu.Unlock()
	if err != nil {
		return err
	}
	log.Printf("deleted node %q", name)
	m.notifyChange()
	return nil
}

func (m *AppManager) ExportNode(name string) (uri string, rawJSON string, err error) {
	m.mu.Lock()
	cfg, ok := m.bundle.Nodes[name]
	m.mu.Unlock()
	if !ok {
		return "", "", fmt.Errorf("节点不存在")
	}
	if cfg.ClientKey == "" && cfg.Identity != "" {
		if ck, sp, e := rill.ExportIdentityKeys(cfg.Identity); e == nil {
			cfg.ClientKey = ck
			cfg.ServerPub = sp
			cfg.Identity = ""
		}
	}
	u, _ := rill.FormatClientURI(cfg)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return u, string(b), nil
}

func (m *AppManager) UpdateSettings(req AppSettings) error {
	if req.Listen != "" {
		if _, _, err := net.SplitHostPort(req.Listen); err != nil {
			return fmt.Errorf("无效的监听地址: %w", err)
		}
	}
	if req.Mode != "single" && req.Mode != "all" {
		req.Mode = "single"
	}
	m.mu.Lock()
	m.settings = req
	wasConn := m.connected
	active := m.bundle.Active
	m.savePrefsLocked()
	m.mu.Unlock()
	if wasConn {
		return m.Connect(active, req.Mode)
	}
	m.notifyChange()
	return nil
}

func (m *AppManager) activeProxyHostPortLocked() (string, int, bool) {
	if r, ok := m.runners[m.bundle.Active]; ok {
		return splitProxyHostPort(r.listen)
	}
	for _, r := range m.runners {
		return splitProxyHostPort(r.listen)
	}
	return "", 0, false
}

func splitProxyHostPort(addr string) (string, int, bool) {
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, false
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 {
		return "", 0, false
	}
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return h, p, true
}

func (m *AppManager) SetSystemProxy(enable bool) error {
	m.opMu.Lock()
	if !enable {
		err := disableSystemProxy()
		m.mu.Lock()
		m.sysProxyOn = false
		if err != nil {
			m.sysProxyErr = err.Error()
		} else {
			m.sysProxyErr = ""
		}
		m.mu.Unlock()
		m.opMu.Unlock()
		if err == nil {
			log.Printf("system proxy disabled")
		}
		m.notifyChange()
		return err
	}

	m.mu.Lock()
	if !m.connected {
		m.mu.Unlock()
		m.opMu.Unlock()
		return fmt.Errorf("请先连接代理节点再开启系统代理")
	}
	host, port, ok := m.activeProxyHostPortLocked()
	m.mu.Unlock()
	if !ok {
		m.opMu.Unlock()
		return fmt.Errorf("无法获取当前本地代理端口")
	}

	err := enableSystemProxy(host, port)
	m.mu.Lock()
	if err != nil {
		m.sysProxyOn = false
		m.sysProxyErr = err.Error()
	} else {
		m.sysProxyOn = true
		m.sysProxyErr = ""
	}
	m.mu.Unlock()
	m.opMu.Unlock()
	if err == nil {
		log.Printf("system proxy enabled -> %s:%d (%s)", host, port, systemProxyPlatformNote())
	}
	m.notifyChange()
	return err
}

func (m *AppManager) ProbeNode(name string) probeResult {
	m.mu.Lock()
	cfg, ok := m.bundle.Nodes[name]
	existing := m.runners[name]
	settings := m.settings
	m.mu.Unlock()
	if !ok {
		return probeResult{OK: false, Error: "node not found", TestedAt: time.Now().Unix()}
	}

	proxyAddr := ""
	var tempRunner *runningNode
	if existing != nil {
		proxyAddr = existing.listen
	} else {
		effIfaces := resolveEffectiveInterfaces(cfg, settings)
		rn, err := m.startRunner(name+"-probe", cfg, "127.0.0.1:0", false, false, settings.MihomoCompanion, effIfaces)
		if err != nil {
			res := probeResult{OK: false, Error: err.Error(), TestedAt: time.Now().Unix()}
			m.mu.Lock()
			m.probes[name] = res
			m.mu.Unlock()
			m.notifyChange()
			return res
		}
		tempRunner = rn
		proxyAddr = rn.listen
		defer func() {
			_ = tempRunner.ln.Close()
			tempRunner.cli.Close()
		}()
		time.Sleep(180 * time.Millisecond)
	}

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	hc := &http.Client{Transport: transport, Timeout: 12 * time.Second}

	start := time.Now()
	resp, err := hc.Get("https://api.ipify.org")
	var res probeResult
	if err != nil {
		res = probeResult{OK: false, Error: err.Error(), TestedAt: time.Now().Unix()}
	} else {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		lat := time.Since(start).Milliseconds()
		ip := strings.TrimSpace(string(body))
		if resp.StatusCode == 200 && ip != "" {
			res = probeResult{OK: true, LatencyMs: lat, EgressIP: ip, TestedAt: time.Now().Unix()}
		} else {
			res = probeResult{OK: false, LatencyMs: lat, Error: fmt.Sprintf("HTTP %d", resp.StatusCode), TestedAt: time.Now().Unix()}
		}
	}
	transport.CloseIdleConnections()

	m.mu.Lock()
	m.probes[name] = res
	m.mu.Unlock()
	if res.OK {
		log.Printf("[%s] probe OK: %dms (egress %s)", name, res.LatencyMs, res.EgressIP)
	} else {
		log.Printf("[%s] probe failed: %s", name, res.Error)
	}
	m.notifyChange()
	return res
}

func (m *AppManager) ProbeAll() {
	m.mu.Lock()
	names := sortedNames(m.bundle.Nodes)
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func(node string) {
			defer wg.Done()
			m.ProbeNode(node)
		}(n)
	}
	wg.Wait()
}

type nodeView struct {
	Name       string                `json:"name"`
	Config     rill.ClientConfig     `json:"config"`
	Active     bool                  `json:"active"`
	Running    bool                  `json:"running"`
	ListenAddr string                `json:"listen_addr,omitempty"`
	Telemetry  *rill.ClientTelemetry `json:"telemetry,omitempty"`
	Probe      *probeResult          `json:"probe,omitempty"`
}

type stateResponse struct {
	Version         string                    `json:"version"`
	OS              string                    `json:"os"`
	Arch            string                    `json:"arch"`
	ConfigPath      string                    `json:"config_path"`
	Connected       bool                      `json:"connected"`
	ActiveNode      string                    `json:"active_node"`
	ActiveListen    string                    `json:"active_listen"`
	SysProxyOn      bool                      `json:"sys_proxy_on"`
	SysProxyNote    string                    `json:"sys_proxy_note"`
	SysProxyErr     string                    `json:"sys_proxy_err,omitempty"`
	MihomoSubOn     bool                      `json:"mihomo_sub_on"`
	MihomoSubURL    string                    `json:"mihomo_sub_url"`
	MihomoProvURL   string                    `json:"mihomo_prov_url"`
	Settings        AppSettings               `json:"settings"`
	LocalInterfaces []rill.MultihomeInterface `json:"local_interfaces,omitempty"`
	DownMbps        float64                   `json:"down_mbps"`
	UpMbps          float64                   `json:"up_mbps"`
	History         []ratePoint               `json:"history"`
	PrimaryStats    rill.ClientTelemetry      `json:"primary_stats"`
	Nodes           []nodeView                `json:"nodes"`
}

func (m *AppManager) BuildState() stateResponse {
	m.mu.Lock()
	defer m.mu.Unlock()

	names := sortedNames(m.bundle.Nodes)
	nodes := make([]nodeView, 0, len(names))
	var primaryStats rill.ClientTelemetry
	activeListen := m.settings.Listen

	for _, name := range names {
		cfg := m.bundle.Nodes[name]
		applyDefaults(&cfg)
		nv := nodeView{
			Name:   name,
			Config: cfg,
			Active: name == m.bundle.Active,
		}
		if r, ok := m.runners[name]; ok {
			nv.Running = true
			nv.ListenAddr = r.listen
			snap := r.cli.Snapshot()
			nv.Telemetry = &snap
			if name == m.bundle.Active || !primaryStats.Connected {
				primaryStats = snap
				activeListen = r.listen
			}
		}
		if p, ok := m.probes[name]; ok {
			cp := p
			nv.Probe = &cp
		}
		nodes = append(nodes, nv)
	}

	hist := make([]ratePoint, len(m.history))
	copy(hist, m.history)

	subAddr := m.mihomoSubAddrLocked()
	subOn := false
	if m.mihomoSub != nil {
		subAddr = m.mihomoSub.addr
		subOn = true
	}

	localIfs := make([]rill.MultihomeInterface, len(m.localIfaces))
	copy(localIfs, m.localIfaces)

	return stateResponse{
		Version:         appVersion,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		ConfigPath:      m.configPath,
		Connected:       m.connected,
		ActiveNode:      m.bundle.Active,
		ActiveListen:    activeListen,
		SysProxyOn:      m.sysProxyOn,
		SysProxyNote:    systemProxyPlatformNote(),
		SysProxyErr:     m.sysProxyErr,
		MihomoSubOn:     subOn,
		MihomoSubURL:    fmt.Sprintf("http://%s/sub/mihomo.yaml", subAddr),
		MihomoProvURL:   fmt.Sprintf("http://%s/sub/providers.yaml", subAddr),
		Settings:        m.settings,
		LocalInterfaces: localIfs,
		DownMbps:        m.downMbps,
		UpMbps:          m.upMbps,
		History:         hist,
		PrimaryStats:    primaryStats,
		Nodes:           nodes,
	}
}

func isHTTPSubscriptionURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Host != ""
}

func redactSubscriptionURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host + "/<redacted>"
}

// parseSubscriptionTarget splits optional local-only #fragment hints (#salt=...&fp=...)
// without ever transmitting them over HTTP.
func parseSubscriptionTarget(rawURL, customSalt string) (fetchURL, urlPath, effectiveSalt, pinnedFP string, hostIsIP bool, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", "", "", false, fmt.Errorf("请输入有效的 http:// 或 https:// 订阅链接")
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", "", "", "", false, fmt.Errorf("请输入有效的 http:// 或 https:// 订阅链接")
	}
	frag := strings.TrimSpace(u.Fragment)
	u.Fragment = ""
	u.RawFragment = ""

	effectiveSalt = strings.TrimSpace(customSalt)
	if frag != "" {
		if strings.Contains(frag, "=") {
			if q, qerr := url.ParseQuery(frag); qerr == nil {
				if effectiveSalt == "" {
					effectiveSalt = strings.TrimSpace(q.Get("salt"))
				}
				pinnedFP = strings.ToLower(strings.TrimSpace(q.Get("fp")))
			}
		} else if effectiveSalt == "" {
			effectiveSalt = frag
		}
	}
	return u.String(), u.Path, effectiveSalt, pinnedFP, net.ParseIP(u.Hostname()) != nil, nil
}

func isSelfSignedTLSError(err error) bool {
	if err == nil {
		return false
	}
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	return errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he)
}

func (m *AppManager) importSubscriptionURL(ctx context.Context, rawURL, customName, userSalt string) ([]string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if !isHTTPSubscriptionURL(rawURL) {
		return nil, fmt.Errorf("请输入有效的 http:// 或 https:// 订阅链接")
	}
	fetchURL, urlPath, effectiveSalt, pinnedFP, hostIsIP, err := parseSubscriptionTarget(rawURL, userSalt)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, subscriptionHTTPTimeout)
	defer cancel()

	doFetch := func(hc *http.Client) (*http.Response, error) {
		req, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, fetchURL, nil)
		if rerr != nil {
			return nil, fmt.Errorf("构造订阅请求失败: %w", rerr)
		}
		req.Header.Set("User-Agent", "Rill/3")
		req.Header.Set("Accept", "text/plain, application/json, */*")
		return hc.Do(req)
	}

	m.mu.Lock()
	customHC := m.subHTTPClient
	m.mu.Unlock()

	var resp *http.Response
	requireAEAD := false

	if customHC != nil {
		resp, err = doFetch(customHC)
	} else if pinnedFP != "" {
		wantFP := strings.ToLower(strings.ReplaceAll(pinnedFP, ":", ""))
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 12 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return errors.New("server presented no TLS certificate")
					}
					sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
					if hex.EncodeToString(sum[:]) != wantFP {
						return errors.New("TLS 证书指纹校验不匹配")
					}
					return nil
				},
			},
		}
		defer tr.CloseIdleConnections()
		resp, err = doFetch(&http.Client{Transport: tr, Timeout: subscriptionHTTPTimeout})
	} else {
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 12 * time.Second,
		}
		defer tr.CloseIdleConnections()
		resp, err = doFetch(&http.Client{Transport: tr, Timeout: subscriptionHTTPTimeout})

		// Direct bare-IP self-signed HTTPS fallback: permitted ONLY when the
		// fetched payload passes RILLSUB1 AEAD cryptographic authentication.
		if err != nil && hostIsIP && strings.HasPrefix(strings.ToLower(fetchURL), "https://") && isSelfSignedTLSError(err) {
			trSelf := &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DisableKeepAlives:     true,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 12 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS13,
					InsecureSkipVerify: true,
				},
			}
			defer trSelf.CloseIdleConnections()
			resp, err = doFetch(&http.Client{Transport: trSelf, Timeout: subscriptionHTTPTimeout})
			if err == nil {
				requireAEAD = true
			}
		}
	}

	if err != nil {
		return nil, fmt.Errorf("拉取订阅失败: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("读取订阅内容失败: %w", readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("拉取订阅失败: HTTP %d", resp.StatusCode)
	}
	if len(body) > maxSubscriptionBytes {
		return nil, fmt.Errorf("订阅内容过大（超过 4 MiB）")
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\uFEFF"))
	if text == "" {
		return nil, fmt.Errorf("订阅链接返回内容为空")
	}

	if rill.IsEncryptedSubscription(text) {
		plainBytes, derr := rill.DecryptSubscription(text, urlPath, effectiveSalt)
		if derr != nil {
			return nil, derr
		}
		text = string(plainBytes)
	} else if requireAEAD {
		return nil, fmt.Errorf("直连 IP 自签 HTTPS 订阅仅允许 RILLSUB1 加密内容（如需明文请使用受信任证书或附加 #fp= 指纹）")
	}

	added, err := m.importPayload(text, customName)
	if err != nil {
		return nil, err
	}
	log.Printf("imported %d node(s) from subscription %s (%d bytes)", len(added), redactSubscriptionURL(rawURL), len(body))
	return added, nil
}

func (m *AppManager) importPayload(raw, customName string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.importPayloadLocked(raw, customName, true)
}

func (m *AppManager) importPayloadLocked(raw, customName string, allowBase64 bool) ([]string, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if raw == "" {
		return nil, fmt.Errorf("导入内容不能为空")
	}
	customName = strings.TrimSpace(customName)

	if strings.HasPrefix(raw, "{") {
		var bundle rill.ClientBundle
		if err := json.Unmarshal([]byte(raw), &bundle); err == nil && len(bundle.Nodes) > 0 {
			var added []string
			for k, v := range bundle.Nodes {
				if strings.TrimSpace(v.Server) == "" && strings.TrimSpace(v.Reality) == "" && len(v.Entries) == 0 {
					return nil, fmt.Errorf("节点 %s 缺少服务器地址", k)
				}
				if _, ierr := rill.BuildClientIdentity(v); ierr != nil {
					return nil, fmt.Errorf("节点 %s 密钥无效: %w", k, ierr)
				}
			}
			for k, v := range bundle.Nodes {
				m.bundle.Nodes[k] = v
				added = append(added, k)
			}
			sort.Strings(added)
			if m.bundle.Active == "" {
				if bundle.Active != "" {
					if _, ok := m.bundle.Nodes[bundle.Active]; ok {
						m.bundle.Active = bundle.Active
					}
				}
				if m.bundle.Active == "" && len(added) > 0 {
					m.bundle.Active = added[0]
				}
			}
			if err := m.saveLocked(); err != nil {
				return nil, err
			}
			log.Printf("imported %d node(s) from JSON bundle: %s", len(added), strings.Join(added, ", "))
			return added, nil
		}
		var single rill.ClientConfig
		if err := json.Unmarshal([]byte(raw), &single); err != nil {
			return nil, fmt.Errorf("JSON 解析失败: %w", err)
		}
		if strings.TrimSpace(single.Server) == "" && strings.TrimSpace(single.Reality) == "" && len(single.Entries) == 0 {
			return nil, fmt.Errorf("JSON 配置缺少 server / reality / entries 地址")
		}
		if _, err := rill.BuildClientIdentity(single); err != nil {
			return nil, fmt.Errorf("密钥无效: %w", err)
		}
		name := customName
		if name == "" {
			name = deriveNodeName(single, m.bundle.Nodes)
		}
		m.bundle.Nodes[name] = single
		if m.bundle.Active == "" {
			m.bundle.Active = name
		}
		if err := m.saveLocked(); err != nil {
			return nil, err
		}
		log.Printf("imported node %q from JSON", name)
		return []string{name}, nil
	}

	if strings.HasPrefix(raw, "[") {
		var uriList []string
		if err := json.Unmarshal([]byte(raw), &uriList); err == nil && len(uriList) > 0 {
			uris := make([]string, 0, len(uriList))
			for _, item := range uriList {
				item = strings.TrimSpace(item)
				if strings.HasPrefix(item, "rill://") || strings.HasPrefix(item, "rill2://") {
					uris = append(uris, item)
				}
			}
			if len(uris) > 0 {
				return m.importURIsLocked(uris, customName)
			}
		}

		type namedClientConfig struct {
			Name string `json:"name"`
			rill.ClientConfig
		}
		var items []namedClientConfig
		if err := json.Unmarshal([]byte(raw), &items); err != nil {
			return nil, fmt.Errorf("JSON 数组解析失败: %w", err)
		}
		if len(items) == 0 {
			return nil, fmt.Errorf("JSON 数组为空")
		}
		type parsedItem struct {
			name string
			cfg  rill.ClientConfig
		}
		batchUsed := make(map[string]bool, len(items))
		parsed := make([]parsedItem, 0, len(items))
		for i, item := range items {
			if strings.TrimSpace(item.Server) == "" && strings.TrimSpace(item.Reality) == "" && len(item.Entries) == 0 {
				return nil, fmt.Errorf("第 %d 个节点缺少服务器地址", i+1)
			}
			if _, err := rill.BuildClientIdentity(item.ClientConfig); err != nil {
				return nil, fmt.Errorf("第 %d 个节点密钥无效: %w", i+1, err)
			}
			name := strings.TrimSpace(item.Name)
			if name == "" && customName != "" && len(items) == 1 {
				name = customName
			}
			if name != "" {
				name = uniqueBatchName(name, batchUsed)
			} else {
				name = deriveNodeNameWithBatch(item.ClientConfig, m.bundle.Nodes, batchUsed)
			}
			batchUsed[name] = true
			parsed = append(parsed, parsedItem{name: name, cfg: item.ClientConfig})
		}
		added := make([]string, 0, len(parsed))
		for _, p := range parsed {
			m.bundle.Nodes[p.name] = p.cfg
			added = append(added, p.name)
		}
		if m.bundle.Active == "" && len(added) > 0 {
			m.bundle.Active = added[0]
		}
		if err := m.saveLocked(); err != nil {
			return nil, err
		}
		log.Printf("imported %d node(s) from JSON array: %s", len(added), strings.Join(added, ", "))
		return added, nil
	}

	if uris := extractRillURIs(raw); len(uris) > 0 {
		return m.importURIsLocked(uris, customName)
	}

	if allowBase64 {
		if decoded, ok := decodeSubscriptionBase64(raw); ok {
			return m.importPayloadLocked(decoded, customName, false)
		}
	}

	return nil, fmt.Errorf("未识别到有效的 rill:// 链接或 JSON 配置")
}

func (m *AppManager) importURIsLocked(uris []string, customName string) ([]string, error) {
	type parsedURI struct {
		name string
		cfg  rill.ClientConfig
	}
	batchUsed := make(map[string]bool, len(uris))
	parsed := make([]parsedURI, 0, len(uris))
	for _, line := range uris {
		cfg, err := rill.ParseClientURI(line)
		if err != nil {
			return nil, fmt.Errorf("解析链接失败: %w", err)
		}
		var name string
		if customName != "" && len(uris) == 1 {
			name = customName
		} else if frag := extractURIFragment(line); frag != "" {
			name = uniqueBatchName(frag, batchUsed)
		} else {
			name = deriveNodeNameWithBatch(cfg, m.bundle.Nodes, batchUsed)
		}
		batchUsed[name] = true
		parsed = append(parsed, parsedURI{name: name, cfg: cfg})
	}
	added := make([]string, 0, len(parsed))
	for _, p := range parsed {
		m.bundle.Nodes[p.name] = p.cfg
		added = append(added, p.name)
	}
	if m.bundle.Active == "" && len(added) > 0 {
		m.bundle.Active = added[0]
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	log.Printf("imported %d node(s) from URI: %s", len(added), strings.Join(added, ", "))
	return added, nil
}

func extractRillURIs(raw string) []string {
	var uris []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "rill://") || strings.HasPrefix(line, "rill2://") {
			rest := line[7:]
			if !strings.Contains(rest, "rill://") && !strings.Contains(rest, "rill2://") {
				uris = append(uris, line)
				continue
			}
		}
		for _, tok := range strings.Fields(line) {
			if strings.HasPrefix(tok, "rill://") || strings.HasPrefix(tok, "rill2://") {
				uris = append(uris, tok)
			}
		}
	}
	return uris
}

func extractURIFragment(rawURI string) string {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(u.Fragment)
}

func decodeSubscriptionBase64(raw string) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, raw)
	if len(compact) < 16 {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		dec, err := enc.DecodeString(compact)
		if err != nil || len(dec) == 0 || !utf8.Valid(dec) {
			continue
		}
		s := strings.TrimSpace(strings.TrimPrefix(string(dec), "\uFEFF"))
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") ||
			strings.Contains(s, "rill://") || strings.Contains(s, "rill2://") {
			return s, true
		}
	}
	return "", false
}

func uniqueBatchName(base string, used map[string]bool) string {
	name := base
	for i := 2; used[name]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

func deriveNodeNameWithBatch(cfg rill.ClientConfig, existing map[string]rill.ClientConfig, batchUsed map[string]bool) string {
	base := "node"
	if h, _, err := net.SplitHostPort(cfg.Server); err == nil && h != "" {
		base = strings.ReplaceAll(h, ":", "-")
	} else if h, _, err := net.SplitHostPort(cfg.Reality); err == nil && h != "" {
		base = strings.ReplaceAll(h, ":", "-")
	} else if len(cfg.Entries) > 0 {
		if h, _, err := net.SplitHostPort(cfg.Entries[0].Server); err == nil && h != "" {
			base = strings.ReplaceAll(h, ":", "-")
		}
	}
	name := base
	for i := 2; ; i++ {
		if _, taken := existing[name]; !taken && !batchUsed[name] {
			return name
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
}

func deriveNodeName(cfg rill.ClientConfig, existing map[string]rill.ClientConfig) string {
	return deriveNodeNameWithBatch(cfg, existing, nil)
}

func findDefaultConfig() string {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "rill3-nodes.json"),
			filepath.Join(dir, "rill-client.json"),
		)
		contentsDir := filepath.Dir(dir)
		if filepath.Base(contentsDir) == "Contents" {
			appBundle := filepath.Dir(contentsDir)
			if strings.HasSuffix(appBundle, ".app") {
				appParent := filepath.Dir(appBundle)
				resDir := filepath.Join(contentsDir, "Resources")
				candidates = append(candidates,
					filepath.Join(appParent, "rill3-nodes.json"),
					filepath.Join(appParent, "rill-client.json"),
					filepath.Join(resDir, "rill3-nodes.json"),
					filepath.Join(resDir, "rill-client.json"),
				)
			}
		}
	}
	candidates = append(candidates, "rill3-nodes.json", "rill-client.json")
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".config", "rill", "rill3-nodes.json"),
			filepath.Join(home, ".config", "rill", "client.json"),
		)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func sortedNames(m map[string]rill.ClientConfig) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func applyDefaults(cfg *rill.ClientConfig) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:18780"
	}
	if cfg.Lanes <= 0 {
		cfg.Lanes = 4
	}
	if cfg.InitialMbps <= 0 {
		cfg.InitialMbps = 40
	}
	if cfg.MaxMbps <= 0 {
		cfg.MaxMbps = 1000
	}
	if cfg.Cover == "" {
		cfg.Cover = "reality"
	}
	if cfg.SNI == "" {
		cfg.SNI = rill.DefaultRealitySNI
	}
	if cfg.TCPMode == "" {
		cfg.TCPMode = "auto"
	}
	if cfg.Stealth == "" {
		cfg.Stealth = "standard"
	}
	if cfg.Cipher == "" {
		cfg.Cipher = "auto"
	}
}

func parseCipher(name string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto":
		return rill.CipherAuto, nil
	case "aes", "aes128", "aes-128-gcm":
		return rill.CipherAES128GCM, nil
	case "chacha", "chacha20", "chacha20-poly1305":
		return rill.CipherChaCha20Poly1305, nil
	default:
		return 0, fmt.Errorf("unknown cipher %q", name)
	}
}

func isNetClosed(err error) bool {
	return strings.Contains(err.Error(), "use of closed network connection")
}

func round2(v float64) float64 {
	if v < 0.005 {
		return 0
	}
	return float64(int64(v*100+0.5)) / 100
}
