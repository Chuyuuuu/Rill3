package gui

import (
	"context"
	"encoding/json"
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

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

const appVersion = "Rill/3 Native"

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
	Listen          string `json:"listen"`
	AllowLAN        bool   `json:"allow_lan"`
	SocksOnly       bool   `json:"socks_only"`
	Mode            string `json:"mode"` // "single" or "all"
	MihomoCompanion bool   `json:"mihomo_companion,omitempty"`
	MihomoSubAddr   string `json:"mihomo_sub_addr,omitempty"`
	SilentStart     bool   `json:"silent_start,omitempty"`
}

type AppManager struct {
	mu          sync.Mutex
	configPath  string
	bundle      rill.ClientBundle
	settings    AppSettings
	darkTheme   *bool
	connected   bool
	sysProxyOn  bool
	sysProxyErr string
	mihomoSub   *mihomoSubServer
	runners     map[string]*runningNode
	probes      map[string]probeResult
	history     []ratePoint
	lastTxBytes uint64
	lastRxBytes uint64
	lastSample  time.Time
	downMbps    float64
	upMbps      float64
	logs        *logBuffer
	onChange    func()
	quitFn      func()
}

func newAppManager(cfgPath string, settings AppSettings, logs *logBuffer) *AppManager {
	m := &AppManager{
		configPath: cfgPath,
		settings:   settings,
		runners:    make(map[string]*runningNode),
		probes:     make(map[string]probeResult),
		logs:       logs,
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
	defer m.mu.Unlock()

	if !m.connected && m.downMbps == 0 && m.upMbps == 0 {
		m.lastSample = now
		return false
	}

	var totalTx, totalRx uint64
	for _, r := range m.runners {
		snap := r.cli.Snapshot()
		// Measure application-layer goodput (excluding FEC repairs, retransmits, and framing/padding overhead).
		totalTx += snap.PayloadTxBytes
		totalRx += snap.PayloadRxBytes
	}

	var down, up float64
	if !m.lastSample.IsZero() && m.connected {
		dt := now.Sub(m.lastSample).Seconds()
		if dt > 0.1 {
			if totalRx >= m.lastRxBytes {
				down = float64(totalRx-m.lastRxBytes) * 8 / 1e6 / dt
			}
			if totalTx >= m.lastTxBytes {
				up = float64(totalTx-m.lastTxBytes) * 8 / 1e6 / dt
			}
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
	return m.connected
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
		ConfigPath: m.configPath,
		ActiveNode: m.bundle.Active,
		DarkTheme:  m.darkTheme,
		Settings:   m.settings,
	})
}

func validateBundle(b rill.ClientBundle) error {
	if len(b.Nodes) == 0 {
		return fmt.Errorf("配置文件中没有有效节点")
	}
	for name, cfg := range b.Nodes {
		if strings.TrimSpace(cfg.Server) == "" && strings.TrimSpace(cfg.Reality) == "" {
			return fmt.Errorf("节点 %s 缺少 server 或 reality 地址", name)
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

func (m *AppManager) startRunner(name string, cfg rill.ClientConfig, listenOverride string, allowLAN, socksOnly bool) (*runningNode, error) {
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

	if cfg.Server == "" && cfg.Reality == "" {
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
		TCPMode:     cfg.TCPMode,
		Mixed:       mixed,
		AllowLAN:    cfg.AllowLAN,
		Options: rill.SessionOptions{
			Lanes:           cfg.Lanes,
			InitialMbps:     cfg.InitialMbps,
			MaxMbps:         cfg.MaxMbps,
			TargetMbps:      cfg.TargetMbps,
			FecMinRatio:     cfg.FecMin,
			DisableFec:      cfg.NoFec,
			DisableRacing:   cfg.NoRacing,
			Cipher:          cipherID,
			Cover:           coverMode,
			Stealth:         stealthLevel,
			ElasticLanes:    cfg.Elastic,
			FastOpen:        cfg.FastOpen && !cfg.StrictOpen,
			RotateInterval:  rotateDur,
			MimicServerName: cfg.SNI,
			Stats:           false,
			Interface:       cfg.Interface,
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
		name, rn.listen, cfg.Server, coverMode, cfg.Lanes)
	return rn, nil
}

func (m *AppManager) stopAllLocked(clearSysProxy bool) {
	if clearSysProxy && m.sysProxyOn {
		if err := disableSystemProxy(); err != nil {
			log.Printf("disable system proxy warning: %v", err)
		}
		m.sysProxyOn = false
	}
	for name, r := range m.runners {
		_ = r.ln.Close()
		r.cli.Close()
		log.Printf("[%s] disconnected (%s)", name, r.listen)
	}
	m.runners = make(map[string]*runningNode)
	m.connected = false
	m.lastTxBytes = 0
	m.lastRxBytes = 0
	m.downMbps = 0
	m.upMbps = 0
}

func (m *AppManager) Connect(nodeName, mode string) error {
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
	m.stopAllLocked(false)

	if m.settings.Mode == "all" {
		names := sortedNames(m.bundle.Nodes)
		listenMap := resolveNodeListenMap(m.bundle.Nodes)
		for _, name := range names {
			cfg := m.bundle.Nodes[name]
			listen := listenMap[name]
			rn, err := m.startRunner(name, cfg, listen, m.settings.AllowLAN, m.settings.SocksOnly)
			if err != nil {
				m.stopAllLocked(true)
				m.mu.Unlock()
				return err
			}
			m.runners[name] = rn
		}
	} else {
		name := m.bundle.Active
		cfg := m.bundle.Nodes[name]
		listen := m.settings.Listen
		if listen == "" {
			listen = cfg.Listen
		}
		if listen == "" {
			listen = "127.0.0.1:18780"
		}
		rn, err := m.startRunner(name, cfg, listen, m.settings.AllowLAN, m.settings.SocksOnly)
		if err != nil {
			m.stopAllLocked(true)
			m.mu.Unlock()
			return err
		}
		m.runners[name] = rn
	}

	m.connected = true
	if wasSysProxy {
		if host, port, ok := m.activeProxyHostPortLocked(); ok {
			if err := enableSystemProxy(host, port); err != nil {
				m.sysProxyOn = false
				m.sysProxyErr = err.Error()
			} else {
				m.sysProxyOn = true
				m.sysProxyErr = ""
			}
		}
	}
	m.mu.Unlock()
	m.notifyChange()
	return nil
}

func (m *AppManager) Disconnect() {
	m.mu.Lock()
	m.stopAllLocked(true)
	m.mu.Unlock()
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
		m.mu.Lock()
		if m.sysProxyOn {
			if host, port, ok := m.activeProxyHostPortLocked(); ok {
				_ = enableSystemProxy(host, port)
			}
		}
		m.mu.Unlock()
	}
	m.notifyChange()
	return nil
}

func (m *AppManager) SaveNode(oldName, name string, cfg rill.ClientConfig) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("节点名称不能为空")
	}
	if strings.TrimSpace(cfg.Server) == "" && strings.TrimSpace(cfg.Reality) == "" {
		return fmt.Errorf("请填写服务器地址或 REALITY 地址")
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
	m.mu.Lock()
	if _, running := m.runners[name]; running {
		m.stopAllLocked(true)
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
	m.mu.Lock()
	if !enable {
		err := disableSystemProxy()
		m.sysProxyOn = false
		if err != nil {
			m.sysProxyErr = err.Error()
			m.mu.Unlock()
			m.notifyChange()
			return err
		}
		m.sysProxyErr = ""
		log.Printf("system proxy disabled")
		m.mu.Unlock()
		m.notifyChange()
		return nil
	}
	if !m.connected {
		m.mu.Unlock()
		return fmt.Errorf("请先连接代理节点再开启系统代理")
	}
	host, port, ok := m.activeProxyHostPortLocked()
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("无法获取当前本地代理端口")
	}
	if err := enableSystemProxy(host, port); err != nil {
		m.sysProxyOn = false
		m.sysProxyErr = err.Error()
		m.mu.Unlock()
		m.notifyChange()
		return err
	}
	m.sysProxyOn = true
	m.sysProxyErr = ""
	log.Printf("system proxy enabled -> %s:%d (%s)", host, port, systemProxyPlatformNote())
	m.mu.Unlock()
	m.notifyChange()
	return nil
}

func (m *AppManager) ProbeNode(name string) probeResult {
	m.mu.Lock()
	cfg, ok := m.bundle.Nodes[name]
	existing := m.runners[name]
	m.mu.Unlock()
	if !ok {
		return probeResult{OK: false, Error: "node not found", TestedAt: time.Now().Unix()}
	}

	proxyAddr := ""
	var tempRunner *runningNode
	if existing != nil {
		proxyAddr = existing.listen
	} else {
		rn, err := m.startRunner(name+"-probe", cfg, "127.0.0.1:0", false, false)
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
	Version        string               `json:"version"`
	OS             string               `json:"os"`
	Arch           string               `json:"arch"`
	ConfigPath     string               `json:"config_path"`
	Connected      bool                 `json:"connected"`
	ActiveNode     string               `json:"active_node"`
	ActiveListen   string               `json:"active_listen"`
	SysProxyOn     bool                 `json:"sys_proxy_on"`
	SysProxyNote   string               `json:"sys_proxy_note"`
	SysProxyErr    string               `json:"sys_proxy_err,omitempty"`
	MihomoSubOn    bool                 `json:"mihomo_sub_on"`
	MihomoSubURL   string               `json:"mihomo_sub_url"`
	MihomoProvURL  string               `json:"mihomo_prov_url"`
	Settings       AppSettings          `json:"settings"`
	DownMbps       float64              `json:"down_mbps"`
	UpMbps         float64              `json:"up_mbps"`
	History        []ratePoint          `json:"history"`
	PrimaryStats   rill.ClientTelemetry `json:"primary_stats"`
	Nodes          []nodeView           `json:"nodes"`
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

	return stateResponse{
		Version:       appVersion,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		ConfigPath:    m.configPath,
		Connected:     m.connected,
		ActiveNode:    m.bundle.Active,
		ActiveListen:  activeListen,
		SysProxyOn:    m.sysProxyOn,
		SysProxyNote:  systemProxyPlatformNote(),
		SysProxyErr:   m.sysProxyErr,
		MihomoSubOn:   subOn,
		MihomoSubURL:  fmt.Sprintf("http://%s/sub/mihomo.yaml", subAddr),
		MihomoProvURL: fmt.Sprintf("http://%s/sub/providers.yaml", subAddr),
		Settings:      m.settings,
		DownMbps:     m.downMbps,
		UpMbps:       m.upMbps,
		History:      hist,
		PrimaryStats: primaryStats,
		Nodes:        nodes,
	}
}

func (m *AppManager) importPayload(raw, customName string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var added []string
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "{") {
		var bundle rill.ClientBundle
		if err := json.Unmarshal([]byte(raw), &bundle); err == nil && len(bundle.Nodes) > 0 {
			for k, v := range bundle.Nodes {
				if _, ierr := rill.BuildClientIdentity(v); ierr != nil {
					return nil, fmt.Errorf("节点 %s 密钥无效: %w", k, ierr)
				}
				m.bundle.Nodes[k] = v
				added = append(added, k)
			}
			if m.bundle.Active == "" {
				if bundle.Active != "" {
					m.bundle.Active = bundle.Active
				} else if len(added) > 0 {
					sort.Strings(added)
					m.bundle.Active = added[0]
				}
			}
			if err := m.saveLocked(); err != nil {
				return nil, err
			}
			sort.Strings(added)
			log.Printf("imported %d node(s) from JSON bundle: %s", len(added), strings.Join(added, ", "))
			return added, nil
		}
		var single rill.ClientConfig
		if err := json.Unmarshal([]byte(raw), &single); err != nil {
			return nil, fmt.Errorf("JSON 解析失败: %w", err)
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

	for _, line := range strings.Fields(raw) {
		if !strings.HasPrefix(line, "rill://") && !strings.HasPrefix(line, "rill2://") {
			continue
		}
		cfg, err := rill.ParseClientURI(line)
		if err != nil {
			return nil, fmt.Errorf("解析链接失败: %w", err)
		}
		name := customName
		if name == "" || len(added) > 0 {
			name = deriveNodeName(cfg, m.bundle.Nodes)
		}
		m.bundle.Nodes[name] = cfg
		added = append(added, name)
	}
	if len(added) == 0 {
		return nil, fmt.Errorf("未识别到有效的 rill:// 链接或 JSON 配置")
	}
	if m.bundle.Active == "" {
		m.bundle.Active = added[0]
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	log.Printf("imported %d node(s) from URI: %s", len(added), strings.Join(added, ", "))
	return added, nil
}

func deriveNodeName(cfg rill.ClientConfig, existing map[string]rill.ClientConfig) string {
	base := "node"
	if h, _, err := net.SplitHostPort(cfg.Server); err == nil && h != "" {
		base = strings.ReplaceAll(h, ":", "-")
	}
	name := base
	for i := 2; ; i++ {
		if _, taken := existing[name]; !taken {
			return name
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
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
		cfg.Cover = "mimic"
	}
	if cfg.SNI == "" {
		cfg.SNI = "www.apple.com"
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
