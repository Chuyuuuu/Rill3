package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

type logEntry struct {
	Time string `json:"time"`
	Msg  string `json:"msg"`
}

type logRing struct {
	mu      sync.Mutex
	entries []logEntry
	max     int
	out     io.Writer
}

func newLogRing(max int, out io.Writer) *logRing {
	return &logRing{max: max, out: out}
}

func (b *logRing) Write(p []byte) (int, error) {
	if b.out != nil {
		_, _ = b.out.Write(p)
	}
	msg := strings.TrimRight(string(p), "\r\n")
	if msg != "" {
		entry := logEntry{
			Time: time.Now().Format("15:04:05"),
			Msg:  msg,
		}
		b.mu.Lock()
		if len(b.entries) < b.max {
			b.entries = append(b.entries, entry)
		} else if b.max > 0 {
			copy(b.entries, b.entries[1:])
			b.entries[b.max-1] = entry
		}
		b.mu.Unlock()
	}
	return len(p), nil
}

func (b *logRing) Snapshot() []logEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]logEntry, len(b.entries))
	copy(out, b.entries)
	return out
}

func (b *logRing) Clear() {
	b.mu.Lock()
	b.entries = nil
	b.mu.Unlock()
}

type connectRequest struct {
	NodeName    string            `json:"node_name"`
	Config      rill.ClientConfig `json:"config"`
	Listen      string            `json:"listen"`
	AllowLAN    bool              `json:"allow_lan"`
	RouteMode   string            `json:"route_mode"`
	RemoteDNS   string            `json:"remote_dns"`
	DirectDNS   string            `json:"direct_dns"`
	TCPFallback bool              `json:"tcp_fallback"`
	Interfaces  []string          `json:"interfaces,omitempty"`
}

type probeResponse struct {
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	EgressIP  string `json:"egress_ip,omitempty"`
	Error     string `json:"error,omitempty"`
}

type statusResponse struct {
	Connected    bool                 `json:"connected"`
	TunActive    bool                 `json:"tun_active"`
	ActiveNode   string               `json:"active_node"`
	LocalListen  string               `json:"local_listen"`
	RouteMode    string               `json:"route_mode"`
	RemoteDNS    string               `json:"remote_dns"`
	DownMbps     float64              `json:"down_mbps"`
	UpMbps       float64              `json:"up_mbps"`
	DownBps      int64                `json:"down_bps"`
	UpBps        int64                `json:"up_bps"`
	TotalRxBytes uint64               `json:"total_rx_bytes"`
	TotalTxBytes uint64               `json:"total_tx_bytes"`
	UptimeSec    int64                `json:"uptime_sec"`
	Telemetry    rill.ClientTelemetry `json:"telemetry"`
	Logs         []logEntry           `json:"logs"`
}

type AndroidEngine struct {
	ctx         context.Context
	mu          sync.Mutex
	logs        *logRing
	token       string
	connected   bool
	activeNode  string
	localAddr   string
	connectedAt time.Time
	routeMode    routeMode
	remoteDNS    string
	directDNS    string
	bindSockPath string
	activeIfaces []string
	tcpFallback  bool

	cli *rill.Client
	ln  net.Listener
	tun *tunStack

	directRxBytes atomic.Uint64
	directTxBytes atomic.Uint64
	lastDialErrNs atomic.Int64

	lastTxBytes uint64
	lastRxBytes uint64
	lastSample  time.Time
	downMbps    float64
	upMbps      float64
	downBps     int64
	upBps       int64
}

func newAndroidEngine(ctx context.Context, token string, logs *logRing, directDNS string) *AndroidEngine {
	if directDNS == "" {
		directDNS = "223.5.5.5:53"
	}
	e := &AndroidEngine{
		ctx:       ctx,
		token:     token,
		logs:      logs,
		routeMode: routeRule,
		remoteDNS: "1.1.1.1:53",
		directDNS: directDNS,
	}
	go e.sampleLoop()
	return e
}

func (e *AndroidEngine) sampleLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-t.C:
			e.sampleRates(now)
		}
	}
}

func (e *AndroidEngine) sampleRates(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.connected || e.cli == nil {
		e.downMbps = 0
		e.upMbps = 0
		e.downBps = 0
		e.upBps = 0
		e.lastSample = now
		return
	}
	snap := e.cli.Snapshot()
	totalRx := snap.PayloadRxBytes + e.directRxBytes.Load()
	totalTx := snap.PayloadTxBytes + e.directTxBytes.Load()
	if !e.lastSample.IsZero() {
		dt := now.Sub(e.lastSample).Seconds()
		if dt > 0.1 {
			if totalRx >= e.lastRxBytes {
				rxBps := float64(totalRx-e.lastRxBytes) / dt
				e.downBps = int64(math.Round(rxBps))
				e.downMbps = round2(rxBps * 8 / 1e6)
			}
			if totalTx >= e.lastTxBytes {
				txBps := float64(totalTx-e.lastTxBytes) / dt
				e.upBps = int64(math.Round(txBps))
				e.upMbps = round2(txBps * 8 / 1e6)
			}
		}
	}
	e.lastTxBytes = totalTx
	e.lastRxBytes = totalRx
	e.lastSample = now
}

func (e *AndroidEngine) addDirectBytes(rx, tx uint64) {
	if rx > 0 {
		e.directRxBytes.Add(rx)
	}
	if tx > 0 {
		e.directTxBytes.Add(tx)
	}
}

func (e *AndroidEngine) logDialErrorRateLimited(target string, err error) {
	if err == nil {
		return
	}
	now := time.Now().UnixNano()
	prev := e.lastDialErrNs.Load()
	if now-prev < int64(5*time.Second) {
		return
	}
	if e.lastDialErrNs.CompareAndSwap(prev, now) {
		log.Printf("tunnel dial %s failed: %v", target, err)
	}
}

func (e *AndroidEngine) routingSnapshot() (routeMode, *rill.Client, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.routeMode, e.cli, e.remoteDNS
}

func (e *AndroidEngine) directDNSAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.directDNS != "" {
		return e.directDNS
	}
	return "223.5.5.5:53"
}

func parseCipherID(name string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto":
		return rill.CipherAuto, nil
	case "aes", "aes128", "aes-128-gcm":
		return rill.CipherAES128GCM, nil
	case "chacha", "chacha20", "chacha20-poly1305":
		return rill.CipherChaCha20Poly1305, nil
	default:
		return 0, fmt.Errorf("unsupported cipher %q", name)
	}
}

func buildSessionOptions(cfg rill.ClientConfig) (rill.SessionOptions, error) {
	cipherID, err := parseCipherID(cfg.Cipher)
	if err != nil {
		return rill.SessionOptions{}, err
	}
	coverMode, err := rill.ParseCoverMode(cfg.Cover)
	if err != nil {
		return rill.SessionOptions{}, err
	}
	stealthLevel, err := rill.ParseStealthLevel(cfg.Stealth)
	if err != nil {
		return rill.SessionOptions{}, err
	}
	handshakeSplitMode, err := rill.ParseHandshakeSplitMode(cfg.HandshakeSplit)
	if err != nil {
		return rill.SessionOptions{}, err
	}
	parsedPorts, err := rill.ParsePortSpec(cfg.PortRange)
	if err != nil {
		return rill.SessionOptions{}, err
	}
	var rotateDur time.Duration
	if cfg.Rotate != "" {
		rotateDur, err = time.ParseDuration(cfg.Rotate)
		if err != nil {
			return rill.SessionOptions{}, fmt.Errorf("invalid rotate %q: %w", cfg.Rotate, err)
		}
	}
	lanes := cfg.Lanes
	if lanes <= 0 {
		lanes = 4
	}
	return rill.SessionOptions{
		Lanes:           lanes,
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
		Interface:       cfg.Interface,
		Interfaces:      cfg.Interfaces,
		ServerPorts:     parsedPorts,
	}, nil
}

func (e *AndroidEngine) SetBindSocketPath(path string) {
	e.mu.Lock()
	e.bindSockPath = strings.TrimSpace(path)
	e.mu.Unlock()
}

func (e *AndroidEngine) UpdateMultihome(ifaces []string, bootstrapDNS string) {
	if bootstrapDNS != "" {
		setAndroidBootstrapDNS(bootstrapDNS)
		first := strings.Split(bootstrapDNS, ",")[0]
		if first != "" {
			e.mu.Lock()
			e.directDNS = normalizeDNSAddr(first)
			e.mu.Unlock()
		}
	}
	cleaned := make([]string, 0, len(ifaces))
	for _, x := range ifaces {
		if s := strings.TrimSpace(x); s != "" {
			cleaned = append(cleaned, s)
		}
	}
	e.mu.Lock()
	e.activeIfaces = cleaned
	cli := e.cli
	e.mu.Unlock()
	if cli != nil {
		log.Printf("multihome updated interfaces=%v", cleaned)
		cli.SetInterfaces(cleaned)
	}
}

func androidDisplayEndpoint(cfg rill.ClientConfig) string {
	if s := strings.TrimSpace(cfg.Server); s != "" {
		return s
	}
	if s := strings.TrimSpace(cfg.Reality); s != "" {
		return s
	}
	for _, ent := range cfg.Entries {
		if s := strings.TrimSpace(ent.Server); s != "" {
			return s
		}
		if s := strings.TrimSpace(ent.Reality); s != "" {
			return s
		}
	}
	return ""
}

func androidHasUDPEndpoint(cfg rill.ClientConfig) bool {
	if strings.TrimSpace(cfg.Server) != "" || strings.TrimSpace(cfg.Alternate) != "" {
		return true
	}
	for _, ent := range cfg.Entries {
		if strings.TrimSpace(ent.Server) != "" || strings.TrimSpace(ent.Alternate) != "" {
			return true
		}
	}
	return false
}

func effectiveAndroidTCPMode(cfg rill.ClientConfig, tcpFallback bool) string {
	if !tcpFallback && androidHasUDPEndpoint(cfg) {
		return "off"
	}
	mode := strings.TrimSpace(cfg.TCPMode)
	if mode == "" {
		return "auto"
	}
	return mode
}

func (e *AndroidEngine) Connect(req connectRequest) error {
	if err := validateNodeConfig(req.Config); err != nil {
		return err
	}
	id, err := rill.BuildClientIdentity(req.Config)
	if err != nil {
		return err
	}
	opts, err := buildSessionOptions(req.Config)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.tcpFallback = req.TCPFallback
	bindSock := e.bindSockPath
	dynIfaces := append([]string(nil), e.activeIfaces...)
	e.mu.Unlock()
	if len(req.Interfaces) > 0 {
		opts.Interfaces = append([]string(nil), req.Interfaces...)
	} else if len(opts.Interfaces) == 0 && len(dynIfaces) > 0 {
		opts.Interfaces = dynIfaces
	}

	mixed := true
	if req.Config.Mixed != nil {
		mixed = *req.Config.Mixed
	}
	cli := &rill.Client{
		Identity:    id,
		Server:      req.Config.Server,
		Alternate:   req.Config.Alternate,
		RealityAddr: req.Config.Reality,
		Entries:     req.Config.Entries,
		TCPMode:     effectiveAndroidTCPMode(req.Config, req.TCPFallback),
		Options:     opts,
		Mixed:       mixed,
		AllowLAN:    req.AllowLAN,
	}
	if bindSock != "" {
		cli.BindSocketFunc = func(iface, _ string, fd uintptr) error {
			return androidBindSocket(bindSock, iface, fd)
		}
	}

	if err := cli.Start(e.ctx); err != nil {
		return fmt.Errorf("start Rill client: %w", err)
	}

	// Verify the initial Rill/4 session handshake succeeds instead of reporting
	// a false "connected" state with zero lanes when auth or protocol fails.
	hsCtx, hsCancel := context.WithTimeout(e.ctx, 12*time.Second)
	hsErr := cli.WaitConnected(hsCtx)
	hsCancel()
	if hsErr != nil {
		cli.Close()
		msg := hsErr.Error()
		log.Printf("handshake failed node=%q server=%s: %s", req.NodeName, androidDisplayEndpoint(req.Config), msg)
		if strings.Contains(msg, "x509:") || strings.Contains(msg, "failed to verify certificate") {
			return fmt.Errorf("TLS 证书校验失败（请确认系统时间准确或服务器证书有效）: %s", msg)
		}
		if strings.Contains(msg, "authentication failed") ||
			strings.Contains(msg, "CRYPTO_ERROR") ||
			strings.Contains(msg, "Application error 0x100") {
			return fmt.Errorf("握手认证失败（请确认服务端已升级到 Rill/4 且密钥匹配）: %s", msg)
		}
		return fmt.Errorf("连接握手失败: %s", msg)
	}

	listenAddr := strings.TrimSpace(req.Listen)
	var ln net.Listener
	if listenAddr != "" && listenAddr != "off" {
		// Release any previous local proxy listener first so node switches or
		// settings updates on the same fixed port never hit EADDRINUSE.
		e.mu.Lock()
		prevLn := e.ln
		e.ln = nil
		e.mu.Unlock()
		if prevLn != nil {
			_ = prevLn.Close()
		}

		tcpNet := "tcp"
		if ap, perr := netip.ParseAddrPort(listenAddr); perr == nil && ap.Addr().Unmap().Is6() {
			tcpNet = "tcp6"
		}
		var lerr error
		ln, lerr = net.Listen(tcpNet, listenAddr)
		if lerr != nil {
			cli.Close()
			return fmt.Errorf("listen %s: %w", listenAddr, lerr)
		}
		listenAddr = ln.Addr().String()
		go func() { _ = cli.Serve(ln) }()
	}

	rm := parseRouteMode(req.RouteMode)
	remoteDNS := strings.TrimSpace(req.RemoteDNS)
	if remoteDNS == "" {
		remoteDNS = "1.1.1.1:53"
	}

	e.mu.Lock()
	oldCli := e.cli
	oldLn := e.ln
	e.cli = cli
	e.ln = ln
	e.connected = true
	e.activeNode = req.NodeName
	if e.activeNode == "" {
		e.activeNode = deriveNodeName(req.Config)
	}
	e.localAddr = listenAddr
	e.connectedAt = time.Now()
	e.routeMode = rm
	e.remoteDNS = remoteDNS
	if req.DirectDNS != "" {
		e.directDNS = req.DirectDNS
	}
	e.directRxBytes.Store(0)
	e.directTxBytes.Store(0)
	e.lastTxBytes = 0
	e.lastRxBytes = 0
	e.lastSample = time.Now()
	e.downMbps = 0
	e.upMbps = 0
	e.downBps = 0
	e.upBps = 0
	e.mu.Unlock()

	if oldLn != nil {
		_ = oldLn.Close()
	}
	if oldCli != nil {
		oldCli.Close()
	}

	log.Printf("connected node=%q server=%s mode=%s dns=%s local=%s", e.activeNode, androidDisplayEndpoint(req.Config), rm, remoteDNS, listenAddr)
	return nil
}

func (e *AndroidEngine) Disconnect() {
	e.mu.Lock()
	oldTun := e.tun
	oldLn := e.ln
	oldCli := e.cli
	e.tun = nil
	e.ln = nil
	e.cli = nil
	e.connected = false
	e.activeNode = ""
	e.localAddr = ""
	e.downMbps = 0
	e.upMbps = 0
	e.downBps = 0
	e.upBps = 0
	e.directRxBytes.Store(0)
	e.directTxBytes.Store(0)
	e.mu.Unlock()

	if oldTun != nil {
		oldTun.Close()
	}
	if oldLn != nil {
		_ = oldLn.Close()
	}
	if oldCli != nil {
		oldCli.Close()
	}
	log.Printf("disconnected")
}

func (e *AndroidEngine) AttachTUN(tunFile *os.File, mtu uint32) error {
	ts, err := startTunStack(e.ctx, tunFile, e, mtu)
	if err != nil {
		return err
	}
	e.mu.Lock()
	old := e.tun
	e.tun = ts
	e.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

func (e *AndroidEngine) DetachTUN() {
	e.mu.Lock()
	old := e.tun
	e.tun = nil
	e.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

func (e *AndroidEngine) OnNetworkChanged(bootstrapDNS string) {
	if bootstrapDNS != "" {
		setAndroidBootstrapDNS(bootstrapDNS)
		first := strings.Split(bootstrapDNS, ",")[0]
		if first != "" {
			e.mu.Lock()
			e.directDNS = normalizeDNSAddr(first)
			e.mu.Unlock()
		}
	}
	e.mu.Lock()
	cli := e.cli
	e.mu.Unlock()
	if cli != nil {
		log.Printf("network changed -> resetting Rill session lanes")
		cli.ResetSession()
	}
}

func (e *AndroidEngine) Status(includeLogs bool) statusResponse {
	e.mu.Lock()
	connected := e.connected
	tunActive := e.tun != nil
	node := e.activeNode
	localAddr := e.localAddr
	rm := string(e.routeMode)
	rdns := e.remoteDNS
	down := e.downMbps
	up := e.upMbps
	downBps := e.downBps
	upBps := e.upBps
	cli := e.cli
	var uptime int64
	if connected && !e.connectedAt.IsZero() {
		uptime = int64(time.Since(e.connectedAt).Seconds())
	}
	e.mu.Unlock()

	var tele rill.ClientTelemetry
	if cli != nil {
		tele = cli.Snapshot()
	}
	totalRx := tele.PayloadRxBytes + e.directRxBytes.Load()
	totalTx := tele.PayloadTxBytes + e.directTxBytes.Load()
	var entries []logEntry
	if includeLogs {
		entries = e.logs.Snapshot()
	}
	return statusResponse{
		Connected:    connected,
		TunActive:    tunActive,
		ActiveNode:   node,
		LocalListen:  localAddr,
		RouteMode:    rm,
		RemoteDNS:    rdns,
		DownMbps:     down,
		UpMbps:       up,
		DownBps:      downBps,
		UpBps:        upBps,
		TotalRxBytes: totalRx,
		TotalTxBytes: totalTx,
		UptimeSec:    uptime,
		Telemetry:    tele,
		Logs:         entries,
	}
}

func (e *AndroidEngine) ProbeNode(ctx context.Context, name string, cfg rill.ClientConfig) probeResponse {
	res := probeResponse{Name: name}
	id, err := rill.BuildClientIdentity(cfg)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	opts, err := buildSessionOptions(cfg)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	opts.Lanes = 2
	opts.ElasticLanes = true

	e.mu.Lock()
	bindSock := e.bindSockPath
	dynIfaces := append([]string(nil), e.activeIfaces...)
	tcpFallback := e.tcpFallback
	e.mu.Unlock()
	if len(opts.Interfaces) == 0 && len(dynIfaces) > 0 {
		opts.Interfaces = dynIfaces
	}

	cli := &rill.Client{
		Identity:    id,
		Server:      cfg.Server,
		Alternate:   cfg.Alternate,
		RealityAddr: cfg.Reality,
		Entries:     cfg.Entries,
		TCPMode:     effectiveAndroidTCPMode(cfg, tcpFallback),
		Options:     opts,
	}
	if bindSock != "" {
		cli.BindSocketFunc = func(iface, _ string, fd uintptr) error {
			return androidBindSocket(bindSock, iface, fd)
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := cli.Start(pctx); err != nil {
		res.Error = err.Error()
		return res
	}
	defer cli.Close()

	start := time.Now()
	st, err := cli.DialStream(pctx, "1.1.1.1:80", []byte("GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n"))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer st.Close()

	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-pctx.Done():
			st.Reset(4)
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	if !opts.FastOpen {
		// DialStream sent initialData inside FrameStreamOpen only if FastOpen; write GET explicitly if needed?
		// OpenStream always ships initialData regardless of FastOpen!
	}
	raw, err := io.ReadAll(io.LimitReader(st, 2048))
	if err != nil && len(raw) == 0 {
		res.Error = err.Error()
		return res
	}
	res.LatencyMs = time.Since(start).Milliseconds()
	if res.LatencyMs < 1 {
		res.LatencyMs = 1
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "ip=") {
			res.EgressIP = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			break
		}
	}
	if strings.Contains(string(raw), "HTTP/1.") {
		res.OK = true
	} else {
		res.Error = "无有效 HTTP 响应"
	}
	return res
}

func (e *AndroidEngine) httpHandler() http.Handler {
	mux := http.NewServeMux()
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if e.token != "" && r.Header.Get("X-Rill-Token") != e.token {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/api/ping", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": update.CurrentVersion})
	}))

	mux.HandleFunc("/api/check-update", auth(func(w http.ResponseWriter, r *http.Request) {
		curVer := strings.TrimSpace(r.URL.Query().Get("current"))
		if curVer == "" {
			curVer = update.CurrentVersion
		}
		e.mu.Lock()
		proxyAddr := ""
		if e.connected && e.localAddr != "" && e.localAddr != "off" {
			proxyAddr = e.localAddr
		}
		e.mu.Unlock()
		info, err := update.Check(r.Context(), update.Options{
			Kind:           update.KindAndroid,
			CurrentVersion: curVer,
			ProxyAddr:      proxyAddr,
		})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, info)
	}))

	mux.HandleFunc("/api/status", auth(func(w http.ResponseWriter, r *http.Request) {
		incLogs := r.URL.Query().Get("logs") != "0"
		writeJSON(w, http.StatusOK, e.Status(incLogs))
	}))

	mux.HandleFunc("/api/connect", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var req connectRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := e.Connect(req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, e.Status(false))
	}))

	mux.HandleFunc("/api/disconnect", auth(func(w http.ResponseWriter, r *http.Request) {
		e.Disconnect()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("/api/tun/detach", auth(func(w http.ResponseWriter, r *http.Request) {
		e.DetachTUN()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("/api/network-changed", auth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			BootstrapDNS string `json:"bootstrap_dns"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
		e.OnNetworkChanged(req.BootstrapDNS)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("/api/multihome", auth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Interfaces   []string `json:"interfaces"`
			BootstrapDNS string   `json:"bootstrap_dns"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
		e.UpdateMultihome(req.Interfaces, req.BootstrapDNS)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("/api/logs/clear", auth(func(w http.ResponseWriter, r *http.Request) {
		e.logs.Clear()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("/api/import", auth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Payload    string `json:"payload"`
			CustomName string `json:"custom_name"`
			Salt       string `json:"salt"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxSubPayloadBytes)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		var res parsedNodesResult
		var err error
		if isHTTPSubURL(req.Payload) {
			res, err = fetchAndParseSubscription(r.Context(), req.Payload, req.CustomName, req.Salt, nil)
		} else {
			res, err = parseImportPayload(req.Payload, req.CustomName, req.Salt, true)
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))

	mux.HandleFunc("/api/export", auth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name   string            `json:"name"`
			Config rill.ClientConfig `json:"config"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		uri, err := rill.FormatClientURI(req.Config)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if req.Name != "" {
			uri += "#" + req.Name
		}
		rawJSON, err := json.MarshalIndent(req.Config, "", "  ")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"uri":  uri,
			"json": string(rawJSON),
		})
	}))

	mux.HandleFunc("/api/probe", auth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name   string            `json:"name"`
			Config rill.ClientConfig `json:"config"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, e.ProbeNode(r.Context(), req.Name, req.Config))
	}))

	mux.HandleFunc("/api/probe-all", auth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Nodes map[string]rill.ClientConfig `json:"nodes"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		results := make(map[string]probeResponse, len(req.Nodes))
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 4)
		for name, cfg := range req.Nodes {
			wg.Add(1)
			go func(n string, c rill.ClientConfig) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				pr := e.ProbeNode(r.Context(), n, c)
				mu.Lock()
				results[n] = pr
				mu.Unlock()
			}(name, cfg)
		}
		wg.Wait()
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	}))

	return mux
}

func parseRouteMode(s string) routeMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "global":
		return routeGlobal
	case "bypass_lan", "direct_lan":
		return routeBypassLAN
	default:
		return routeRule
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
