package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

func makeSampleNode(t *testing.T, server string) rill.ClientConfig {
	t.Helper()
	dir := t.TempDir()
	if err := rill.Generate(dir, "server"); err != nil {
		t.Fatalf("Generate server: %v", err)
	}
	if err := rill.Generate(dir, "client"); err != nil {
		t.Fatalf("Generate client: %v", err)
	}
	ck, sp, err := rill.ExportIdentityKeys(dir)
	if err != nil {
		t.Fatalf("ExportIdentityKeys: %v", err)
	}
	return rill.ClientConfig{
		Server:    server,
		SNI:       "www.apple.com",
		Cover:     "mimic",
		Lanes:     4,
		ClientKey: ck,
		ServerPub: sp,
	}
}

func TestRouterAndDNSExtraction(t *testing.T) {
	if !shouldBypassIP(routeRule, netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("expected LAN IP to route direct in rule mode")
	}
	if !shouldBypassIP(routeGlobal, netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("expected RFC1918 LAN IP to route direct in global mode")
	}
	if !shouldBypassIP(routeRule, netip.MustParseAddr("223.5.5.5")) {
		t.Fatal("expected regional direct IP 223.5.5.5 to match rule mode")
	}
	if shouldBypassIP(routeGlobal, netip.MustParseAddr("223.5.5.5")) {
		t.Fatal("expected 223.5.5.5 NOT to route direct in global mode")
	}
	if shouldBypassIP(routeRule, netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("expected 8.8.8.8 NOT to route direct in rule mode")
	}
	if !isDirectDomain("www.bilibili.com") || !isDirectDomain("sub.gov.cn") {
		t.Fatal("expected built-in direct domains to match")
	}
	if isDirectDomain("github.com") || isDirectDomain("google.com") {
		t.Fatal("expected default proxied domains NOT to match direct rules")
	}

	// Build minimal DNS query for "www.google.com"
	pkt := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	if got := extractDNSQueryName(pkt); got != "www.google.com" {
		t.Fatalf("extractDNSQueryName=%q want www.google.com", got)
	}
}

func TestEncryptedSubscriptionAndImportExportAPI(t *testing.T) {
	hk := makeSampleNode(t, "203.0.113.10:443")
	us := makeSampleNode(t, "198.51.100.20:443")
	bundle := rill.ClientBundle{
		Active: "hk",
		Nodes:  map[string]rill.ClientConfig{"hk": hk, "us": us},
	}
	plainJSON, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}

	// Encrypt with path-bound + user-salt RILLSUB1 envelope and serve over HTTP test server.
	const subPath = "/sub/secret-feed"
	const salt = "my-android-salt-2026"
	env, err := rill.EncryptSubscription(plainJSON, subPath, salt)
	if err != nil {
		t.Fatalf("EncryptSubscription: %v", err)
	}
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != subPath || r.Header.Get("User-Agent") != "Rill/3" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(env))
	}))
	defer subSrv.Close()

	// Verify HTTP fetch + RILLSUB1 decryption through AndroidEngine control API.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := newAndroidEngine(ctx, "test-token", newLogRing(32, nil), "223.5.5.5:53")
	apiSrv := httptest.NewServer(eng.httpHandler())
	defer apiSrv.Close()

	postJSON := func(path string, body any) (*http.Response, []byte) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, apiSrv.URL+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Rill-Token", "test-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}

	// 1. Missing salt should fail with 400
	resp, _ := postJSON("/api/import", map[string]string{
		"payload": subSrv.URL + subPath,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without salt, got %d", resp.StatusCode)
	}

	// 2. With salt via #salt= fragment should succeed and return both nodes!
	resp, raw := postJSON("/api/import", map[string]string{
		"payload": subSrv.URL + subPath + "#salt=" + salt,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with salt, got %d: %s", resp.StatusCode, string(raw))
	}
	var parsed parsedNodesResult
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("decode import resp: %v", err)
	}
	if len(parsed.Nodes) != 2 || parsed.Nodes["hk"].Server != "203.0.113.10:443" {
		t.Fatalf("unexpected imported nodes: %+v", parsed)
	}

	// 3. Export node -> rill:// URI -> re-import URI roundtrip
	resp, raw = postJSON("/api/export", map[string]any{
		"name":   "hk",
		"config": hk,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export status=%d body=%s", resp.StatusCode, string(raw))
	}
	var exp struct {
		URI  string `json:"uri"`
		JSON string `json:"json"`
	}
	if err := json.Unmarshal(raw, &exp); err != nil || exp.URI == "" {
		t.Fatalf("invalid export: %s", string(raw))
	}
	resp, raw = postJSON("/api/import", map[string]string{"payload": exp.URI})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-import URI failed: %d %s", resp.StatusCode, string(raw))
	}
}

func TestAndroidEngine_RealHandshakeAndLiveSpeed(t *testing.T) {
	dir := t.TempDir()
	if err := rill.Generate(dir, "server"); err != nil {
		t.Fatalf("Generate server: %v", err)
	}
	if err := rill.Generate(dir, "client"); err != nil {
		t.Fatalf("Generate client: %v", err)
	}
	srvID, err := rill.LoadIdentity(dir, true, "test-psk")
	if err != nil {
		t.Fatalf("LoadIdentity server: %v", err)
	}
	ck, sp, err := rill.ExportIdentityKeys(dir)
	if err != nil {
		t.Fatalf("ExportIdentityKeys: %v", err)
	}

	srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	srv := &rill.Server{
		Identity: srvID,
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
		},
		Options: rill.SessionOptions{
			Lanes:           2,
			InitialMbps:     80,
			MaxMbps:         400,
			Cover:           rill.CoverStdQUIC,
			MimicServerName: "www.apple.com",
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()
	time.Sleep(40 * time.Millisecond)

	// Local TCP echo target behind the Rill server.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := newAndroidEngine(ctx, "tok", newLogRing(32, nil), "223.5.5.5:53")
	defer eng.Disconnect()

	// 1. Wrong PSK must fail Connect immediately instead of reporting fake connected status.
	badCfg := rill.ClientConfig{
		Server:    srvSock.LocalAddr().String(),
		SNI:       "www.apple.com",
		Cover:     "quic",
		Lanes:     2,
		ClientKey: ck,
		ServerPub: sp,
		PSK:       "wrong-psk",
	}
	err = eng.Connect(connectRequest{
		NodeName: "bad",
		Config:   badCfg,
		Listen:   "127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "认证失败") {
		t.Fatalf("expected auth failure on mismatched PSK, got err=%v", err)
	}
	if st := eng.Status(false); st.Connected {
		t.Fatal("engine must not stay connected after failed handshake")
	}

	// 2. Valid credentials must connect cleanly and report live non-zero speed & bytes!
	goodCfg := badCfg
	goodCfg.PSK = "test-psk"
	if err := eng.Connect(connectRequest{
		NodeName:  "local",
		Config:    goodCfg,
		Listen:    "127.0.0.1:0",
		RouteMode: "global",
	}); err != nil {
		t.Fatalf("valid Connect failed: %v", err)
	}

	_, cli, _ := eng.routingSnapshot()
	payload := bytes.Repeat([]byte("RILL-SPEED-TEST-"), 4096) // 64 KiB
	st, err := cli.DialStream(ctx, echoLn.Addr().String(), nil)
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload)
		errCh <- werr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull echo: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write: %v", werr)
	}
	st.Close()

	// Also account direct bypass traffic to verify combined accounting.
	eng.addDirectBytes(32768, 16384)
	eng.sampleRates(time.Now().Add(time.Second))

	status := eng.Status(false)
	if !status.Connected || status.Telemetry.ActiveLanes < 1 {
		t.Fatalf("expected active connected session, got connected=%v lanes=%d", status.Connected, status.Telemetry.ActiveLanes)
	}
	if status.DownBps <= 0 || status.UpBps <= 0 {
		t.Fatalf("expected non-zero live speed, got down=%d B/s up=%d B/s", status.DownBps, status.UpBps)
	}
	if status.TotalRxBytes < uint64(len(payload)+32768) || status.TotalTxBytes < uint64(len(payload)+16384) {
		t.Fatalf("unexpected total bytes rx=%d tx=%d", status.TotalRxBytes, status.TotalTxBytes)
	}
}

func TestAndroidBootstrapDNSFilteringAndTCPMode(t *testing.T) {
	setAndroidBootstrapDNS("fe80::1%wlan0, 240e::1%rmnet0, 192.168.1.1, 223.5.5.5")
	bootstrapDNSMu.RLock()
	got := append([]string(nil), bootstrapDNS...)
	bootstrapDNSMu.RUnlock()

	for _, s := range got {
		if strings.Contains(s, "fe80:") || strings.Contains(s, "%") {
			t.Fatalf("bootstrap DNS leaked link-local or zone id: %q in %v", s, got)
		}
	}
	if len(got) < 3 || got[0] != "[240e::1]:53" || got[1] != "192.168.1.1:53" || got[2] != "223.5.5.5:53" {
		t.Fatalf("unexpected normalized bootstrap DNS order: %v", got)
	}

	udpAndTCP := rill.ClientConfig{Server: "us-phx.example.com:443", Reality: "us-phx.example.com:8443", TCPMode: "auto"}
	if mode := effectiveAndroidTCPMode(udpAndTCP, false); mode != "off" {
		t.Fatalf("expected tcp fallback OFF to force tcp_rail=off on UDP node, got %q", mode)
	}
	if mode := effectiveAndroidTCPMode(udpAndTCP, true); mode != "auto" {
		t.Fatalf("expected tcp fallback ON to preserve node tcp_rail=auto, got %q", mode)
	}
	tcpOnly := rill.ClientConfig{Reality: "us-phx.example.com:8443", TCPMode: "auto"}
	if mode := effectiveAndroidTCPMode(tcpOnly, false); mode != "auto" {
		t.Fatalf("expected pure-TCP node to remain enabled even when tcp fallback is OFF, got %q", mode)
	}
}
