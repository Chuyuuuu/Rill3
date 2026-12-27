package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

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
		if r.URL.Path != subPath {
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
