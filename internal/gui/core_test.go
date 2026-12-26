package gui

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

func makeTestNodeConfig(t *testing.T, server string) rill.ClientConfig {
	t.Helper()
	_, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rill.ClientConfig{
		Server:    server,
		Reality:   "192.0.2.10:8443",
		SNI:       "www.apple.com",
		Cover:     "mimic",
		Lanes:     4,
		Elastic:   true,
		ClientKey: base64.RawURLEncoding.EncodeToString(cliPriv.Seed()),
		ServerPub: base64.RawURLEncoding.EncodeToString(srvPub),
	}
}

func TestAppManagerImportSaveAndState(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := makeTestNodeConfig(t, "192.0.2.10:443")
	uri, err := rill.FormatClientURI(cfg)
	if err != nil {
		t.Fatalf("FormatClientURI: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))

	added, err := mgr.importPayload(uri, "test-node")
	if err != nil {
		t.Fatalf("importPayload: %v", err)
	}
	if len(added) != 1 || added[0] != "test-node" {
		t.Fatalf("unexpected added nodes: %v", added)
	}

	st := mgr.BuildState()
	if len(st.Nodes) != 1 || st.ActiveNode != "test-node" || st.Nodes[0].Config.Server != "192.0.2.10:443" {
		t.Fatalf("unexpected state: %+v", st)
	}

	// Reload from disk to verify atomic persistence.
	mgr2 := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
	st2 := mgr2.BuildState()
	if len(st2.Nodes) != 1 || st2.Nodes[0].Name != "test-node" {
		t.Fatalf("reload mismatch: %+v", st2)
	}
}

func TestSwitchConfigFileAndApplyJSON(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	tmp := t.TempDir()

	cfgA := makeTestNodeConfig(t, "192.0.2.11:443")
	cfgB := makeTestNodeConfig(t, "192.0.2.22:443")

	fileA := filepath.Join(tmp, "a.json")
	if err := rill.SaveClientBundle(fileA, rill.ClientBundle{
		Active: "alpha",
		Nodes:  map[string]rill.ClientConfig{"alpha": cfgA},
	}); err != nil {
		t.Fatal(err)
	}
	fileB := filepath.Join(tmp, "b.json")
	if err := rill.SaveClientBundle(fileB, rill.ClientBundle{
		Active: "beta",
		Nodes:  map[string]rill.ClientConfig{"beta": cfgB},
	}); err != nil {
		t.Fatal(err)
	}
	badFile := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badFile, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := newAppManager(fileA, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
	if st := mgr.BuildState(); st.ActiveNode != "alpha" {
		t.Fatalf("expected alpha, got %s", st.ActiveNode)
	}

	// Invalid config must fail without clobbering current working nodes.
	if err := mgr.SwitchConfigFile(badFile); err == nil {
		t.Fatalf("expected error for empty JSON config")
	}
	if st := mgr.BuildState(); st.ActiveNode != "alpha" || st.ConfigPath != fileA {
		t.Fatalf("failed switch mutated state: %+v", st)
	}

	// Valid switch updates active config, nodes, and gui-prefs.json.
	if err := mgr.SwitchConfigFile(fileB); err != nil {
		t.Fatalf("SwitchConfigFile(fileB): %v", err)
	}
	st := mgr.BuildState()
	if st.ActiveNode != "beta" || st.ConfigPath != fileB || len(st.Nodes) != 1 || st.Nodes[0].Config.Server != "192.0.2.22:443" {
		t.Fatalf("unexpected state after switch: %+v", st)
	}
	prefs, ok := loadGUIPrefs()
	if !ok || prefs.ConfigPath != fileB {
		t.Fatalf("expected saved prefs config_path=%s, got ok=%v prefs=%+v", fileB, ok, prefs)
	}

	// Single-node JSON upload via ApplyConfigJSON.
	singleRaw, _ := json.Marshal(cfgA)
	dst, err := mgr.ApplyConfigJSON("uploaded.json", string(singleRaw))
	if err != nil {
		t.Fatalf("ApplyConfigJSON: %v", err)
	}
	if filepath.Base(dst) != "uploaded.json" {
		t.Fatalf("unexpected dst: %s", dst)
	}
	st3 := mgr.BuildState()
	if st3.ActiveNode != "default" || st3.ConfigPath != dst {
		t.Fatalf("unexpected state after ApplyConfigJSON: %+v", st3)
	}
}

func TestMihomoCompanionAndSubscriptionYAML(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	tmp := t.TempDir()

	hk := makeTestNodeConfig(t, "203.0.113.10:443")
	hk.Alternate = "[2001:db8::10]:443"
	hk.Reality = "203.0.113.10:8443"
	hk.Listen = "127.0.0.1:0"

	us := makeTestNodeConfig(t, "proxy.example.com:443")
	us.Listen = "127.0.0.1:0"

	cfgFile := filepath.Join(tmp, "nodes.json")
	if err := rill.SaveClientBundle(cfgFile, rill.ClientBundle{
		Active: "hk",
		Nodes: map[string]rill.ClientConfig{
			"hk": hk,
			"us": us,
		},
	}); err != nil {
		t.Fatal(err)
	}

	mgr := newAppManager(cfgFile, AppSettings{
		Listen:        "127.0.0.1:0",
		Mode:          "single",
		MihomoSubAddr: "127.0.0.1:0",
	}, newLogBuffer(64, io.Discard))

	if err := mgr.SetMihomoCompanion(true); err != nil {
		t.Fatalf("SetMihomoCompanion(true): %v", err)
	}
	defer func() {
		mgr.StopMihomoSub()
		mgr.Disconnect()
	}()

	subURL, provURL, running := mgr.MihomoSubURLs()
	if !running {
		t.Fatalf("expected mihomo subscription server running")
	}

	resp, err := http.Get(subURL)
	if err != nil {
		t.Fatalf("GET %s: %v", subURL, err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	yamlText := string(bodyBytes)

	mustContain := []string{
		`name: "Rill-hk", type: socks5, server: 127.0.0.1`,
		`name: "Rill-us", type: socks5, server: 127.0.0.1`,
		`udp: true`,
		`name: 节点选择`,
		`name: 自动测速`,
		`name: 故障转移`,
		`PROCESS-NAME,Rill,DIRECT`,
		`IP-CIDR,203.0.113.10/32,DIRECT,no-resolve`,
		`IP-CIDR6,2001:db8::10/128,DIRECT,no-resolve`,
		`DOMAIN,proxy.example.com,DIRECT`,
		`GEOIP,CN,DIRECT,no-resolve`,
		`MATCH,节点选择`,
	}
	for _, want := range mustContain {
		if !strings.Contains(yamlText, want) {
			t.Errorf("subscription YAML missing %q\n--- YAML ---\n%s", want, yamlText)
		}
	}

	respP, err := http.Get(provURL)
	if err != nil {
		t.Fatalf("GET %s: %v", provURL, err)
	}
	provBytes, _ := io.ReadAll(respP.Body)
	_ = respP.Body.Close()
	if !strings.Contains(string(provBytes), `name: "Rill-hk"`) || strings.Contains(string(provBytes), "rules:") {
		t.Fatalf("unexpected providers YAML:\n%s", string(provBytes))
	}

	if err := mgr.SetMihomoCompanion(false); err != nil {
		t.Fatalf("SetMihomoCompanion(false): %v", err)
	}
	if _, _, stillRunning := mgr.MihomoSubURLs(); stillRunning {
		t.Fatalf("expected subscription server stopped")
	}
}
