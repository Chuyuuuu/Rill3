package gui

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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
