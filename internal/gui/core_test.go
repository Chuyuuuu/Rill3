package gui

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	mgr.mihomoResolveHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "proxy.example.com" {
			return []netip.Addr{
				netip.MustParseAddr("198.18.0.99"), // Fake-IPv4 must be filtered out
				netip.MustParseAddr("2001:2::42"),  // Mihomo default Fake-IPv6 must be filtered out
				netip.MustParseAddr("198.51.100.42"),
			}, nil
		}
		return nil, nil
	}

	if err := mgr.SetMihomoCompanion(true); err != nil {
		t.Fatalf("SetMihomoCompanion(true): %v", err)
	}
	defer func() {
		mgr.StopMihomoSub()
		mgr.Disconnect()
	}()

	mgr.mu.Lock()
	for name, rn := range mgr.runners {
		if !rn.cli.Options.AutoBypassTUN {
			mgr.mu.Unlock()
			t.Fatalf("runner %q expected AutoBypassTUN=true in Mihomo Companion mode", name)
		}
	}
	mgr.mu.Unlock()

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
		`dns:`,
		`enable: true`,
		`ipv6: false`,
		`enhanced-mode: fake-ip`,
		`fake-ip-range: 198.18.0.1/16`,
		`"*"`,
		`"+.orb.local"`,
		`"proxy.example.com"`,
		`sniffer:`,
		`parse-pure-ip: true`,
		`route-exclude-address:`,
		`203.0.113.10/32`,
		`2001:db8::10/128`,
		`198.51.100.42/32`,
		`name: "Rill-hk", type: socks5, server: 127.0.0.1`,
		`name: "Rill-us", type: socks5, server: 127.0.0.1`,
		`udp: true`,
		`name: 节点选择`,
		`name: 自动测速`,
		`name: 故障转移`,
		`PROCESS-NAME,Rill,DIRECT`,
		`IP-CIDR,203.0.113.10/32,DIRECT,no-resolve`,
		`IP-CIDR,198.51.100.42/32,DIRECT,no-resolve`,
		`IP-CIDR6,2001:db8::10/128,DIRECT,no-resolve`,
		`DOMAIN,proxy.example.com,DIRECT`,
		`AND,((IP-CIDR,198.18.0.1/32,no-resolve),(NOT,((DST-PORT,53)))),REJECT`,
		`AND,((NETWORK,UDP),(DST-PORT,443)),REJECT`,
		`DOMAIN-SUFFIX,gstatic.com,节点选择`,
		`DOMAIN-SUFFIX,recaptcha.net,节点选择`,
		`DOMAIN-SUFFIX,google.com,节点选择`,
		`GEOIP,LAN,DIRECT,no-resolve`,
		`GEOIP,CN,DIRECT`,
		`MATCH,节点选择`,
	}
	for _, want := range mustContain {
		if !strings.Contains(yamlText, want) {
			t.Errorf("subscription YAML missing %q\n--- YAML ---\n%s", want, yamlText)
		}
	}
	// Verify critical rule ordering:
	// CN direct -> UDP/443 REJECT -> overseas proxy (e.g. gstatic.com) -> GEOIP,CN,DIRECT -> MATCH
	idxCN := strings.Index(yamlText, "DOMAIN-SUFFIX,bilibili.com,DIRECT")
	idxQUIC := strings.Index(yamlText, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
	idxGstatic := strings.Index(yamlText, "DOMAIN-SUFFIX,gstatic.com,节点选择")
	idxGeoCN := strings.Index(yamlText, "GEOIP,CN,DIRECT")
	idxMatch := strings.Index(yamlText, "MATCH,节点选择")
	if !(idxCN > 0 && idxCN < idxQUIC && idxQUIC < idxGstatic && idxGstatic < idxGeoCN && idxGeoCN < idxMatch) {
		t.Errorf("unexpected rule order: cn=%d quic=%d gstatic=%d geocn=%d match=%d", idxCN, idxQUIC, idxGstatic, idxGeoCN, idxMatch)
	}
	if !strings.Contains(yamlText, "fake-ip-range6: fdfe:dcba:9876::1/64") {
		t.Errorf("subscription YAML should keep ULA fake-ip-range6 fallback:\n%s", yamlText)
	}
	if strings.Contains(yamlText, "198.18.0.99") || strings.Contains(yamlText, "2001:2::42") {
		t.Errorf("subscription YAML must filter Fake-IPs out of rules/exclude:\n%s", yamlText)
	}
	if strings.Contains(yamlText, "listen: :53") {
		t.Errorf("subscription YAML must not bind host port 53:\n%s", yamlText)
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeHTTPResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestImportSubscriptionURLFormatsAndErrors(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cfgHK := makeTestNodeConfig(t, "203.0.113.10:443")
	cfgUS := makeTestNodeConfig(t, "198.51.100.20:443")
	cfgJP := makeTestNodeConfig(t, "192.0.2.30:443")
	cfgSG := makeTestNodeConfig(t, "203.0.113.40:443")

	uriHK, err := rill.FormatClientURI(cfgHK)
	if err != nil {
		t.Fatal(err)
	}
	uriUS, err := rill.FormatClientURI(cfgUS)
	if err != nil {
		t.Fatal(err)
	}
	uriJP, err := rill.FormatClientURI(cfgJP)
	if err != nil {
		t.Fatal(err)
	}

	plainRillSub := "# Rill subscription\n" + uriHK + "#香港-01\n\n" + uriUS + "#美国-01\n"
	b64RillSub := base64.StdEncoding.EncodeToString([]byte(uriJP + "#日本-01\n" + uriHK + "#香港-B64\n"))

	bundleRaw, _ := json.Marshal(rill.ClientBundle{
		Active: "sg-json",
		Nodes: map[string]rill.ClientConfig{
			"sg-json": cfgSG,
			"jp-json": cfgJP,
		},
	})
	b64JSONSub := base64.RawURLEncoding.EncodeToString(bundleRaw)
	singleJSONRaw, _ := json.Marshal(cfgUS)

	type namedItem struct {
		Name string `json:"name"`
		rill.ClientConfig
	}
	arrObjRaw, _ := json.Marshal([]namedItem{
		{Name: "arr-hk", ClientConfig: cfgHK},
		{Name: "arr-us", ClientConfig: cfgUS},
	})
	arrURIRaw, _ := json.Marshal([]string{uriHK + "#uri-arr-1", uriUS + "#uri-arr-2"})

	routes := map[string]*http.Response{
		"/sub/rill.txt":        makeHTTPResp(200, plainRillSub),
		"/sub/rill-b64.txt":    makeHTTPResp(200, b64RillSub),
		"/sub/bundle.json":     makeHTTPResp(200, "\uFEFF"+string(bundleRaw)),
		"/sub/bundle-b64.txt":  makeHTTPResp(200, b64JSONSub),
		"/sub/single.json":     makeHTTPResp(200, string(singleJSONRaw)),
		"/sub/array-obj.json":  makeHTTPResp(200, string(arrObjRaw)),
		"/sub/array-uri.json":  makeHTTPResp(200, string(arrURIRaw)),
		"/sub/empty":           makeHTTPResp(200, "   \n\t "),
		"/sub/garbage":         makeHTTPResp(200, "<html>not a subscription</html>"),
		"/sub/not-found":       makeHTTPResp(404, "not found"),
		"/sub/oversized": {
			StatusCode: 200,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), maxSubscriptionBytes+16))),
		},
	}

	newMgr := func() *AppManager {
		cfgPath := filepath.Join(t.TempDir(), "nodes.json")
		m := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
		m.subHTTPClient = &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if err := req.Context().Err(); err != nil {
					return nil, err
				}
				resp, ok := routes[req.URL.Path]
				if !ok {
					return makeHTTPResp(404, "missing"), nil
				}
				// Re-wrap body so repeated requests in a test get fresh readers.
				b, _ := io.ReadAll(resp.Body)
				resp.Body = io.NopCloser(bytes.NewReader(b))
				return &http.Response{
					StatusCode: resp.StatusCode,
					Header:     resp.Header.Clone(),
					Body:       io.NopCloser(bytes.NewReader(b)),
				}, nil
			}),
		}
		return m
	}

	t.Run("plain rill URIs with fragments", func(t *testing.T) {
		m := newMgr()
		added, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/rill.txt?token=secret", "", "")
		if err != nil {
			t.Fatalf("importSubscriptionURL: %v", err)
		}
		if len(added) != 2 || added[0] != "香港-01" || added[1] != "美国-01" {
			t.Fatalf("unexpected added: %v", added)
		}
		st := m.BuildState()
		if len(st.Nodes) != 2 || st.ActiveNode != "香港-01" {
			t.Fatalf("unexpected state: %+v", st)
		}
		// Re-importing the same subscription updates existing nodes cleanly without duplicating names.
		if _, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/rill.txt", "", ""); err != nil {
			t.Fatalf("re-import failed: %v", err)
		}
		if got := len(m.BuildState().Nodes); got != 2 {
			t.Fatalf("expected 2 nodes after re-import, got %d", got)
		}
	})

	t.Run("base64 rill URIs", func(t *testing.T) {
		m := newMgr()
		added, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/rill-b64.txt", "", "")
		if err != nil {
			t.Fatalf("importSubscriptionURL b64: %v", err)
		}
		if len(added) != 2 || added[0] != "日本-01" || added[1] != "香港-B64" {
			t.Fatalf("unexpected added: %v", added)
		}
	})

	t.Run("json bundle with BOM", func(t *testing.T) {
		m := newMgr()
		added, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/bundle.json", "", "")
		if err != nil {
			t.Fatalf("importSubscriptionURL bundle: %v", err)
		}
		if len(added) != 2 || added[0] != "jp-json" || added[1] != "sg-json" {
			t.Fatalf("unexpected added: %v", added)
		}
		if st := m.BuildState(); st.ActiveNode != "sg-json" {
			t.Fatalf("expected active sg-json, got %s", st.ActiveNode)
		}
	})

	t.Run("base64 json bundle", func(t *testing.T) {
		m := newMgr()
		added, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/bundle-b64.txt", "", "")
		if err != nil {
			t.Fatalf("importSubscriptionURL b64 json: %v", err)
		}
		if len(added) != 2 {
			t.Fatalf("expected 2 nodes, got %v", added)
		}
	})

	t.Run("single json with custom name", func(t *testing.T) {
		m := newMgr()
		added, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/single.json", "my-us", "")
		if err != nil {
			t.Fatalf("importSubscriptionURL single json: %v", err)
		}
		if len(added) != 1 || added[0] != "my-us" {
			t.Fatalf("unexpected added: %v", added)
		}
	})

	t.Run("json arrays (objects and rill URIs)", func(t *testing.T) {
		m := newMgr()
		added, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/array-obj.json", "", "")
		if err != nil {
			t.Fatalf("array-obj: %v", err)
		}
		if len(added) != 2 || added[0] != "arr-hk" || added[1] != "arr-us" {
			t.Fatalf("unexpected array-obj added: %v", added)
		}
		added2, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/sub/array-uri.json", "", "")
		if err != nil {
			t.Fatalf("array-uri: %v", err)
		}
		if len(added2) != 2 || added2[0] != "uri-arr-1" || added2[1] != "uri-arr-2" {
			t.Fatalf("unexpected array-uri added: %v", added2)
		}
	})

	t.Run("encrypted RILLSUB1 with exclusive salt and URL path binding", func(t *testing.T) {
		const secretPath = "/obfPath9876543210abcdef"
		const secretSalt = "exclusive-user-salt-42"
		encBundle, err := rill.EncryptSubscription(bundleRaw, secretPath, secretSalt)
		if err != nil {
			t.Fatalf("EncryptSubscription: %v", err)
		}
		routes[secretPath] = makeHTTPResp(200, encBundle)
		routes["/other-path"] = makeHTTPResp(200, encBundle)

		// Missing salt -> ErrSubSaltRequired
		m := newMgr()
		if _, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com"+secretPath, "", ""); !errors.Is(err, rill.ErrSubSaltRequired) {
			t.Fatalf("expected ErrSubSaltRequired, got %v", err)
		}
		// Wrong salt -> ErrSubDecryptFailed
		if _, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com"+secretPath, "", "wrong-salt"); !errors.Is(err, rill.ErrSubDecryptFailed) {
			t.Fatalf("expected ErrSubDecryptFailed on wrong salt, got %v", err)
		}
		// Wrong URL path -> ErrSubDecryptFailed (path binding check)
		if _, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com/other-path", "", secretSalt); !errors.Is(err, rill.ErrSubDecryptFailed) {
			t.Fatalf("expected ErrSubDecryptFailed on wrong path, got %v", err)
		}
		// Correct salt argument -> decrypts and imports bundle
		added, err := m.importSubscriptionURL(context.Background(), "https://sub.example.com"+secretPath, "", secretSalt)
		if err != nil {
			t.Fatalf("encrypted import failed: %v", err)
		}
		if len(added) != 2 || added[0] != "jp-json" || added[1] != "sg-json" {
			t.Fatalf("unexpected encrypted added: %v", added)
		}
		// Local-only #salt= fragment works without passing userSalt explicitly
		m2 := newMgr()
		added2, err := m2.importSubscriptionURL(context.Background(), "https://sub.example.com"+secretPath+"#salt="+secretSalt, "", "")
		if err != nil {
			t.Fatalf("encrypted #salt= import failed: %v", err)
		}
		if len(added2) != 2 {
			t.Fatalf("unexpected #salt= added: %v", added2)
		}
	})

	t.Run("error handling", func(t *testing.T) {
		m := newMgr()
		for _, tc := range []struct {
			url  string
			want string
		}{
			{"ftp://example.com/sub", "http:// 或 https://"},
			{"not a url", "http:// 或 https://"},
			{"https://sub.example.com/sub/not-found", "HTTP 404"},
			{"https://sub.example.com/sub/empty", "为空"},
			{"https://sub.example.com/sub/garbage", "未识别到有效"},
			{"https://sub.example.com/sub/oversized", "过大"},
		} {
			if _, err := m.importSubscriptionURL(context.Background(), tc.url, "", ""); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("url %q: expected error containing %q, got %v", tc.url, tc.want, err)
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := m.importSubscriptionURL(ctx, "https://sub.example.com/sub/rill.txt", "", ""); err == nil {
			t.Fatalf("expected error on canceled context")
		}
	})
}

func makeSelfSignedLoopbackCert(t *testing.T, validFor time.Duration) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, hex.EncodeToString(sum[:])
}

func TestImportSubscriptionURLRealHTTPServer(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgHK := makeTestNodeConfig(t, "203.0.113.10:443")
	uriHK, err := rill.FormatClientURI(cfgHK)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "Rill/3" {
			http.Error(w, "bad ua", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, uriHK+"#live-hk\n")
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
	added, err := mgr.importSubscriptionURL(context.Background(), srv.URL+"/sub", "", "")
	if err != nil {
		t.Fatalf("real httptest importSubscriptionURL failed: %v", err)
	}
	if len(added) != 1 || added[0] != "live-hk" {
		t.Fatalf("unexpected added: %v", added)
	}
}

func TestImportSubscriptionURLSelfSignedDirectIPTLS13(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgFR := makeTestNodeConfig(t, "203.0.113.99:8443")
	bundleRaw, _ := json.Marshal(rill.ClientBundle{
		Active: "fr",
		Nodes:  map[string]rill.ClientConfig{"fr": cfgFR},
	})
	const obfPath = "/wdadadawdawdadad9988776655443322"
	const salt = "my-private-fr-salt-123"

	cert, fpHex := makeSelfSignedLoopbackCert(t, 24*time.Hour)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "Rill/3" {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case obfPath:
			enc, err := rill.EncryptSubscription(bundleRaw, obfPath, salt)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, enc)
		case "/plain":
			_, _ = w.Write(bundleRaw)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()

	newMgr := func() *AppManager {
		cfgPath := filepath.Join(t.TempDir(), "nodes.json")
		return newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
	}

	// 1. Direct IP self-signed TLS 1.3 + RILLSUB1 encrypted payload succeeds out of the box.
	m1 := newMgr()
	added, err := m1.importSubscriptionURL(context.Background(), srv.URL+obfPath, "", salt)
	if err != nil {
		t.Fatalf("self-signed direct-IP encrypted import failed: %v", err)
	}
	if len(added) != 1 || added[0] != "fr" {
		t.Fatalf("unexpected added: %v", added)
	}

	// 2. Direct IP self-signed TLS 1.3 with plaintext response MUST be rejected unless #fp= is pinned.
	m2 := newMgr()
	if _, err := m2.importSubscriptionURL(context.Background(), srv.URL+"/plain", "", ""); err == nil || !strings.Contains(err.Error(), "RILLSUB1") {
		t.Fatalf("expected plaintext self-signed IP subscription to be rejected, got %v", err)
	}

	// 3. Explicit #fp=<sha256> pinning works for both encrypted and plaintext, and rejects wrong fingerprint.
	m3 := newMgr()
	if _, err := m3.importSubscriptionURL(context.Background(), srv.URL+obfPath+"#salt="+salt+"&fp="+fpHex, "", ""); err != nil {
		t.Fatalf("pinned #fp= encrypted import failed: %v", err)
	}
	if _, err := m3.importSubscriptionURL(context.Background(), srv.URL+obfPath+"#salt="+salt+"&fp=0000000000000000000000000000000000000000000000000000000000000000", "", ""); err == nil || !strings.Contains(err.Error(), "指纹") {
		t.Fatalf("expected fingerprint mismatch error, got %v", err)
	}

	// 4. Long-lived self-signed cert (triggers macOS "certificate is not standards compliant" CertificateVerificationError)
	// still falls back cleanly for RILLSUB1 AEAD encrypted payloads.
	longCert, _ := makeSelfSignedLoopbackCert(t, 10*365*24*time.Hour)
	srvLong := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc, _ := rill.EncryptSubscription(bundleRaw, obfPath, salt)
		_, _ = io.WriteString(w, enc)
	}))
	srvLong.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{longCert},
	}
	srvLong.StartTLS()
	defer srvLong.Close()
	m4 := newMgr()
	if _, err := m4.importSubscriptionURL(context.Background(), srvLong.URL+obfPath, "", salt); err != nil {
		t.Fatalf("long-lived self-signed direct-IP encrypted import failed: %v", err)
	}
}

func TestDesktopMultihomeSettingsAndMultiEntrySave(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgPath := filepath.Join(t.TempDir(), "nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{
		Listen:     "127.0.0.1:0",
		Mode:       "single",
		Multihome:  true,
		Interfaces: []string{"en0", "en7"},
	}, newLogBuffer(64, io.Discard))

	// Entries-only multi-entry node (no legacy Server/Reality field) must save & validate cleanly.
	cfg := makeTestNodeConfig(t, "")
	cfg.Reality = ""
	cfg.Cover = "masque"
	cfg.HandshakeSplit = "bwr"
	cfg.MasquePath = "/api/v1/edge"
	cfg.Entries = []rill.EntryEndpoint{
		{Server: "edge1.example.com:443", SNI: "edge1.example.com"},
		{Server: "edge2.example.com:443", SNI: "edge2.example.com"},
	}
	if err := mgr.SaveNode("", "mesh-node", cfg); err != nil {
		t.Fatalf("SaveNode entries-only failed: %v", err)
	}

	// Verify effective interface resolution precedence:
	// 1. Global multihome explicit list
	if got := resolveEffectiveInterfaces(cfg, mgr.settings); len(got) != 2 || got[0] != "en0" || got[1] != "en7" {
		t.Fatalf("expected global multihome interfaces [en0 en7], got %v", got)
	}
	// 2. Global multihome auto mode (empty explicit list) -> ["auto"]
	if got := resolveEffectiveInterfaces(cfg, AppSettings{Multihome: true}); len(got) != 1 || got[0] != "auto" {
		t.Fatalf("expected auto multihome marker, got %v", got)
	}
	// 3. Multihome disabled -> nil
	if got := resolveEffectiveInterfaces(cfg, AppSettings{Multihome: false, Interfaces: []string{"en0", "en7"}}); len(got) != 0 {
		t.Fatalf("expected nil when multihome disabled, got %v", got)
	}
	// 4. Node-level explicit override takes precedence over global setting
	cfgOverride := cfg
	cfgOverride.Interfaces = []string{"eth0", "eth1"}
	if got := resolveEffectiveInterfaces(cfgOverride, AppSettings{Multihome: false}); len(got) != 2 || got[0] != "eth0" || got[1] != "eth1" {
		t.Fatalf("expected node override [eth0 eth1], got %v", got)
	}

	// Verify persistence through UpdateSettings -> gui-prefs.json.
	next := mgr.settings
	next.Interfaces = []string{"eth0", "wlan0"}
	if err := mgr.UpdateSettings(next); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	prefs, ok := loadGUIPrefs()
	if !ok || !prefs.Settings.Multihome || len(prefs.Settings.Interfaces) != 2 || prefs.Settings.Interfaces[1] != "wlan0" {
		t.Fatalf("multihome prefs not persisted: ok=%v prefs=%+v", ok, prefs)
	}

	// Verify startup prefs restore Multihome & Interfaces unless overridden by explicit CLI flags.
	restored := mergeGUIPrefs(AppSettings{Listen: "127.0.0.1:18780", Mode: "single"}, prefs, map[string]bool{})
	if !restored.Multihome || len(restored.Interfaces) != 2 || restored.Interfaces[0] != "eth0" || restored.Interfaces[1] != "wlan0" {
		t.Fatalf("mergeGUIPrefs did not restore multihome prefs: %+v", restored)
	}
	overridden := mergeGUIPrefs(AppSettings{Multihome: false, Interfaces: []string{"en0"}}, prefs, map[string]bool{"multihome": true, "interfaces": true})
	if overridden.Multihome || len(overridden.Interfaces) != 1 || overridden.Interfaces[0] != "en0" {
		t.Fatalf("mergeGUIPrefs clobbered explicit flags: %+v", overridden)
	}

	// Verify multi-entry endpoint display fallback and Mihomo anti-loop DIRECT rules.
	if ep := nodeDisplayEndpoint(cfg); !strings.Contains(ep, "edge1.example.com:443") || !strings.Contains(ep, "+1 entries") {
		t.Fatalf("unexpected nodeDisplayEndpoint: %q", ep)
	}
	yamlText, err := mgr.BuildMihomoSubscriptionYAML()
	if err != nil {
		t.Fatalf("BuildMihomoSubscriptionYAML: %v", err)
	}
	for _, want := range []string{
		"DOMAIN,edge1.example.com,DIRECT",
		"DOMAIN,edge2.example.com,DIRECT",
	} {
		if !strings.Contains(yamlText, want) {
			t.Errorf("Mihomo subscription YAML missing multi-entry DIRECT rule %q", want)
		}
	}
}

func TestTCPFallbackDefaultDisabledAndOptIn(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgPath := filepath.Join(t.TempDir(), "nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))

	// Default AppSettings.TCPFallback must be false.
	if mgr.settings.TCPFallback {
		t.Fatal("expected AppSettings.TCPFallback default to be false")
	}

	// UDP+REALITY node: disabled -> forced "off", enabled -> honors node setting ("auto"/"always"/"off").
	udpAndTCP := makeTestNodeConfig(t, "141.148.134.168:443")
	udpAndTCP.Reality = "141.148.134.168:8443"
	udpAndTCP.TCPMode = "auto"
	if got := effectiveTCPMode(udpAndTCP, false); got != "off" {
		t.Fatalf("expected effectiveTCPMode(auto, false) = off, got %q", got)
	}
	if got := effectiveTCPMode(udpAndTCP, true); got != "auto" {
		t.Fatalf("expected effectiveTCPMode(auto, true) = auto, got %q", got)
	}
	udpAndTCP.TCPMode = "always"
	if got := effectiveTCPMode(udpAndTCP, false); got != "off" {
		t.Fatalf("expected effectiveTCPMode(always, false) = off for UDP-capable node, got %q", got)
	}
	if got := effectiveTCPMode(udpAndTCP, true); got != "always" {
		t.Fatalf("expected effectiveTCPMode(always, true) = always, got %q", got)
	}

	// Pure TCP-only node (no UDP server) remains usable even when TCPFallback toggle is off.
	tcpOnly := makeTestNodeConfig(t, "")
	tcpOnly.Reality = "141.148.134.168:8443"
	tcpOnly.TCPMode = ""
	if got := effectiveTCPMode(tcpOnly, false); got != "auto" {
		t.Fatalf("expected TCP-only node to keep auto mode, got %q", got)
	}

	// Verify persistence through UpdateSettings & mergeGUIPrefs.
	next := mgr.settings
	next.TCPFallback = true
	if err := mgr.UpdateSettings(next); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	prefs, ok := loadGUIPrefs()
	if !ok || !prefs.Settings.TCPFallback {
		t.Fatalf("expected TCPFallback=true persisted in gui-prefs.json, got ok=%v prefs=%+v", ok, prefs)
	}
	restored := mergeGUIPrefs(AppSettings{}, prefs, map[string]bool{})
	if !restored.TCPFallback {
		t.Fatal("mergeGUIPrefs did not restore TCPFallback=true")
	}
	overridden := mergeGUIPrefs(AppSettings{TCPFallback: false}, prefs, map[string]bool{"tcp-fallback": true})
	if overridden.TCPFallback {
		t.Fatal("mergeGUIPrefs clobbered explicit -tcp-fallback=false flag")
	}
}

func TestDesktopSubscriptionManagerLifecycle(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgPath := filepath.Join(t.TempDir(), "nodes.json")

	n1 := makeTestNodeConfig(t, "198.51.100.10:443")
	n2 := makeTestNodeConfig(t, "198.51.100.20:443")
	n3 := makeTestNodeConfig(t, "198.51.100.30:443")
	b1, _ := json.Marshal(rill.ClientBundle{Active: "hk", Nodes: map[string]rill.ClientConfig{"hk": n1, "us": n2}})
	b2, _ := json.Marshal(rill.ClientBundle{Active: "jp", Nodes: map[string]rill.ClientConfig{"hk": n1, "jp": n3}})

	const subPath = "/sub/s3cr3t"
	const salt = "my-secret-salt"
	var serveV2 bool
	var failNext bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failNext {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		payload := b1
		if serveV2 {
			payload = b2
		}
		enc, err := rill.EncryptSubscription(payload, subPath, salt)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, enc)
	}))
	defer srv.Close()

	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
	mgr.subHTTPClient = srv.Client()
	// Add a manual node that must survive subscription refresh & deletion.
	manual := makeTestNodeConfig(t, "203.0.113.99:443")
	if err := mgr.SaveNode("", "manual-node", manual); err != nil {
		t.Fatalf("SaveNode manual: %v", err)
	}

	// 1. Add encrypted subscription -> imports hk & us and persists SubscriptionItem.
	sub, added, err := mgr.AddSubscription(context.Background(), "主力订阅", srv.URL+subPath, salt)
	if err != nil {
		t.Fatalf("AddSubscription failed: %v", err)
	}
	if sub.Name != "主力订阅" || len(added) != 2 || len(sub.NodeNames) != 2 || sub.LastUpdatedMs == 0 || sub.LastError != "" {
		t.Fatalf("unexpected added subscription: %+v added=%v", sub, added)
	}
	reloaded := loadSubscriptions()
	if len(reloaded) != 1 || reloaded[0].ID != sub.ID || reloaded[0].Salt != salt {
		t.Fatalf("subscriptions.json did not persist cleanly: %+v", reloaded)
	}

	// 2. Refresh failure records LastError without deleting existing nodes.
	failNext = true
	if _, _, err := mgr.RefreshSubscription(context.Background(), sub.ID); err == nil {
		t.Fatal("expected HTTP 500 error on refresh")
	}
	stErr := mgr.BuildState()
	if len(stErr.Subscriptions) != 1 || stErr.Subscriptions[0].LastError == "" {
		t.Fatalf("expected LastError recorded on failed refresh: %+v", stErr.Subscriptions)
	}
	if _, ok := mgr.bundle.Nodes["us"]; !ok {
		t.Fatal("failed refresh must preserve existing nodes")
	}

	// 3. Successful refresh prunes stale node "us", adds "jp", keeps "hk" & "manual-node", clears LastError.
	failNext = false
	serveV2 = true
	okCnt, totCnt := mgr.RefreshAllSubscriptions(context.Background())
	if okCnt != 1 || totCnt != 1 {
		t.Fatalf("expected RefreshAllSubscriptions 1/1, got %d/%d", okCnt, totCnt)
	}
	stOK := mgr.BuildState()
	if stOK.Subscriptions[0].LastError != "" || len(stOK.Subscriptions[0].NodeNames) != 2 {
		t.Fatalf("expected refreshed sub clean with 2 nodes, got %+v", stOK.Subscriptions[0])
	}
	if _, hasUS := mgr.bundle.Nodes["us"]; hasUS {
		t.Fatal("expected stale subscription node 'us' to be pruned on refresh")
	}
	if _, hasJP := mgr.bundle.Nodes["jp"]; !hasJP {
		t.Fatal("expected new subscription node 'jp' to be added on refresh")
	}
	if _, hasManual := mgr.bundle.Nodes["manual-node"]; !hasManual {
		t.Fatal("manual node must never be pruned by subscription refresh")
	}

	// 4. Delete subscription with removeNodes=true removes hk & jp while keeping manual-node.
	if err := mgr.DeleteSubscription(sub.ID, true); err != nil {
		t.Fatalf("DeleteSubscription failed: %v", err)
	}
	if len(mgr.BuildState().Subscriptions) != 0 {
		t.Fatalf("expected 0 subscriptions after delete, got %d", len(mgr.BuildState().Subscriptions))
	}
	if _, hasHK := mgr.bundle.Nodes["hk"]; hasHK {
		t.Fatal("expected subscription node 'hk' deleted")
	}
	if _, hasJP := mgr.bundle.Nodes["jp"]; hasJP {
		t.Fatal("expected subscription node 'jp' deleted")
	}
	if _, hasManual := mgr.bundle.Nodes["manual-node"]; !hasManual {
		t.Fatal("manual node must survive DeleteSubscription")
	}
}
