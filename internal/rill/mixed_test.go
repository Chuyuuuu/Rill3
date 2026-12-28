package rill

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMixedPortSocks5AndHTTPProxy(t *testing.T) {
	cliID, srvID := testIdentities(t, "mixed-proxy")

	// Local TCP echo target (for SOCKS5 CONNECT + HTTP CONNECT).
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Local raw HTTP/1.1 origin server (for plain HTTP GET + POST forward proxy).
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() {
		for {
			c, err := httpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				reqLine, err := readHTTPLine(br, 4096)
				if err != nil {
					return
				}
				contentLen := 0
				sawProxyConn := false
				hostVal := ""
				for {
					line, err := readHTTPLine(br, 4096)
					if err != nil || line == "" {
						break
					}
					k, v, ok := strings.Cut(line, ":")
					if !ok {
						continue
					}
					key := strings.TrimSpace(k)
					val := strings.TrimSpace(v)
					if strings.EqualFold(key, "Proxy-Connection") {
						sawProxyConn = true
					}
					if strings.EqualFold(key, "Host") {
						hostVal = val
					}
					if strings.EqualFold(key, "Content-Length") {
						fmt.Sscanf(val, "%d", &contentLen)
					}
				}
				body := make([]byte, contentLen)
				if contentLen > 0 {
					if _, err := io.ReadFull(br, body); err != nil {
						return
					}
				}
				respBody := fmt.Sprintf("req=%s|host=%s|proxy_hdr=%v|body=%s", reqLine, hostVal, sawProxyConn, string(body))
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(respBody), respBody)
			}(c)
		}
	}()

	// Local UDP echo target (for SOCKS5 UDP ASSOCIATE).
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		var b [2048]byte
		for {
			n, from, err := udpEcho.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDPAddrPort(b[:n], from)
		}
	}()

	// Start Rill server.
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, FastOpen: true, Cover: CoverMimicQUIC},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	// Start Rill client in single-port MIXED mode (SOCKS5 + HTTP/HTTPS on same port!).
	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	proxyAddr := proxyLn.Addr().String()

	cli := &Client{
		Identity: cliID,
		Server:   fmt.Sprintf("127.0.0.1:%d", srvPort),
		Mixed:    true,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, FastOpen: true, Cover: CoverMimicQUIC},
	}
	go func() { _ = cli.Serve(proxyLn) }()
	defer cli.Close()

	// 1) SOCKS5 TCP CONNECT on mixed port.
	payload := make([]byte, 256<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	sConn := socks5Dial(t, proxyAddr, echoAddr)
	defer sConn.Close()
	_ = sConn.SetDeadline(time.Now().Add(8 * time.Second))
	go func() {
		_, _ = sConn.Write(payload)
		if tc, ok := sConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(sConn)
	if err != nil || sha256.Sum256(got) != wantHash {
		t.Fatalf("mixed SOCKS5 CONNECT failed: err=%v len=%d/%d", err, len(got), len(payload))
	}

	// 2) HTTP CONNECT tunnel on the exact same mixed port (binary echo + half-close).
	hConn, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hConn.Close()
	_ = hConn.SetDeadline(time.Now().Add(8 * time.Second))
	_, err = fmt.Fprintf(hConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n", echoAddr, echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	hbr := bufio.NewReader(hConn)
	statusLine, err := readHTTPLine(hbr, 1024)
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("HTTP CONNECT failed: status=%q err=%v", statusLine, err)
	}
	for {
		line, err := readHTTPLine(hbr, 1024)
		if err != nil {
			t.Fatal(err)
		}
		if line == "" {
			break
		}
	}
	go func() {
		_, _ = hConn.Write(payload)
		if tc, ok := hConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	hGot, err := io.ReadAll(hbr)
	if err != nil || sha256.Sum256(hGot) != wantHash {
		t.Fatalf("mixed HTTP CONNECT payload mismatch: err=%v len=%d/%d", err, len(hGot), len(payload))
	}

	// 3) Plain HTTP GET forward proxy on the exact same mixed port (strips Proxy-Connection).
	gConn, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer gConn.Close()
	_ = gConn.SetDeadline(time.Now().Add(5 * time.Second))
	httpTarget := httpLn.Addr().String()
	_, err = fmt.Fprintf(gConn, "GET http://%s/hello?a=1 HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", httpTarget, httpTarget)
	if err != nil {
		t.Fatal(err)
	}
	gResp, err := io.ReadAll(gConn)
	if err != nil {
		t.Fatalf("plain HTTP GET failed: %v", err)
	}
	wantSub := fmt.Sprintf("req=GET /hello?a=1 HTTP/1.1|host=%s|proxy_hdr=false|body=", httpTarget)
	if !bytes.Contains(gResp, []byte("200 OK")) || !bytes.Contains(gResp, []byte(wantSub)) {
		t.Fatalf("plain HTTP GET unexpected response:\n%s", string(gResp))
	}

	// 4) Plain HTTP POST with request body on the exact same mixed port.
	pConn, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer pConn.Close()
	_ = pConn.SetDeadline(time.Now().Add(5 * time.Second))
	postBody := "rill-v2-mixed-post-payload"
	_, err = fmt.Fprintf(pConn, "POST http://%s/submit HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s",
		httpTarget, httpTarget, len(postBody), postBody)
	if err != nil {
		t.Fatal(err)
	}
	pResp, err := io.ReadAll(pConn)
	if err != nil {
		t.Fatalf("plain HTTP POST failed: %v", err)
	}
	if !bytes.Contains(pResp, []byte("body="+postBody)) {
		t.Fatalf("plain HTTP POST unexpected response:\n%s", string(pResp))
	}
}

func TestClientConfigURIAndInlineKeysRoundTrip(t *testing.T) {
	cliID, srvID := testIdentities(t, "uri-roundtrip")

	cfg := ClientConfig{
		Server:      "127.0.0.1:443",
		Alternate:   "[::1]:443",
		ClientKey:   base64.RawURLEncoding.EncodeToString(cliID.LocalPriv.Seed()),
		ServerPub:   base64.RawURLEncoding.EncodeToString(srvID.LocalPub),
		PSK:         "secret-obfs-psk",
		PortRange:   "61950-61999",
		Lanes:       6,
		InitialMbps: 120,
		MaxMbps:     400,
		TargetMbps:  220,
		Cover:       "auto",
		Stealth:     "high",
		Elastic:     true,
		Rotate:      "30s",
	}

	uri, err := FormatClientURI(cfg)
	if err != nil {
		t.Fatalf("FormatClientURI: %v", err)
	}
	if !strings.HasPrefix(uri, "rill://") {
		t.Fatalf("unexpected URI prefix: %s", uri)
	}
	// 旧链接里的已废弃选项应能导入，但不再导出。
	legacyURI := "rill2://" + strings.TrimPrefix(uri, "rill://") + "&fec=0.08&nofec=1"
	legacy, err := ParseClientURI(legacyURI)
	if err != nil {
		t.Fatalf("legacy rill2:// URI failed to parse: %v", err)
	}
	if canonical, err := FormatClientURI(legacy); err != nil || canonical != uri {
		t.Fatalf("legacy URI did not normalize to current settings: %v", err)
	}
	parsed, err := ParseClientURI(uri)
	if err != nil {
		t.Fatalf("ParseClientURI: %v", err)
	}
	if parsed.Server != cfg.Server || parsed.Alternate != cfg.Alternate ||
		parsed.PSK != cfg.PSK || parsed.PortRange != cfg.PortRange ||
		parsed.Lanes != cfg.Lanes || parsed.Cover != cfg.Cover ||
		parsed.Stealth != cfg.Stealth || !parsed.Elastic || parsed.FastOpen || parsed.Rotate != cfg.Rotate ||
		parsed.InitialMbps != cfg.InitialMbps || parsed.TargetMbps != cfg.TargetMbps {
		t.Fatalf("URI round-trip mismatch:\ngot:  %+v\nwant: %+v", parsed, cfg)
	}
	// Verify opt-in FastOpen round-trips and StrictOpen overrides it.
	cfgFO := cfg
	cfgFO.FastOpen = true
	uriFO, err := FormatClientURI(cfgFO)
	if err != nil {
		t.Fatalf("FormatClientURI(FastOpen): %v", err)
	}
	parsedFO, err := ParseClientURI(uriFO)
	if err != nil || !parsedFO.FastOpen {
		t.Fatalf("expected FastOpen=true from URI %q, got %+v err=%v", uriFO, parsedFO, err)
	}
	parsedOverride, err := ParseClientURI(uriFO + "&strict=1")
	if err != nil || parsedOverride.FastOpen || !parsedOverride.StrictOpen {
		t.Fatalf("expected strict=1 to override fastopen=1, got %+v err=%v", parsedOverride, err)
	}

	// JSON file round-trip + BuildClientIdentity -> verify identical ObfsKey to server!
	tmpPath := filepath.Join(t.TempDir(), "client.json")
	rawJSON, err := json.MarshalIndent(struct {
		ClientConfig
		LegacyMin float64 `json:"fec_min"`
		LegacyOff bool    `json:"no_fec"`
	}{parsed, 0.08, true}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpPath, rawJSON, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadClientConfig(tmpPath)
	if err != nil {
		t.Fatal(err)
	}
	if normalized, err := json.Marshal(loaded); err != nil || bytes.Contains(normalized, []byte(`"fec_min"`)) || bytes.Contains(normalized, []byte(`"no_fec"`)) {
		t.Fatalf("legacy JSON options were not discarded: %v", err)
	}
	rebuiltCliID, err := BuildClientIdentity(loaded)
	if err != nil {
		t.Fatalf("BuildClientIdentity: %v", err)
	}
	srvWithPSK, err := NewIdentityFromKeys(true, srvID.LocalPriv, cliID.LocalPub, cfg.PSK)
	if err != nil {
		t.Fatal(err)
	}
	if rebuiltCliID.ObfsKey != srvWithPSK.ObfsKey {
		t.Fatal("rebuilt inline-key client ObfsKey does not match server ObfsKey")
	}

	// Multi-node bundle JSON round-trip test.
	bundlePath := filepath.Join(t.TempDir(), "nodes.json")
	bundle := ClientBundle{
		Active: "hk",
		Nodes: map[string]ClientConfig{
			"us": {Server: "192.0.2.1:443", Reality: "192.0.2.1:8443", Listen: "127.0.0.1:18781", ClientKey: cfg.ClientKey, ServerPub: cfg.ServerPub},
			"hk": {Server: "192.0.2.2:443", Reality: "192.0.2.2:8443", Listen: "127.0.0.1:18783", ClientKey: cfg.ClientKey, ServerPub: cfg.ServerPub},
		},
	}
	rawBundle, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, rawBundle, 0600); err != nil {
		t.Fatal(err)
	}
	gotBundle, err := LoadClientBundle(bundlePath)
	if err != nil {
		t.Fatalf("LoadClientBundle: %v", err)
	}
	if gotBundle.Active != "hk" || len(gotBundle.Nodes) != 2 || gotBundle.Nodes["us"].Reality != "192.0.2.1:8443" {
		t.Fatalf("unexpected bundle: %+v", gotBundle)
	}
	activeCfg, err := LoadClientConfig(bundlePath)
	if err != nil || activeCfg.Server != "192.0.2.2:443" {
		t.Fatalf("LoadClientConfig(bundle) got %+v err=%v", activeCfg, err)
	}
}

func TestStrictOpenDefaultRejectsRefusedUpstreamBeforeSocksReply(t *testing.T) {
	cliID, srvID := testIdentities(t, "strict-default-refused")
	srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, Cover: CoverMimicQUIC},
		DialFunc: func(_ context.Context, _ string) (net.Conn, error) {
			return nil, fmt.Errorf("connection refused")
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	cliLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliLn.Close()

	// Default SessionOptions has FastOpen == false -> must NOT reply SOCKS5 OK before upstream connects!
	cli := &Client{
		Identity: cliID,
		Server:   fmt.Sprintf("127.0.0.1:%d", srvPort),
		Options:  SessionOptions{Lanes: 2, Cover: CoverMimicQUIC},
	}
	go func() { _ = cli.Serve(cliLn) }()
	defer cli.Close()

	conn, err := net.DialTimeout("tcp4", cliLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 5 || greet[1] != 0 {
		t.Fatalf("bad socks5 greeting reply: %v err=%v", greet, err)
	}
	// Request CONNECT 127.0.0.1:9 (refused by DialFunc).
	if _, err := conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 9}); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("read socks5 connect reply: %v", err)
	}
	if rep[0] != 5 || rep[1] == 0 {
		t.Fatalf("expected non-zero SOCKS5 refusal code when FastOpen is off, got %v", rep)
	}
}
