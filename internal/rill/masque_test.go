package rill

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	mtls "github.com/metacubex/tls"
	"golang.org/x/net/http2"
)

type testCAFixture struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPEM     []byte
	leafCert  stdtls.Certificate
	leafPEM   []byte
	leafKey   []byte
	serialNum int64
}

func newTestCAFixture(t *testing.T, dnsName string, serial int64) testCAFixture {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Rill Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	fx := testCAFixture{
		caCert:    caCert,
		caKey:     caKey,
		caPEM:     caPEM,
		serialNum: serial,
	}
	fx.leafCert, fx.leafPEM, fx.leafKey = fx.issueLeaf(t, dnsName, serial)
	return fx
}

func (f testCAFixture) issueLeaf(t *testing.T, dnsName string, serial int64) (stdtls.Certificate, []byte, []byte) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, &leafKey.PublicKey, f.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return stdtls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  leafKey,
		Leaf:        leaf,
	}, leafPEM, keyPEM
}

// TestMasque_HTTP3_Fast1RTT_And_Cubic_WithRealCA verifies genuine RFC 9114/9297/9298 HTTP/3
// MASQUE Extended CONNECT with CA-verified TLS 1.3 (X25519MLKEM768) + mutual Ed25519 pinning
// across both -quic-cc rill (zero-copy Fast1RTT handoff) and -quic-cc cubic (RFC 9297 H3 Datagrams).
func TestMasque_HTTP3_Fast1RTT_And_Cubic_WithRealCA(t *testing.T) {
	const domain = "edge.rill.test"
	ca := newTestCAFixture(t, domain, 100)
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	for _, ccMode := range []string{"rill", "cubic"} {
		t.Run("masque-h3-"+ccMode, func(t *testing.T) {
			cliID, srvID := testIdentities(t, "masque-h3-"+ccMode)
			srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
			if err != nil {
				t.Fatal(err)
			}
			defer srvSock.Close()

			srv := &Server{
				Identity: srvID,
				TLS:      TLSServerConfig{StaticCert: &ca.leafCert},
				Options: SessionOptions{
					Lanes:           4,
					InitialMbps:     100,
					MaxMbps:         500,
					Cover:           CoverMasque,
					QuicCC:          ccMode,
					Stealth:         StealthStandard,
					HandshakeSplit:  HandshakeSplitBWR,
					MimicServerName: domain,
				},
				DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
				},
			}
			go func() { _ = srv.Serve(srvSock) }()
			defer srv.Close()

			socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socksLn.Close()

			cli := &Client{
				Identity: cliID,
				Server:   srvSock.LocalAddr().String(),
				Options: SessionOptions{
					Lanes:           4,
					InitialMbps:     100,
					MaxMbps:         500,
					Cover:           CoverMasque,
					QuicCC:          ccMode,
					Stealth:         StealthStandard,
					HandshakeSplit:  HandshakeSplitBWR,
					MimicServerName: domain,
					CAPEM:           ca.caPEM,
					TLSInsecure:     false, // Strict CA + hostname verification!
				},
			}
			go func() { _ = cli.Serve(socksLn) }()
			defer cli.Close()

			c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))

			payload := make([]byte, 256<<10)
			_, _ = rand.Read(payload)
			wantHash := sha256.Sum256(payload)
			errCh := make(chan error, 1)
			go func() {
				_, werr := c.Write(payload)
				if werr == nil {
					if tc, ok := c.(*net.TCPConn); ok {
						werr = tc.CloseWrite()
					}
				}
				errCh <- werr
			}()
			got, err := io.ReadAll(c)
			if werr := <-errCh; werr != nil {
				t.Fatalf("write failed: %v", werr)
			}
			if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
				t.Fatalf("MASQUE H3 (%s) echo mismatch: err=%v len=%d/%d", ccMode, err, len(got), len(payload))
			}

			cli.mu.Lock()
			sess := cli.session
			cli.mu.Unlock()
			if ccMode == "rill" && (sess == nil || !sess.fastQUICActive.Load()) {
				t.Fatal("expected Fast1RTT zero-copy handoff to be active after HTTP/3 MASQUE auth")
			}
			t.Logf("HTTP/3 MASQUE (%s) + Real CA + Mutual Ed25519 OK: fast1RTT=%v splits=%d",
				ccMode, sess != nil && sess.fastQUICActive.Load(), sess.Stats.SplitFragments.Load())
		})
	}
}

// TestMasque_HTTP2_Standalone_And_CrossProtocol verifies genuine HTTP/2 full-duplex HTTPT
// over TLS 1.3 TCP both standalone and aggregated simultaneously alongside HTTP/3 MASQUE.
func TestMasque_HTTP2_Standalone_And_CrossProtocol(t *testing.T) {
	const domain = "h2.rill.test"
	ca := newTestCAFixture(t, domain, 200)
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	cliID, srvID := testIdentities(t, "masque-h2")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	srv := &Server{
		Identity: srvID,
		TLS:      TLSServerConfig{StaticCert: &ca.leafCert},
		WebFallback: WebFallbackConfig{
			AltSvcPort: srvSock.LocalAddr().(*net.UDPAddr).Port,
		},
		Options: SessionOptions{
			Lanes:           2,
			InitialMbps:     100,
			MaxMbps:         500,
			Cover:           CoverMasque,
			Stealth:         StealthStandard,
			HandshakeSplit:  HandshakeSplitBWR,
			MimicServerName: domain,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()

	// 1. Standalone HTTP/2 HTTPT session (UDP disabled).
	t.Run("standalone-h2", func(t *testing.T) {
		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()

		cli := &Client{
			Identity:    cliID,
			RealityAddr: tcpLn.Addr().String(),
			TCPMode:     "always",
			Options: SessionOptions{
				Lanes:           1,
				Cover:           CoverMasque,
				MimicServerName: domain,
				CAPEM:           ca.caPEM,
			},
		}
		go func() { _ = cli.Serve(socksLn) }()
		defer cli.Close()

		c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		msg := make([]byte, 128<<10)
		_, _ = rand.Read(msg)
		want := sha256.Sum256(msg)
		go func() {
			_, _ = c.Write(msg)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		got, err := io.ReadAll(c)
		if err != nil || len(got) != len(msg) || sha256.Sum256(got) != want {
			t.Fatalf("HTTP/2 HTTPT standalone echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
		}
	})

	// 2. Simultaneous HTTP/3 MASQUE + HTTP/2 HTTPT cross-protocol session.
	t.Run("cross-protocol-h3-h2", func(t *testing.T) {
		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socksLn.Close()

		cli := &Client{
			Identity:    cliID,
			Server:      srvSock.LocalAddr().String(),
			RealityAddr: tcpLn.Addr().String(),
			TCPMode:     "always",
			Options: SessionOptions{
				Lanes:           2,
				Cover:           CoverMasque,
				Stealth:         StealthStandard,
				HandshakeSplit:  HandshakeSplitBWR,
				MimicServerName: domain,
				CAPEM:           ca.caPEM,
			},
		}
		go func() { _ = cli.Serve(socksLn) }()
		defer cli.Close()

		// Wait until both UDP (HTTP/3 Fast1RTT) and TCP (HTTP/2 HTTPT) lanes are active.
		var sess *Session
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			cli.mu.Lock()
			sess = cli.session
			cli.mu.Unlock()
			if sess != nil {
				sess.stateMu.Lock()
				udpAct, tcpAct := 0, 0
				for _, l := range sess.lanes {
					if l.phase == laneActive {
						if l.isTCP {
							tcpAct++
						} else {
							udpAct++
						}
					}
				}
				sess.stateMu.Unlock()
				if udpAct >= 1 && tcpAct >= 1 {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		if sess == nil {
			t.Fatal("cross-protocol H3+H2 session did not establish")
		}

		c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		msg := make([]byte, 192<<10)
		_, _ = rand.Read(msg)
		want := sha256.Sum256(msg)
		go func() {
			_, _ = c.Write(msg)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		got, err := io.ReadAll(c)
		if err != nil || len(got) != len(msg) || sha256.Sum256(got) != want {
			t.Fatalf("cross-protocol H3+H2 echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
		}
	})
}

// TestMasque_ActiveProbeIndistinguishability verifies that genuine HTTP/3 and HTTP/2 active
// probes hitting /, /missing, AND even the exact secret MASQUE path with wrong/missing auth
// receive authentic fallback web responses (and Alt-Svc on TCP) indistinguishable from a real site.
func TestMasque_ActiveProbeIndistinguishability(t *testing.T) {
	const domain = "site.rill.test"
	ca := newTestCAFixture(t, domain, 300)
	cliID, srvID := testIdentities(t, "probe-test")

	// Start a genuine upstream cover web server to test reverse-proxy fallback on BOTH H3 and H2.
	coverOrigin := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("X-Cover-Site", "authentic")
			w.WriteHeader(stdhttp.StatusOK)
			_, _ = io.WriteString(w, "HELLO_LEGIT_WEBSITE")
			return
		}
		w.WriteHeader(stdhttp.StatusNotFound)
		_, _ = io.WriteString(w, "CUSTOM_404_PAGE")
	}))
	defer coverOrigin.Close()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	udpPort := srvSock.LocalAddr().(*net.UDPAddr).Port
	srv := &Server{
		Identity: srvID,
		TLS:      TLSServerConfig{StaticCert: &ca.leafCert},
		WebFallback: WebFallbackConfig{
			ProxyURL:   coverOrigin.URL,
			AltSvcPort: udpPort,
		},
		Options: SessionOptions{
			Lanes:           2,
			Cover:           CoverMasque,
			MimicServerName: domain,
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()

	time.Sleep(40 * time.Millisecond)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.caPEM)
	secretPath := resolveClientMasquePath("", cliID)

	// 1. Standard HTTP/2 active probe over TCP.
	h2Client := &stdhttp.Client{
		Timeout: 4 * time.Second,
		Transport: &http2.Transport{
			TLSClientConfig: &stdtls.Config{
				ServerName: domain,
				RootCAs:    pool,
			},
			DialTLSContext: func(ctx context.Context, network, _ string, cfg *stdtls.Config) (net.Conn, error) {
				d := &stdtls.Dialer{Config: cfg}
				return d.DialContext(ctx, "tcp4", tcpLn.Addr().String())
			},
		},
	}

	respHome, err := h2Client.Get("https://" + domain + "/")
	if err != nil {
		t.Fatalf("HTTP/2 probe GET / failed: %v", err)
	}
	homeBody, _ := io.ReadAll(respHome.Body)
	_ = respHome.Body.Close()
	if respHome.StatusCode != 200 || string(homeBody) != "HELLO_LEGIT_WEBSITE" || respHome.ProtoMajor != 2 {
		t.Fatalf("HTTP/2 GET / unexpected: status=%d proto=%s body=%q", respHome.StatusCode, respHome.Proto, homeBody)
	}
	if !strings.Contains(respHome.Header.Get("Alt-Svc"), "h3=") {
		t.Fatalf("expected Alt-Svc h3 advertisement on TCP HTTPS, got %q", respHome.Header.Get("Alt-Svc"))
	}

	// Unauthenticated POST to the exact secret path with forged token must match random 404.
	badReq, _ := stdhttp.NewRequest(stdhttp.MethodPost, "https://"+domain+secretPath, strings.NewReader("probe"))
	badReq.Header.Set("Authorization", "Bearer invalid-token-probe")
	respBad, err := h2Client.Do(badReq)
	if err != nil {
		t.Fatalf("HTTP/2 probe POST secret failed: %v", err)
	}
	badBody, _ := io.ReadAll(respBad.Body)
	_ = respBad.Body.Close()
	if respBad.StatusCode != 404 || string(badBody) != "CUSTOM_404_PAGE" {
		t.Fatalf("unauthenticated secret-path probe leaked behavior: status=%d body=%q", respBad.StatusCode, badBody)
	}

	// 2. Standard HTTP/3 active probe over QUIC.
	h3Tr := &http3.Transport{
		TLSClientConfig: &mtls.Config{
			ServerName: domain,
			RootCAs:    pool,
		},
		Dial: func(ctx context.Context, _ string, tlsCfg *mtls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, srvSock.LocalAddr().String(), tlsCfg, cfg)
		},
	}
	defer h3Tr.Close()

	h3Req, _ := mhttp.NewRequest(mhttp.MethodGet, "https://"+domain+"/", nil)
	h3Resp, err := h3Tr.RoundTrip(h3Req)
	if err != nil {
		t.Fatalf("HTTP/3 probe GET / failed: %v", err)
	}
	h3Body, _ := io.ReadAll(h3Resp.Body)
	_ = h3Resp.Body.Close()
	if h3Resp.StatusCode != 200 || string(h3Body) != "HELLO_LEGIT_WEBSITE" {
		t.Fatalf("HTTP/3 GET / unexpected: status=%d body=%q", h3Resp.StatusCode, h3Body)
	}

	h3BadReq, _ := mhttp.NewRequest(mhttp.MethodGet, "https://"+domain+secretPath, nil)
	h3BadResp, err := h3Tr.RoundTrip(h3BadReq)
	if err != nil {
		t.Fatalf("HTTP/3 probe GET secret failed: %v", err)
	}
	h3BadBody, _ := io.ReadAll(h3BadResp.Body)
	_ = h3BadResp.Body.Close()
	if h3BadResp.StatusCode != 404 || string(h3BadBody) != "CUSTOM_404_PAGE" {
		t.Fatalf("HTTP/3 probe on secret path unexpected: status=%d body=%q", h3BadResp.StatusCode, h3BadBody)
	}
	t.Log("Verified HTTP/3 + HTTP/2 active-probe indistinguishability against live reverse-proxy fallback")
}

// TestMasque_RogueCAMITMRejected verifies that even an attacker possessing a CA-trusted
// certificate for the exact target domain cannot impersonate the Rill/4 server because the
// client enforces pinned Ed25519 mutual authentication bound to TLS ExportKeyingMaterial.
func TestMasque_RogueCAMITMRejected(t *testing.T) {
	const domain = "mitm.rill.test"
	ca := newTestCAFixture(t, domain, 400)
	cliID, _ := testIdentities(t, "mitm-psk")
	_, rogueSrvID := testIdentities(t, "mitm-psk") // Different Ed25519 server key!
	// Rogue server accepts client's public key so it tries to issue a valid 200 OK signed by rogue key.
	rogueSrvID.PeerPub = append([]byte(nil), cliID.LocalPub...)

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	rogue := &Server{
		Identity:   rogueSrvID,
		MasquePath: "/shared-path",
		TLS:        TLSServerConfig{StaticCert: &ca.leafCert}, // Valid CA-trusted cert for domain!
		Options: SessionOptions{
			Lanes:           1,
			Cover:           CoverMasque,
			MimicServerName: domain,
		},
	}
	go func() { _ = rogue.Serve(srvSock) }()
	go func() { _ = rogue.ServeRealityTCP(tcpLn, "") }()
	defer rogue.Close()
	time.Sleep(30 * time.Millisecond)

	cli := &Client{
		ctx:         t.Context(),
		Identity:    cliID,
		Server:      srvSock.LocalAddr().String(),
		RealityAddr: tcpLn.Addr().String(),
		Options: SessionOptions{
			Lanes:           1,
			Cover:           CoverMasque,
			MimicServerName: domain,
			MasquePath:      "/shared-path",
			CAPEM:           ca.caPEM,
		},
	}

	if _, err := cli.handshakeStdQUIC(1, 3*time.Second); err == nil {
		t.Fatal("HTTP/3 MASQUE client accepted rogue CA server with wrong Ed25519 server key!")
	}
	if _, err := cli.DialRealitySession(tcpLn.Addr().String()); err == nil {
		t.Fatal("HTTP/2 HTTPT client accepted rogue CA server with wrong Ed25519 server key!")
	}
	t.Log("Verified rogue CA MITM rejection on both HTTP/3 MASQUE and HTTP/2 HTTPT")
}

// TestCertProvider_PEMHotReload verifies zero-downtime certificate reload when PEM files rotate on disk.
func TestCertProvider_PEMHotReload(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")

	ca := newTestCAFixture(t, "reload.rill.test", 10)
	if err := os.WriteFile(certPath, ca.leafPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, ca.leafKey, 0600); err != nil {
		t.Fatal(err)
	}

	cp, err := newCertProvider(TLSServerConfig{CertFile: certPath, KeyFile: keyPath}, nil, "reload.rill.test")
	if err != nil {
		t.Fatal(err)
	}
	c1, err := cp.GetStdCertificate(nil)
	if err != nil || c1.Leaf.SerialNumber.Int64() != 10 {
		t.Fatalf("initial serial=%v err=%v, want 10", c1, err)
	}

	// Rotate certificate on disk with serial 20 and future mtime.
	_, pem2, key2 := ca.issueLeaf(t, "reload.rill.test", 20)
	if err := os.WriteFile(certPath, pem2, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key2, 0600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	// Expire check debounce and verify both std and meta cert getters return serial 20.
	cp.fileMu.Lock()
	cp.lastCheck = time.Time{}
	cp.fileMu.Unlock()

	c2, err := cp.GetStdCertificate(nil)
	if err != nil || c2.Leaf.SerialNumber.Int64() != 20 {
		t.Fatalf("reloaded std serial=%v err=%v, want 20", c2.Leaf.SerialNumber, err)
	}
	m2, err := cp.GetMetaCertificate(nil)
	if err != nil || m2.Leaf.SerialNumber.Int64() != 20 || !bytes.Equal(m2.Certificate[0], c2.Certificate[0]) {
		t.Fatalf("reloaded meta cert mismatch: err=%v", err)
	}
}

// TestMasque_AllowLegacyAuth_RollingMigration verifies that setting AllowLegacyAuth=true on
// a -cover masque server accepts BOTH modern HTTP/3 MASQUE + HTTP/2 HTTPT clients AND legacy
// raw RL3Q / RL3T (-cover quic) clients simultaneously, while AllowLegacyAuth=false rejects
// legacy raw RL3Q / RL3T clients.
func TestMasque_AllowLegacyAuth_RollingMigration(t *testing.T) {
	cliID, srvID := testIdentities(t, "rolling-upgrade-psk")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	roundTrip := func(t *testing.T, cli *Client) error {
		t.Helper()
		socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer socksLn.Close()
		go func() { _ = cli.Serve(socksLn) }()
		defer cli.Close()

		c, err := socks5DialErr(socksLn.Addr().String(), echoAddr)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		payload := []byte("rill4-rolling-migration-payload-check")
		if _, err := c.Write(payload); err != nil {
			return err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, err := io.ReadAll(c)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			return fmt.Errorf("echo mismatch: got %q", got)
		}
		return nil
	}

	// 1. AllowLegacyAuth=true: both legacy RL3Q/RL3T and modern MASQUE/HTTPT clients succeed.
	t.Run("dual-mode-enabled", func(t *testing.T) {
		srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tcpLn.Close()

		srv := &Server{
			Identity:        srvID,
			AllowLegacyAuth: true,
			Options: SessionOptions{
				Lanes:           2,
				Cover:           CoverMasque,
				MimicServerName: "migrate.rill.test",
			},
			DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
			},
		}
		go func() { _ = srv.Serve(srvSock) }()
		go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
		defer srv.Close()

		// Modern HTTP/3 MASQUE client (TLSInsecure for self-signed rolling phase; still mutual Ed25519 verified).
		if err := roundTrip(t, &Client{
			Identity: cliID,
			Server:   srvSock.LocalAddr().String(),
			Options:  SessionOptions{Lanes: 2, Cover: CoverMasque, MimicServerName: "migrate.rill.test", TLSInsecure: true},
		}); err != nil {
			t.Fatalf("modern HTTP/3 MASQUE client failed in dual-mode: %v", err)
		}

		// Modern HTTP/2 HTTPT client.
		if err := roundTrip(t, &Client{
			Identity:    cliID,
			RealityAddr: tcpLn.Addr().String(),
			TCPMode:     "always",
			Options:     SessionOptions{Lanes: 1, Cover: CoverMasque, MimicServerName: "migrate.rill.test", TLSInsecure: true},
		}); err != nil {
			t.Fatalf("modern HTTP/2 HTTPT client failed in dual-mode: %v", err)
		}

		// Legacy raw RL3Q (-cover quic) client.
		if err := roundTrip(t, &Client{
			Identity: cliID,
			Server:   srvSock.LocalAddr().String(),
			Options:  SessionOptions{Lanes: 2, Cover: CoverStdQUIC, MimicServerName: "migrate.rill.test"},
		}); err != nil {
			t.Fatalf("legacy RL3Q QUIC client failed in dual-mode: %v", err)
		}

		// Legacy raw RL3T (-cover quic TCP) client.
		if err := roundTrip(t, &Client{
			Identity:    cliID,
			RealityAddr: tcpLn.Addr().String(),
			TCPMode:     "always",
			Options:     SessionOptions{Lanes: 1, Cover: CoverStdQUIC, MimicServerName: "migrate.rill.test"},
		}); err != nil {
			t.Fatalf("legacy RL3T TCP client failed in dual-mode: %v", err)
		}
	})

	// 2. AllowLegacyAuth=false (default): legacy raw RL3Q and RL3T clients must be rejected.
	t.Run("strict-masque-rejects-legacy", func(t *testing.T) {
		srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
		if err != nil {
			t.Fatal(err)
		}
		defer srvSock.Close()
		tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tcpLn.Close()

		srv := &Server{
			Identity:        srvID,
			AllowLegacyAuth: false,
			Options: SessionOptions{
				Lanes:           1,
				Cover:           CoverMasque,
				MimicServerName: "strict.rill.test",
			},
			DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
			},
		}
		go func() { _ = srv.Serve(srvSock) }()
		go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
		defer srv.Close()

		legQUIC := &Client{
			ctx:      t.Context(),
			Identity: cliID,
			Server:   srvSock.LocalAddr().String(),
			Options:  SessionOptions{Lanes: 1, Cover: CoverStdQUIC, MimicServerName: "strict.rill.test"},
		}
		if _, err := legQUIC.handshakeStdQUIC(1, 2*time.Second); err == nil {
			t.Fatal("strict MASQUE server accepted legacy RL3Q client with AllowLegacyAuth=false")
		}

		legTCP := &Client{
			ctx:         t.Context(),
			Identity:    cliID,
			RealityAddr: tcpLn.Addr().String(),
			Options:     SessionOptions{Lanes: 1, Cover: CoverStdQUIC, MimicServerName: "strict.rill.test"},
		}
		if _, err := legTCP.DialRealitySession(tcpLn.Addr().String()); err == nil {
			t.Fatal("strict MASQUE server accepted legacy RL3T TCP client with AllowLegacyAuth=false")
		}
	})
}

func socks5DialErr(proxyAddr, targetAddr string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = c.Close()
		return nil, err
	}
	var m [2]byte
	if _, err := io.ReadFull(c, m[:]); err != nil || m[0] != 0x05 || m[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 greeting failed: %v %x", err, m)
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 connect failed: %v rep=%x", err, rep)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}
