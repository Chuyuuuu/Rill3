package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

type ipGuard struct {
	mu          sync.Mutex
	fails       map[string][]time.Time
	bannedUntil map[string]time.Time
	validReqs   map[string][]time.Time
	lastPrune   time.Time
}

func newIPGuard() *ipGuard {
	return &ipGuard{
		fails:       make(map[string][]time.Time),
		bannedUntil: make(map[string]time.Time),
		validReqs:   make(map[string][]time.Time),
		lastPrune:   time.Now(),
	}
}

func (g *ipGuard) isBanned(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(now)
	until, ok := g.bannedUntil[ip]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(g.bannedUntil, ip)
		return false
	}
	return true
}

func (g *ipGuard) recordFail(ip string, now time.Time) (bannedNow bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(now)
	cutoff := now.Add(-10 * time.Minute)
	hist := g.fails[ip]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	if len(kept) >= 5 {
		g.bannedUntil[ip] = now.Add(30 * time.Minute)
		delete(g.fails, ip)
		return true
	}
	g.fails[ip] = kept
	return false
}

func (g *ipGuard) allowValid(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(now)
	cutoff := now.Add(-1 * time.Minute)
	hist := g.validReqs[ip]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= 12 {
		g.validReqs[ip] = kept
		return false
	}
	g.validReqs[ip] = append(kept, now)
	return true
}

func (g *ipGuard) pruneLocked(now time.Time) {
	if now.Sub(g.lastPrune) < 5*time.Minute {
		return
	}
	g.lastPrune = now
	for ip, until := range g.bannedUntil {
		if now.After(until) {
			delete(g.bannedUntil, ip)
		}
	}
	failCut := now.Add(-10 * time.Minute)
	for ip, hist := range g.fails {
		if len(hist) == 0 || hist[len(hist)-1].Before(failCut) {
			delete(g.fails, ip)
		}
	}
	reqCut := now.Add(-1 * time.Minute)
	for ip, hist := range g.validReqs {
		if len(hist) == 0 || hist[len(hist)-1].Before(reqCut) {
			delete(g.validReqs, ip)
		}
	}
}

type cachedPayload struct {
	mu      sync.RWMutex
	path    string
	modTime time.Time
	size    int64
	raw     []byte
}

func (c *cachedPayload) get() ([]byte, error) {
	st, err := os.Stat(c.path)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	if len(c.raw) > 0 && st.ModTime().Equal(c.modTime) && st.Size() == c.size {
		out := c.raw
		c.mu.RUnlock()
		return out, nil
	}
	c.mu.RUnlock()

	raw, err := os.ReadFile(c.path)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.raw = raw
	c.modTime = st.ModTime()
	c.size = st.Size()
	c.mu.Unlock()
	return raw, nil
}

func ensureSelfSignedTLS(certPath, keyPath, hostIP string) (tls.Certificate, string, error) {
	if _, err := os.Stat(certPath); err == nil {
		if _, kerr := os.Stat(keyPath); kerr == nil {
			cert, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err == nil && len(cert.Certificate) > 0 {
				if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil && time.Now().Add(15*24*time.Hour).Before(leaf.NotAfter) {
					fp := sha256.Sum256(cert.Certificate[0])
					return cert, hex.EncodeToString(fp[:]), nil
				}
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: hostIP,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(strings.TrimSpace(hostIP)); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if hostIP != "" {
		tmpl.DNSNames = []string{hostIP}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return tls.Certificate{}, "", err
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	fp := sha256.Sum256(der)
	return cert, hex.EncodeToString(fp[:]), nil
}

func randomAlphaNum(n int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	buf := make([]byte, n)
	out := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

func parseAllowCIDRs(spec string) ([]*net.IPNet, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var out []*net.IPNet
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			ip := net.ParseIP(item)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP %q", item)
			}
			if ip.To4() != nil {
				item += "/32"
			} else {
				item += "/128"
			}
		}
		_, cidr, err := net.ParseCIDR(item)
		if err != nil {
			return nil, err
		}
		out = append(out, cidr)
	}
	return out, nil
}

func readSecretValue(direct, filePath, envName string) (string, error) {
	if s := strings.TrimSpace(direct); s != "" {
		return s, nil
	}
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if envName != "" {
		return strings.TrimSpace(os.Getenv(envName)), nil
	}
	return "", nil
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeBland404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 page not found\n"))
}

func main() {
	listenAddr := flag.String("listen", ":28443", "HTTPS listen address")
	configPath := flag.String("config", "/etc/rill-sub/nodes.json", "path to Rill JSON config file")
	subPath := flag.String("path", "", "obfuscated subscription URL path (or use -path-file / RILL_SUB_PATH)")
	subPathFile := flag.String("path-file", "", "file containing obfuscated subscription URL path")
	salt := flag.String("salt", "", "exclusive decryption salt (or use -salt-file / RILL_SUB_SALT)")
	saltFile := flag.String("salt-file", "", "file containing exclusive decryption salt")
	tlsCert := flag.String("tls-cert", "/etc/rill-sub/tls.crt", "TLS certificate file path")
	tlsKey := flag.String("tls-key", "/etc/rill-sub/tls.key", "TLS private key file path")
	selfSignedHost := flag.String("self-signed-host", "", "IP or hostname for auto-generating self-signed TLS cert if cert/key missing")
	requireUA := flag.String("require-ua", "Rill/3", "required exact User-Agent header (empty disables check)")
	allowCIDR := flag.String("allow-cidr", "", "optional comma-separated client IP/CIDR allowlist")
	flag.Parse()

	log.SetFlags(log.Ldate | log.Ltime)

	secretPath, err := readSecretValue(*subPath, *subPathFile, "RILL_SUB_PATH")
	if err != nil {
		log.Fatalf("load secret path: %v", err)
	}
	if secretPath == "" {
		rnd, err := randomAlphaNum(64)
		if err != nil {
			log.Fatalf("generate path: %v", err)
		}
		secretPath = "/" + rnd
		log.Printf("generated ephemeral obfuscated path (length=%d)", len(secretPath))
	}
	if !strings.HasPrefix(secretPath, "/") {
		secretPath = "/" + secretPath
	}

	userSalt, err := readSecretValue(*salt, *saltFile, "RILL_SUB_SALT")
	if err != nil {
		log.Fatalf("load salt: %v", err)
	}
	if userSalt == "" {
		log.Fatalf("missing exclusive salt (set -salt-file, -salt, or RILL_SUB_SALT)")
	}

	allowedNets, err := parseAllowCIDRs(*allowCIDR)
	if err != nil {
		log.Fatalf("parse -allow-cidr: %v", err)
	}

	payloadCache := &cachedPayload{path: *configPath}
	if raw, err := payloadCache.get(); err != nil {
		log.Fatalf("read config %s: %v", *configPath, err)
	} else {
		log.Printf("loaded subscription config %s (%d bytes)", *configPath, len(raw))
	}

	cert, fpHex, err := ensureSelfSignedTLS(*tlsCert, *tlsKey, *selfSignedHost)
	if err != nil {
		log.Fatalf("setup TLS certificate: %v", err)
	}
	log.Printf("TLS ready (cert sha256=%s)", fpHex)

	guard := newIPGuard()
	expectedPathBytes := []byte(secretPath)
	expectedUABytes := []byte(*requireUA)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		ipStr := clientIP(r)

		if len(allowedNets) > 0 {
			ip := net.ParseIP(ipStr)
			ok := false
			for _, n := range allowedNets {
				if ip != nil && n.Contains(ip) {
					ok = true
					break
				}
			}
			if !ok {
				writeBland404(w)
				return
			}
		}

		if guard.isBanned(ipStr, now) {
			writeBland404(w)
			return
		}

		pathMatch := subtle.ConstantTimeCompare([]byte(r.URL.Path), expectedPathBytes) == 1
		uaMatch := len(expectedUABytes) == 0 || subtle.ConstantTimeCompare([]byte(r.UserAgent()), expectedUABytes) == 1
		if r.Method != http.MethodGet || !pathMatch || !uaMatch {
			if guard.recordFail(ipStr, now) {
				log.Printf("banned IP %s for 30m after repeated unauthorized probes", ipStr)
			}
			writeBland404(w)
			return
		}

		if !guard.allowValid(ipStr, now) {
			writeBland404(w)
			return
		}

		plain, err := payloadCache.get()
		if err != nil {
			log.Printf("reload config error: %v", err)
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}

		envelope, err := rill.EncryptSubscription(plain, secretPath, userSalt)
		if err != nil {
			log.Printf("encrypt subscription error: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(envelope))
		log.Printf("served encrypted subscription to %s (%d bytes)", ipStr, len(envelope))
	})

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    4096,
	}

	ln, err := tls.Listen("tcp", *listenAddr, tlsCfg)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}
	log.Printf("rill-sub listening on https://%s (TLS 1.3, path_len=%d, ua_locked=%v)", ln.Addr(), len(secretPath), len(expectedUABytes) > 0)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("received %s, shutting down", sig)
		_ = srv.Close()
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve error: %v", err)
	}
}
