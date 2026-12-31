package rill

import (
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	stdhttp "net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mtls "github.com/metacubex/tls"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// TLSServerConfig configures outer TLS 1.3 server certificates for both HTTP/3 (QUIC)
// and HTTP/2+HTTP/1.1 (TCP). When CertFile+KeyFile, ACMEDomain, or StaticCert is set,
// Rill/4 serves a genuine CA-signed X.509 certificate chain instead of a self-signed
// Ed25519 leaf, eliminating the primary active-probing fingerprint on public servers.
type TLSServerConfig struct {
	CertFile       string              // Static PEM certificate chain path (auto hot-reloads on mtime change)
	KeyFile        string              // Static PEM private key path
	ACMEDomain     string              // Comma-separated domains for built-in ACME / Let's Encrypt autocert
	ACMEEmail      string              // Optional contact email for ACME registration
	ACMECache      string              // Persistent ACME cert cache directory (defaults to ./rill-acme-cache)
	ACMEHTTP       string              // Optional HTTP-01 challenge listen address (e.g. ":80")
	StaticCert               *stdtls.Certificate // Optional in-memory certificate (tests & embedded servers)
	RealityCertPad           int                 // Optional target leaf DER length (bytes) to align encrypted REALITY handshake size
	RealityEmitSessionTicket bool                // Emit decoy TLS 1.3 NewSessionTicket (matched to donor) while UnwrapSession strictly forbids resumption
}

// HasRealCert reports whether the server is configured with a non-self-signed certificate source.
func (c TLSServerConfig) HasRealCert() bool {
	return c.StaticCert != nil || (strings.TrimSpace(c.CertFile) != "" && strings.TrimSpace(c.KeyFile) != "") || strings.TrimSpace(c.ACMEDomain) != ""
}

const certReloadCheckInterval = 30 * time.Second

type certProvider struct {
	cfg         TLSServerConfig
	id          *Identity
	fallbackSNI string

	// Static PEM file hot-reload state.
	fileMu      sync.Mutex
	certModTime time.Time
	keyModTime  time.Time
	lastCheck   time.Time
	cachedStd   atomic.Pointer[stdtls.Certificate]
	cachedMeta  atomic.Pointer[mtls.Certificate]

	// Optional built-in ACME autocert manager.
	acmeMgr      *autocert.Manager
	acmeHTTPOnce sync.Once
	acmeHTTPErr  error
}

func newCertProvider(cfg TLSServerConfig, id *Identity, fallbackSNI string) (*certProvider, error) {
	if fallbackSNI == "" {
		fallbackSNI = DefaultRealitySNI
	}
	p := &certProvider{
		cfg:         cfg,
		id:          id,
		fallbackSNI: fallbackSNI,
	}

	if cfg.StaticCert != nil {
		sc := cloneStdCert(cfg.StaticCert)
		p.cachedStd.Store(sc)
		p.cachedMeta.Store(toMetaTLSCert(sc))
		return p, nil
	}

	certFile := strings.TrimSpace(cfg.CertFile)
	keyFile := strings.TrimSpace(cfg.KeyFile)
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("rill tls: both -tls-cert and -tls-key must be specified")
		}
		if err := p.loadPEMFilesLocked(true); err != nil {
			return nil, err
		}
		return p, nil
	}

	if domains := parseDomainList(cfg.ACMEDomain); len(domains) > 0 {
		cacheDir := strings.TrimSpace(cfg.ACMECache)
		if cacheDir == "" {
			cacheDir = "rill-acme-cache"
		}
		if err := os.MkdirAll(cacheDir, 0700); err != nil {
			return nil, fmt.Errorf("rill acme cache dir %q: %w", cacheDir, err)
		}
		p.acmeMgr = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(domains...),
			Cache:      autocert.DirCache(cacheDir),
			Email:      strings.TrimSpace(cfg.ACMEEmail),
		}
		return p, nil
	}

	// Legacy / REALITY self-signed Ed25519 leaf fallback (when no real cert/ACME is configured).
	if id == nil {
		return nil, errors.New("rill tls: missing server identity and certificate configuration")
	}
	der, err := id.serverCertDERWithPad(fallbackSNI, cfg.RealityCertPad)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	sc := &stdtls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  id.LocalPriv,
		Leaf:        leaf,
	}
	p.cachedStd.Store(sc)
	p.cachedMeta.Store(toMetaTLSCert(sc))
	return p, nil
}

// AlignRealityCertSize regenerates the REALITY Ed25519 leaf certificate padded to targetBytes
// (measured from the genuine donor website) and atomically swaps it in for future handshakes.
func (p *certProvider) AlignRealityCertSize(targetBytes int) {
	if p == nil || p.HasRealCert() || p.id == nil || targetBytes < 800 || targetBytes > realityCertLenCap {
		return
	}
	der, err := p.id.serverCertDERWithPad(p.fallbackSNI, targetBytes)
	if err != nil {
		return
	}
	leaf, _ := x509.ParseCertificate(der)
	sc := &stdtls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  p.id.LocalPriv,
		Leaf:        leaf,
	}
	p.cachedStd.Store(sc)
	p.cachedMeta.Store(toMetaTLSCert(sc))
}

func (p *certProvider) HasRealCert() bool {
	return p != nil && p.cfg.HasRealCert()
}

func (p *certProvider) HasACME() bool {
	return p != nil && p.acmeMgr != nil
}

// StartACMEHTTP starts the optional HTTP-01 challenge listener (redirecting non-ACME
// HTTP requests to HTTPS 301 just like Nginx/Caddy) and stops cleanly when ctx cancels.
// Safe to call concurrently from multiple listeners (UDP + TCP + CoreIngress); starts at most once.
func (p *certProvider) StartACMEHTTP(ctx context.Context) error {
	if p == nil || p.acmeMgr == nil || strings.TrimSpace(p.cfg.ACMEHTTP) == "" {
		return nil
	}
	p.acmeHTTPOnce.Do(func() {
		ln, err := net.Listen("tcp", p.cfg.ACMEHTTP)
		if err != nil {
			p.acmeHTTPErr = fmt.Errorf("rill acme http listen %q: %w", p.cfg.ACMEHTTP, err)
			return
		}
		redirectHandler := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			host := r.Host
			if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
				host = h
			}
			if host == "" {
				stdhttp.Error(w, "Bad Request", stdhttp.StatusBadRequest)
				return
			}
			target := "https://" + host + r.URL.RequestURI()
			stdhttp.Redirect(w, r, target, stdhttp.StatusMovedPermanently)
		})
		srv := &stdhttp.Server{
			Handler:           p.acmeMgr.HTTPHandler(redirectHandler),
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = srv.Shutdown(shutCtx)
			cancel()
		}()
		go func() {
			if serr := srv.Serve(ln); serr != nil && !errors.Is(serr, stdhttp.ErrServerClosed) {
				log.Printf("rill acme http server stopped: %v", serr)
			}
		}()
	})
	return p.acmeHTTPErr
}

// GetStdCertificate returns the active *crypto/tls.Certificate for TCP HTTPS/HTTP2.
func (p *certProvider) GetStdCertificate(chi *stdtls.ClientHelloInfo) (*stdtls.Certificate, error) {
	if p.acmeMgr != nil {
		if chi == nil {
			chi = &stdtls.ClientHelloInfo{ServerName: p.fallbackSNI}
		}
		return p.acmeMgr.GetCertificate(chi)
	}
	if p.cfg.CertFile != "" && p.cfg.KeyFile != "" {
		p.maybeReloadPEMFiles()
	}
	if c := p.cachedStd.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("rill tls: no certificate available")
}

// GetMetaCertificate returns the active *metacubex/tls.Certificate for QUIC HTTP/3.
func (p *certProvider) GetMetaCertificate(chi *mtls.ClientHelloInfo) (*mtls.Certificate, error) {
	if p.acmeMgr != nil {
		sc, err := p.acmeMgr.GetCertificate(toStdClientHello(chi, p.fallbackSNI))
		if err != nil {
			return nil, err
		}
		return toMetaTLSCert(sc), nil
	}
	if p.cfg.CertFile != "" && p.cfg.KeyFile != "" {
		p.maybeReloadPEMFiles()
	}
	if c := p.cachedMeta.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("rill tls: no certificate available")
}

func (p *certProvider) maybeReloadPEMFiles() {
	p.fileMu.Lock()
	defer p.fileMu.Unlock()
	if time.Since(p.lastCheck) < certReloadCheckInterval {
		return
	}
	_ = p.loadPEMFilesLocked(false)
}

func (p *certProvider) loadPEMFilesLocked(initial bool) error {
	p.lastCheck = time.Now()
	ci, err := os.Stat(p.cfg.CertFile)
	if err != nil {
		return fmt.Errorf("stat tls cert %q: %w", p.cfg.CertFile, err)
	}
	ki, err := os.Stat(p.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("stat tls key %q: %w", p.cfg.KeyFile, err)
	}
	if !initial && ci.ModTime().Equal(p.certModTime) && ki.ModTime().Equal(p.keyModTime) {
		return nil
	}
	pair, err := stdtls.LoadX509KeyPair(p.cfg.CertFile, p.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("load tls keypair (%q, %q): %w", p.cfg.CertFile, p.cfg.KeyFile, err)
	}
	if pair.Leaf == nil && len(pair.Certificate) > 0 {
		pair.Leaf, _ = x509.ParseCertificate(pair.Certificate[0])
	}
	sc := &pair
	p.cachedStd.Store(sc)
	p.cachedMeta.Store(toMetaTLSCert(sc))
	p.certModTime = ci.ModTime()
	p.keyModTime = ki.ModTime()
	return nil
}

func (p *certProvider) buildTCPTLSConfig() *stdtls.Config {
	protos := []string{"h2", "http/1.1"}
	if p.HasACME() {
		protos = append(protos, acme.ALPNProto)
	}
	curves := []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}
	isBareReality := !p.HasRealCert() && p.cfg.RealityCertPad > 0
	if isBareReality {
		// Bare-IP REALITY mode: require X25519MLKEM768 so ML-KEM-768 bound knocks can never downgrade.
		curves = []stdtls.CurveID{stdtls.X25519MLKEM768}
	}
	cfg := &stdtls.Config{
		MinVersion:             stdtls.VersionTLS13,
		MaxVersion:             stdtls.VersionTLS13,
		NextProtos:             protos,
		CurvePreferences:       curves,
		ClientAuth:             stdtls.NoClientCert,
		SessionTicketsDisabled: true,
		GetCertificate:         p.GetStdCertificate,
	}
	if isBareReality && p.cfg.RealityEmitSessionTicket {
		// Align post-handshake NewSessionTicket record presence with real TLS 1.3 donors
		// while UnwrapSession unconditionally rejects every ticket so DidResume is ALWAYS false.
		cfg.SessionTicketsDisabled = false
		cfg.UnwrapSession = func([]byte, stdtls.ConnectionState) (*stdtls.SessionState, error) {
			return nil, nil
		}
	}
	return cfg
}

func (p *certProvider) buildQUICTLSConfig() *mtls.Config {
	curves := []mtls.CurveID{mtls.X25519MLKEM768, mtls.X25519}
	isBareReality := !p.HasRealCert() && p.cfg.RealityCertPad > 0
	if isBareReality {
		// Bare-IP REALITY mode: require X25519MLKEM768 so ML-KEM-768 bound knocks can never downgrade.
		curves = []mtls.CurveID{mtls.X25519MLKEM768}
	}
	cfg := &mtls.Config{
		MinVersion:             mtls.VersionTLS13,
		MaxVersion:             mtls.VersionTLS13,
		NextProtos:             []string{"h3"},
		CurvePreferences:       curves,
		ClientAuth:             mtls.NoClientCert,
		SessionTicketsDisabled: true,
		GetCertificate:         p.GetMetaCertificate,
	}
	if isBareReality && p.cfg.RealityEmitSessionTicket {
		// Align post-handshake QUIC NewSessionTicket presence with real HTTP/3 donors while
		// UnwrapSession strictly forbids resumption (preserving forward secrecy & DidResume==false).
		cfg.SessionTicketsDisabled = false
		cfg.UnwrapSession = func([]byte, mtls.ConnectionState) (*mtls.SessionState, error) {
			return nil, nil
		}
	}
	return cfg
}

func cloneStdCert(in *stdtls.Certificate) *stdtls.Certificate {
	if in == nil {
		return nil
	}
	cp := *in
	if cp.Leaf == nil && len(cp.Certificate) > 0 {
		cp.Leaf, _ = x509.ParseCertificate(cp.Certificate[0])
	}
	return &cp
}

func toMetaTLSCert(c *stdtls.Certificate) *mtls.Certificate {
	if c == nil {
		return nil
	}
	return &mtls.Certificate{
		Certificate:                 c.Certificate,
		PrivateKey:                  c.PrivateKey,
		OCSPStaple:                  c.OCSPStaple,
		SignedCertificateTimestamps: c.SignedCertificateTimestamps,
		Leaf:                        c.Leaf,
	}
}

func toStdClientHello(chi *mtls.ClientHelloInfo, fallbackSNI string) *stdtls.ClientHelloInfo {
	if chi == nil {
		return &stdtls.ClientHelloInfo{ServerName: fallbackSNI}
	}
	sni := chi.ServerName
	if sni == "" {
		sni = fallbackSNI
	}
	curves := make([]stdtls.CurveID, len(chi.SupportedCurves))
	for i, c := range chi.SupportedCurves {
		curves[i] = stdtls.CurveID(c)
	}
	schemes := make([]stdtls.SignatureScheme, len(chi.SignatureSchemes))
	for i, s := range chi.SignatureSchemes {
		schemes[i] = stdtls.SignatureScheme(s)
	}
	return &stdtls.ClientHelloInfo{
		CipherSuites:      chi.CipherSuites,
		ServerName:        sni,
		SupportedCurves:   curves,
		SupportedPoints:   chi.SupportedPoints,
		SignatureSchemes:  schemes,
		SupportedProtos:   chi.SupportedProtos,
		SupportedVersions: chi.SupportedVersions,
	}
}

func parseDomainList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		d := strings.ToLower(strings.TrimSpace(part))
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

// loadClientRootCAs builds an *x509.CertPool from an optional CA PEM file and/or inline PEM bytes.
// When both are empty, returns (nil, nil) so Go crypto/tls uses the OS system root CA store.
func loadClientRootCAs(caFile string, caPEM []byte) (*x509.CertPool, error) {
	caFile = strings.TrimSpace(caFile)
	if caFile == "" && len(caPEM) == 0 {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if caFile != "" {
		raw, rerr := os.ReadFile(caFile)
		if rerr != nil {
			return nil, fmt.Errorf("read client ca file %q: %w", caFile, rerr)
		}
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("parse client ca file %q: no valid PEM certificates", caFile)
		}
	}
	if len(caPEM) > 0 {
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("parse inline client ca PEM: no valid PEM certificates")
		}
	}
	return pool, nil
}
