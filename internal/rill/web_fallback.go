package rill

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	stdhttp "net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	mhttp "github.com/metacubex/http"
)

// WebFallbackConfig configures the legitimate HTTP/3 and HTTP/2+HTTP/1.1 website
// served to unauthenticated visitors and active probers (HTTPT / FOCI '20 model).
type WebFallbackConfig struct {
	ProxyURL   string // Upstream reverse proxy URL (e.g. "https://example.com" or "http://127.0.0.1:8080")
	RootDir    string // Static website root directory (e.g. "/var/www/html")
	AltSvcPort int    // Optional UDP port announced in Alt-Svc: h3=":<port>"; ma=2592000 on TCP HTTPS
}

const (
	defaultCoverIndexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome</title>
<style>
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #222; background: #fafafa; margin: 0; padding: 12vh 2rem; text-align: center; }
main { max-width: 480px; margin: 0 auto; }
h1 { font-weight: 500; font-size: 1.5rem; margin-bottom: 0.75rem; }
p { color: #555; line-height: 1.6; font-size: 0.95rem; }
</style>
</head>
<body>
<main>
<h1>Service Online</h1>
<p>This endpoint is operating normally. Please check the URL or contact the site administrator if you expected specific content.</p>
</main>
</body>
</html>
`
	defaultCoverNotFoundHTML = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>404 Not Found</title></head>
<body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body>
</html>
`
	defaultCoverRobotsTxt = "User-agent: *\nDisallow:\n"
)

func normalizeFallbackURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		if _, port, err := net.SplitHostPort(raw); err == nil && port == "443" {
			raw = "https://" + raw
		} else {
			raw = "http://" + raw
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("unsupported web fallback URL %q", raw)
	}
	return u, nil
}

func newFallbackTransport() *stdhttp.Transport {
	return &stdhttp.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &stdtls.Config{
			MinVersion: stdtls.VersionTLS12,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
}

func altSvcValue(port int) string {
	if port <= 0 || port > 65535 {
		return ""
	}
	return fmt.Sprintf(`h3=":%d"; ma=2592000`, port)
}

// newStdWebFallbackHandler builds the production net/http fallback handler used on TCP HTTPS/HTTP2.
func newStdWebFallbackHandler(cfg WebFallbackConfig) stdhttp.Handler {
	altSvc := altSvcValue(cfg.AltSvcPort)
	wrap := func(h stdhttp.Handler) stdhttp.Handler {
		return stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if altSvc != "" {
				w.Header().Set("Alt-Svc", altSvc)
			}
			h.ServeHTTP(w, r)
		})
	}

	if target, err := normalizeFallbackURL(cfg.ProxyURL); err == nil && target != nil {
		rp := httputil.NewSingleHostReverseProxy(target)
		rp.Transport = newFallbackTransport()
		origDirector := rp.Director
		rp.Director = func(req *stdhttp.Request) {
			origDirector(req)
			req.Host = target.Host
			req.Header.Del("X-Forwarded-For")
			req.Header.Del("X-Real-IP")
			req.Header.Del("Via")
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("Authorization")
		}
		rp.ErrorHandler = func(w stdhttp.ResponseWriter, _ *stdhttp.Request, _ error) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "nginx")
			w.WriteHeader(stdhttp.StatusBadGateway)
			_, _ = io.WriteString(w, "<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>\n")
		}
		return wrap(rp)
	}

	if root := strings.TrimSpace(cfg.RootDir); root != "" {
		fs := stdhttp.FileServer(stdhttp.Dir(root))
		return wrap(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			w.Header().Set("Server", "nginx")
			fs.ServeHTTP(w, r)
		}))
	}

	return wrap(stdhttp.HandlerFunc(serveStdDefaultCoverSite))
}

func serveStdDefaultCoverSite(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	w.Header().Set("Server", "nginx")
	if r.Method != stdhttp.MethodGet && r.Method != stdhttp.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(stdhttp.StatusNotFound)
		_, _ = io.WriteString(w, defaultCoverNotFoundHTML)
		return
	}
	switch r.URL.Path {
	case "/", "/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Length", strconv.Itoa(len(defaultCoverIndexHTML)))
		w.WriteHeader(stdhttp.StatusOK)
		if r.Method == stdhttp.MethodGet {
			_, _ = io.WriteString(w, defaultCoverIndexHTML)
		}
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Length", strconv.Itoa(len(defaultCoverRobotsTxt)))
		w.WriteHeader(stdhttp.StatusOK)
		if r.Method == stdhttp.MethodGet {
			_, _ = io.WriteString(w, defaultCoverRobotsTxt)
		}
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(defaultCoverNotFoundHTML)))
		w.WriteHeader(stdhttp.StatusNotFound)
		if r.Method == stdhttp.MethodGet {
			_, _ = io.WriteString(w, defaultCoverNotFoundHTML)
		}
	}
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// newMetaWebFallbackHandler builds the production metacubex/http fallback handler used on HTTP/3 (QUIC),
// sharing identical reverse-proxy, static-root, and default-cover semantics with TCP HTTPS/HTTP2.
func newMetaWebFallbackHandler(cfg WebFallbackConfig) mhttp.Handler {
	if target, err := normalizeFallbackURL(cfg.ProxyURL); err == nil && target != nil {
		tr := newFallbackTransport()
		return mhttp.HandlerFunc(func(w mhttp.ResponseWriter, r *mhttp.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			defer cancel()
			outURL := *target
			outURL.Path = singleJoiningSlash(target.Path, r.URL.Path)
			outURL.RawQuery = r.URL.RawQuery

			var body io.Reader
			if r.Body != nil && r.Method != mhttp.MethodGet && r.Method != mhttp.MethodHead {
				body = io.LimitReader(r.Body, 4<<20)
			}
			outReq, rerr := stdhttp.NewRequestWithContext(ctx, r.Method, outURL.String(), body)
			if rerr != nil {
				writeMetaBadGateway(w)
				return
			}
			outReq.Host = target.Host
			for k, vals := range r.Header {
				ck := stdhttp.CanonicalHeaderKey(k)
				if _, skip := hopByHopHeaders[ck]; skip {
					continue
				}
				if ck == "Authorization" || ck == "X-Forwarded-For" || ck == "X-Real-Ip" || ck == "Via" {
					continue
				}
				for _, v := range vals {
					outReq.Header.Add(ck, v)
				}
			}
			resp, derr := tr.RoundTrip(outReq)
			if derr != nil {
				writeMetaBadGateway(w)
				return
			}
			defer resp.Body.Close()

			for k, vals := range resp.Header {
				ck := stdhttp.CanonicalHeaderKey(k)
				if _, skip := hopByHopHeaders[ck]; skip {
					continue
				}
				for _, v := range vals {
					w.Header().Add(ck, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			if r.Method != mhttp.MethodHead {
				_, _ = io.Copy(w, resp.Body)
			}
		})
	}

	if root := strings.TrimSpace(cfg.RootDir); root != "" {
		absRoot, err := filepath.Abs(root)
		if err == nil {
			return mhttp.HandlerFunc(func(w mhttp.ResponseWriter, r *mhttp.Request) {
				serveMetaStaticFile(w, r, absRoot)
			})
		}
	}

	return mhttp.HandlerFunc(serveMetaDefaultCoverSite)
}

func writeMetaBadGateway(w mhttp.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Server", "nginx")
	w.WriteHeader(mhttp.StatusBadGateway)
	_, _ = io.WriteString(w, "<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>\n")
}

func serveMetaStaticFile(w mhttp.ResponseWriter, r *mhttp.Request, absRoot string) {
	w.Header().Set("Server", "nginx")
	if r.Method != mhttp.MethodGet && r.Method != mhttp.MethodHead {
		writeMetaNotFound(w, r.Method == mhttp.MethodHead)
		return
	}
	cleanPath := path.Clean("/" + r.URL.Path)
	if cleanPath == "/" {
		cleanPath = "/index.html"
	}
	full := filepath.Join(absRoot, filepath.FromSlash(cleanPath))
	rel, err := filepath.Rel(absRoot, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		writeMetaNotFound(w, r.Method == mhttp.MethodHead)
		return
	}
	fi, err := os.Stat(full)
	if err != nil {
		writeMetaNotFound(w, r.Method == mhttp.MethodHead)
		return
	}
	if fi.IsDir() {
		full = filepath.Join(full, "index.html")
		fi, err = os.Stat(full)
		if err != nil || fi.IsDir() {
			writeMetaNotFound(w, r.Method == mhttp.MethodHead)
			return
		}
	}
	f, err := os.Open(full)
	if err != nil {
		writeMetaNotFound(w, r.Method == mhttp.MethodHead)
		return
	}
	defer f.Close()

	ct := mime.TypeByExtension(filepath.Ext(full))
	var sniff [512]byte
	var sniffN int
	if ct == "" {
		sniffN, _ = f.Read(sniff[:])
		ct = stdhttp.DetectContentType(sniff[:sniffN])
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	w.Header().Set("Last-Modified", fi.ModTime().UTC().Format(stdhttp.TimeFormat))
	w.WriteHeader(mhttp.StatusOK)
	if r.Method == mhttp.MethodHead {
		return
	}
	if sniffN > 0 {
		_, _ = io.Copy(w, io.MultiReader(bytes.NewReader(sniff[:sniffN]), f))
		return
	}
	_, _ = io.Copy(w, f)
}

func writeMetaNotFound(w mhttp.ResponseWriter, headOnly bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(defaultCoverNotFoundHTML)))
	w.WriteHeader(mhttp.StatusNotFound)
	if !headOnly {
		_, _ = io.WriteString(w, defaultCoverNotFoundHTML)
	}
}

func serveMetaDefaultCoverSite(w mhttp.ResponseWriter, r *mhttp.Request) {
	w.Header().Set("Server", "nginx")
	if r.Method != mhttp.MethodGet && r.Method != mhttp.MethodHead {
		writeMetaNotFound(w, r.Method == mhttp.MethodHead)
		return
	}
	switch r.URL.Path {
	case "/", "/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Length", strconv.Itoa(len(defaultCoverIndexHTML)))
		w.WriteHeader(mhttp.StatusOK)
		if r.Method == mhttp.MethodGet {
			_, _ = io.WriteString(w, defaultCoverIndexHTML)
		}
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Length", strconv.Itoa(len(defaultCoverRobotsTxt)))
		w.WriteHeader(mhttp.StatusOK)
		if r.Method == mhttp.MethodGet {
			_, _ = io.WriteString(w, defaultCoverRobotsTxt)
		}
	default:
		writeMetaNotFound(w, r.Method == mhttp.MethodHead)
	}
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
