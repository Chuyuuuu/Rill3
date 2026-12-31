package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

const (
	subHTTPTimeout     = 15 * time.Second
	maxSubPayloadBytes = 4 << 20
)

type parsedNodesResult struct {
	Active string                       `json:"active,omitempty"`
	Nodes  map[string]rill.ClientConfig `json:"nodes"`
}

func isHTTPSubURL(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func parseSubTarget(rawURL, userSalt string) (fetchURL, urlPath, effectiveSalt, pinnedFP string, hostIsIP bool, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", "", "", false, fmt.Errorf("订阅链接格式无效: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return "", "", "", "", false, errors.New("仅支持有效的 http:// 或 https:// 订阅链接")
	}
	hostIsIP = net.ParseIP(u.Hostname()) != nil

	effectiveSalt = strings.TrimSpace(userSalt)
	if frag := strings.TrimSpace(u.Fragment); frag != "" {
		if fq, qerr := url.ParseQuery(frag); qerr == nil {
			if effectiveSalt == "" {
				effectiveSalt = strings.TrimSpace(fq.Get("salt"))
				if effectiveSalt == "" {
					effectiveSalt = strings.TrimSpace(fq.Get("key"))
				}
			}
			pinnedFP = strings.TrimSpace(fq.Get("fp"))
		}
	}
	if effectiveSalt == "" {
		q := u.Query()
		if s := strings.TrimSpace(q.Get("salt")); s != "" {
			effectiveSalt = s
		}
	}

	urlPath = u.EscapedPath()
	if urlPath == "" {
		urlPath = "/"
	}
	u.Fragment = ""
	return u.String(), urlPath, effectiveSalt, pinnedFP, hostIsIP, nil
}

func isSelfSignedErr(err error) bool {
	if err == nil {
		return false
	}
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	return errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he)
}

func fetchAndParseSubscription(ctx context.Context, rawURL, customName, userSalt string, customHC *http.Client) (parsedNodesResult, error) {
	fetchURL, urlPath, effectiveSalt, pinnedFP, hostIsIP, err := parseSubTarget(rawURL, userSalt)
	if err != nil {
		return parsedNodesResult{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, subHTTPTimeout)
	defer cancel()

	doFetch := func(hc *http.Client) (*http.Response, error) {
		req, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, fetchURL, nil)
		if rerr != nil {
			return nil, fmt.Errorf("构造订阅请求失败: %w", rerr)
		}
		req.Header.Set("User-Agent", "Rill/3")
		req.Header.Set("Accept", "text/plain, application/json, */*")
		return hc.Do(req)
	}

	var resp *http.Response
	requireAEAD := false

	if customHC != nil {
		resp, err = doFetch(customHC)
	} else if pinnedFP != "" {
		wantFP := strings.ToLower(strings.ReplaceAll(pinnedFP, ":", ""))
		tr := &http.Transport{
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 12 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return errors.New("server presented no TLS certificate")
					}
					sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
					if hex.EncodeToString(sum[:]) != wantFP {
						return errors.New("TLS 证书指纹校验不匹配")
					}
					return nil
				},
			},
		}
		defer tr.CloseIdleConnections()
		resp, err = doFetch(&http.Client{Transport: tr, Timeout: subHTTPTimeout})
	} else {
		tr := &http.Transport{
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 12 * time.Second,
		}
		defer tr.CloseIdleConnections()
		resp, err = doFetch(&http.Client{Transport: tr, Timeout: subHTTPTimeout})

		if err != nil && hostIsIP && strings.HasPrefix(strings.ToLower(fetchURL), "https://") && isSelfSignedErr(err) {
			trSelf := &http.Transport{
				DisableKeepAlives:     true,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 12 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS13,
					InsecureSkipVerify: true,
				},
			}
			defer trSelf.CloseIdleConnections()
			resp, err = doFetch(&http.Client{Transport: trSelf, Timeout: subHTTPTimeout})
			if err == nil {
				requireAEAD = true
			}
		}
	}

	if err != nil {
		return parsedNodesResult{}, fmt.Errorf("拉取订阅失败: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSubPayloadBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return parsedNodesResult{}, fmt.Errorf("读取订阅内容失败: %w", readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parsedNodesResult{}, fmt.Errorf("拉取订阅失败: HTTP %d", resp.StatusCode)
	}
	if len(body) > maxSubPayloadBytes {
		return parsedNodesResult{}, errors.New("订阅内容过大（超过 4 MiB）")
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\uFEFF"))
	if text == "" {
		return parsedNodesResult{}, errors.New("订阅链接返回内容为空")
	}

	if rill.IsEncryptedSubscription(text) {
		plainBytes, derr := rill.DecryptSubscription(text, urlPath, effectiveSalt)
		if derr != nil {
			return parsedNodesResult{}, derr
		}
		text = string(plainBytes)
	} else if requireAEAD {
		return parsedNodesResult{}, errors.New("直连 IP 自签 HTTPS 订阅仅允许 RILLSUB1 加密内容（如需明文请使用受信任证书或附加 #fp= 指纹）")
	}

	return parseImportPayload(text, customName, effectiveSalt, true)
}

func parseImportPayload(raw, customName, userSalt string, allowBase64 bool) (parsedNodesResult, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if raw == "" {
		return parsedNodesResult{}, errors.New("导入内容不能为空")
	}
	customName = strings.TrimSpace(customName)

	// Direct pasted RILLSUB1 encrypted envelope
	if rill.IsEncryptedSubscription(raw) {
		plain, err := rill.DecryptSubscription(raw, "", userSalt)
		if err != nil {
			return parsedNodesResult{}, err
		}
		return parseImportPayload(string(plain), customName, userSalt, true)
	}

	if strings.HasPrefix(raw, "{") {
		var bundle rill.ClientBundle
		if err := json.Unmarshal([]byte(raw), &bundle); err == nil && len(bundle.Nodes) > 0 {
			out := make(map[string]rill.ClientConfig, len(bundle.Nodes))
			for k, v := range bundle.Nodes {
				if err := validateNodeConfig(v); err != nil {
					return parsedNodesResult{}, fmt.Errorf("节点 %q 无效: %w", k, err)
				}
				out[k] = v
			}
			active := bundle.Active
			if _, ok := out[active]; !ok {
				for k := range out {
					active = k
					break
				}
			}
			return parsedNodesResult{Active: active, Nodes: out}, nil
		}
		var single rill.ClientConfig
		if err := json.Unmarshal([]byte(raw), &single); err != nil {
			return parsedNodesResult{}, fmt.Errorf("JSON 格式错误: %w", err)
		}
		if err := validateNodeConfig(single); err != nil {
			return parsedNodesResult{}, err
		}
		name := customName
		if name == "" {
			name = deriveNodeName(single)
		}
		return parsedNodesResult{
			Active: name,
			Nodes:  map[string]rill.ClientConfig{name: single},
		}, nil
	}

	// Parse line-separated rill:// / rill2:// URIs
	var uris []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "rill://") || strings.HasPrefix(low, "rill2://") {
			uris = append(uris, line)
		}
	}
	if len(uris) > 0 {
		out := make(map[string]rill.ClientConfig, len(uris))
		first := ""
		for i, uStr := range uris {
			fragName := ""
			if u, perr := url.Parse(uStr); perr == nil && u.Fragment != "" {
				if dec, derr := url.PathUnescape(u.Fragment); derr == nil {
					fragName = strings.TrimSpace(dec)
				} else {
					fragName = strings.TrimSpace(u.Fragment)
				}
			}
			cfg, err := rill.ParseClientURI(uStr)
			if err != nil {
				return parsedNodesResult{}, fmt.Errorf("解析第 %d 条链接失败: %w", i+1, err)
			}
			if err := validateNodeConfig(cfg); err != nil {
				return parsedNodesResult{}, err
			}
			name := fragName
			if name == "" && len(uris) == 1 && customName != "" {
				name = customName
			}
			if name == "" {
				name = deriveNodeName(cfg)
			}
			base := name
			for n := 2; ; n++ {
				if _, exists := out[name]; !exists {
					break
				}
				name = fmt.Sprintf("%s-%d", base, n)
			}
			out[name] = cfg
			if first == "" {
				first = name
			}
		}
		return parsedNodesResult{Active: first, Nodes: out}, nil
	}

	if allowBase64 {
		compact := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			default:
				return r
			}
		}, raw)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if decoded, err := enc.DecodeString(compact); err == nil && len(decoded) > 0 {
				if res, perr := parseImportPayload(string(decoded), customName, userSalt, false); perr == nil {
					return res, nil
				}
			}
		}
	}

	return parsedNodesResult{}, errors.New("未识别的格式：请提供 rill:// 链接、HTTP(S) 订阅链接、RILLSUB1 加密内容或 JSON 配置")
}

func validateNodeConfig(cfg rill.ClientConfig) error {
	if strings.TrimSpace(cfg.Server) == "" && strings.TrimSpace(cfg.Reality) == "" && len(cfg.Entries) == 0 {
		return errors.New("缺少服务器地址 (server、reality 或 entries)")
	}
	if _, err := rill.BuildClientIdentity(cfg); err != nil {
		return fmt.Errorf("身份密钥无效: %w", err)
	}
	return nil
}

func deriveNodeName(cfg rill.ClientConfig) string {
	ep := cfg.Server
	if ep == "" {
		ep = cfg.Reality
	}
	if ep == "" && len(cfg.Entries) > 0 {
		ep = cfg.Entries[0].Server
		if ep == "" {
			ep = cfg.Entries[0].Reality
		}
	}
	if h, _, err := net.SplitHostPort(ep); err == nil && h != "" {
		return h
	}
	if ep != "" {
		return ep
	}
	return "node"
}
