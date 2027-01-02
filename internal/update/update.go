package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	RepoOwner      = "Chuyuuuu"
	RepoName       = "Rill3"
	DefaultAPIBase = "https://api.github.com"
)

// CurrentVersion is the compiled client release tag. Override at build time with:
// -ldflags "-X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=v1.2.0"
var CurrentVersion = "v1.1.2-beta"

type ClientKind string

const (
	KindDesktopGUI ClientKind = "gui"
	KindTTY        ClientKind = "tty"
	KindCLI        ClientKind = "cli"
	KindAndroid    ClientKind = "android"
	KindServer     ClientKind = "server"
)

// ReleaseInfo describes the latest GitHub Release candidate for a given client.
type ReleaseInfo struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version"`
	HasUpdate      bool   `json:"has_update"`
	Name           string `json:"name"`
	Notes          string `json:"notes"`
	ReleaseURL     string `json:"release_url"`
	DownloadURL    string `json:"download_url"`
	AssetName      string `json:"asset_name,omitempty"`
	AssetSize      int64  `json:"asset_size,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
	Prerelease     bool   `json:"prerelease,omitempty"`
}

// Options configures a GitHub Release update check.
type Options struct {
	Kind           ClientKind
	CurrentVersion string
	GOOS           string
	GOARCH         string
	ProxyAddr      string // Optional active local Rill HTTP/mixed proxy ("127.0.0.1:18780")
	APIBase        string // Defaults to https://api.github.com
	HTTPClient     *http.Client
}

type ghAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type ghRelease struct {
	TagName         string    `json:"tag_name"`
	TargetCommitish string    `json:"target_commitish"`
	Name            string    `json:"name"`
	Body            string    `json:"body"`
	HTMLURL         string    `json:"html_url"`
	Draft           bool      `json:"draft"`
	Prerelease      bool      `json:"prerelease"`
	PublishedAt     string    `json:"published_at"`
	Assets          []ghAsset `json:"assets"`
}

// Rill/4 从 v1.0.0 重新编号，比较版本前排除明确属于 Rill/3 的发布。
func (r *ghRelease) isLegacy() bool {
	if r.TargetCommitish == "legacy" {
		return true
	}
	title := strings.Fields(r.Name)
	return len(title) > 0 && strings.EqualFold(title[0], "Rill/3")
}

// MatchAssetNames returns candidate GitHub Release asset filenames in priority order
// (new role-prefixed standard name first, followed by legacy <= v1.1.0-alpha fallback where applicable).
func MatchAssetNames(kind ClientKind, goos, goarch string) []string {
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	switch kind {
	case KindAndroid:
		return []string{"Rill-Android-universal.apk"}
	case KindDesktopGUI:
		switch goos {
		case "darwin":
			return []string{"Rill-macOS-universal.dmg"}
		case "windows":
			return []string{fmt.Sprintf("rill-gui-windows-%s.exe", goarch)}
		default:
			return []string{fmt.Sprintf("rill-gui-%s-%s", goos, goarch)}
		}
	case KindTTY:
		return []string{fmt.Sprintf("rill-tty-%s-%s", goos, goarch)}
	case KindCLI:
		if goos == "windows" {
			return []string{
				fmt.Sprintf("rill-cli-windows-%s.exe", goarch),
				fmt.Sprintf("rill-client-windows-%s.exe", goarch),
			}
		}
		return []string{
			fmt.Sprintf("rill-cli-%s-%s", goos, goarch),
			fmt.Sprintf("rill-client-%s-%s", goos, goarch),
		}
	case KindServer:
		if goos == "windows" {
			return []string{
				fmt.Sprintf("rill-server-windows-%s.exe", goarch),
				fmt.Sprintf("rill-windows-%s.exe", goarch),
			}
		}
		return []string{
			fmt.Sprintf("rill-server-%s-%s", goos, goarch),
			fmt.Sprintf("rill-%s-%s", goos, goarch),
		}
	default:
		return nil
	}
}

// MatchAssetName returns the primary expected GitHub Release asset filename for a client & platform.
func MatchAssetName(kind ClientKind, goos, goarch string) string {
	names := MatchAssetNames(kind, goos, goarch)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// Check queries GitHub Releases and determines whether a newer release is available.
// Uses /releases?per_page=10 (not /releases/latest) so pre-releases like v1.2.0-alpha are included.
func Check(ctx context.Context, opts Options) (*ReleaseInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	curVer := strings.TrimSpace(opts.CurrentVersion)
	if curVer == "" {
		curVer = CurrentVersion
	}
	apiBase := strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=10", apiBase, RepoOwner, RepoName)

	body, err := fetchWithFallback(ctx, endpoint, opts.ProxyAddr, opts.HTTPClient, true)
	if err != nil {
		return nil, err
	}

	var releases []ghRelease
	if err := json.Unmarshal(body, &releases); err != nil {
		return nil, fmt.Errorf("解析 GitHub Release 响应失败: %w", err)
	}

	var best *ghRelease
	for i := range releases {
		r := &releases[i]
		if r.Draft || strings.TrimSpace(r.TagName) == "" || r.isLegacy() {
			continue
		}
		if best == nil || CompareVersions(r.TagName, best.TagName) > 0 {
			best = r
		}
	}
	if best == nil {
		return &ReleaseInfo{
			CurrentVersion: curVer,
			LatestVersion:  curVer,
			HasUpdate:      false,
			ReleaseURL:     fmt.Sprintf("https://github.com/%s/%s/releases", RepoOwner, RepoName),
			DownloadURL:    fmt.Sprintf("https://github.com/%s/%s/releases", RepoOwner, RepoName),
		}, nil
	}

	wantAssets := MatchAssetNames(opts.Kind, opts.GOOS, opts.GOARCH)
	dlURL := best.HTMLURL
	var matchedName string
	var matchedSize int64
	for _, want := range wantAssets {
		for _, a := range best.Assets {
			if strings.EqualFold(a.Name, want) && a.BrowserDownloadURL != "" {
				dlURL = a.BrowserDownloadURL
				matchedName = a.Name
				matchedSize = a.Size
				break
			}
		}
		if matchedName != "" {
			break
		}
	}
	if dlURL == "" {
		dlURL = fmt.Sprintf("https://github.com/%s/%s/releases/tag/%s", RepoOwner, RepoName, best.TagName)
	}

	relURL := best.HTMLURL
	if relURL == "" {
		relURL = fmt.Sprintf("https://github.com/%s/%s/releases/tag/%s", RepoOwner, RepoName, best.TagName)
	}
	name := strings.TrimSpace(best.Name)
	if name == "" {
		name = best.TagName
	}

	return &ReleaseInfo{
		CurrentVersion: curVer,
		LatestVersion:  strings.TrimSpace(best.TagName),
		HasUpdate:      CompareVersions(best.TagName, curVer) > 0,
		Name:           name,
		Notes:          summarizeNotes(best.Body, 1000),
		ReleaseURL:     relURL,
		DownloadURL:    dlURL,
		AssetName:      matchedName,
		AssetSize:      matchedSize,
		PublishedAt:    best.PublishedAt,
		Prerelease:     best.Prerelease,
	}, nil
}

// DownloadAsset downloads a GitHub Release asset atomically to destPath, falling back between
// local proxy and direct network automatically.
func DownloadAsset(ctx context.Context, downloadURL, destPath, proxyAddr string, onProgress func(downloaded, total int64)) error {
	if strings.TrimSpace(downloadURL) == "" {
		return errors.New("空的下载地址")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	clients := buildCandidateClients(proxyAddr, nil, 5*time.Minute)
	var lastErr error
	for _, hc := range clients {
		err := downloadWithClient(ctx, hc, downloadURL, destPath, onProgress)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return fmt.Errorf("从 GitHub 下载失败: %w", lastErr)
}

func downloadWithClient(ctx context.Context, hc *http.Client, downloadURL, destPath string, onProgress func(downloaded, total int64)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Rill3-Updater/"+CurrentVersion)
	req.Header.Set("Accept", "application/octet-stream, */*")

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	if dir := filepath.Dir(destPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmpPath := destPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}

	buf := make([]byte, 64<<10)
	var written int64
	total := resp.ContentLength
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			wn, werr := f.Write(buf[:n])
			written += int64(wn)
			if werr != nil {
				_ = f.Close()
				_ = os.Remove(tmpPath)
				return werr
			}
			if onProgress != nil {
				onProgress(written, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return rerr
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func fetchWithFallback(ctx context.Context, endpoint, proxyAddr string, custom *http.Client, isJSON bool) ([]byte, error) {
	clients := buildCandidateClients(proxyAddr, custom, 10*time.Second)
	var lastErr error
	for _, hc := range clients {
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		req.Header.Set("User-Agent", "Rill3-Updater/"+CurrentVersion)
		if isJSON {
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		}
		resp, err := hc.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()
		cancel()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode == http.StatusForbidden && strings.Contains(strings.ToLower(string(raw)), "rate limit") {
			return nil, errors.New("GitHub API 请求频率受限，请稍后再试")
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
			continue
		}
		return raw, nil
	}
	if lastErr == nil {
		lastErr = errors.New("网络请求失败")
	}
	return nil, fmt.Errorf("检查更新失败: %w", lastErr)
}

func buildCandidateClients(proxyAddr string, custom *http.Client, timeout time.Duration) []*http.Client {
	if custom != nil {
		return []*http.Client{custom}
	}
	var out []*http.Client
	if p := normalizeProxyURL(proxyAddr); p != nil {
		out = append(out, &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:               http.ProxyURL(p),
				DisableKeepAlives:   true,
				TLSHandshakeTimeout: 8 * time.Second,
			},
		})
	}
	out = append(out, &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 8 * time.Second,
		},
	})
	return out
}

func normalizeProxyURL(addr string) *url.URL {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.EqualFold(addr, "off") {
		return nil
	}
	if !strings.Contains(addr, "://") {
		// Replace 0.0.0.0 / [::] listen wildcards with loopback for client dialing.
		addr = strings.Replace(addr, "0.0.0.0:", "127.0.0.1:", 1)
		addr = strings.Replace(addr, "[::]:", "127.0.0.1:", 1)
		addr = "http://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}

// OpenBrowser opens targetURL in the OS default browser (for direct GitHub download).
func OpenBrowser(targetURL string) error {
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		return errors.New("empty URL")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}

// FormatSize formats byte counts into human-readable MB / KB strings.
func FormatSize(size int64) string {
	if size <= 0 {
		return ""
	}
	f := float64(size)
	switch {
	case f >= 1024*1024:
		return fmt.Sprintf("%.1f MB", f/(1024*1024))
	case f >= 1024:
		return fmt.Sprintf("%.0f KB", f/1024)
	default:
		return fmt.Sprintf("%d B", size)
	}
}

type parsedSemVer struct {
	major int
	minor int
	patch int
	pre   []string
	valid bool
}

func parseSemVer(raw string) parsedSemVer {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	// Strip Android debug build suffix so e.g. "1.1.0-alpha-debug" compares as "1.1.0-alpha".
	s = strings.TrimSuffix(s, "-debug")

	core := s
	var pre []string
	if i := strings.IndexByte(s, '-'); i >= 0 {
		core = s[:i]
		if rest := strings.TrimSpace(s[i+1:]); rest != "" {
			pre = strings.Split(rest, ".")
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) == 0 {
		return parsedSemVer{}
	}
	nums := [3]int{}
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return parsedSemVer{}
		}
		nums[i] = n
	}
	return parsedSemVer{
		major: nums[0],
		minor: nums[1],
		patch: nums[2],
		pre:   pre,
		valid: true,
	}
}

// CompareVersions compares two SemVer tags: returns >0 if a > b, <0 if a < b, 0 if equal.
func CompareVersions(a, b string) int {
	pa, pb := parseSemVer(a), parseSemVer(b)
	if !pa.valid || !pb.valid {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	if pa.major != pb.major {
		return cmpInt(pa.major, pb.major)
	}
	if pa.minor != pb.minor {
		return cmpInt(pa.minor, pb.minor)
	}
	if pa.patch != pb.patch {
		return cmpInt(pa.patch, pb.patch)
	}
	// Release version > pre-release version (e.g. 1.1.0 > 1.1.0-alpha).
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0
	}
	if len(pa.pre) == 0 {
		return 1
	}
	if len(pb.pre) == 0 {
		return -1
	}
	n := min(len(pa.pre), len(pb.pre))
	for i := range n {
		na, ea := strconv.Atoi(pa.pre[i])
		nb, eb := strconv.Atoi(pb.pre[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				return cmpInt(na, nb)
			}
		case ea == nil && eb != nil:
			return -1
		case ea != nil && eb == nil:
			return 1
		default:
			if c := strings.Compare(strings.ToLower(pa.pre[i]), strings.ToLower(pb.pre[i])); c != 0 {
				return c
			}
		}
	}
	return cmpInt(len(pa.pre), len(pb.pre))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func summarizeNotes(body string, maxRunes int) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	lines := strings.Split(body, "\n")
	var kept []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		// Stop before the download tables so update dialogs stay focused on changelog highlights.
		if strings.HasPrefix(strings.ToLower(t), "### downloads") || strings.HasPrefix(t, "### 下载") {
			break
		}
		if t == "---" {
			continue
		}
		kept = append(kept, line)
	}
	out := strings.TrimSpace(strings.Join(kept, "\n"))
	if out == "" {
		out = strings.TrimSpace(body)
	}
	runes := []rune(out)
	if len(runes) > maxRunes {
		out = strings.TrimSpace(string(runes[:maxRunes])) + "…"
	}
	return out
}

type cliUpdatePrefs struct {
	IgnoredVersion string `json:"ignored_version,omitempty"`
}

// DefaultCLUPrefsPath returns ~/.config/rill/update-prefs.json for standalone CLI clients.
func DefaultCLIPrefsPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "update-prefs.json"
	}
	return filepath.Join(home, ".config", "rill", "update-prefs.json")
}

func LoadIgnoredVersion(path string) string {
	if path == "" {
		path = DefaultCLIPrefsPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var p cliUpdatePrefs
	if err := json.Unmarshal(raw, &p); err != nil {
		return ""
	}
	return strings.TrimSpace(p.IgnoredVersion)
}

func SaveIgnoredVersion(path, tag string) error {
	if path == "" {
		path = DefaultCLIPrefsPath()
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(cliUpdatePrefs{IgnoredVersion: strings.TrimSpace(tag)}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
