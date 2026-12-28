package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.1.0-alpha", "v1.1.0-alpha", 0},
		{"v1.1.0-alpha-debug", "v1.1.0-alpha", 0},
		{"v1.1.0-beta", "v1.1.0-alpha", 1},
		{"v1.1.0", "v1.1.0-alpha", 1},
		{"v1.1.0", "v1.1.0-rc.1", 1},
		{"v1.2.0-alpha", "v1.1.0", 1},
		{"v1.1.0-alpha.2", "v1.1.0-alpha.1", 1},
		{"v1.1.0-alpha.10", "v1.1.0-alpha.2", 1},
		{"v1.0.0-alpha", "v1.1.0-alpha", -1},
		{"1.1.1", "1.1.0", 1},
	}
	for _, tc := range cases {
		got := CompareVersions(tc.a, tc.b)
		if (tc.want > 0 && got <= 0) || (tc.want < 0 && got >= 0) || (tc.want == 0 && got != 0) {
			t.Fatalf("CompareVersions(%q, %q) = %d, want sign %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestMatchAssetName(t *testing.T) {
	if got := MatchAssetName(KindAndroid, "linux", "arm64"); got != "Rill-Android-universal.apk" {
		t.Fatalf("android asset = %q", got)
	}
	if got := MatchAssetName(KindDesktopGUI, "darwin", "arm64"); got != "Rill-macOS-universal.dmg" {
		t.Fatalf("darwin gui asset = %q", got)
	}
	if got := MatchAssetName(KindDesktopGUI, "windows", "amd64"); got != "rill-gui-windows-amd64.exe" {
		t.Fatalf("windows gui asset = %q", got)
	}
	if got := MatchAssetName(KindTTY, "linux", "arm64"); got != "rill-tty-linux-arm64" {
		t.Fatalf("tty asset = %q", got)
	}
	if got := MatchAssetName(KindCLI, "windows", "amd64"); got != "rill-cli-windows-amd64.exe" {
		t.Fatalf("cli asset = %q", got)
	}
	if got := MatchAssetName(KindServer, "linux", "amd64"); got != "rill-server-linux-amd64" {
		t.Fatalf("server asset = %q", got)
	}
	cliNames := MatchAssetNames(KindCLI, "linux", "amd64")
	if len(cliNames) != 2 || cliNames[0] != "rill-cli-linux-amd64" || cliNames[1] != "rill-client-linux-amd64" {
		t.Fatalf("cli candidates = %v", cliNames)
	}
	srvNames := MatchAssetNames(KindServer, "linux", "arm64")
	if len(srvNames) != 2 || srvNames[0] != "rill-server-linux-arm64" || srvNames[1] != "rill-linux-arm64" {
		t.Fatalf("server candidates = %v", srvNames)
	}
}

func TestCheckGitHubReleasesAndDownload(t *testing.T) {
	var dlSrv *httptest.Server
	dlSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Chuyuuuu/Rill3/releases":
			rels := []ghRelease{
				{
					TagName: "v9.9.9",
					Draft:   true, // drafts must be ignored
				},
				{
					TagName:     "v1.2.0-alpha",
					Name:        "Rill/3 v1.2.0-alpha",
					Body:        "## Highlights\n- Faster QUIC\n\n### Downloads\nignored table",
					HTMLURL:     "https://github.com/Chuyuuuu/Rill3/releases/tag/v1.2.0-alpha",
					Prerelease:  true,
					PublishedAt: "2026-12-28T00:00:00Z",
					Assets: []ghAsset{
						{
							Name:               "Rill-Android-universal.apk",
							Size:               16324935,
							BrowserDownloadURL: dlSrv.URL + "/dl/Rill-Android-universal.apk",
						},
						{
							Name:               "Rill-macOS-universal.dmg",
							Size:               21394189,
							BrowserDownloadURL: dlSrv.URL + "/dl/Rill-macOS-universal.dmg",
						},
					},
				},
				{
					TagName: "v1.1.0-alpha",
					Name:    "Rill/3 v1.1.0-alpha",
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rels)
		case "/dl/Rill-Android-universal.apk":
			_, _ = w.Write([]byte("FAKE-APK-BYTES-OK"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dlSrv.Close()

	info, err := Check(context.Background(), Options{
		Kind:           KindAndroid,
		CurrentVersion: "v1.1.0-alpha",
		APIBase:        dlSrv.URL,
		HTTPClient:     dlSrv.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !info.HasUpdate || info.LatestVersion != "v1.2.0-alpha" {
		t.Fatalf("unexpected release info: %+v", info)
	}
	if info.AssetName != "Rill-Android-universal.apk" || info.AssetSize != 16324935 {
		t.Fatalf("unexpected matched asset: %+v", info)
	}
	if info.Notes != "## Highlights\n- Faster QUIC" {
		t.Fatalf("unexpected trimmed notes: %q", info.Notes)
	}

	// Already on latest -> HasUpdate must be false
	same, err := Check(context.Background(), Options{
		Kind:           KindDesktopGUI,
		GOOS:           "darwin",
		GOARCH:         "arm64",
		CurrentVersion: "v1.2.0-alpha",
		APIBase:        dlSrv.URL,
		HTTPClient:     dlSrv.Client(),
	})
	if err != nil {
		t.Fatalf("Check latest: %v", err)
	}
	if same.HasUpdate {
		t.Fatalf("expected HasUpdate=false when already on latest: %+v", same)
	}

	// Test DownloadAsset atomic write + progress callback
	dst := filepath.Join(t.TempDir(), "Rill-Android-universal.apk")
	var lastGot int64
	if err := DownloadAsset(context.Background(), info.DownloadURL, dst, "", func(got, _ int64) {
		lastGot = got
	}); err != nil {
		t.Fatalf("DownloadAsset: %v", err)
	}
	raw, err := os.ReadFile(dst)
	if err != nil || string(raw) != "FAKE-APK-BYTES-OK" || lastGot != int64(len(raw)) {
		t.Fatalf("unexpected downloaded file: %q err=%v lastGot=%d", string(raw), err, lastGot)
	}

	// Test ignore prefs roundtrip
	prefFile := filepath.Join(t.TempDir(), "update-prefs.json")
	if err := SaveIgnoredVersion(prefFile, "v1.2.0-alpha"); err != nil {
		t.Fatalf("SaveIgnoredVersion: %v", err)
	}
	if got := LoadIgnoredVersion(prefFile); got != "v1.2.0-alpha" {
		t.Fatalf("LoadIgnoredVersion = %q, want v1.2.0-alpha", got)
	}
}
