//go:build !ttyonly && macosbundle

package gui

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestMacOSBundleResourceResolutionAndParsing(t *testing.T) {
	tmp := t.TempDir()
	exeDir := filepath.Join(tmp, "Rill.app", "Contents", "MacOS")
	resDir := filepath.Join(tmp, "Rill.app", "Contents", "Resources")
	fontsDir := filepath.Join(resDir, "fonts")
	if err := os.MkdirAll(exeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fontsDir, 0755); err != nil {
		t.Fatal(err)
	}

	fakeExe := filepath.Join(exeDir, "Rill")
	if err := os.WriteFile(fakeExe, []byte("stub"), 0755); err != nil {
		t.Fatal(err)
	}
	gotRes := macOSResourcesDirForExe(fakeExe)
	wantRes, err := filepath.EvalSymlinks(resDir)
	if err != nil {
		wantRes = resDir
	}
	if gotRes != wantRes {
		t.Fatalf("macOSResourcesDirForExe(%q) = %q, want %q", fakeExe, gotRes, wantRes)
	}

	// Verify symlinks (e.g., /usr/local/bin/rill -> Rill.app/Contents/MacOS/Rill) resolve cleanly.
	linkExe := filepath.Join(tmp, "rill-link")
	if err := os.Symlink(fakeExe, linkExe); err != nil {
		t.Fatal(err)
	}
	if gotLink := macOSResourcesDirForExe(linkExe); gotLink != wantRes {
		t.Fatalf("macOSResourcesDirForExe(symlink) = %q, want %q", gotLink, wantRes)
	}

	// Copy real repo assets into the temp bundle and verify decoding + OpenType parsing.
	copyAsset := func(src, dst string) {
		t.Helper()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		if err := os.WriteFile(dst, b, 0644); err != nil {
			t.Fatalf("write %s: %v", dst, err)
		}
	}
	copyAsset(filepath.Join("assets", "rill-256.png"), filepath.Join(resDir, "rill-256.png"))
	for _, fn := range []string{"GoogleSans-VF.ttf.gz", "GoogleSansCode-VF.ttf.gz", "NotoSansSC-VF.ttf.gz"} {
		copyAsset(filepath.Join("assets", "fonts", fn), filepath.Join(fontsDir, fn))
	}

	iconBytes := readBundledAsset(gotRes, "rill-256.png")
	if len(iconBytes) == 0 {
		t.Fatalf("expected non-empty bundled icon PNG")
	}
	img, err := png.Decode(bytes.NewReader(iconBytes))
	if err != nil {
		t.Fatalf("png.Decode(bundled icon): %v", err)
	}
	if img.Bounds().Dx() < 128 || img.Bounds().Dy() < 128 {
		t.Fatalf("unexpected icon dimensions: %v", img.Bounds())
	}

	for _, fn := range []string{"GoogleSans-VF.ttf.gz", "GoogleSansCode-VF.ttf.gz", "NotoSansSC-VF.ttf.gz"} {
		gz := readBundledAsset(gotRes, "fonts", fn)
		if len(gz) == 0 {
			t.Fatalf("missing bundled font %s", fn)
		}
		ft, err := parseEmbeddedGzipFont(gz)
		if err != nil || ft == nil {
			t.Fatalf("parseEmbeddedGzipFont(%s) failed: %v", fn, err)
		}
	}
}
