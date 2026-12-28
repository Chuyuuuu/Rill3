//go:build !ttyonly && macosbundle

package gui

import (
	"os"
	"path/filepath"
)

// macOS .app bundles share a single copy of Resources/ across both arm64 and
// x86_64 slices inside the Universal Mach-O binary, eliminating duplicate
// embedded font & icon copies while keeping standalone binaries self-contained.
func macOSResourcesDirForExe(exe string) string {
	if exe == "" {
		return ""
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil {
		exe = realExe
	}
	return filepath.Clean(filepath.Join(filepath.Dir(exe), "..", "Resources"))
}

func macOSResourcesDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return macOSResourcesDirForExe(exe)
}

func readBundledAsset(resDir string, elems ...string) []byte {
	if resDir == "" {
		return nil
	}
	parts := append([]string{resDir}, elems...)
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		return nil
	}
	return b
}

func loadBundledIconPNG() []byte {
	return readBundledAsset(macOSResourcesDir(), "rill-256.png")
}

func loadBundledFontGZ(name string) []byte {
	return readBundledAsset(macOSResourcesDir(), "fonts", name)
}
