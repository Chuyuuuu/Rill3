//go:build linux && !ttyonly

package gui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"gioui.org/app"
)

func registerDesktopIntegration(iconPNG []byte) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return
	}
	exe, err := resolvedExecutablePath()
	if err != nil || exe == "" {
		return
	}

	if len(iconPNG) > 0 {
		iconDir := filepath.Join(home, ".local", "share", "icons", "hicolor", "128x128", "apps")
		if err := os.MkdirAll(iconDir, 0755); err == nil {
			_ = os.WriteFile(filepath.Join(iconDir, "rill.png"), iconPNG, 0644)
		}
	}

	appDir := filepath.Join(home, ".local", "share", "applications")
	if err := os.MkdirAll(appDir, 0755); err == nil {
		desktop := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=Rill
Comment=Rill/4 Native Proxy Client
Exec=%s
Icon=rill
Terminal=false
Categories=Network;Utility;
StartupWMClass=Rill
`, exe)
		_ = os.WriteFile(filepath.Join(appDir, "rill.desktop"), []byte(desktop), 0644)
		if _, err := exec.LookPath("update-desktop-database"); err == nil {
			_ = exec.Command("update-desktop-database", appDir).Run()
		}
	}
}

func ensureSingleInstance() bool { return false }

func hasNativeTray() bool { return false }

func setNativeSilentStartup(_ bool) {}

func prepareNativeWindowShow() {}

func isNativeWindowDrawable() bool { return true }

func setNativeWindowVisibleCallback(_ func()) {}

func handleNativeViewEvent(_ app.ViewEvent) {}

func showNativeWindow() {}

func trimNativeProcessMemory() {}

func startNativeTray(_ *AppManager, _ func(), _ func()) {}

func notifyNativeTrayState(_ *AppManager) {}

func stopNativeTray() {}
