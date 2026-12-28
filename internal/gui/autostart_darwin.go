//go:build darwin

package gui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const macLaunchAgentLabel = "com.chuyuuuu.rill.desktop"

func isSystemdServiceActive() bool { return false }

func stopSystemdServiceIfActive() {}

func macLaunchAgentPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", macLaunchAgentLabel+".plist")
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func autostartStatus() (enabled bool, method string, detail string) {
	p := macLaunchAgentPath()
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return true, "macOS LaunchAgent", p
	}
	return false, "未启用", ""
}

func enableAutostart(_ string, _ string, _ AppSettings) (string, error) {
	exe, err := resolvedExecutablePath()
	if err != nil {
		return "", fmt.Errorf("定位应用路径失败: %w", err)
	}
	plistPath := macLaunchAgentPath()
	if err := os.MkdirAll(filepath.Dir(plistPath), 0755); err != nil {
		return "", fmt.Errorf("创建 LaunchAgents 目录失败: %w", err)
	}
	logPath := filepath.Join(rillConfigDir(), "rill-autostart.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0700)

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>-silent</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, macLaunchAgentLabel, xmlEscape(exe), xmlEscape(logPath), xmlEscape(logPath))

	if err := os.WriteFile(plistPath, []byte(plist), 0644); err != nil {
		return "", fmt.Errorf("写入 LaunchAgent 失败: %w", err)
	}

	domain := "gui/" + strconv.Itoa(os.Getuid())
	_ = exec.Command("launchctl", "bootout", domain, plistPath).Run()
	if err := exec.Command("launchctl", "bootstrap", domain, plistPath).Run(); err != nil {
		_ = exec.Command("launchctl", "load", "-w", plistPath).Run()
	}
	return "已开启 macOS 开机静默启动", nil
}

func disableAutostart() (string, error) {
	plistPath := macLaunchAgentPath()
	domain := "gui/" + strconv.Itoa(os.Getuid())
	_ = exec.Command("launchctl", "bootout", domain, plistPath).Run()
	_ = exec.Command("launchctl", "unload", "-w", plistPath).Run()
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("移除 LaunchAgent 失败: %w", err)
	}
	return "已关闭 macOS 开机静默启动", nil
}
