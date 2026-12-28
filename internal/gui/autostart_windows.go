//go:build windows

package gui

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

const (
	winRunRegPath  = `Software\Microsoft\Windows\CurrentVersion\Run`
	winRunValueKey = "Rill"
)

func isSystemdServiceActive() bool { return false }

func stopSystemdServiceIfActive() {}

func autostartStatus() (enabled bool, method string, detail string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winRunRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false, "未启用", ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue(winRunValueKey)
	if err != nil || val == "" {
		return false, "未启用", ""
	}
	return true, "Windows 注册表启动项", val
}

func enableAutostart(_ string, _ string, _ AppSettings) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("定位可执行文件失败: %w", err)
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, winRunRegPath, registry.SET_VALUE)
	if err != nil {
		return "", fmt.Errorf("打开 Windows 启动项注册表失败: %w", err)
	}
	defer k.Close()

	cmd := fmt.Sprintf(`"%s" -silent`, exe)
	if err := k.SetStringValue(winRunValueKey, cmd); err != nil {
		return "", fmt.Errorf("写入 Windows 启动项失败: %w", err)
	}
	return "已开启 Windows 开机静默启动", nil
}

func disableAutostart() (string, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winRunRegPath, registry.SET_VALUE)
	if err != nil {
		return "当前未启用开机自启动", nil
	}
	defer k.Close()
	if err := k.DeleteValue(winRunValueKey); err != nil && err != registry.ErrNotExist {
		return "", fmt.Errorf("删除 Windows 启动项失败: %w", err)
	}
	return "已关闭 Windows 开机静默启动", nil
}
