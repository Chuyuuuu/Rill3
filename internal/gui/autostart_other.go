//go:build !linux && !darwin && !windows

package gui

import "fmt"

func isSystemdServiceActive() bool { return false }

func stopSystemdServiceIfActive() {}

func autostartStatus() (enabled bool, method string, detail string) {
	return false, "未启用", ""
}

func enableAutostart(_ string, _ string, _ AppSettings) (string, error) {
	return "", fmt.Errorf("当前平台不支持自动配置开机自启")
}

func disableAutostart() (string, error) {
	return "当前平台不支持", nil
}
