//go:build !linux

package gui

import "fmt"

func isSystemdServiceActive() bool { return false }

func stopSystemdServiceIfActive() {}

func autostartStatus() (enabled bool, method string, detail string) {
	return false, "仅 Linux 支持 systemd/crontab 自启", ""
}

func enableAutostart(_ string, _ string, _ AppSettings) (string, error) {
	return "", fmt.Errorf("当前系统非 Linux，请使用系统登录项管理开机自启")
}

func disableAutostart() (string, error) {
	return "当前系统非 Linux", nil
}
