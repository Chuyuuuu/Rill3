//go:build linux

package gui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

var sysProxyMu sync.Mutex

func enableSystemProxy(host string, port int) error {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	p := strconv.Itoa(port)
	if _, err := exec.LookPath("gsettings"); err == nil {
		cmds := [][]string{
			{"set", "org.gnome.system.proxy", "mode", "manual"},
			{"set", "org.gnome.system.proxy.http", "host", host},
			{"set", "org.gnome.system.proxy.http", "port", p},
			{"set", "org.gnome.system.proxy.https", "host", host},
			{"set", "org.gnome.system.proxy.https", "port", p},
			{"set", "org.gnome.system.proxy.socks", "host", host},
			{"set", "org.gnome.system.proxy.socks", "port", p},
			{"set", "org.gnome.system.proxy", "ignore-hosts", "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']"},
		}
		for _, args := range cmds {
			if err := exec.Command("gsettings", args...).Run(); err != nil {
				return fmt.Errorf("gsettings %v: %w", args, err)
			}
		}
		return nil
	}
	for _, ktool := range []string{"kwriteconfig6", "kwriteconfig5"} {
		if _, err := exec.LookPath(ktool); err == nil {
			httpVal := fmt.Sprintf("http://%s:%d", host, port)
			socksVal := fmt.Sprintf("socks://%s:%d", host, port)
			cmds := [][]string{
				{"--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"},
				{"--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", httpVal},
				{"--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", httpVal},
				{"--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", socksVal},
			}
			for _, args := range cmds {
				if err := exec.Command(ktool, args...).Run(); err != nil {
					return fmt.Errorf("%s %v: %w", ktool, args, err)
				}
			}
			return nil
		}
	}
	return fmt.Errorf("未检测到 GNOME (gsettings) 或 KDE (kwriteconfig)，请使用设置页中的环境变量命令")
}

func disableSystemProxy() error {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	if _, err := exec.LookPath("gsettings"); err == nil {
		return exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "none").Run()
	}
	for _, ktool := range []string{"kwriteconfig6", "kwriteconfig5"} {
		if _, err := exec.LookPath(ktool); err == nil {
			return exec.Command(ktool, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0").Run()
		}
	}
	return nil
}

func systemProxyPlatformNote() string {
	return "Linux GNOME gsettings / KDE kwriteconfig"
}

func openSystemURL(rawURL string) error {
	return exec.Command("xdg-open", rawURL).Start()
}

func pickConfigFile(initialDir string) (string, error) {
	if _, err := exec.LookPath("zenity"); err == nil {
		args := []string{"--file-selection", "--title=选择 Rill JSON 配置文件", "--file-filter=JSON (*.json) | *.json", "--file-filter=All (*) | *"}
		if initialDir != "" {
			if st, serr := os.Stat(initialDir); serr == nil && st.IsDir() {
				args = append(args, "--filename="+filepath.Clean(initialDir)+"/")
			}
		}
		out, cerr := exec.Command("zenity", args...).Output()
		if cerr != nil {
			if ee, ok := cerr.(*exec.ExitError); ok && ee.ExitCode() == 1 {
				return "", nil // canceled
			}
			return "", errPickerUnavailable
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := exec.LookPath("kdialog"); err == nil {
		start := initialDir
		if start == "" {
			start, _ = os.UserHomeDir()
		}
		out, cerr := exec.Command("kdialog", "--title", "选择 Rill JSON 配置文件", "--getopenfilename", start, "*.json|JSON 配置文件").Output()
		if cerr != nil {
			if ee, ok := cerr.(*exec.ExitError); ok && ee.ExitCode() == 1 {
				return "", nil // canceled
			}
			return "", errPickerUnavailable
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "", errPickerUnavailable
}
