//go:build linux

package gui

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

const (
	systemdUnitName = "rill-client.service"
	crontabTag      = "# rill-client-autostart"
)

func hasSystemd() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	if st, err := os.Stat("/run/systemd/system"); err != nil || !st.IsDir() {
		return false
	}
	return true
}

func isRootUser() bool {
	return os.Geteuid() == 0
}

func systemdUnitPath() string {
	if isRootUser() {
		return filepath.Join("/etc/systemd/system", systemdUnitName)
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "systemd", "user", systemdUnitName)
}

func systemctlArgs(args ...string) []string {
	if isRootUser() {
		return args
	}
	return append([]string{"--user"}, args...)
}

func isSystemdServiceActive() bool {
	if !hasSystemd() {
		return false
	}
	out, err := exec.Command("systemctl", systemctlArgs("is-active", systemdUnitName)...).Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

func stopSystemdServiceIfActive() {
	if !isSystemdServiceActive() {
		return
	}
	_ = exec.Command("systemctl", systemctlArgs("stop", systemdUnitName)...).Run()
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n'\"\\$`!&|;()<>*?[]{}") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func systemdQuote(s string) string {
	if !strings.ContainsAny(s, " \t\"\\") {
		return s
	}
	esc := strings.ReplaceAll(s, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	return `"` + esc + `"`
}

func autostartStatus() (enabled bool, method string, detail string) {
	if hasSystemd() {
		unitPath := systemdUnitPath()
		if _, err := os.Stat(unitPath); err == nil {
			out, err := exec.Command("systemctl", systemctlArgs("is-enabled", systemdUnitName)...).Output()
			scope := "systemd 用户级"
			if isRootUser() {
				scope = "systemd 系统级"
			}
			if err == nil && strings.TrimSpace(string(out)) == "enabled" {
				return true, scope, unitPath
			}
			return false, scope + " (未启用)", unitPath
		}
	}
	if out, err := exec.Command("crontab", "-l").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, crontabTag) {
				return true, "crontab @reboot", "@reboot"
			}
		}
	}
	return false, "未启用", ""
}

func enableAutostart(cfgPath, activeNode string, settings AppSettings) (string, error) {
	if cfgPath == "" {
		return "", fmt.Errorf("未配置节点文件，请先配置或导入节点后再开启开机自启")
	}
	absCfg, err := filepath.Abs(expandHomePath(cfgPath))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(absCfg); err != nil {
		return "", fmt.Errorf("配置文件不存在: %s", absCfg)
	}
	exe, err := resolvedExecutablePath()
	if err != nil {
		return "", err
	}
	args := buildDaemonArgs(absCfg, activeNode, settings)

	if hasSystemd() {
		// Stop standalone daemon first so systemd can bind cleanly without port conflict.
		_ = stopBackgroundDaemon()

		unitPath := systemdUnitPath()
		if err := os.MkdirAll(filepath.Dir(unitPath), 0755); err != nil {
			return "", fmt.Errorf("创建 systemd 目录失败: %w", err)
		}
		var execParts []string
		execParts = append(execParts, systemdQuote(exe))
		for _, a := range args {
			execParts = append(execParts, systemdQuote(a))
		}
		wantedBy := "default.target"
		if isRootUser() {
			wantedBy = "multi-user.target"
		}
		unit := fmt.Sprintf(`[Unit]
Description=Rill/3 Proxy Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=%s
`, strings.Join(execParts, " "), wantedBy)

		if err := os.WriteFile(unitPath, []byte(unit), 0644); err != nil {
			return "", fmt.Errorf("写入 systemd 服务失败: %w", err)
		}
		if out, err := exec.Command("systemctl", systemctlArgs("daemon-reload")...).CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl daemon-reload 失败: %s", strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("systemctl", systemctlArgs("enable", "--now", systemdUnitName)...).CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl enable --now 失败: %s", strings.TrimSpace(string(out)))
		}
		note := fmt.Sprintf("已启用 systemd 开机自启并启动服务 (%s)", unitPath)
		if !isRootUser() {
			if u, uerr := user.Current(); uerr == nil && u.Username != "" {
				if err := exec.Command("loginctl", "enable-linger", u.Username).Run(); err != nil {
					note += fmt.Sprintf("\n提示：非 root 用户若需未登录 SSH 时开机自启，请执行一次：sudo loginctl enable-linger %s", u.Username)
				}
			}
		}
		return note, nil
	}

	// Fallback: crontab @reboot (for Alpine / Docker / OpenRC / minimal Linux without systemd)
	if _, err := exec.LookPath("crontab"); err != nil {
		return "", fmt.Errorf("未检测到 systemd 或 crontab，无法自动配置开机自启")
	}
	var cmdParts []string
	cmdParts = append(cmdParts, shellQuote(exe))
	for _, a := range args {
		cmdParts = append(cmdParts, shellQuote(a))
	}
	cronLine := fmt.Sprintf("@reboot %s >> %s 2>&1 %s", strings.Join(cmdParts, " "), shellQuote(daemonLogFile()), crontabTag)

	existing, _ := exec.Command("crontab", "-l").Output()
	var lines []string
	for _, line := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(line) == "" || strings.Contains(line, crontabTag) {
			continue
		}
		lines = append(lines, line)
	}
	lines = append(lines, cronLine)
	payload := strings.Join(lines, "\n") + "\n"

	cmd := exec.Command("crontab", "-")
	cmd.Stdin = strings.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("写入 crontab 失败: %s", strings.TrimSpace(string(out)))
	}
	return "已通过 crontab (@reboot) 配置开机自启动", nil
}

func disableAutostart() (string, error) {
	var actions []string
	if hasSystemd() {
		unitPath := systemdUnitPath()
		if _, err := os.Stat(unitPath); err == nil {
			_ = exec.Command("systemctl", systemctlArgs("disable", "--now", systemdUnitName)...).Run()
			_ = os.Remove(unitPath)
			_ = exec.Command("systemctl", systemctlArgs("daemon-reload")...).Run()
			actions = append(actions, "已移除 systemd 自启动服务")
		}
	}
	if _, err := exec.LookPath("crontab"); err == nil {
		if existing, err := exec.Command("crontab", "-l").Output(); err == nil && strings.Contains(string(existing), crontabTag) {
			var lines []string
			for _, line := range strings.Split(string(existing), "\n") {
				if strings.TrimSpace(line) == "" || strings.Contains(line, crontabTag) {
					continue
				}
				lines = append(lines, line)
			}
			cmd := exec.Command("crontab", "-")
			if len(lines) > 0 {
				cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
			} else {
				cmd.Stdin = strings.NewReader("")
			}
			_ = cmd.Run()
			actions = append(actions, "已清理 crontab 自启动条目")
		}
	}
	if len(actions) == 0 {
		return "当前未启用开机自启动", nil
	}
	return strings.Join(actions, "；"), nil
}
