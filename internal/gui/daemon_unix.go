//go:build linux || darwin

package gui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type daemonMeta struct {
	PID        int         `json:"pid"`
	ConfigPath string      `json:"config_path"`
	ActiveNode string      `json:"active_node"`
	Listen     string      `json:"listen"`
	Settings   AppSettings `json:"settings"`
	LogPath    string      `json:"log_path"`
	StartedAt  string      `json:"started_at"`
}

func daemonStateFile() string {
	return filepath.Join(rillConfigDir(), "daemon.json")
}

func daemonLogFile() string {
	return filepath.Join(rillConfigDir(), "rill-daemon.log")
}

func isProcessRillDaemon(pid int) bool {
	if pid <= 1 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil && err != syscall.EPERM {
		return false
	}
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			return false
		}
		if !bytes.Contains(raw, []byte("-daemon")) {
			return false
		}
	}
	return true
}

func writeDaemonMeta(meta daemonMeta) error {
	dir := rillConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := daemonStateFile()
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0600)
	return os.Rename(tmp, dst)
}

func getDaemonStatus() (daemonMeta, bool) {
	raw, err := os.ReadFile(daemonStateFile())
	if err != nil {
		return daemonMeta{}, false
	}
	var m daemonMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return daemonMeta{}, false
	}
	if !isProcessRillDaemon(m.PID) {
		_ = os.Remove(daemonStateFile())
		return daemonMeta{}, false
	}
	return m, true
}

func buildDaemonArgs(cfgPath, activeNode string, settings AppSettings) []string {
	args := []string{"-daemon"}
	if cfgPath != "" {
		if abs, err := filepath.Abs(expandHomePath(cfgPath)); err == nil {
			cfgPath = abs
		}
		args = append(args, "-c", cfgPath)
	}
	if activeNode != "" {
		args = append(args, "-node", activeNode)
	}
	if settings.Listen != "" {
		args = append(args, "-listen", settings.Listen)
	}
	if settings.Mode == "all" || settings.Mode == "single" {
		args = append(args, "-mode", settings.Mode)
	}
	if settings.AllowLAN {
		args = append(args, "-lan")
	}
	if settings.SocksOnly {
		args = append(args, "-socks-only")
	}
	if settings.Multihome {
		args = append(args, "-multihome")
	}
	if len(settings.Interfaces) > 0 {
		args = append(args, "-interfaces", strings.Join(settings.Interfaces, ","))
	}
	if settings.MihomoCompanion {
		args = append(args, "-mihomo")
		if settings.MihomoSubAddr != "" {
			args = append(args, "-mihomo-sub", settings.MihomoSubAddr)
		}
	}
	return args
}

func resolvedExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil && real != "" {
		return real, nil
	}
	return exe, nil
}

func startBackgroundDaemon(cfgPath, activeNode string, settings AppSettings) (daemonMeta, error) {
	if cfgPath == "" {
		return daemonMeta{}, fmt.Errorf("未配置节点文件，请先切换配置文件或导入节点")
	}
	// Validate config before spawning background daemon so errors surface immediately.
	logs := newLogBuffer(20, nil)
	probeMgr := newAppManager(cfgPath, settings, logs)
	if len(probeMgr.bundle.Nodes) == 0 {
		return daemonMeta{}, fmt.Errorf("配置文件 %s 中没有有效节点", cfgPath)
	}
	if activeNode == "" {
		activeNode = probeMgr.bundle.Active
	}
	if _, ok := probeMgr.bundle.Nodes[activeNode]; !ok {
		activeNode = sortedNames(probeMgr.bundle.Nodes)[0]
	}

	_ = stopBackgroundDaemon()

	exe, err := resolvedExecutablePath()
	if err != nil {
		return daemonMeta{}, fmt.Errorf("定位可执行文件失败: %w", err)
	}
	dir := rillConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return daemonMeta{}, err
	}
	logPath := daemonLogFile()
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return daemonMeta{}, fmt.Errorf("打开日志文件失败: %w", err)
	}
	_, _ = fmt.Fprintf(lf, "\n--- Rill daemon start %s ---\n", time.Now().Format(time.RFC3339))

	args := buildDaemonArgs(cfgPath, activeNode, settings)
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return daemonMeta{}, fmt.Errorf("启动后台进程失败: %w", err)
	}
	childPID := cmd.Process.Pid
	_ = lf.Close()
	go func() { _ = cmd.Wait() }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m, ok := getDaemonStatus(); ok && m.PID == childPID {
			return m, nil
		}
		if err := syscall.Kill(childPID, 0); err != nil && err != syscall.EPERM {
			tail, _ := tailLogFile(logPath, 8)
			if tail != "" {
				return daemonMeta{}, fmt.Errorf("后台启动失败，日志如下:\n%s", tail)
			}
			return daemonMeta{}, fmt.Errorf("后台进程启动后立即退出，请检查 %s", logPath)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if m, ok := getDaemonStatus(); ok {
		return m, nil
	}
	return daemonMeta{
		PID:        childPID,
		ConfigPath: cfgPath,
		ActiveNode: activeNode,
		Listen:     settings.Listen,
		Settings:   settings,
		LogPath:    logPath,
	}, nil
}

func stopBackgroundDaemon() error {
	// Stop systemd unit first if it is currently managing the daemon, otherwise systemd restarts it.
	stopSystemdServiceIfActive()

	m, running := getDaemonStatus()
	if !running {
		_ = os.Remove(daemonStateFile())
		return nil
	}
	_ = syscall.Kill(m.PID, syscall.SIGTERM)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !isProcessRillDaemon(m.PID) {
			_ = os.Remove(daemonStateFile())
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = syscall.Kill(m.PID, syscall.SIGKILL)
	time.Sleep(150 * time.Millisecond)
	_ = os.Remove(daemonStateFile())
	return nil
}

func runDaemonMode(cfgPath, nodeName string, settings AppSettings) error {
	log.SetOutput(os.Stderr)
	log.SetFlags(log.Ldate | log.Ltime)

	logs := newLogBuffer(200, os.Stderr)
	log.SetOutput(logs)
	mgr := newAppManager(cfgPath, settings, logs)
	if len(mgr.bundle.Nodes) == 0 {
		return fmt.Errorf("未找到有效节点（配置文件：%s）", cfgPath)
	}
	if nodeName != "" {
		mgr.mu.Lock()
		if _, ok := mgr.bundle.Nodes[nodeName]; ok {
			mgr.bundle.Active = nodeName
		}
		mgr.mu.Unlock()
	}
	if settings.MihomoCompanion {
		if err := mgr.SetMihomoCompanion(true); err != nil {
			return err
		}
	} else {
		if err := mgr.Connect(mgr.bundle.Active, settings.Mode); err != nil {
			return err
		}
	}

	st := mgr.BuildState()
	meta := daemonMeta{
		PID:        os.Getpid(),
		ConfigPath: st.ConfigPath,
		ActiveNode: st.ActiveNode,
		Listen:     st.ActiveListen,
		Settings:   st.Settings,
		LogPath:    daemonLogFile(),
		StartedAt:  time.Now().Format("2006-01-02 15:04:05"),
	}
	if err := writeDaemonMeta(meta); err != nil {
		log.Printf("warning: write daemon state: %v", err)
	}
	log.Printf("Rill daemon running (pid=%d, mode=%s, node=%s, listen=%s)",
		meta.PID, meta.Settings.Mode, meta.ActiveNode, meta.Listen)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Printf("Rill daemon shutting down (pid=%d)...", os.Getpid())
	mgr.StopMihomoSub()
	mgr.Disconnect()
	// Only remove state file if it still belongs to this PID.
	if raw, err := os.ReadFile(daemonStateFile()); err == nil {
		var cur daemonMeta
		if json.Unmarshal(raw, &cur) == nil && cur.PID == os.Getpid() {
			_ = os.Remove(daemonStateFile())
		}
	}
	return nil
}

func tailLogFile(path string, maxLines int) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n"), nil
}
