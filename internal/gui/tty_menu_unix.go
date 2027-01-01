//go:build linux || darwin

package gui

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

func isStdinTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func shouldAutoTTY(explicitUI, noBrowser bool) bool {
	if defaultTTYMode {
		return true
	}
	if runtime.GOOS == "linux" && !explicitUI && !noBrowser && isStdinTerminal() {
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return true
		}
	}
	return false
}

func handleCLISubcommand(args []string, cfgPath, nodeName string, settings AppSettings) (bool, error) {
	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	switch cmd {
	case "start", "restart":
		meta, err := startBackgroundDaemon(cfgPath, nodeName, settings)
		if err != nil {
			return true, err
		}
		fmt.Printf("已后台启动 Rill (PID %d, 节点=%s, 监听=%s)\n", meta.PID, meta.ActiveNode, meta.Listen)
		return true, nil

	case "stop":
		if err := stopBackgroundDaemon(); err != nil {
			return true, err
		}
		fmt.Println("已停止后台 Rill 代理")
		return true, nil

	case "status":
		meta, running := getDaemonStatus()
		asOn, asMethod, _ := autostartStatus()
		if running {
			fmt.Printf("状态     : 运行中 (PID %d)\n", meta.PID)
			fmt.Printf("当前节点 : %s\n", meta.ActiveNode)
			fmt.Printf("本地代理 : %s\n", meta.Listen)
			fmt.Printf("运行模式 : %s\n", meta.Settings.Mode)
			fmt.Printf("配置文件 : %s\n", meta.ConfigPath)
			fmt.Printf("日志文件 : %s\n", meta.LogPath)
		} else {
			fmt.Println("状态     : 未运行")
			fmt.Printf("配置文件 : %s\n", cfgPath)
		}
		if asOn {
			fmt.Printf("开机自启 : 已启用 (%s)\n", asMethod)
		} else {
			fmt.Printf("开机自启 : 未启用\n")
		}
		return true, nil

	case "logs":
		txt, err := tailLogFile(daemonLogFile(), 40)
		if err != nil {
			return true, fmt.Errorf("暂无后台日志 (%v)", err)
		}
		fmt.Println(txt)
		return true, nil

	case "autostart":
		sub := "status"
		if len(args) > 1 {
			sub = strings.ToLower(strings.TrimSpace(args[1]))
		}
		switch sub {
		case "on", "enable":
			msg, err := enableAutostart(cfgPath, nodeName, settings)
			if err != nil {
				return true, err
			}
			fmt.Println(msg)
			return true, nil
		case "off", "disable":
			msg, err := disableAutostart()
			if err != nil {
				return true, err
			}
			fmt.Println(msg)
			return true, nil
		default:
			on, method, detail := autostartStatus()
			if on {
				fmt.Printf("开机自启：已启用 (%s %s)\n", method, detail)
			} else {
				fmt.Printf("开机自启：%s\n", method)
			}
			return true, nil
		}

	case "update":
		return true, handleTTYUpdateSubcommand(args[1:], settings)

	case "menu", "tty":
		return false, nil
	default:
		return false, nil
	}
}

func runTTYMenu(mgr *AppManager) error {
	reader := bufio.NewReader(os.Stdin)
	readLine := func(prompt string) (string, bool) {
		fmt.Print(prompt)
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return "", false
		}
		if err == io.EOF && line == "" {
			return "", false
		}
		return strings.TrimSpace(line), true
	}
	pause := func() {
		_, _ = readLine("\n按回车返回主菜单...")
	}

	// Non-blocking startup GitHub Release scan for the TTY menu banner.
	var updMu sync.Mutex
	var pendingUpd *update.ReleaseInfo
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		info, err := checkTTYUpdate(ctx, mgr)
		if err == nil && info != nil && info.HasUpdate && !strings.EqualFold(info.LatestVersion, mgr.IgnoredUpdate()) {
			updMu.Lock()
			pendingUpd = info
			updMu.Unlock()
		}
	}()

	for {
		mgr.mu.Lock()
		cfgPath := mgr.configPath
		activeNode := mgr.bundle.Active
		nodeCount := len(mgr.bundle.Nodes)
		settings := mgr.settings
		activeServer := ""
		if c, ok := mgr.bundle.Nodes[activeNode]; ok {
			activeServer = nodeDisplayEndpoint(c)
		}
		mgr.mu.Unlock()

		meta, running := getDaemonStatus()
		asOn, asMethod, _ := autostartStatus()

		fmt.Println()
		fmt.Println("================================================")
		fmt.Printf("  Rill/4 终端交互管理 (%s)\n", update.CurrentVersion)
		fmt.Println("================================================")
		updMu.Lock()
		curUpd := pendingUpd
		updMu.Unlock()
		if curUpd != nil && curUpd.HasUpdate && !strings.EqualFold(curUpd.LatestVersion, mgr.IgnoredUpdate()) {
			fmt.Printf("  ★ 发现新版本 %s（当前 %s）— 输入 u 下载或忽略\n", curUpd.LatestVersion, curUpd.CurrentVersion)
			fmt.Println("------------------------------------------------")
		}
		if running {
			fmt.Printf("  运行状态 : 运行中 (后台 PID %d)\n", meta.PID)
			fmt.Printf("  当前节点 : %s (%s)\n", meta.ActiveNode, activeServer)
			fmt.Printf("  本地代理 : %s (%s)\n", meta.Listen, protoLabel(meta.Settings.SocksOnly))
		} else {
			fmt.Println("  运行状态 : 未运行")
			if activeNode != "" {
				fmt.Printf("  已选节点 : %s (%s)\n", activeNode, activeServer)
			} else {
				fmt.Println("  已选节点 : 未配置")
			}
			fmt.Printf("  监听地址 : %s (%s)\n", settings.Listen, protoLabel(settings.SocksOnly))
		}
		fmt.Printf("  运行模式 : %s\n", modeLabel(settings.Mode))
		if settings.Multihome {
			if len(settings.Interfaces) > 0 {
				fmt.Printf("  多宿主   : 已启用 (%s)\n", strings.Join(settings.Interfaces, ","))
			} else {
				fmt.Println("  多宿主   : 已启用 (自动发现)")
			}
		}
		if cfgPath != "" {
			fmt.Printf("  配置文件 : %s (%d 个节点)\n", cfgPath, nodeCount)
		} else {
			fmt.Println("  配置文件 : 尚未设置")
		}
		if asOn {
			fmt.Printf("  开机自启 : 已启用 (%s)\n", asMethod)
		} else {
			fmt.Println("  开机自启 : 未启用")
		}
		fmt.Println("------------------------------------------------")
		fmt.Println("  [1] 启动 / 重启后台代理")
		fmt.Println("  [2] 停止后台代理")
		fmt.Println("  [3] 切换节点")
		fmt.Println("  [4] 节点测速")
		fmt.Println("  [5] 切换 JSON 配置文件 / 导入节点")
		fmt.Println("  [6] 修改监听地址与运行模式")
		fmt.Println("  [7] 开机自启动管理 (开启 / 关闭)")
		fmt.Println("  [8] 查看后台日志")
		fmt.Println("  [9] 显示代理环境变量与 Mihomo 配置")
		fmt.Println("  [u] 检查更新 / 从 GitHub 下载新版")
		fmt.Println("  [0] 退出菜单 (后台代理保持运行)")
		fmt.Println("------------------------------------------------")

		choice, ok := readLine("请输入编号 [0-9/u]: ")
		if !ok || choice == "0" || strings.EqualFold(choice, "q") {
			fmt.Println("已退出终端菜单。")
			return nil
		}

		switch choice {
		case "1":
			if err := ttyStartOrRestart(mgr); err != nil {
				fmt.Printf("启动失败: %v\n", err)
			}
			pause()

		case "2":
			if err := stopBackgroundDaemon(); err != nil {
				fmt.Printf("停止失败: %v\n", err)
			} else {
				fmt.Println("后台代理已停止。")
			}
			pause()

		case "3":
			ttySelectNode(mgr, readLine)
			pause()

		case "4":
			ttyProbeNodes(mgr, readLine)
			pause()

		case "5":
			ttyConfigOrImport(mgr, readLine)
			pause()

		case "6":
			ttyEditSettings(mgr, readLine)
			pause()

		case "7":
			ttyManageAutostart(mgr, readLine)
			pause()

		case "8":
			txt, err := tailLogFile(daemonLogFile(), 40)
			if err != nil {
				fmt.Printf("暂无日志文件 (%s)\n", daemonLogFile())
			} else {
				fmt.Println("\n--- 最近 40 行后台日志 ---")
				fmt.Println(txt)
			}
			pause()

		case "9":
			ttyPrintSnippets(mgr)
			pause()

		case "u", "U":
			ttyCheckAndDownloadUpdate(mgr, readLine, func(info *update.ReleaseInfo) {
				updMu.Lock()
				pendingUpd = info
				updMu.Unlock()
			})
			pause()

		default:
			fmt.Println("无效编号，请输入 0-9 或 u。")
		}
	}
}

func protoLabel(socksOnly bool) string {
	if socksOnly {
		return "仅 SOCKS5"
	}
	return "SOCKS5 + HTTP"
}

func modeLabel(mode string) string {
	if mode == "all" {
		return "全部节点并发"
	}
	return "单节点"
}

func ttyStartOrRestart(mgr *AppManager) error {
	mgr.mu.Lock()
	cfgPath := mgr.configPath
	active := mgr.bundle.Active
	settings := mgr.settings
	mgr.savePrefsLocked()
	mgr.mu.Unlock()

	if asOn, method, _ := autostartStatus(); asOn && strings.Contains(method, "systemd") {
		msg, err := enableAutostart(cfgPath, active, settings)
		if err == nil {
			fmt.Println(msg)
			return nil
		}
		fmt.Printf("提示：刷新 systemd 服务失败 (%v)，回退直接后台启动...\n", err)
	}

	meta, err := startBackgroundDaemon(cfgPath, active, settings)
	if err != nil {
		return err
	}
	fmt.Printf("后台代理已启动：PID %d  节点=%s  监听=%s\n", meta.PID, meta.ActiveNode, meta.Listen)
	fmt.Printf("日志文件：%s\n", meta.LogPath)
	return nil
}

func ttySelectNode(mgr *AppManager, readLine func(string) (string, bool)) {
	mgr.mu.Lock()
	names := sortedNames(mgr.bundle.Nodes)
	active := mgr.bundle.Active
	nodes := make(map[string]rill.ClientConfig, len(mgr.bundle.Nodes))
	for k, v := range mgr.bundle.Nodes {
		nodes[k] = v
	}
	mgr.mu.Unlock()

	if len(names) == 0 {
		fmt.Println("当前没有节点，请先在 [5] 中加载配置文件或导入节点。")
		return
	}
	fmt.Println("\n可用节点列表：")
	for i, n := range names {
		mark := " "
		if n == active {
			mark = "*"
		}
		ep := nodeDisplayEndpoint(nodes[n])
		fmt.Printf("  [%d] %s %-14s %s\n", i+1, mark, n, ep)
	}
	in, ok := readLine("输入节点编号 (直接回车取消): ")
	if !ok || in == "" {
		return
	}
	idx, err := strconv.Atoi(in)
	if err != nil || idx < 1 || idx > len(names) {
		fmt.Println("无效编号。")
		return
	}
	picked := names[idx-1]
	mgr.mu.Lock()
	mgr.bundle.Active = picked
	_ = mgr.saveLocked()
	mgr.mu.Unlock()
	fmt.Printf("已切换当前节点为：%s\n", picked)

	if _, running := getDaemonStatus(); running {
		fmt.Println("检测到后台代理正在运行，正在自动重启以应用新节点...")
		if err := ttyStartOrRestart(mgr); err != nil {
			fmt.Printf("自动重启失败: %v\n", err)
		}
	}
}

func ttyProbeNodes(mgr *AppManager, readLine func(string) (string, bool)) {
	mgr.mu.Lock()
	names := sortedNames(mgr.bundle.Nodes)
	mgr.mu.Unlock()
	if len(names) == 0 {
		fmt.Println("当前没有可测速节点。")
		return
	}
	fmt.Println("\n  [0] 测速全部节点")
	for i, n := range names {
		fmt.Printf("  [%d] %s\n", i+1, n)
	}
	in, ok := readLine("输入编号 [默认 0]: ")
	if !ok {
		return
	}
	if in == "" || in == "0" {
		fmt.Println("正在并发测速全部节点...")
		var wg sync.WaitGroup
		results := make(map[string]probeResult, len(names))
		var mu sync.Mutex
		for _, n := range names {
			wg.Add(1)
			go func(node string) {
				defer wg.Done()
				res := mgr.ProbeNode(node)
				mu.Lock()
				results[node] = res
				mu.Unlock()
			}(n)
		}
		wg.Wait()
		fmt.Println()
		for _, n := range names {
			r := results[n]
			if r.OK {
				fmt.Printf("  %-14s %4d ms  出口 %s\n", n, r.LatencyMs, r.EgressIP)
			} else {
				fmt.Printf("  %-14s 失败 (%s)\n", n, r.Error)
			}
		}
		return
	}
	idx, err := strconv.Atoi(in)
	if err != nil || idx < 1 || idx > len(names) {
		fmt.Println("无效编号。")
		return
	}
	n := names[idx-1]
	fmt.Printf("正在测速 %s ...\n", n)
	r := mgr.ProbeNode(n)
	if r.OK {
		fmt.Printf("  %s: %d ms (出口 %s)\n", n, r.LatencyMs, r.EgressIP)
	} else {
		fmt.Printf("  %s: 失败 (%s)\n", n, r.Error)
	}
}

func ttyConfigOrImport(mgr *AppManager, readLine func(string) (string, bool)) {
	fmt.Println("\n  [1] 选择并切换本地 JSON 配置文件路径 (自动应用)")
	fmt.Println("  [2] 粘贴 rill:// 链接或单行 JSON 导入节点")
	in, ok := readLine("请输入编号 (直接回车取消): ")
	if !ok || in == "" {
		return
	}
	switch in {
	case "1":
		p, ok := readLine("请输入 JSON 文件路径 (支持 ~): ")
		if !ok || p == "" {
			return
		}
		if err := mgr.SwitchConfigFile(p); err != nil {
			fmt.Printf("切换配置文件失败: %v\n", err)
			return
		}
		fmt.Printf("已切换并应用配置：%s\n", mgr.configPath)
		if _, running := getDaemonStatus(); running {
			fmt.Println("正在自动重启后台代理以应用新配置...")
			if err := ttyStartOrRestart(mgr); err != nil {
				fmt.Printf("自动重启失败: %v\n", err)
			}
		}
	case "2":
		name, ok := readLine("节点名称 (可选，直接回车自动命名): ")
		if !ok {
			return
		}
		payload, ok := readLine("粘贴 rill:// 链接、JSON 或 http(s):// 订阅链接: ")
		if !ok || payload == "" {
			return
		}
		var (
			added []string
			err   error
		)
		if isHTTPSubscriptionURL(payload) {
			salt, ok := readLine("专属 Salt / 解密密钥 (明文订阅或已在 #fragment 指定则直接回车): ")
			if !ok {
				return
			}
			fmt.Println("正在拉取订阅链接...")
			added, err = mgr.importSubscriptionURL(context.Background(), payload, name, salt)
		} else {
			added, err = mgr.importPayload(payload, name)
		}
		if err != nil {
			fmt.Printf("导入失败: %v\n", err)
			return
		}
		fmt.Printf("成功导入节点：%s\n", strings.Join(added, ", "))
	default:
		fmt.Println("无效编号。")
	}
}

func ttyEditSettings(mgr *AppManager, readLine func(string) (string, bool)) {
	mgr.mu.Lock()
	cur := mgr.settings
	mgr.mu.Unlock()

	listen, ok := readLine(fmt.Sprintf("本地代理监听地址 [%s]: ", cur.Listen))
	if !ok {
		return
	}
	if listen != "" {
		if _, _, err := net.SplitHostPort(listen); err != nil {
			fmt.Printf("监听地址格式无效: %v\n", err)
			return
		}
		cur.Listen = listen
	}

	modeIn, ok := readLine(fmt.Sprintf("运行模式 (1=单节点, 2=全部并发) [当前 %s]: ", modeLabel(cur.Mode)))
	if !ok {
		return
	}
	if modeIn == "1" {
		cur.Mode = "single"
	} else if modeIn == "2" {
		cur.Mode = "all"
	}

	lanIn, ok := readLine(fmt.Sprintf("允许局域网接入 (y/n) [当前 %v]: ", cur.AllowLAN))
	if !ok {
		return
	}
	if strings.EqualFold(lanIn, "y") {
		cur.AllowLAN = true
	} else if strings.EqualFold(lanIn, "n") {
		cur.AllowLAN = false
	}

	socksIn, ok := readLine(fmt.Sprintf("仅 SOCKS5 模式 (y/n) [当前 %v]: ", cur.SocksOnly))
	if !ok {
		return
	}
	if strings.EqualFold(socksIn, "y") {
		cur.SocksOnly = true
	} else if strings.EqualFold(socksIn, "n") {
		cur.SocksOnly = false
	}

	mhIn, ok := readLine(fmt.Sprintf("多宿主多网卡聚合 (y/n) [当前 %v]: ", cur.Multihome))
	if !ok {
		return
	}
	if strings.EqualFold(mhIn, "y") {
		cur.Multihome = true
	} else if strings.EqualFold(mhIn, "n") {
		cur.Multihome = false
	}
	if cur.Multihome {
		ifCur := strings.Join(cur.Interfaces, ",")
		if ifCur == "" {
			ifCur = "auto"
		}
		ifIn, ok := readLine(fmt.Sprintf("出口网卡列表 (逗号分隔, 输 auto 清空自动发现) [当前 %s]: ", ifCur))
		if !ok {
			return
		}
		if ifIn != "" {
			if strings.EqualFold(strings.TrimSpace(ifIn), "auto") {
				cur.Interfaces = nil
			} else {
				cur.Interfaces = rill.ParseInterfaceList(ifIn)
			}
		}
	}

	mgr.mu.Lock()
	mgr.settings = cur
	mgr.savePrefsLocked()
	mgr.mu.Unlock()
	fmt.Println("设置已保存。")

	if _, running := getDaemonStatus(); running {
		fmt.Println("正在自动重启后台代理以应用新设置...")
		if err := ttyStartOrRestart(mgr); err != nil {
			fmt.Printf("自动重启失败: %v\n", err)
		}
	}
}

func ttyManageAutostart(mgr *AppManager, readLine func(string) (string, bool)) {
	on, method, detail := autostartStatus()
	fmt.Printf("\n当前自启动状态：%v (%s %s)\n", on, method, detail)
	fmt.Println("  [1] 开启开机自启动 (systemd / crontab)")
	fmt.Println("  [2] 关闭并移除开机自启动")
	in, ok := readLine("请输入编号 (直接回车取消): ")
	if !ok || in == "" {
		return
	}
	switch in {
	case "1":
		mgr.mu.Lock()
		cfgPath := mgr.configPath
		active := mgr.bundle.Active
		settings := mgr.settings
		mgr.mu.Unlock()
		msg, err := enableAutostart(cfgPath, active, settings)
		if err != nil {
			fmt.Printf("开启失败: %v\n", err)
			return
		}
		fmt.Println(msg)
	case "2":
		msg, err := disableAutostart()
		if err != nil {
			fmt.Printf("关闭失败: %v\n", err)
			return
		}
		fmt.Println(msg)
	default:
		fmt.Println("无效编号。")
	}
}

func ttyPrintSnippets(mgr *AppManager) {
	mgr.mu.Lock()
	addr := mgr.settings.Listen
	mode := mgr.settings.Mode
	names := sortedNames(mgr.bundle.Nodes)
	nodes := mgr.bundle.Nodes
	mgr.mu.Unlock()

	if meta, running := getDaemonStatus(); running && meta.Listen != "" {
		addr = meta.Listen
	}
	if addr == "" {
		addr = "127.0.0.1:18780"
	}

	fmt.Println("\n--- Shell 代理环境变量 ---")
	fmt.Printf("export http_proxy=http://%s\n", addr)
	fmt.Printf("export https_proxy=http://%s\n", addr)
	fmt.Printf("export all_proxy=socks5h://%s\n", addr)

	fmt.Println("\n--- Mihomo / Clash 节点片段 ---")
	fmt.Println("proxies:")
	if mode == "all" && len(names) > 0 {
		for idx, n := range names {
			a := nodes[n].Listen
			if a == "" {
				a = fmt.Sprintf("127.0.0.1:%d", 18781+idx)
			}
			h, p, _ := net.SplitHostPort(a)
			fmt.Printf("  - { name: Rill-%s, type: socks5, server: %s, port: %s, udp: true }\n", n, h, p)
		}
	} else {
		h, p, _ := net.SplitHostPort(addr)
		fmt.Printf("  - { name: Rill, type: socks5, server: %s, port: %s, udp: true }\n", h, p)
	}
}

func ttyUpdateKind() update.ClientKind {
	if defaultTTYMode {
		return update.KindTTY
	}
	return update.KindDesktopGUI
}

func ttyActiveProxyAddr(settings AppSettings) string {
	if meta, running := getDaemonStatus(); running && meta.Listen != "" && !meta.Settings.SocksOnly {
		return meta.Listen
	}
	return ""
}

func checkTTYUpdate(ctx context.Context, mgr *AppManager) (*update.ReleaseInfo, error) {
	proxyAddr := mgr.activeHTTPProxyAddr()
	if proxyAddr == "" {
		mgr.mu.Lock()
		st := mgr.settings
		mgr.mu.Unlock()
		proxyAddr = ttyActiveProxyAddr(st)
	}
	return update.Check(ctx, update.Options{
		Kind:           ttyUpdateKind(),
		CurrentVersion: update.CurrentVersion,
		ProxyAddr:      proxyAddr,
	})
}

func ttyCheckAndDownloadUpdate(mgr *AppManager, readLine func(string) (string, bool), onFound func(*update.ReleaseInfo)) {
	fmt.Printf("\n正在扫描 GitHub Release 更新（当前版本 %s）...\n", update.CurrentVersion)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	info, err := checkTTYUpdate(ctx, mgr)
	cancel()
	if err != nil {
		fmt.Printf("检查更新失败：%v\n", err)
		return
	}
	if !info.HasUpdate {
		fmt.Printf("当前已是最新版本 (%s)。\n", info.CurrentVersion)
		return
	}
	if onFound != nil {
		onFound(info)
	}

	fmt.Printf("\n发现新版本: %s（当前 %s）\n", info.LatestVersion, info.CurrentVersion)
	if info.AssetName != "" {
		fmt.Printf("匹配文件  : %s (%s)\n", info.AssetName, update.FormatSize(info.AssetSize))
	}
	fmt.Printf("下载地址  : %s\n", info.DownloadURL)
	if info.Notes != "" {
		fmt.Printf("\n更新说明:\n%s\n", info.Notes)
	}

	fmt.Println("\n  [1] 直接从 GitHub 下载到当前目录")
	fmt.Println("  [2] 忽略此版本（不再提示）")
	fmt.Println("  [0] 返回主菜单")
	ans, ok := readLine("请选择 [0-2]: ")
	if !ok {
		return
	}
	switch ans {
	case "1":
		name := info.AssetName
		if name == "" {
			name = update.MatchAssetName(ttyUpdateKind(), runtime.GOOS, runtime.GOARCH)
		}
		dst := filepath.Join(".", name)
		mgr.mu.Lock()
		st := mgr.settings
		mgr.mu.Unlock()
		proxyAddr := mgr.activeHTTPProxyAddr()
		if proxyAddr == "" {
			proxyAddr = ttyActiveProxyAddr(st)
		}
		fmt.Printf("正在从 GitHub 下载到 %s ...\n", dst)
		dlCtx, dlCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		lastPct := -1
		derr := update.DownloadAsset(dlCtx, info.DownloadURL, dst, proxyAddr, func(got, total int64) {
			if total > 0 {
				pct := int(got * 100 / total)
				if pct >= lastPct+10 || pct == 100 {
					lastPct = pct
					fmt.Printf("\r下载进度: %d%% (%s / %s)", pct, update.FormatSize(got), update.FormatSize(total))
				}
			}
		})
		dlCancel()
		fmt.Println()
		if derr != nil {
			fmt.Printf("下载失败：%v\n", derr)
			return
		}
		fmt.Printf("下载完成：%s\n如需替换当前程序，请先停止后台代理后覆盖原可执行文件。\n", dst)
	case "2":
		mgr.IgnoreUpdate(info.LatestVersion)
		if onFound != nil {
			onFound(nil)
		}
		fmt.Printf("已忽略版本 %s。\n", info.LatestVersion)
	}
}

func handleTTYUpdateSubcommand(args []string, settings AppSettings) error {
	doDownload := false
	doIgnore := false
	for _, a := range args {
		switch strings.TrimSpace(a) {
		case "-download", "--download", "download":
			doDownload = true
		case "-ignore", "--ignore", "ignore":
			doIgnore = true
		}
	}
	proxyAddr := ttyActiveProxyAddr(settings)
	fmt.Printf("正在扫描 GitHub Release 更新（当前版本 %s）...\n", update.CurrentVersion)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	info, err := update.Check(ctx, update.Options{
		Kind:           ttyUpdateKind(),
		CurrentVersion: update.CurrentVersion,
		ProxyAddr:      proxyAddr,
	})
	cancel()
	if err != nil {
		return err
	}
	if !info.HasUpdate {
		fmt.Printf("当前已是最新版本 (%s)。\n", info.CurrentVersion)
		return nil
	}
	fmt.Printf("发现新版本: %s（当前 %s）\n", info.LatestVersion, info.CurrentVersion)
	fmt.Printf("下载地址  : %s\n", info.DownloadURL)
	if doIgnore {
		prefs, _ := loadGUIPrefs()
		prefs.IgnoredUpdate = info.LatestVersion
		if err := saveGUIPrefs(prefs); err != nil {
			return err
		}
		fmt.Printf("已忽略版本 %s。\n", info.LatestVersion)
		return nil
	}
	if doDownload {
		name := info.AssetName
		if name == "" {
			name = update.MatchAssetName(ttyUpdateKind(), runtime.GOOS, runtime.GOARCH)
		}
		dst := filepath.Join(".", name)
		fmt.Printf("正在从 GitHub 下载到 %s ...\n", dst)
		dlCtx, dlCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer dlCancel()
		if err := update.DownloadAsset(dlCtx, info.DownloadURL, dst, proxyAddr, nil); err != nil {
			return err
		}
		fmt.Printf("下载完成：%s\n", dst)
	}
	return nil
}
