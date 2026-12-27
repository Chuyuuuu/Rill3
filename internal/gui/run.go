package gui

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"runtime/debug"
)

func Run() {
	// Keep desktop client RAM under 50 MiB resident and promptly return burst
	// sync.Pool buffers to OS (respecting explicit GOGC / GOMEMLIMIT overrides).
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(35)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(48 << 20)
	}

	cfgPath := flag.String("c", "", "path to single/multi-node JSON config file")
	listen := flag.String("listen", "127.0.0.1:18780", "default mixed SOCKS5+HTTP proxy listen address")
	allowLAN := flag.Bool("lan", false, "allow binding non-loopback proxy listen addresses")
	socksOnly := flag.Bool("socks-only", false, "disable HTTP/HTTPS auto-detection on proxy port")
	modeFlag := flag.String("mode", "single", "run mode: single or all")
	nodeFlag := flag.String("node", "", "override active node name")
	autoConnect := flag.Bool("connect", false, "automatically connect active node on startup")
	silentFlag := flag.Bool("silent", false, "start silently in menu bar / system tray without showing main window")
	mihomoFlag := flag.Bool("mihomo", false, "enable Mihomo companion mode (all nodes + local YAML subscription)")
	mihomoSubFlag := flag.String("mihomo-sub", defaultMihomoSubAddr, "local loopback address for Mihomo YAML subscription server")
	ttyMode := flag.Bool("tty", false, "run interactive numbered TTY menu in terminal")
	daemonMode := flag.Bool("daemon", false, "run headless proxy daemon in background")
	flag.Parse()

	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	prefs, hasPrefs := loadGUIPrefs()
	settings := AppSettings{
		Listen:          *listen,
		AllowLAN:        *allowLAN,
		SocksOnly:       *socksOnly,
		Mode:            *modeFlag,
		MihomoCompanion: *mihomoFlag,
		MihomoSubAddr:   *mihomoSubFlag,
	}
	if hasPrefs {
		if !explicit["listen"] && prefs.Settings.Listen != "" {
			settings.Listen = prefs.Settings.Listen
		}
		if !explicit["lan"] {
			settings.AllowLAN = prefs.Settings.AllowLAN
		}
		if !explicit["socks-only"] {
			settings.SocksOnly = prefs.Settings.SocksOnly
		}
		if !explicit["mode"] && (prefs.Settings.Mode == "single" || prefs.Settings.Mode == "all") {
			settings.Mode = prefs.Settings.Mode
		}
		if !explicit["mihomo"] {
			settings.MihomoCompanion = prefs.Settings.MihomoCompanion
		}
		if !explicit["mihomo-sub"] && prefs.Settings.MihomoSubAddr != "" {
			settings.MihomoSubAddr = prefs.Settings.MihomoSubAddr
		}
		settings.SilentStart = prefs.Settings.SilentStart
	}
	if settings.Mode != "single" && settings.Mode != "all" {
		settings.Mode = "single"
	}
	if settings.MihomoSubAddr == "" {
		settings.MihomoSubAddr = defaultMihomoSubAddr
	}

	resolvedCfg := expandHomePath(*cfgPath)
	if resolvedCfg == "" && hasPrefs && prefs.ConfigPath != "" {
		if st, err := os.Stat(prefs.ConfigPath); err == nil && !st.IsDir() {
			resolvedCfg = prefs.ConfigPath
		}
	}
	if resolvedCfg == "" {
		resolvedCfg = findDefaultConfig()
	}

	// Non-interactive CLI subcommands (e.g. `rill-tty start|stop|status|autostart ...`)
	if len(flag.Args()) > 0 {
		if handled, err := handleCLISubcommand(flag.Args(), resolvedCfg, *nodeFlag, settings); handled {
			if err != nil {
				fmt.Fprintf(os.Stderr, "错误: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	// Headless background daemon mode (invoked by TTY menu, systemd/crontab, or Linux -silent)
	if *daemonMode || (*silentFlag && runtime.GOOS == "linux") {
		if err := runDaemonMode(resolvedCfg, *nodeFlag, settings); err != nil {
			log.Fatalf("daemon exited with error: %v", err)
		}
		return
	}

	// Interactive numbered TTY menu (explicit -tty, ttyonly build, or headless Linux TTY)
	if *ttyMode || shouldAutoTTY(false, false) {
		logs := newLogBuffer(200, io.Discard)
		log.SetOutput(logs)
		mgr := newAppManager(resolvedCfg, settings, logs)
		if hasPrefs {
			if prefs.DarkTheme != nil {
				mgr.darkTheme = prefs.DarkTheme
			}
			mgr.ignoredUpdate = prefs.IgnoredUpdate
		}
		if *nodeFlag != "" {
			mgr.mu.Lock()
			if _, ok := mgr.bundle.Nodes[*nodeFlag]; ok {
				mgr.bundle.Active = *nodeFlag
			}
			mgr.mu.Unlock()
		}
		if err := runTTYMenu(mgr); err != nil {
			fmt.Fprintf(os.Stderr, "TTY 菜单错误: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if ensureSingleInstance() {
		return
	}

	logs := newLogBuffer(400, os.Stderr)
	log.SetOutput(logs)
	log.SetFlags(log.Ldate | log.Ltime)

	mgr := newAppManager(resolvedCfg, settings, logs)
	if hasPrefs {
		if prefs.DarkTheme != nil {
			mgr.darkTheme = prefs.DarkTheme
		}
		mgr.ignoredUpdate = prefs.IgnoredUpdate
	}
	if *nodeFlag != "" {
		mgr.mu.Lock()
		if _, ok := mgr.bundle.Nodes[*nodeFlag]; ok {
			mgr.bundle.Active = *nodeFlag
		}
		mgr.mu.Unlock()
	}

	startSilent := *silentFlag
	runNativeGUI(mgr, *autoConnect, startSilent)
}
