//go:build !ttyonly

package gui

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"gioui.org/app"
	"gioui.org/io/clipboard"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

//go:embed assets/rill-256.png
var embeddedRillIconPNG []byte

type uiTab uint8

const (
	tabProxy uiTab = iota
	tabLogs
	tabSettings
)

type modalKind uint8

const (
	modalNone modalKind = iota
	modalImport
	modalEdit
	modalExport
	modalConfirmDelete
	modalConfirmQuit
	modalPickPath
)

type nodeRowWidgets struct {
	row    widget.Clickable
	probe  widget.Clickable
	share  widget.Clickable
	edit   widget.Clickable
	delete widget.Clickable
}

type guiApp struct {
	mgr    *AppManager
	win    *app.Window
	th     *material.Theme
	dark   bool
	pal    md3Palette
	tab    uiTab
	logoOp paint.ImageOp

	quittingMu sync.Mutex
	quitting   bool
	quitOnce   sync.Once
	cancelCtx  context.CancelFunc

	// Navigation buttons
	navProxy    widget.Clickable
	navLogs     widget.Clickable
	navSettings widget.Clickable
	themeBtn    widget.Clickable
	quitBtn     widget.Clickable

	// Proxy view widgets
	proxyScroll widget.List
	connectBtn  widget.Clickable
	copyAddrBtn widget.Clickable
	sysProxySw  widget.Clickable
	probeAllBtn widget.Clickable
	importBtn   widget.Clickable
	addNodeBtn  widget.Clickable
	emptyImpBtn widget.Clickable
	nodeClicks  map[string]*nodeRowWidgets

	// Logs view widgets
	logScroll    widget.List
	clearLogsBtn widget.Clickable

	// Settings view widgets
	settingsScroll  widget.List
	pickConfigBtn   widget.Clickable
	listenEd        widget.Editor
	listenSynced    string
	saveListenBtn   widget.Clickable
	modeSingleBtn   widget.Clickable
	modeAllBtn      widget.Clickable
	allowLANSw      widget.Clickable
	socksOnlySw     widget.Clickable
	copyEnvBtn      widget.Clickable
	copyMihomoBtn   widget.Clickable

	// Modals state
	modal           modalKind
	scrimClick      widget.Clickable
	modalScroll     widget.List
	modalCancelBtn  widget.Clickable
	modalPrimaryBtn widget.Clickable
	modalAuxBtn     widget.Clickable

	// Import modal
	impNameEd    widget.Editor
	impPayloadEd widget.Editor

	// Edit modal
	editOldName  string
	editShowAdv  bool
	editAdvBtn   widget.Clickable
	editElastic  bool
	editElastSw  widget.Clickable
	edName       widget.Editor
	edServer     widget.Editor
	edAlternate  widget.Editor
	edReality    widget.Editor
	edClientKey  widget.Editor
	edServerPub  widget.Editor
	edListen     widget.Editor
	edSNI        widget.Editor
	edCover      widget.Editor
	edTcpRail    widget.Editor
	edStealth    widget.Editor
	edLanes      widget.Editor
	edInitial    widget.Editor
	edMax        widget.Editor
	edTarget     widget.Editor
	edPSK        widget.Editor
	edIdentity   widget.Editor

	// Export modal
	exportTitle string
	exportURI   string
	exportJSON  string

	// Confirm / Path modal
	confirmTarget string
	pathEd        widget.Editor

	// Snackbar
	snackMu    sync.Mutex
	snackMsg   string
	snackUntil time.Time
}

func runNativeGUI(mgr *AppManager, autoConnect bool) {
	registerDesktopIntegration(embeddedRillIconPNG)

	ctx, cancel := context.WithCancel(context.Background())
	go mgr.startSampler(ctx)

	dark := false
	if mgr.darkTheme != nil {
		dark = *mgr.darkTheme
	}
	pal := md3Light
	if dark {
		pal = md3Dark
	}

	g := &guiApp{
		mgr:        mgr,
		th:         newMD3MaterialTheme(pal),
		dark:       dark,
		pal:        pal,
		tab:        tabProxy,
		cancelCtx:  cancel,
		nodeClicks: make(map[string]*nodeRowWidgets),
	}
	g.proxyScroll.Axis = layout.Vertical
	g.logScroll.Axis = layout.Vertical
	g.logScroll.ScrollToEnd = true
	g.settingsScroll.Axis = layout.Vertical
	g.modalScroll.Axis = layout.Vertical
	g.listenEd.SingleLine = true
	g.listenEd.Submit = true
	g.impNameEd.SingleLine = true
	g.pathEd.SingleLine = true
	g.pathEd.Submit = true
	for _, ed := range []*widget.Editor{
		&g.edName, &g.edServer, &g.edAlternate, &g.edReality,
		&g.edClientKey, &g.edServerPub, &g.edListen, &g.edSNI,
		&g.edCover, &g.edTcpRail, &g.edStealth, &g.edLanes,
		&g.edInitial, &g.edMax, &g.edTarget, &g.edPSK, &g.edIdentity,
	} {
		ed.SingleLine = true
	}

	if img, err := png.Decode(bytes.NewReader(embeddedRillIconPNG)); err == nil {
		g.logoOp = paint.NewImageOp(img)
		g.logoOp.Filter = paint.FilterLinear
	}

	if autoConnect && len(mgr.BuildState().Nodes) > 0 {
		go func() { _ = mgr.Connect("", mgr.settings.Mode) }()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		g.shutdown()
	}()

	go func() {
		w := new(app.Window)
		w.Option(
			app.Title("Rill"),
			app.Size(unit.Dp(980), unit.Dp(660)),
			app.MinSize(unit.Dp(760), unit.Dp(520)),
		)
		g.win = w
		mgr.SetOnChange(func() {
			if g.win != nil {
				g.win.Invalidate()
			}
			notifyNativeTrayState(mgr)
		})
		startNativeTray(mgr, func() { g.showWindow() }, func() { g.shutdown() })

		if err := g.loop(w); err != nil {
			fmt.Fprintf(os.Stderr, "GUI error: %v\n", err)
		}
		g.cleanup()
		os.Exit(0)
	}()

	app.Main()
}

func (g *guiApp) isQuitting() bool {
	g.quittingMu.Lock()
	defer g.quittingMu.Unlock()
	return g.quitting
}

func (g *guiApp) showWindow() {
	showNativeWindow()
	if g.win != nil {
		g.win.Invalidate()
	}
}

func (g *guiApp) cleanup() {
	g.quitOnce.Do(func() {
		g.cancelCtx()
		stopNativeTray()
		g.mgr.Disconnect()
	})
}

func (g *guiApp) shutdown() {
	g.quittingMu.Lock()
	g.quitting = true
	g.quittingMu.Unlock()
	g.cleanup()
	os.Exit(0)
}

func (g *guiApp) showSnack(msg string) {
	g.snackMu.Lock()
	g.snackMsg = msg
	g.snackUntil = time.Now().Add(2600 * time.Millisecond)
	g.snackMu.Unlock()
	if g.win != nil {
		g.win.Invalidate()
	}
	go func() {
		time.Sleep(2700 * time.Millisecond)
		if g.win != nil {
			g.win.Invalidate()
		}
	}()
}

func (g *guiApp) currentSnack() string {
	g.snackMu.Lock()
	defer g.snackMu.Unlock()
	if g.snackMsg != "" && time.Now().Before(g.snackUntil) {
		return g.snackMsg
	}
	return ""
}

func (g *guiApp) copyText(gtx layout.Context, txt, label string) {
	gtx.Execute(clipboard.WriteCmd{
		Type: "application/text",
		Data: io.NopCloser(strings.NewReader(txt)),
	})
	g.showSnack("已复制" + label)
}

func (g *guiApp) toggleTheme() {
	g.dark = !g.dark
	if g.dark {
		g.pal = md3Dark
	} else {
		g.pal = md3Light
	}
	applyMD3ToTheme(g.th, g.pal)
	g.mgr.SetDarkThemePref(g.dark)
}

func (g *guiApp) getNodeWidgets(name string) *nodeRowWidgets {
	w, ok := g.nodeClicks[name]
	if !ok {
		w = &nodeRowWidgets{}
		g.nodeClicks[name] = w
	}
	return w
}

func (g *guiApp) loop(w *app.Window) error {
	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case app.DestroyEvent:
			return e.Err
		case *app.ClosingEvent:
			if hasNativeTray() && !g.isQuitting() {
				e.Abort()
				hideNativeWindow()
			}
		case app.ViewEvent:
			handleNativeViewEvent(e)
		case app.FrameEvent:
			gtx := app.NewContext(&ops, e)
			g.layout(gtx)
			e.Frame(gtx.Ops)
		}
	}
}

func (g *guiApp) layout(gtx layout.Context) layout.Dimensions {
	state := g.mgr.BuildState()
	g.handleGlobalEvents(gtx, state)

	fillBackground(gtx, g.pal.Bg)

	// Main horizontal shell: Navigation Drawer + Content Area
	dims := layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.layoutDrawer(gtx)
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return g.layoutContent(gtx, state)
		}),
	)

	// Modal dialog overlay
	if g.modal != modalNone {
		g.layoutModal(gtx, state)
	}

	// MD3 bottom-center snackbar
	if msg := g.currentSnack(); msg != "" {
		g.layoutSnackbar(gtx, msg)
	}

	return dims
}

func (g *guiApp) handleGlobalEvents(gtx layout.Context, state stateResponse) {
	if g.navProxy.Clicked(gtx) {
		g.tab = tabProxy
	}
	if g.navLogs.Clicked(gtx) {
		g.tab = tabLogs
	}
	if g.navSettings.Clicked(gtx) {
		g.tab = tabSettings
	}
	if g.themeBtn.Clicked(gtx) {
		g.toggleTheme()
	}
	if g.quitBtn.Clicked(gtx) {
		g.modal = modalConfirmQuit
	}

	if g.connectBtn.Clicked(gtx) {
		if state.Connected {
			go func() {
				g.mgr.Disconnect()
				g.showSnack("已断开连接")
			}()
		} else {
			active := state.ActiveNode
			mode := state.Settings.Mode
			go func() {
				if err := g.mgr.Connect(active, mode); err != nil {
					g.showSnack(err.Error())
				} else {
					g.showSnack("已连接")
				}
			}()
		}
	}

	if g.sysProxySw.Clicked(gtx) {
		next := !state.SysProxyOn
		go func() {
			if err := g.mgr.SetSystemProxy(next); err != nil {
				g.showSnack(err.Error())
			} else if next {
				g.showSnack("已开启系统代理")
			} else {
				g.showSnack("已关闭系统代理")
			}
		}()
	}

	if g.copyAddrBtn.Clicked(gtx) {
		addr := state.ActiveListen
		if addr == "" {
			addr = state.Settings.Listen
		}
		if addr == "" {
			addr = "127.0.0.1:18780"
		}
		g.copyText(gtx, addr, "代理地址")
	}

	if g.probeAllBtn.Clicked(gtx) {
		g.showSnack("正在测速...")
		go func() {
			g.mgr.ProbeAll()
			g.showSnack("测速完成")
		}()
	}

	if g.importBtn.Clicked(gtx) || g.emptyImpBtn.Clicked(gtx) {
		g.openImportModal()
	}
	if g.addNodeBtn.Clicked(gtx) {
		g.openEditModal("", nil)
	}
	if g.clearLogsBtn.Clicked(gtx) {
		g.mgr.logs.Clear()
	}

	if g.pickConfigBtn.Clicked(gtx) {
		curPath := state.ConfigPath
		go g.triggerConfigPick(curPath)
	}

	if g.modeSingleBtn.Clicked(gtx) && state.Settings.Mode != "single" {
		next := state.Settings
		next.Mode = "single"
		go g.applySettings(next)
	}
	if g.modeAllBtn.Clicked(gtx) && state.Settings.Mode != "all" {
		next := state.Settings
		next.Mode = "all"
		go g.applySettings(next)
	}
	if g.allowLANSw.Clicked(gtx) {
		next := state.Settings
		next.AllowLAN = !next.AllowLAN
		go g.applySettings(next)
	}
	if g.socksOnlySw.Clicked(gtx) {
		next := state.Settings
		next.SocksOnly = !next.SocksOnly
		go g.applySettings(next)
	}

	if state.Settings.Listen != g.listenSynced && !gtx.Focused(&g.listenEd) {
		g.listenEd.SetText(state.Settings.Listen)
		g.listenSynced = state.Settings.Listen
	}
	submitListen := g.saveListenBtn.Clicked(gtx)
	for {
		ev, ok := g.listenEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submitListen = true
		}
	}
	if submitListen {
		next := state.Settings
		next.Listen = strings.TrimSpace(g.listenEd.Text())
		if next.Listen == "" {
			next.Listen = "127.0.0.1:18780"
		}
		g.listenSynced = next.Listen
		go g.applySettings(next)
	}

	if g.copyEnvBtn.Clicked(gtx) {
		g.copyText(gtx, buildEnvSnippet(state), "环境变量")
	}
	if g.copyMihomoBtn.Clicked(gtx) {
		g.copyText(gtx, buildMihomoSnippet(state), "Mihomo 配置")
	}
}

func (g *guiApp) applySettings(next AppSettings) {
	if err := g.mgr.UpdateSettings(next); err != nil {
		g.showSnack(err.Error())
		return
	}
	g.showSnack("设置已应用")
}

func (g *guiApp) triggerConfigPick(curPath string) {
	initDir := rillConfigDir()
	if curPath != "" {
		initDir = filepath.Dir(curPath)
	}
	picked, err := pickConfigFile(initDir)
	if err != nil {
		if errors.Is(err, errPickerUnavailable) {
			g.pathEd.SetText(curPath)
			g.modal = modalPickPath
			if g.win != nil {
				g.win.Invalidate()
			}
			return
		}
		g.showSnack(err.Error())
		return
	}
	if picked == "" {
		return
	}
	if err := g.mgr.SwitchConfigFile(picked); err != nil {
		g.showSnack(err.Error())
		return
	}
	g.showSnack("已自动应用配置：" + filepath.Base(picked))
}

func (g *guiApp) layoutDrawer(gtx layout.Context) layout.Dimensions {
	w := gtx.Dp(224)
	gtx.Constraints.Min.X = w
	gtx.Constraints.Max.X = w
	fillBackground(gtx, g.pal.DrawerBg)

	return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(16), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Brand header with embedded Rill 3-wave icon
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(20), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							sz := gtx.Dp(34)
							rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(sz, sz)}, gtx.Dp(9))
							stack := rr.Push(gtx.Ops)
							if g.logoOp.Size().X > 0 {
								im := widget.Image{Src: g.logoOp, Fit: widget.Cover}
								im.Layout(layout.Context{
									Ops:         gtx.Ops,
									Constraints: layout.Exact(image.Pt(sz, sz)),
									Metric:      gtx.Metric,
								})
							} else {
								paint.FillShape(gtx.Ops, g.pal.Primary, clip.Rect{Max: image.Pt(sz, sz)}.Op())
							}
							stack.Pop()
							return layout.Dimensions{Size: image.Pt(sz, sz)}
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, "Rill", unit.Sp(19), g.pal.OnSurface, fontMedium)
						}),
					)
				})
			}),

			// Navigation items
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return navDrawerItem(gtx, g.th, g.pal, &g.navProxy, icoGlobe, "代理", g.tab == tabProxy)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return navDrawerItem(gtx, g.th, g.pal, &g.navLogs, icoLog, "日志", g.tab == tabLogs)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return navDrawerItem(gtx, g.th, g.pal, &g.navSettings, icoSettings, "设置", g.tab == tabSettings)
			}),

			layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
				return layout.Dimensions{Size: gtx.Constraints.Min}
			}),

			// Drawer footer: theme toggle + safe quit
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					themeIco := icoMoon
					if g.dark {
						themeIco = icoSun
					}
					return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return iconCircleButton(gtx, g.pal, &g.themeBtn, themeIco, unit.Dp(36), g.pal.OnSurfaceVariant, g.pal.Hover)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return iconCircleButton(gtx, g.pal, &g.quitBtn, icoPower, unit.Dp(36), g.pal.OnSurfaceVariant, g.pal.ErrorContainer)
						}),
					)
				})
			}),
		)
	})
}

func (g *guiApp) layoutContent(gtx layout.Context, state stateResponse) layout.Dimensions {
	return layout.Inset{Top: unit.Dp(28), Bottom: unit.Dp(28), Left: unit.Dp(32), Right: unit.Dp(32)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		// Center content column with max width 780dp for calm MD3 breathing room
		maxW := gtx.Dp(780)
		if gtx.Constraints.Max.X > maxW {
			pad := (gtx.Constraints.Max.X - maxW) / 2
			return layout.Inset{Left: unit.Dp(float32(pad) / gtx.Metric.PxPerDp), Right: unit.Dp(float32(pad) / gtx.Metric.PxPerDp)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return g.layoutActiveTab(gtx, state)
			})
		}
		return g.layoutActiveTab(gtx, state)
	})
}

func (g *guiApp) layoutActiveTab(gtx layout.Context, state stateResponse) layout.Dimensions {
	switch g.tab {
	case tabLogs:
		return g.layoutLogsTab(gtx)
	case tabSettings:
		return g.layoutSettingsTab(gtx, state)
	default:
		return g.layoutProxyTab(gtx, state)
	}
}

func (g *guiApp) layoutSnackbar(gtx layout.Context, msg string) {
	layout.S.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Bottom: unit.Dp(24)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return roundedCard(gtx, unit.Dp(12), g.pal.SnackbarBg, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(11), Bottom: unit.Dp(11), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return labelSingleLine(gtx, g.th, msg, unit.Sp(13.5), g.pal.SnackbarFg, fontRegular)
				})
			})
		})
	})
}

func buildEnvSnippet(s stateResponse) string {
	addr := s.ActiveListen
	if addr == "" {
		addr = s.Settings.Listen
	}
	if addr == "" {
		addr = "127.0.0.1:18780"
	}
	return fmt.Sprintf("export http_proxy=http://%s\nexport https_proxy=http://%s\nexport all_proxy=socks5h://%s", addr, addr, addr)
}

func buildMihomoSnippet(s stateResponse) string {
	addr := s.ActiveListen
	if addr == "" {
		addr = s.Settings.Listen
	}
	if addr == "" {
		addr = "127.0.0.1:18780"
	}
	if s.Settings.Mode == "all" && len(s.Nodes) > 0 {
		var sb strings.Builder
		sb.WriteString("proxies:\n")
		for _, n := range s.Nodes {
			a := n.ListenAddr
			if a == "" {
				a = n.Config.Listen
			}
			if a == "" {
				a = "127.0.0.1:18780"
			}
			idx := strings.LastIndex(a, ":")
			h, p := a, ""
			if idx > 0 {
				h, p = a[:idx], a[idx+1:]
			}
			fmt.Fprintf(&sb, "  - { name: Rill-%s, type: socks5, server: %s, port: %s, udp: true }\n", n.Name, h, p)
		}
		return strings.TrimRight(sb.String(), "\n")
	}
	idx := strings.LastIndex(addr, ":")
	h, p := addr, ""
	if idx > 0 {
		h, p = addr[:idx], addr[idx+1:]
	}
	return fmt.Sprintf("proxies:\n  - { name: Rill, type: socks5, server: %s, port: %s, udp: true }", h, p)
}
