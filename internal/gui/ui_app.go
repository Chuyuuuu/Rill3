//go:build !ttyonly

package gui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"gioui.org/app"
	"gioui.org/io/clipboard"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

type uiTab uint8

const (
	tabProxy uiTab = iota
	tabSubscriptions
	tabTraffic
	tabLogs
	tabSettings
)

type modalKind uint8

const (
	modalNone modalKind = iota
	modalImport
	modalAddSub
	modalEdit
	modalExport
	modalConfirmDelete
	modalConfirmDeleteSub
	modalConfirmQuit
	modalConfirmClearTraffic
	modalPickPath
	modalUpdate
)

type subRowWidgets struct {
	refresh widget.Clickable
	delete  widget.Clickable
}

type nodeRowWidgets struct {
	row    widget.Clickable
	probe  widget.Clickable
	share  widget.Clickable
	edit   widget.Clickable
	delete widget.Clickable
}

type guiApp struct {
	mgr          *AppManager
	winMu        sync.Mutex
	win          *app.Window
	winRun       bool
	winClosing   bool
	reopenWanted bool
	th           *material.Theme
	dark   bool
	pal    md3Palette
	tab    uiTab
	logoOp paint.ImageOp

	// MD3 Animations
	themeAnim  animFloat
	navAnim    animFloat
	tabAnim    animFloat
	connAnim   animFloat
	modalAnim  animFloat
	snackAnim  animFloat
	modalShown modalKind

	quittingMu sync.Mutex
	quitting   bool
	quitOnce   sync.Once
	cancelCtx  context.CancelFunc

	// Navigation buttons
	navProxy    widget.Clickable
	navSubs     widget.Clickable
	navTraffic  widget.Clickable
	navLogs     widget.Clickable
	navSettings widget.Clickable
	themeBtn    widget.Clickable
	quitBtn     widget.Clickable

	// Subscriptions view widgets
	subScroll        widget.List
	subAddBtn        widget.Clickable
	subRefreshAllBtn widget.Clickable
	subEmptyAddBtn   widget.Clickable
	subClicks        map[string]*subRowWidgets
	subBusyMu        sync.Mutex
	subBusy          bool

	// Proxy view widgets
	proxyScroll widget.List
	connectBtn  widget.Clickable
	copyAddrBtn widget.Clickable
	sysProxySw  animatedSwitch
	probeAllBtn widget.Clickable
	importBtn   widget.Clickable
	addNodeBtn  widget.Clickable
	emptyImpBtn widget.Clickable
	nodeClicks  map[string]*nodeRowWidgets

	// Traffic view widgets
	trafficScroll    widget.List
	trafficRange     TrafficRange
	trafficRangeBtns [4]widget.Clickable
	trafficSegAnim   segmentedControlState
	trafficClearBtn  widget.Clickable
	trafficCopyBtn   widget.Clickable
	trafficChartTag  struct{}
	trafficHoverIdx  int
	trafficAnim      animFloat
	trafficNow       func() time.Time

	// Logs view widgets
	logScroll    widget.List
	clearLogsBtn widget.Clickable

	// Settings view widgets
	settingsScroll   widget.List
	pickConfigBtn    widget.Clickable
	listenEd         widget.Editor
	listenSynced     string
	saveListenBtn    widget.Clickable
	modeSingleBtn    widget.Clickable
	modeAllBtn       widget.Clickable
	modeSegAnim      segmentedControlState
	allowLANSw       animatedSwitch
	socksOnlySw      animatedSwitch
	tcpFallbackSw    animatedSwitch
	multihomeSw      animatedSwitch
	refreshIfacesBtn widget.Clickable
	ifacesEd         widget.Editor
	ifacesSynced     string
	saveIfacesBtn    widget.Clickable
	ifaceClicks      map[string]*widget.Clickable
	multihomeBlurTag struct{}
	mihomoCompSw     animatedSwitch
	importClashBtn   widget.Clickable
	copySubURLBtn    widget.Clickable
	copyProvURLBtn   widget.Clickable
	autostartSw      animatedSwitch
	autostartMu      sync.Mutex
	autostartOn      bool
	autostartMethod  string
	checkUpdateBtn   widget.Clickable
	copyEnvBtn       widget.Clickable
	copyMihomoBtn    widget.Clickable

	// Update checker state
	updateOnce    sync.Once
	updateMu      sync.Mutex
	updateBusy    bool
	updateInfo    *update.ReleaseInfo
	updatePending bool

	// Modals state
	modal           modalKind
	scrimClick      widget.Clickable
	modalCardTag    struct{}
	settingsBlurTag struct{}
	mihomoBlurTag   struct{}
	bgClickTag      struct{}
	modalScroll     widget.List
	modalCancelBtn  widget.Clickable
	modalPrimaryBtn widget.Clickable
	modalAuxBtn     widget.Clickable

	// Import modal
	impMode        uint8 // 0 = rill:// or JSON text, 1 = HTTP(S) subscription URL
	impModeRawBtn  widget.Clickable
	impModeSubBtn  widget.Clickable
	impSegAnim     segmentedControlState
	impNameEd      widget.Editor
	impPayloadEd   widget.Editor
	impSubURLEd    widget.Editor
	impSubSaltEd   widget.Editor
	impSaveAsSub   bool
	impSaveAsSubSw animatedSwitch
	impMu          sync.Mutex
	impBusy        bool
	impCloseModal  bool
	impCancel      context.CancelFunc

	// Add / Delete Subscription modals
	subAddNameEd      widget.Editor
	subAddURLEd       widget.Editor
	subAddSaltEd      widget.Editor
	delSubTarget      SubscriptionItem
	delSubRemoveNodes bool
	delSubRemoveSw    animatedSwitch

	// Edit modal
	editOldName  string
	editBaseCfg  *rill.ClientConfig
	editShowAdv  bool
	editAdvBtn   widget.Clickable
	editElastic  bool
	editElastSw  animatedSwitch
	editInsecure bool
	editInsecSw  animatedSwitch
	edName       widget.Editor
	edServer     widget.Editor
	edAlternate  widget.Editor
	edReality    widget.Editor
	edEntries    widget.Editor
	edClientKey  widget.Editor
	edServerPub  widget.Editor
	edListen     widget.Editor
	edSNI        widget.Editor
	edCover      widget.Editor
	edTcpRail    widget.Editor
	edStealth    widget.Editor
	edSplit      widget.Editor
	edLanes      widget.Editor
	edInitial    widget.Editor
	edMax        widget.Editor
	edTarget     widget.Editor
	edMasquePath widget.Editor
	edIfaces     widget.Editor
	edCAFile     widget.Editor
	edPSK        widget.Editor
	edIdentity   widget.Editor

	// Export modal
	exportTitle string
	exportURI   string
	exportJSON  string

	// Confirm / Path modal
	confirmTarget string
	pathEd        widget.Editor

	// Editor focus/hover & scrollbar auto-hide states
	editorAnims map[*widget.Editor]*editorFieldState
	scrollAnims map[*widget.List]*scrollBarFadeState

	// Snackbar
	snackMu          sync.Mutex
	snackMsg         string
	snackUntil       time.Time
	snackSeq         uint64
	snackRenderedSeq uint64
	snackOverModal   bool
}

func runNativeGUI(mgr *AppManager, autoConnect bool, startSilent bool) {
	registerDesktopIntegration(loadBundledIconPNG())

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
		mgr:             mgr,
		dark:            dark,
		pal:             pal,
		tab:             tabProxy,
		cancelCtx:       cancel,
		nodeClicks:      make(map[string]*nodeRowWidgets),
		subClicks:       make(map[string]*subRowWidgets),
		editorAnims:     make(map[*widget.Editor]*editorFieldState),
		trafficHoverIdx: -1,
		impSaveAsSub:    true,
	}
	if dark {
		g.themeAnim.SetImmediate(1)
	} else {
		g.themeAnim.SetImmediate(0)
	}
	g.navAnim.SetImmediate(0)
	g.tabAnim.SetImmediate(1)
	g.trafficAnim.SetImmediate(1)
	g.refreshAutostartCache()

	g.proxyScroll.Axis = layout.Vertical
	g.subScroll.Axis = layout.Vertical
	g.trafficScroll.Axis = layout.Vertical
	g.logScroll.Axis = layout.Vertical
	g.logScroll.ScrollToEnd = true
	g.settingsScroll.Axis = layout.Vertical
	g.modalScroll.Axis = layout.Vertical
	g.listenEd.SingleLine = true
	g.listenEd.Submit = true
	g.ifacesEd.SingleLine = true
	g.ifacesEd.Submit = true
	g.impNameEd.SingleLine = true
	g.impSubURLEd.SingleLine = true
	g.impSubURLEd.Submit = true
	g.impSubSaltEd.SingleLine = true
	g.impSubSaltEd.Submit = true
	g.subAddNameEd.SingleLine = true
	g.subAddURLEd.SingleLine = true
	g.subAddURLEd.Submit = true
	g.subAddSaltEd.SingleLine = true
	g.subAddSaltEd.Submit = true
	g.pathEd.SingleLine = true
	g.pathEd.Submit = true
	for _, ed := range []*widget.Editor{
		&g.edName, &g.edServer, &g.edAlternate, &g.edReality, &g.edEntries,
		&g.edClientKey, &g.edServerPub, &g.edListen, &g.edSNI,
		&g.edCover, &g.edTcpRail, &g.edStealth, &g.edSplit, &g.edLanes,
		&g.edInitial, &g.edMax, &g.edTarget, &g.edMasquePath, &g.edIfaces,
		&g.edCAFile, &g.edPSK, &g.edIdentity,
	} {
		ed.SingleLine = true
	}

	setNativeSilentStartup(startSilent)
	setNativeWindowVisibleCallback(func() {
		g.invalidateForce()
	})

	mgr.SetOnChange(func() {
		g.invalidate()
		notifyNativeTrayState(mgr)
	})
	mgr.SetOnLog(func() {
		g.invalidate()
	})

	// Auto-start Mihomo companion (all nodes + local subscription) or active node on startup
	if mgr.settings.MihomoCompanion && len(mgr.BuildState().Nodes) > 0 {
		go func() {
			if err := mgr.SetMihomoCompanion(true); err != nil {
				g.showSnack(err.Error())
			}
		}()
	} else if (autoConnect || startSilent) && len(mgr.BuildState().Nodes) > 0 {
		go func() { _ = mgr.Connect("", mgr.settings.Mode) }()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		g.shutdown()
	}()

	startNativeTray(mgr, func() { g.showWindow() }, func() { g.shutdown() })

	// Only create & show the GPU window upfront when not launched silently into tray/menubar.
	if !startSilent || !hasNativeTray() {
		g.ensureWindow()
		g.scheduleAutoUpdateCheck()
	}

	app.Main()
}

func (g *guiApp) scheduleAutoUpdateCheck() {
	g.updateOnce.Do(func() {
		go func() {
			time.Sleep(2500 * time.Millisecond)
			g.runUpdateCheck(false)
		}()
	})
}

func (g *guiApp) isUpdateBusy() bool {
	g.updateMu.Lock()
	defer g.updateMu.Unlock()
	return g.updateBusy
}

func (g *guiApp) currentUpdateInfo() *update.ReleaseInfo {
	g.updateMu.Lock()
	defer g.updateMu.Unlock()
	return g.updateInfo
}

func (g *guiApp) consumePendingUpdateModal() bool {
	g.updateMu.Lock()
	defer g.updateMu.Unlock()
	if !g.updatePending || g.updateInfo == nil {
		return false
	}
	g.updatePending = false
	return true
}

func (g *guiApp) runUpdateCheck(manual bool) {
	g.updateMu.Lock()
	if g.updateBusy {
		g.updateMu.Unlock()
		return
	}
	g.updateBusy = true
	g.updateMu.Unlock()
	g.invalidate()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	info, err := g.mgr.CheckUpdate(ctx, update.KindDesktopGUI)
	cancel()

	g.updateMu.Lock()
	g.updateBusy = false
	if err == nil && info != nil && info.HasUpdate {
		ignored := g.mgr.IgnoredUpdate()
		if manual || !strings.EqualFold(info.LatestVersion, ignored) {
			g.updateInfo = info
			g.updatePending = true
		}
	}
	g.updateMu.Unlock()

	if err != nil {
		if manual {
			g.showSnack(err.Error())
		}
		g.invalidate()
		return
	}
	if manual && (info == nil || !info.HasUpdate) {
		g.showSnack("当前已是最新版本 (" + update.CurrentVersion + ")")
	}
	g.invalidate()
}

func (g *guiApp) invalidate() {
	if !isNativeWindowDrawable() {
		return
	}
	g.invalidateForce()
}

func (g *guiApp) invalidateForce() {
	g.winMu.Lock()
	w := g.win
	g.winMu.Unlock()
	if w != nil {
		w.Invalidate()
	}
}

func (g *guiApp) ensureWindow() {
	g.scheduleAutoUpdateCheck()
	g.winMu.Lock()
	if g.winRun {
		if g.winClosing {
			g.reopenWanted = true
		}
		g.winMu.Unlock()
		return
	}
	g.winRun = true
	g.winClosing = false
	g.reopenWanted = false
	g.winMu.Unlock()

	prepareNativeWindowShow()

	go func() {
		if img, err := png.Decode(bytes.NewReader(loadBundledIconPNG())); err == nil {
			opImg := paint.NewImageOp(img)
			opImg.Filter = paint.FilterLinear
			g.logoOp = opImg
		}
		g.th = newMD3MaterialTheme(g.pal)

		w := new(app.Window)
		w.Option(
			app.Title("Rill"),
			app.Size(unit.Dp(980), unit.Dp(660)),
			app.MinSize(unit.Dp(760), unit.Dp(520)),
		)
		g.winMu.Lock()
		g.win = w
		g.winMu.Unlock()

		err := g.loop(w)

		// Release GPU window, shaper, glyph caches, and OpenType font tables when
		// closing to menu bar / system tray so background resident RAM stays low.
		g.winMu.Lock()
		g.win = nil
		g.th = nil
		g.logoOp = paint.ImageOp{}
		g.modal = modalNone
		g.modalShown = modalNone
		g.modalAnim.SetImmediate(0)
		g.trafficHoverIdx = -1
		g.trafficSegAnim.reset()
		g.modeSegAnim.reset()
		g.impSegAnim.reset()
		g.editorAnims = make(map[*widget.Editor]*editorFieldState)
		g.scrollAnims = make(map[*widget.List]*scrollBarFadeState)
		g.winRun = false
		g.winClosing = false
		reopen := g.reopenWanted
		g.reopenWanted = false
		g.cancelImportFetch()
		quitting := g.isQuitting()
		g.winMu.Unlock()

		if hasNativeTray() && !quitting && !reopen {
			releaseAppFontCollection()
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "GUI error: %v\n", err)
		}
		if !hasNativeTray() || quitting {
			g.cleanup()
			os.Exit(0)
		}
		if reopen {
			g.ensureWindow()
			return
		}
		go func() {
			runtime.GC()
			debug.FreeOSMemory()
			trimNativeProcessMemory()
			time.Sleep(150 * time.Millisecond)
			runtime.GC()
			debug.FreeOSMemory()
			trimNativeProcessMemory()
		}()
	}()
}

func (g *guiApp) showWindow() {
	g.winMu.Lock()
	running := g.winRun
	closing := g.winClosing
	if running && closing {
		g.reopenWanted = true
	}
	g.winMu.Unlock()
	if !running {
		g.ensureWindow()
		return
	}
	showNativeWindow()
	if !closing {
		g.invalidateForce()
	}
}

func (g *guiApp) refreshAutostartCache() {
	on, method, _ := autostartStatus()
	g.autostartMu.Lock()
	g.autostartOn = on
	g.autostartMethod = method
	g.autostartMu.Unlock()
}

func (g *guiApp) getAutostartCache() (bool, string) {
	g.autostartMu.Lock()
	defer g.autostartMu.Unlock()
	return g.autostartOn, g.autostartMethod
}

func (g *guiApp) isQuitting() bool {
	g.quittingMu.Lock()
	defer g.quittingMu.Unlock()
	return g.quitting
}

func (g *guiApp) cleanup() {
	g.quitOnce.Do(func() {
		g.cancelImportFetch()
		g.cancelCtx()
		stopNativeTray()
		g.mgr.StopMihomoSub()
		g.mgr.Disconnect()
		g.mgr.FlushTrafficStats()
	})
}

func (g *guiApp) isImportBusy() bool {
	g.impMu.Lock()
	defer g.impMu.Unlock()
	return g.impBusy
}

func (g *guiApp) consumeImportClose() bool {
	g.impMu.Lock()
	defer g.impMu.Unlock()
	if !g.impCloseModal {
		return false
	}
	g.impCloseModal = false
	return true
}

func (g *guiApp) cancelImportFetch() {
	g.impMu.Lock()
	cancel := g.impCancel
	g.impBusy = false
	g.impCloseModal = false
	g.impCancel = nil
	g.impMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func formatImportedSnack(added []string) string {
	if len(added) > 4 {
		return fmt.Sprintf("已导入 %d 个节点（%s 等）", len(added), strings.Join(added[:3], "、"))
	}
	return "已导入 " + strings.Join(added, "、")
}

func (g *guiApp) startSubscriptionImport(rawURL, customName, userSalt string, saveAsSub bool) {
	ctx, cancel := context.WithTimeout(context.Background(), subscriptionHTTPTimeout)
	g.impMu.Lock()
	if g.impBusy {
		g.impMu.Unlock()
		cancel()
		return
	}
	g.impBusy = true
	g.impCloseModal = false
	g.impCancel = cancel
	g.impMu.Unlock()

	g.invalidate()
	go func() {
		var added []string
		var err error
		if saveAsSub {
			_, added, err = g.mgr.AddSubscription(ctx, customName, rawURL, userSalt)
		} else {
			added, err = g.mgr.importSubscriptionURL(ctx, rawURL, customName, userSalt)
		}
		g.impMu.Lock()
		stillActive := g.impCancel != nil
		g.impBusy = false
		g.impCancel = nil
		if stillActive && err == nil {
			g.impCloseModal = true
		}
		g.impMu.Unlock()
		cancel()

		if !stillActive || errors.Is(err, context.Canceled) {
			g.invalidate()
			return
		}
		if err != nil {
			g.showSnack(err.Error())
			return
		}
		g.mgr.notifyChange()
		g.showSnack(formatImportedSnack(added))
	}()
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
	g.snackSeq++
	g.snackMu.Unlock()
	g.invalidate()
	go func() {
		time.Sleep(2650 * time.Millisecond)
		g.invalidate()
		time.Sleep(250 * time.Millisecond)
		g.invalidate()
	}()
}

func (g *guiApp) snackState() (msg string, visible bool, seq uint64) {
	g.snackMu.Lock()
	defer g.snackMu.Unlock()
	if g.snackMsg == "" {
		return "", false, g.snackSeq
	}
	return g.snackMsg, time.Now().Before(g.snackUntil), g.snackSeq
}

func (g *guiApp) copyText(gtx layout.Context, txt, label string) {
	gtx.Execute(clipboard.WriteCmd{
		Type: "application/text",
		Data: io.NopCloser(strings.NewReader(txt)),
	})
	g.showSnack("已复制" + label)
}

func (g *guiApp) switchTab(next uiTab) {
	if g.tab == next {
		return
	}
	g.tab = next
	g.tabAnim.SetImmediate(0)
	g.resetEditorAnims(&g.listenEd, &g.ifacesEd)
	if next == tabTraffic {
		g.trafficHoverIdx = -1
		g.trafficAnim.SetImmediate(0)
	}
}

func (g *guiApp) editorState(ed *widget.Editor) *editorFieldState {
	if g.editorAnims == nil {
		g.editorAnims = make(map[*widget.Editor]*editorFieldState)
		g.scrollAnims = make(map[*widget.List]*scrollBarFadeState)
	}
	st, ok := g.editorAnims[ed]
	if !ok {
		st = &editorFieldState{}
		g.editorAnims[ed] = st
	}
	return st
}

func (g *guiApp) scrollState(l *widget.List) *scrollBarFadeState {
	if g.scrollAnims == nil {
		g.scrollAnims = make(map[*widget.List]*scrollBarFadeState)
	}
	st, ok := g.scrollAnims[l]
	if !ok {
		st = &scrollBarFadeState{}
		g.scrollAnims[l] = st
	}
	return st
}

func (g *guiApp) resetEditorAnims(eds ...*widget.Editor) {
	if g.editorAnims == nil {
		return
	}
	for _, ed := range eds {
		if st, ok := g.editorAnims[ed]; ok {
			st.reset()
		}
	}
}

func (g *guiApp) toggleTheme() {
	g.dark = !g.dark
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

func (g *guiApp) getIfaceBtn(name string) *widget.Clickable {
	if g.ifaceClicks == nil {
		g.ifaceClicks = make(map[string]*widget.Clickable)
	}
	b, ok := g.ifaceClicks[name]
	if !ok {
		b = &widget.Clickable{}
		g.ifaceClicks[name] = b
	}
	return b
}

func (g *guiApp) loop(w *app.Window) error {
	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case app.DestroyEvent:
			return e.Err
		case *app.ClosingEvent:
			// Allow OS window destruction on close so Metal/D3D11 swapchain, shaders,
			// and CJK font tables are fully released while staying resident in tray.
			g.winMu.Lock()
			g.winClosing = true
			g.winMu.Unlock()
			_ = e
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

	// Smooth 220ms Light <-> Dark MD3 palette transition
	darkTarget := float32(0)
	if g.dark {
		darkTarget = 1
	}
	themeT := g.themeAnim.Value(gtx, darkTarget, 220*time.Millisecond)
	g.pal = lerpPalette(md3Light, md3Dark, themeT)
	applyMD3ToTheme(g.th, g.pal)

	fillBackground(gtx, g.pal.Bg)

	// Clicking empty window background blurs any focused text input so its
	// unfocus animation plays smoothly.
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &g.bgClickTag,
			Kinds:  pointer.Press,
		})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok && pe.Kind == pointer.Press {
			gtx.Execute(key.FocusCmd{Tag: nil})
		}
	}
	bgStack := clip.Rect{Max: gtx.Constraints.Max}.Push(gtx.Ops)
	event.Op(gtx.Ops, &g.bgClickTag)
	bgStack.Pop()

	dims := layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.layoutDrawer(gtx)
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return g.layoutContent(gtx, state)
		}),
	)

	// Trigger pending GitHub update modal cleanly on the UI thread when no other modal is open.
	if g.modal == modalNone && g.consumePendingUpdateModal() {
		g.modal = modalUpdate
	}

	// Smooth MD3 modal dialog entry & exit (keeps closing dialog rendered while fading out)
	if g.modal != modalNone {
		if g.modalShown != g.modal {
			g.modalShown = g.modal
			if g.modalAnim.val <= 0.01 {
				g.modalAnim.SetImmediate(0)
			}
		}
	}
	if g.modal != modalNone || g.modalShown != modalNone {
		g.layoutModal(gtx, state)
	}

	// Smooth sliding MD3 snackbar
	g.layoutSnackbar(gtx)

	return dims
}

func (g *guiApp) handleGlobalEvents(gtx layout.Context, state stateResponse) {
	if g.navProxy.Clicked(gtx) {
		g.switchTab(tabProxy)
	}
	if g.navSubs.Clicked(gtx) {
		g.switchTab(tabSubscriptions)
	}
	if g.navTraffic.Clicked(gtx) {
		g.switchTab(tabTraffic)
	}
	if g.navLogs.Clicked(gtx) {
		g.switchTab(tabLogs)
	}
	if g.navSettings.Clicked(gtx) {
		g.switchTab(tabSettings)
		go func() {
			g.refreshAutostartCache()
			g.mgr.RefreshLocalInterfaces()
			g.invalidate()
		}()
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

	if g.sysProxySw.btn.Clicked(gtx) {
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
	if g.checkUpdateBtn.Clicked(gtx) {
		go g.runUpdateCheck(true)
	}

	// Mihomo companion mode toggle & one-click Clash Verge / FlClash import
	if g.mihomoCompSw.btn.Clicked(gtx) {
		next := !state.Settings.MihomoCompanion
		go func() {
			if err := g.mgr.SetMihomoCompanion(next); err != nil {
				g.showSnack(err.Error())
			} else if next {
				g.showSnack("已开启 Mihomo 伴侣模式")
			} else {
				g.showSnack("已关闭 Mihomo 伴侣模式")
			}
		}()
	}
	if g.importClashBtn.Clicked(gtx) {
		go func() {
			if _, err := g.mgr.ImportToMihomo(); err != nil {
				g.showSnack(err.Error())
			} else {
				g.showSnack("已唤起 Clash 客户端导入订阅")
			}
		}()
	}
	if g.copySubURLBtn.Clicked(gtx) {
		if !state.MihomoSubOn {
			go func() { _ = g.mgr.SetMihomoCompanion(true) }()
		}
		g.copyText(gtx, state.MihomoSubURL, " Mihomo 订阅链接")
	}
	if g.copyProvURLBtn.Clicked(gtx) {
		if !state.MihomoSubOn {
			go func() { _ = g.mgr.SetMihomoCompanion(true) }()
		}
		g.copyText(gtx, state.MihomoProvURL, " Provider 链接")
	}

	// Cross-platform silent boot autostart toggle
	if g.autostartSw.btn.Clicked(gtx) {
		on, _ := g.getAutostartCache()
		next := !on
		cfgPath := state.ConfigPath
		active := state.ActiveNode
		settings := state.Settings
		go func() {
			var msg string
			var err error
			if next {
				msg, err = enableAutostart(cfgPath, active, settings)
			} else {
				msg, err = disableAutostart()
			}
			g.refreshAutostartCache()
			g.invalidate()
			if err != nil {
				g.showSnack(err.Error())
			} else {
				g.showSnack(msg)
			}
		}()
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
	if g.allowLANSw.btn.Clicked(gtx) {
		next := state.Settings
		next.AllowLAN = !next.AllowLAN
		go g.applySettings(next)
	}
	if g.socksOnlySw.btn.Clicked(gtx) {
		next := state.Settings
		next.SocksOnly = !next.SocksOnly
		go g.applySettings(next)
	}
	if g.tcpFallbackSw.btn.Clicked(gtx) {
		next := state.Settings
		next.TCPFallback = !next.TCPFallback
		go g.applySettings(next)
	}

	if g.multihomeSw.btn.Clicked(gtx) {
		next := state.Settings
		next.Multihome = !next.Multihome
		go g.applySettings(next)
	}
	if g.refreshIfacesBtn.Clicked(gtx) {
		go func() {
			ifaces := g.mgr.RefreshLocalInterfaces()
			g.showSnack(fmt.Sprintf("检测到 %d 张可用网卡", len(ifaces)))
		}()
	}
	curIfacesText := strings.Join(state.Settings.Interfaces, ",")
	if curIfacesText != g.ifacesSynced && !gtx.Focused(&g.ifacesEd) {
		g.ifacesEd.SetText(curIfacesText)
		g.ifacesSynced = curIfacesText
	}
	submitIfaces := g.saveIfacesBtn.Clicked(gtx)
	for {
		ev, ok := g.ifacesEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submitIfaces = true
		}
	}
	if submitIfaces {
		gtx.Execute(key.FocusCmd{Tag: nil})
		parsed := rill.ParseInterfaceList(g.ifacesEd.Text())
		next := state.Settings
		next.Interfaces = parsed
		if len(parsed) > 0 {
			next.Multihome = true
		}
		g.ifacesSynced = strings.Join(parsed, ",")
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
		gtx.Execute(key.FocusCmd{Tag: nil})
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
			g.resetEditorAnims(&g.pathEd)
			g.modal = modalPickPath
			g.invalidate()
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

const (
	drawerWidthDp    = unit.Dp(224)
	snackbarMaxWidth = unit.Dp(360)
)

func (g *guiApp) layoutDrawer(gtx layout.Context) layout.Dimensions {
	w := gtx.Dp(drawerWidthDp)
	gtx.Constraints.Min.X = w
	gtx.Constraints.Max.X = w
	fillBackground(gtx, g.pal.DrawerBg)

	return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(16), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Brand header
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
							return labelSingleLine(gtx, g.th, "Rill", unit.Sp(20), g.pal.OnSurface, fontSemiBold)
						}),
					)
				})
			}),

			// Navigation stack with smooth gliding MD3 active pill indicator
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				itemH := gtx.Dp(48)
				gap := gtx.Dp(4)
				step := float32(itemH + gap)
				pillPos := g.navAnim.Value(gtx, float32(g.tab), 210*time.Millisecond)
				pillY := int(math.Round(float64(pillPos * step)))

				return layout.Stack{}.Layout(gtx,
					layout.Expanded(func(gtx layout.Context) layout.Dimensions {
						pillW := gtx.Constraints.Max.X
						off := op.Offset(image.Pt(0, pillY)).Push(gtx.Ops)
						rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(pillW, itemH)}, itemH/2)
						paint.FillShape(gtx.Ops, g.pal.PrimaryContainer, rr.Op(gtx.Ops))
						off.Pop()
						return layout.Dimensions{Size: gtx.Constraints.Min}
					}),
					layout.Stacked(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return navDrawerItem(gtx, g.th, g.pal, &g.navProxy, icoGlobe, "代理", g.tab == tabProxy)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return navDrawerItem(gtx, g.th, g.pal, &g.navSubs, icoSub, "订阅", g.tab == tabSubscriptions)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return navDrawerItem(gtx, g.th, g.pal, &g.navTraffic, icoTraffic, "流量", g.tab == tabTraffic)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return navDrawerItem(gtx, g.th, g.pal, &g.navLogs, icoLog, "日志", g.tab == tabLogs)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return navDrawerItem(gtx, g.th, g.pal, &g.navSettings, icoSettings, "设置", g.tab == tabSettings)
							}),
						)
					}),
				)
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
	tabP := g.tabAnim.Value(gtx, 1, 160*time.Millisecond)
	slideY := int(math.Round(float64((1 - tabP) * float32(gtx.Dp(10)))))
	if slideY > 0 {
		defer op.Offset(image.Pt(0, slideY)).Push(gtx.Ops).Pop()
	}

	return layout.Inset{Top: unit.Dp(28), Bottom: unit.Dp(28), Left: unit.Dp(32), Right: unit.Dp(32)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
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
	case tabSubscriptions:
		return g.layoutSubscriptionsTab(gtx, state)
	case tabTraffic:
		return g.layoutTrafficTab(gtx, state)
	case tabLogs:
		return g.layoutLogsTab(gtx)
	case tabSettings:
		return g.layoutSettingsTab(gtx, state)
	default:
		return g.layoutProxyTab(gtx, state)
	}
}

func (g *guiApp) layoutSnackbar(gtx layout.Context) {
	msg, vis, seq := g.snackState()
	if seq != g.snackRenderedSeq {
		g.snackRenderedSeq = seq
		g.snackOverModal = g.modal != modalNone
	}
	target := float32(0)
	dur := 180 * time.Millisecond
	if vis {
		target = 1
		dur = 200 * time.Millisecond
	}
	t := g.snackAnim.Value(gtx, target, dur)
	if msg == "" || t <= 0.01 {
		return
	}

	g.layoutSnackbarOverlay(gtx, msg, t)
}

func (g *guiApp) layoutSnackbarOverlay(gtx layout.Context, msg string, t float32) layout.Dimensions {
	leftInset := unit.Dp(0)
	if !g.snackOverModal && gtx.Constraints.Max.X > gtx.Dp(drawerWidthDp)+gtx.Dp(240) {
		leftInset = drawerWidthDp
	}

	return layout.Inset{Left: leftInset}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.S.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			// layout.S only clears Min.Y, leaving Min.X at full container width;
			// clear Min so every toast shrink-wraps its message instead of
			// stretching across the whole window.
			gtx.Constraints.Min = image.Point{}
			dy := int(math.Round(float64((1 - t) * float32(gtx.Dp(22)))))
			defer op.Offset(image.Pt(0, dy)).Push(gtx.Ops).Pop()
			return layout.Inset{Bottom: unit.Dp(24), Left: unit.Dp(24), Right: unit.Dp(24)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return g.layoutSnackbarCard(gtx, msg, t)
			})
		})
	})
}

func (g *guiApp) layoutSnackbarCard(gtx layout.Context, msg string, t float32) layout.Dimensions {
	gtx.Constraints.Min = image.Point{}
	if maxW := gtx.Dp(snackbarMaxWidth); maxW > 0 && gtx.Constraints.Max.X > maxW {
		gtx.Constraints.Max.X = maxW
	}
	bg := scaleAlpha(g.pal.SnackbarBg, t)
	fg := scaleAlpha(g.pal.SnackbarFg, t)
	return roundedCard(gtx, unit.Dp(12), bg, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(9), Bottom: unit.Dp(9), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			lbl := material.Label(g.th, unit.Sp(13), msg)
			lbl.Color = fg
			lbl.Font = fontRegular
			lbl.MaxLines = 2
			lbl.Alignment = text.Middle
			return lbl.Layout(gtx)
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
