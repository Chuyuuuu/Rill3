//go:build !ttyonly

package gui

import (
	"bytes"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/gpu/headless"
	"gioui.org/io/input"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

func TestRenderNativeMD3Preview(t *testing.T) {
	outDir := os.Getenv("RILL_RENDER_PREVIEW_DIR")
	if outDir == "" {
		t.Skip("set RILL_RENDER_PREVIEW_DIR to render offscreen GPU preview PNGs")
	}
	t.Setenv("HOME", t.TempDir())

	cfgPath := filepath.Join(t.TempDir(), "rill3-nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:18780", Mode: "single"}, newLogBuffer(64, io.Discard))
	mgr.bundle = rill.ClientBundle{
		Active: "hk",
		Nodes: map[string]rill.ClientConfig{
			"hk": makeTestNodeConfig(t, "203.0.113.10:443"),
			"us": makeTestNodeConfig(t, "198.51.100.20:443"),
			"fr": makeTestNodeConfig(t, "192.0.2.30:8443"),
			"in": makeTestNodeConfig(t, "203.0.113.40:8443"),
		},
	}
	mgr.connected = true
	mgr.downMbps = 42.6
	mgr.upMbps = 8.3
	mgr.probes["hk"] = probeResult{OK: true, LatencyMs: 471, EgressIP: "203.0.113.10"}
	mgr.probes["us"] = probeResult{OK: true, LatencyMs: 820, EgressIP: "198.51.100.20"}

	render := func(name string, dark bool, tab uiTab, snackMsg string, setup func(*guiApp, *input.Router)) {
		pal := md3Light
		if dark {
			pal = md3Dark
		}
		g := &guiApp{
			mgr:         mgr,
			th:          newMD3MaterialTheme(pal),
			dark:        dark,
			pal:         pal,
			tab:         tab,
			nodeClicks:  make(map[string]*nodeRowWidgets),
			editorAnims: make(map[*widget.Editor]*editorFieldState),
		}
		if dark {
			g.themeAnim.SetImmediate(1)
		} else {
			g.themeAnim.SetImmediate(0)
		}
		g.navAnim.SetImmediate(float32(tab))
		g.tabAnim.SetImmediate(1)
		g.connAnim.SetImmediate(1)
		g.modalAnim.SetImmediate(1)
		if snackMsg != "" {
			g.snackAnim.SetImmediate(1)
			g.snackMsg = snackMsg
			g.snackUntil = time.Now().Add(time.Minute)
			g.snackSeq = 1
		}
		g.proxyScroll.Axis = layout.Vertical
		g.logScroll.Axis = layout.Vertical
		g.settingsScroll.Axis = layout.Vertical
		if tab == tabSettings {
			g.settingsScroll.Position.First = 2 // showcase the new Mihomo Companion & Autostart card
		}
		g.listenEd.SingleLine = true
		g.listenEd.SetText("127.0.0.1:18780")
		g.listenSynced = "127.0.0.1:18780"
		g.impNameEd.SingleLine = true
		if img, err := png.Decode(bytes.NewReader(embeddedRillIconPNG)); err == nil {
			g.logoOp = paint.NewImageOp(img)
			g.logoOp.Filter = paint.FilterLinear
		}

		const wPx, hPx = 1960, 1320 // 980x660 @2x Retina
		hw, err := headless.NewWindow(wPx, hPx)
		if err != nil {
			t.Fatalf("headless.NewWindow: %v", err)
		}
		defer hw.Release()

		var ops op.Ops
		var router input.Router
		baseNow := time.Unix(1_700_000_000, 0)
		if setup != nil {
			setup(g, &router)
		}
		gtx := layout.Context{
			Ops:         &ops,
			Now:         baseNow,
			Constraints: layout.Exact(image.Pt(wPx, hPx)),
			Metric:      unit.Metric{PxPerDp: 2, PxPerSp: 2},
			Source:      router.Source(),
		}
		g.layout(gtx)
		if setup != nil {
			router.Frame(&ops)
			ops.Reset()
			gtx.Now = baseNow.Add(95 * time.Millisecond)
			g.layout(gtx)
		}
		if err := hw.Frame(&ops); err != nil {
			t.Fatalf("hw.Frame: %v", err)
		}
		shot := image.NewRGBA(image.Rect(0, 0, wPx, hPx))
		if err := hw.Screenshot(shot); err != nil {
			t.Fatalf("hw.Screenshot: %v", err)
		}
		outPath := filepath.Join(outDir, name)
		f, err := os.Create(outPath)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := png.Encode(f, shot); err != nil {
			t.Fatal(err)
		}
		t.Logf("rendered %s", outPath)
	}

	render("gio_light_proxy.png", false, tabProxy, "", nil)
	render("gio_dark_settings.png", true, tabSettings, "", nil)
	render("gio_light_settings_toast.png", false, tabSettings, "设置已应用", nil)
	render("gio_dark_settings_long_toast.png", true, tabSettings, "写入 LaunchAgent 失败: open /Users/demo/Library/LaunchAgents/com.chuyuuuu.rill.plist: permission denied", nil)
	render("gio_light_import_focus.png", false, tabProxy, "", func(g *guiApp, r *input.Router) {
		g.openImportModal()
		g.modalShown = modalImport
		g.modalAnim.SetImmediate(1)
		r.Source().Execute(key.FocusCmd{Tag: &g.impNameEd})
		g.editorState(&g.impNameEd).focusAnim.SetImmediate(1)
	})
	render("gio_light_import_sweep_mid.png", false, tabProxy, "", func(g *guiApp, r *input.Router) {
		g.openImportModal()
		g.modalShown = modalImport
		g.modalAnim.SetImmediate(1)
		// Start impPayloadEd focusing so frame 2 at +95ms renders mid-sweep around corners/sides.
		r.Source().Execute(key.FocusCmd{Tag: &g.impPayloadEd})
		g.editorState(&g.impPayloadEd).focusAnim = animFloat{
			init:  true,
			val:   0,
			from:  0,
			to:    1,
			start: time.Unix(1_700_000_000, 0),
			dur:   280 * time.Millisecond,
		}
	})
	render("gio_light_import_exit_mid.png", false, tabProxy, "", func(g *guiApp, r *input.Router) {
		g.openImportModal()
		g.modal = modalNone
		g.modalShown = modalImport
		g.modalAnim = animFloat{
			init:  true,
			val:   1,
			from:  1,
			to:    0,
			start: time.Unix(1_700_000_000, 0),
			dur:   180 * time.Millisecond,
		}
	})
	render("gio_dark_settings_focus.png", true, tabSettings, "", func(g *guiApp, r *input.Router) {
		g.settingsScroll.Position.First = 0
		r.Source().Execute(key.FocusCmd{Tag: &g.listenEd})
		g.editorState(&g.listenEd).focusAnim.SetImmediate(1)
	})
}

func TestSnackbarLayoutCompactWidth(t *testing.T) {
	pal := md3Light
	g := &guiApp{
		th:  newMD3MaterialTheme(pal),
		pal: pal,
	}

	measure := func(winW, winH int, msg string) layout.Dimensions {
		var ops op.Ops
		gtx := layout.Context{
			Ops:         &ops,
			Constraints: layout.Exact(image.Pt(winW, winH)),
			Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
		}
		return g.layoutSnackbarCard(gtx, msg, 1)
	}

	short := measure(980, 660, "设置已应用")
	if short.Size.X <= 0 || short.Size.X > 180 {
		t.Fatalf("expected compact short toast width <= 180dp, got %d", short.Size.X)
	}

	medium := measure(980, 660, "已开启 Mihomo 伴侣模式")
	if medium.Size.X <= short.Size.X || medium.Size.X > int(snackbarMaxWidth) {
		t.Fatalf("expected medium toast width between %d and %d, got %d", short.Size.X, int(snackbarMaxWidth), medium.Size.X)
	}

	longMsg := "写入 LaunchAgent 失败: open /Users/demo/Library/LaunchAgents/com.chuyuuuu.rill.plist: permission denied"
	longDims := measure(980, 660, longMsg)
	if longDims.Size.X > int(snackbarMaxWidth) {
		t.Fatalf("expected long toast width <= %d, got %d", int(snackbarMaxWidth), longDims.Size.X)
	}
	if longDims.Size.Y <= short.Size.Y {
		t.Fatalf("expected long toast to wrap to second line (height %d <= single-line %d)", longDims.Size.Y, short.Size.Y)
	}

	narrowDims := measure(260, 480, longMsg)
	if narrowDims.Size.X > 260 {
		t.Fatalf("expected narrow window toast width <= 260, got %d", narrowDims.Size.X)
	}

	// Verify layoutSnackbarOverlay inside exact window constraints aligns cleanly.
	var ops op.Ops
	gtx := layout.Context{
		Ops:         &ops,
		Constraints: layout.Exact(image.Pt(980, 660)),
		Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
	}
	overlayDims := g.layoutSnackbarOverlay(gtx, "设置已应用", 1)
	if overlayDims.Size.X != 980 || overlayDims.Size.Y != 660 {
		t.Fatalf("expected overlay to align within 980x660 window, got %v", overlayDims.Size)
	}
}

func TestEditorFieldFocusAnimation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgPath := filepath.Join(t.TempDir(), "rill3-nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:18780", Mode: "single"}, newLogBuffer(64, io.Discard))

	pal := md3Light
	g := &guiApp{
		mgr:         mgr,
		th:          newMD3MaterialTheme(pal),
		pal:         pal,
		tab:         tabProxy,
		nodeClicks:  make(map[string]*nodeRowWidgets),
		editorAnims: make(map[*widget.Editor]*editorFieldState),
	}
	g.proxyScroll.Axis = layout.Vertical
	g.logScroll.Axis = layout.Vertical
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

	var ops op.Ops
	var router input.Router
	now := time.Unix(1_700_000_000, 0)

	frame := func(dt time.Duration) {
		now = now.Add(dt)
		ops.Reset()
		gtx := layout.Context{
			Ops:         &ops,
			Now:         now,
			Constraints: layout.Exact(image.Pt(980, 660)),
			Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
			Source:      router.Source(),
		}
		g.layout(gtx)
		router.Frame(&ops)
	}

	clickAt := func(x, y float32) {
		router.Queue(
			pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: f32.Pt(x, y)},
			pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(x, y)},
			pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Position: f32.Pt(x, y)},
		)
	}

	typeText := func(txt string) {
		router.Queue(key.EditEvent{Text: txt})
	}

	isFocused := func(ed *widget.Editor) bool {
		return router.Source().Focused(ed)
	}

	// 1. Settings tab: real mouse click on "本地代理地址" (listenEd), type, save, blur, switches & scroll.
	g.tab = tabSettings
	g.settingsScroll.Position.First = 0
	frame(0)
	frame(16 * time.Millisecond)

	listenSt := g.editorState(&g.listenEd)
	if listenSt.focusAnim.val != 0 || isFocused(&g.listenEd) {
		t.Fatalf("expected listenEd unfocused initially, focused=%v anim=%v", isFocused(&g.listenEd), listenSt.focusAnim.val)
	}

	// Hovering over unfocused listenEd animates hoverAnim 0 -> 1 and moving away returns to 0.
	router.Queue(pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: f32.Pt(772, 205)})
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(50 * time.Millisecond)
	if !(listenSt.hoverAnim.val > 0 && listenSt.hoverAnim.val < 1) {
		t.Fatalf("expected listenEd hoverAnim mid-transition (0,1), got %v", listenSt.hoverAnim.val)
	}
	frame(160 * time.Millisecond)
	if listenSt.hoverAnim.val != 1 {
		t.Fatalf("expected listenEd hoverAnim settled at 1, got %v", listenSt.hoverAnim.val)
	}
	router.Queue(pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: f32.Pt(300, 205)})
	frame(16 * time.Millisecond)
	frame(180 * time.Millisecond)
	if listenSt.hoverAnim.val != 0 {
		t.Fatalf("expected listenEd hoverAnim reset to 0 after leave, got %v", listenSt.hoverAnim.val)
	}

	// Click directly inside listenEd box (row 2 right-side input box in 980x660 window: x=686..857, y=187..224).
	clickAt(772, 205)
	frame(16 * time.Millisecond) // delivers click -> executes FocusCmd
	frame(16 * time.Millisecond) // delivers FocusEvent -> starts 280ms animation
	if !isFocused(&g.listenEd) {
		t.Fatalf("real mouse click on Settings listenEd failed to focus it")
	}
	frame(90 * time.Millisecond)
	if !(listenSt.focusAnim.val > 0 && listenSt.focusAnim.val < 1) {
		t.Fatalf("expected listenEd focusAnim mid-transition (0,1), got %v", listenSt.focusAnim.val)
	}
	frame(250 * time.Millisecond)
	if listenSt.focusAnim.val != 1 {
		t.Fatalf("expected listenEd focusAnim settled at 1, got %v", listenSt.focusAnim.val)
	}

	// Clicking inside listenEd a second time must keep it focused and editable.
	clickAt(750, 205)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	if !isFocused(&g.listenEd) {
		t.Fatalf("second click inside listenEd unexpectedly lost focus")
	}

	// Select all, backspace, and type a new proxy address using real keyboard events.
	router.Queue(
		key.Event{Name: "A", Modifiers: key.ModShortcut, State: key.Press},
		key.Event{Name: key.NameDeleteBackward, State: key.Press},
	)
	frame(16 * time.Millisecond)
	typeText("127.0.0.1:19999")
	frame(16 * time.Millisecond)
	if got := g.listenEd.Text(); got != "127.0.0.1:19999" {
		t.Fatalf("typing into listenEd failed: got %q, want %q", got, "127.0.0.1:19999")
	}

	// Press Enter to submit listenEd -> saves setting and smoothly blurs listenEd.
	router.Queue(key.Event{Name: key.NameReturn, State: key.Press})
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	if isFocused(&g.listenEd) {
		t.Fatalf("expected submitting listenEd to blur it")
	}
	frame(70 * time.Millisecond)
	if !(listenSt.focusAnim.val > 0 && listenSt.focusAnim.val < 1) {
		t.Fatalf("expected listenEd blur mid-transition (0,1), got %v", listenSt.focusAnim.val)
	}
	frame(200 * time.Millisecond)
	if listenSt.focusAnim.val != 0 {
		t.Fatalf("expected listenEd blur settled at 0, got %v", listenSt.focusAnim.val)
	}
	deadline := time.Now().Add(time.Second)
	for mgr.BuildState().Settings.Listen != "127.0.0.1:19999" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := mgr.BuildState().Settings.Listen; got != "127.0.0.1:19999" {
		t.Fatalf("saving listenEd did not apply setting: got %q", got)
	}

	// Re-focus listenEd by clicking its outer left padding (4dp inside left border, vertically centered), edit, then click the "保存" button.
	clickAt(690, 205)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(320 * time.Millisecond)
	if !isFocused(&g.listenEd) || listenSt.focusAnim.val != 1 {
		t.Fatalf("expected outer padding click to focus listenEd, focused=%v anim=%v", isFocused(&g.listenEd), listenSt.focusAnim.val)
	}
	router.Queue(
		key.Event{Name: "A", Modifiers: key.ModShortcut, State: key.Press},
		key.Event{Name: key.NameDeleteBackward, State: key.Press},
	)
	frame(16 * time.Millisecond)
	typeText("127.0.0.1:18888")
	frame(16 * time.Millisecond)
	if got := g.listenEd.Text(); got != "127.0.0.1:18888" {
		t.Fatalf("second edit of listenEd failed: got %q", got)
	}
	clickAt(892, 205) // "保存" button right of listenEd
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(240 * time.Millisecond)
	if isFocused(&g.listenEd) || listenSt.focusAnim.val != 0 {
		t.Fatalf("clicking 保存 should blur listenEd, focused=%v anim=%v", isFocused(&g.listenEd), listenSt.focusAnim.val)
	}
	deadline = time.Now().Add(time.Second)
	for mgr.BuildState().Settings.Listen != "127.0.0.1:18888" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := mgr.BuildState().Settings.Listen; got != "127.0.0.1:18888" {
		t.Fatalf("clicking 保存 did not apply listenEd: got %q", got)
	}

	// Re-focus listenEd via real click, then click blank space on the Settings card to blur.
	clickAt(772, 205)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(320 * time.Millisecond)
	if !isFocused(&g.listenEd) || listenSt.focusAnim.val != 1 {
		t.Fatalf("expected listenEd re-focused, focused=%v anim=%v", isFocused(&g.listenEd), listenSt.focusAnim.val)
	}
	clickAt(360, 205)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(240 * time.Millisecond)
	if isFocused(&g.listenEd) || listenSt.focusAnim.val != 0 {
		t.Fatalf("clicking Settings card whitespace should blur listenEd, focused=%v anim=%v", isFocused(&g.listenEd), listenSt.focusAnim.val)
	}

	// Verify original Settings controls (e.g. "允许局域网接入" switch) remain clickable.
	clickAt(896, 355)
	frame(16 * time.Millisecond)
	deadline = time.Now().Add(time.Second)
	for !mgr.BuildState().Settings.AllowLAN && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !mgr.BuildState().Settings.AllowLAN {
		t.Fatalf("clicking AllowLAN switch in Settings did not toggle setting")
	}

	// Mouse wheel scrolling over Settings card must still scroll g.settingsScroll.
	router.Queue(pointer.Event{
		Kind:     pointer.Scroll,
		Source:   pointer.Mouse,
		Position: f32.Pt(450, 260),
		Scroll:   f32.Pt(0, 120),
	})
	frame(16 * time.Millisecond)
	if g.settingsScroll.Position.First == 0 && g.settingsScroll.Position.Offset == 0 {
		t.Fatalf("expected scrolling over Settings card to move settingsScroll")
	}

	// 2. Import modal: real clicks on both inputs, typing, switching focus, whitespace blur, import submit, Cancel & scrim exit animations.
	g.tab = tabProxy
	g.openImportModal()
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)

	nameSt := g.editorState(&g.impNameEd)
	payloadSt := g.editorState(&g.impPayloadEd)
	if nameSt.focusAnim.val != 0 || payloadSt.focusAnim.val != 0 {
		t.Fatalf("expected unfocused import editors to start at 0, got name=%v payload=%v", nameSt.focusAnim.val, payloadSt.focusAnim.val)
	}

	// Click impNameEd ("节点名称（可选）") inside centered 520px-wide modal (x=254..725, y=238..277).
	clickAt(420, 258)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	if !isFocused(&g.impNameEd) {
		t.Fatalf("real click on impNameEd failed to focus it")
	}
	frame(90 * time.Millisecond)
	if !(nameSt.focusAnim.val > 0 && nameSt.focusAnim.val < 1) {
		t.Fatalf("expected impNameEd focusAnim mid-transition (0,1), got %v", nameSt.focusAnim.val)
	}
	frame(250 * time.Millisecond)
	if nameSt.focusAnim.val != 1 {
		t.Fatalf("expected impNameEd focusAnim settled at 1, got %v", nameSt.focusAnim.val)
	}
	typeText("hk-real")
	frame(16 * time.Millisecond)
	if got := g.impNameEd.Text(); got != "hk-real" {
		t.Fatalf("typing into impNameEd failed: got %q", got)
	}

	// Click impPayloadEd ("粘贴 rill:// 链接或 JSON 配置") -> simultaneous blur/focus animations + typing.
	uri, err := rill.FormatClientURI(makeTestNodeConfig(t, "203.0.113.55:443"))
	if err != nil {
		t.Fatalf("FormatClientURI: %v", err)
	}
	clickAt(420, 350)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	if !isFocused(&g.impPayloadEd) || isFocused(&g.impNameEd) {
		t.Fatalf("real click on impPayloadEd failed to switch focus: name=%v payload=%v", isFocused(&g.impNameEd), isFocused(&g.impPayloadEd))
	}
	frame(70 * time.Millisecond)
	if !(nameSt.focusAnim.val > 0 && nameSt.focusAnim.val < 1) {
		t.Fatalf("expected impNameEd blur mid-transition (0,1), got %v", nameSt.focusAnim.val)
	}
	if !(payloadSt.focusAnim.val > 0 && payloadSt.focusAnim.val < 1) {
		t.Fatalf("expected impPayloadEd focus mid-transition (0,1), got %v", payloadSt.focusAnim.val)
	}
	frame(260 * time.Millisecond)
	if nameSt.focusAnim.val != 0 || payloadSt.focusAnim.val != 1 {
		t.Fatalf("expected settled name=0 payload=1, got name=%v payload=%v", nameSt.focusAnim.val, payloadSt.focusAnim.val)
	}
	typeText(uri)
	frame(16 * time.Millisecond)
	if got := g.impPayloadEd.Text(); got != uri {
		t.Fatalf("typing into impPayloadEd failed: got %q", got)
	}

	// Clicking blank space inside the modal card blurs impPayloadEd without closing the modal.
	clickAt(490, 175)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(240 * time.Millisecond)
	if g.modal != modalImport {
		t.Fatalf("clicking modal card whitespace should keep modal open, got modal=%v", g.modal)
	}
	if isFocused(&g.impPayloadEd) || payloadSt.focusAnim.val != 0 {
		t.Fatalf("expected modal card whitespace click to blur impPayloadEd, focused=%v anim=%v", isFocused(&g.impPayloadEd), payloadSt.focusAnim.val)
	}

	// Click the "导入" primary button inside the modal -> imports node and plays exit animation.
	clickAt(695, 470)
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		t.Fatalf("clicking Import modal primary button should start closing modal, got modal=%v", g.modal)
	}
	if st := mgr.BuildState(); len(st.Nodes) != 1 || st.Nodes[0].Name != "hk-real" {
		t.Fatalf("expected imported node hk-real, got %+v", st.Nodes)
	}
	// Verify smooth exit animation (modalShown stays set while modalAnim animates 1 -> 0).
	frame(16 * time.Millisecond)
	frame(80 * time.Millisecond)
	if g.modalShown != modalImport || !(g.modalAnim.val > 0 && g.modalAnim.val < 1) {
		t.Fatalf("expected Import modal mid-exit animation, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}
	frame(180 * time.Millisecond)
	if g.modalShown != modalNone || g.modalAnim.val != 0 {
		t.Fatalf("expected Import modal exit completed, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}

	// Re-open Import modal, click "取消" -> verify smooth exit animation.
	g.openImportModal()
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	clickAt(615, 470) // "取消" button
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		t.Fatalf("clicking Cancel in Import modal should close modal, got modal=%v", g.modal)
	}
	frame(80 * time.Millisecond)
	if g.modalShown != modalImport || !(g.modalAnim.val > 0 && g.modalAnim.val < 1) {
		t.Fatalf("expected Cancel click to play modal exit animation, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}
	frame(180 * time.Millisecond)
	if g.modalShown != modalNone || g.modalAnim.val != 0 {
		t.Fatalf("expected Cancel modal exit completed, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}

	// Clicking backdrop scrim outside the modal should also play smooth exit animation.
	g.openImportModal()
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	clickAt(10, 10)
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		t.Fatalf("clicking backdrop scrim should close modal, got modal=%v", g.modal)
	}
	frame(80 * time.Millisecond)
	if g.modalShown != modalImport || !(g.modalAnim.val > 0 && g.modalAnim.val < 1) {
		t.Fatalf("expected scrim click to play modal exit animation, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}
	frame(180 * time.Millisecond)
	if g.modalShown != modalNone || g.modalAnim.val != 0 {
		t.Fatalf("expected scrim modal exit completed, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}

	// 3. Edit node modal: real clicks & typing on edName and edServer, plus Cancel exit animation.
	g.openEditModal("", nil)
	g.modalShown = modalEdit
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	clickAt(320, 145)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(320 * time.Millisecond)
	if !isFocused(&g.edName) || g.editorState(&g.edName).focusAnim.val != 1 {
		t.Fatalf("real click on edit modal edName failed: focused=%v anim=%v", isFocused(&g.edName), g.editorState(&g.edName).focusAnim.val)
	}
	typeText("sg-1")
	frame(16 * time.Millisecond)
	if got := g.edName.Text(); got != "sg-1" {
		t.Fatalf("typing into edName failed: got %q", got)
	}
	clickAt(600, 145) // edServer right column on row 1
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(320 * time.Millisecond)
	if !isFocused(&g.edServer) || isFocused(&g.edName) || g.editorState(&g.edServer).focusAnim.val != 1 || g.editorState(&g.edName).focusAnim.val != 0 {
		t.Fatalf("switching focus edName -> edServer failed: nameFocused=%v serverFocused=%v", isFocused(&g.edName), isFocused(&g.edServer))
	}
	typeText("198.51.100.1:443")
	frame(16 * time.Millisecond)
	if got := g.edServer.Text(); got != "198.51.100.1:443" {
		t.Fatalf("typing into edServer failed: got %q", got)
	}
	clickAt(600, 588) // Cancel button inside Edit modal
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		t.Fatalf("clicking Cancel in Edit modal should close it, got modal=%v", g.modal)
	}
	frame(80 * time.Millisecond)
	if g.modalShown != modalEdit || !(g.modalAnim.val > 0 && g.modalAnim.val < 1) {
		t.Fatalf("expected Edit modal Cancel to play exit animation, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}
	frame(180 * time.Millisecond)
	if g.modalShown != modalNone || g.modalAnim.val != 0 {
		t.Fatalf("expected Edit modal exit completed, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}

	// 4. Pick path modal: real click & typing on pathEd.
	g.pathEd.SetText("")
	g.resetEditorAnims(&g.pathEd)
	g.modal = modalPickPath
	g.modalShown = modalPickPath
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	clickAt(450, 315)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(320 * time.Millisecond)
	if !isFocused(&g.pathEd) || g.editorState(&g.pathEd).focusAnim.val != 1 {
		t.Fatalf("real click on modalPickPath pathEd failed: focused=%v anim=%v", isFocused(&g.pathEd), g.editorState(&g.pathEd).focusAnim.val)
	}
	typeText("~/nodes.json")
	frame(16 * time.Millisecond)
	if got := g.pathEd.Text(); got != "~/nodes.json" {
		t.Fatalf("typing into pathEd failed: got %q", got)
	}
}
