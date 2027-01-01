//go:build !ttyonly

package gui

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/gpu/headless"
	"gioui.org/io/input"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"

	"golang.org/x/image/math/fixed"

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
			mgr:             mgr,
			th:              newMD3MaterialTheme(pal),
			dark:            dark,
			pal:             pal,
			tab:             tab,
			nodeClicks:      make(map[string]*nodeRowWidgets),
			editorAnims:     make(map[*widget.Editor]*editorFieldState),
			trafficHoverIdx: -1,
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
		g.trafficAnim.SetImmediate(1)
		if snackMsg != "" {
			g.snackAnim.SetImmediate(1)
			g.snackMsg = snackMsg
			g.snackUntil = time.Now().Add(time.Minute)
			g.snackSeq = 1
		}
		g.proxyScroll.Axis = layout.Vertical
		g.subScroll.Axis = layout.Vertical
		g.trafficScroll.Axis = layout.Vertical
		g.logScroll.Axis = layout.Vertical
		g.settingsScroll.Axis = layout.Vertical
		if tab == tabSettings {
			g.settingsScroll.Position.First = 2 // showcase the new Mihomo Companion & Autostart card
		}
		g.listenEd.SingleLine = true
		g.listenEd.SetText("127.0.0.1:18780")
		g.listenSynced = "127.0.0.1:18780"
		g.impNameEd.SingleLine = true
		if img, err := png.Decode(bytes.NewReader(loadBundledIconPNG())); err == nil {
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

	mgr.logs.Write([]byte("2026/12/27 15:24:01 [hk] connected on 127.0.0.1:18780 (server=203.0.113.10:443 cover=mimic lanes=4)\n"))
	mgr.logs.Write([]byte("2026/12/27 15:24:03 imported 4 node(s) from subscription https://sub.example.com/<redacted> (3205 bytes)\n"))
	mgr.logs.Write([]byte("2026/12/27 15:24:05 已切换到 hk，Mihomo 伴侣模式就绪\n"))

	sampleNow := time.Date(2026, 12, 27, 16, 25, 0, 0, time.Local)
	// Seed realistic hourly/daily traffic for visual verification of 24H, Week, and Month charts.
	seedTraffic := func(ts *trafficStore) {
		hourMB := []uint64{
			18, 12, 6, 4, 3, 5, 14, 42, 68, 95, 120, 84,
			156, 112, 88, 194, 248, 175, 134, 92, 164, 210, 145, 118,
		}
		nodes := []string{"hk", "us", "fr", "in"}
		for i, mb := range hourMB {
			at := sampleNow.Add(time.Duration(i-23) * time.Hour)
			node := nodes[i%len(nodes)]
			ts.Record(at, node, mb<<20, (mb/5+2)<<20)
		}
		for d := 2; d <= 29; d++ {
			at := sampleNow.AddDate(0, 0, -d)
			mb := uint64(320 + (d*137)%980)
			ts.Record(at, "hk", (mb*55/100)<<20, (mb*10/100)<<20)
			ts.Record(at, "us", (mb*28/100)<<20, (mb*6/100)<<20)
			ts.Record(at, "fr", (mb*17/100)<<20, (mb*4/100)<<20)
		}
	}

	render("gio_light_proxy.png", false, tabProxy, "", nil)
	render("gio_light_traffic_empty.png", false, tabTraffic, "", func(g *guiApp, _ *input.Router) {
		g.trafficNow = func() time.Time { return sampleNow }
		g.trafficRange = TrafficRange24H
	})
	seedTraffic(mgr.traffic)
	render("gio_light_traffic_24h.png", false, tabTraffic, "", func(g *guiApp, r *input.Router) {
		g.trafficNow = func() time.Time { return sampleNow }
		g.trafficRange = TrafficRange24H
		// Move pointer over peak bar (#16) in 1960x1320 @2x viewport so frame 2 renders live hover pill.
		r.Queue(pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: f32.Pt(1450, 740)})
	})
	render("gio_dark_traffic_week.png", true, tabTraffic, "", func(g *guiApp, _ *input.Router) {
		g.trafficNow = func() time.Time { return sampleNow }
		g.trafficRange = TrafficRangeWeek
	})
	render("gio_light_traffic_month.png", false, tabTraffic, "", func(g *guiApp, _ *input.Router) {
		g.trafficNow = func() time.Time { return sampleNow }
		g.trafficRange = TrafficRangeMonth
	})
	render("gio_light_logs.png", false, tabLogs, "", nil)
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
	render("gio_light_import_sub_mode.png", false, tabProxy, "", func(g *guiApp, r *input.Router) {
		g.openImportModal()
		g.impMode = 1
		g.modalShown = modalImport
		g.modalAnim.SetImmediate(1)
		g.impSubURLEd.SingleLine = true
		g.impSubURLEd.Submit = true
		g.impSubSaltEd.SingleLine = true
		g.impSubSaltEd.Submit = true
		r.Source().Execute(key.FocusCmd{Tag: &g.impSubURLEd})
		g.editorState(&g.impSubURLEd).focusAnim.SetImmediate(1)
	})
	render("gio_dark_import_sub_mode.png", true, tabProxy, "", func(g *guiApp, r *input.Router) {
		g.openImportModal()
		g.impMode = 1
		g.modalShown = modalImport
		g.modalAnim.SetImmediate(1)
		g.impSubURLEd.SingleLine = true
		g.impSubURLEd.Submit = true
		g.impSubSaltEd.SingleLine = true
		g.impSubSaltEd.Submit = true
		r.Source().Execute(key.FocusCmd{Tag: &g.impSubSaltEd})
		g.editorState(&g.impSubSaltEd).focusAnim.SetImmediate(1)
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
	mgr.subscriptions = []SubscriptionItem{
		{
			ID:            "sub-1",
			Name:          "主力节点池",
			URL:           "https://sub.example.com/rill-pool-encrypted",
			Salt:          "secret-salt",
			NodeNames:     []string{"hk", "us", "fr"},
			LastUpdatedMs: sampleNow.Add(-15 * time.Minute).UnixMilli(),
		},
		{
			ID:            "sub-2",
			Name:          "备用订阅",
			URL:           "https://backup.example.com/nodes.txt",
			NodeNames:     []string{"in"},
			LastUpdatedMs: sampleNow.Add(-2 * time.Hour).UnixMilli(),
			LastError:     "拉取订阅失败: HTTP 502",
		},
	}
	render("gio_light_subscriptions.png", false, tabSubscriptions, "", nil)
	render("gio_dark_subscriptions.png", true, tabSubscriptions, "", nil)
	render("gio_light_add_sub_modal.png", false, tabSubscriptions, "", func(g *guiApp, r *input.Router) {
		g.openAddSubModal()
		g.modalShown = modalAddSub
		g.modalAnim.SetImmediate(1)
		g.subAddNameEd.SingleLine = true
		g.subAddURLEd.SingleLine = true
		g.subAddSaltEd.SingleLine = true
		r.Source().Execute(key.FocusCmd{Tag: &g.subAddURLEd})
		g.editorState(&g.subAddURLEd).focusAnim.SetImmediate(1)
	})
	render("gio_light_delete_sub_modal.png", false, tabSubscriptions, "", func(g *guiApp, _ *input.Router) {
		g.delSubTarget = mgr.subscriptions[0]
		g.delSubRemoveNodes = true
		g.modal = modalConfirmDeleteSub
		g.modalShown = modalConfirmDeleteSub
		g.modalAnim.SetImmediate(1)
	})
}

func TestGoogleFontsCollectionAndWeights(t *testing.T) {
	releaseAppFontCollection()
	col, hasSC := loadAppFontCollection()
	if !hasSC {
		t.Fatalf("expected embedded Google Fonts Noto Sans SC to report hasSC=true")
	}
	if len(col) != 9 {
		t.Fatalf("expected 9 Google Fonts faces (3 families x 3 weights), got %d", len(col))
	}

	th := newMD3MaterialTheme(md3Light)
	if th.Face != "Google Sans, Noto Sans SC" {
		t.Fatalf("expected theme default face Google Sans, Noto Sans SC; got %q", th.Face)
	}

	shapeGlyphs := func(f font.Font, sample string) ([]text.Glyph, int) {
		params := text.Parameters{
			Font:     f,
			PxPerEm:  fixed.I(28),
			MaxWidth: 1000,
			MaxLines: 1,
		}
		th.Shaper.LayoutString(params, sample)
		var gs []text.Glyph
		var lineH int
		for g, ok := th.Shaper.NextGlyph(); ok; g, ok = th.Shaper.NextGlyph() {
			gs = append(gs, g)
			if h := (g.Ascent + g.Descent).Ceil(); h > lineH {
				lineH = h
			}
		}
		return gs, lineH
	}

	// Verify distinct face IDs for Regular vs Medium vs SemiBold in BOTH Latin and Chinese.
	for _, tc := range []struct {
		name   string
		sample string
		fA, fB font.Font
	}{
		{"GoogleSans Latin 400 vs 500", "Rill", fontRegular, fontMedium},
		{"GoogleSans Latin 500 vs 600", "Rill", fontMedium, fontSemiBold},
		{"NotoSansSC CJK 400 vs 500", "已连接", fontRegular, fontMedium},
		{"NotoSansSC CJK 500 vs 600", "已连接", fontMedium, fontSemiBold},
		{"GoogleSansCode Mono 400 vs 500", "42.6 Mbps", fontMono, fontMonoMed},
	} {
		ga, _ := shapeGlyphs(tc.fA, tc.sample)
		gb, _ := shapeGlyphs(tc.fB, tc.sample)
		if len(ga) == 0 || len(gb) == 0 {
			t.Fatalf("%s: empty glyphs (%d, %d)", tc.name, len(ga), len(gb))
		}
		if ga[0].ID == gb[0].ID {
			t.Fatalf("%s: expected distinct Gio glyph/face IDs across weights, both got %d", tc.name, ga[0].ID)
		}
	}

	// Verify harmonized vertical metrics across English, Chinese, mixed, and Monospace runs.
	_, hEN := shapeGlyphs(fontMedium, "Provider")
	_, hZH := shapeGlyphs(fontMedium, "导入节点")
	_, hMix := shapeGlyphs(fontMedium, "Mihomo 伴侣模式")
	_, hMono := shapeGlyphs(fontMono, "127.0.0.1:18780")
	if hEN == 0 || hZH != hEN || hMix != hEN || hMono != hEN {
		t.Fatalf("expected harmonized vertical line height across Google Fonts, got EN=%d ZH=%d Mix=%d Mono=%d", hEN, hZH, hMix, hMono)
	}

	// Verify CJK->Latin space advance matches Latin->CJK space advance (no .notdef 1em space gap).
	gCJKSpace, _ := shapeGlyphs(fontMedium, "仅 SOCKS5")
	gLatSpace, _ := shapeGlyphs(fontMedium, "Rill 系统")
	if len(gCJKSpace) < 2 || len(gLatSpace) < 5 {
		t.Fatalf("unexpected shaped glyph counts: cjk=%d lat=%d", len(gCJKSpace), len(gLatSpace))
	}
	cjkSpAdv := gCJKSpace[1].Advance
	latSpAdv := gLatSpace[4].Advance
	if diff := cjkSpAdv - latSpAdv; diff < -fixed.I(1) || diff > fixed.I(1) {
		t.Fatalf("CJK->Latin space advance (%v) mismatches Latin->CJK space advance (%v)", cjkSpAdv, latSpAdv)
	}

	// Verify release & reload cycle works cleanly (tray close / reopen).
	releaseAppFontCollection()
	col2, hasSC2 := loadAppFontCollection()
	if !hasSC2 || len(col2) != 9 {
		t.Fatalf("reload after releaseAppFontCollection failed: hasSC=%v len=%d", hasSC2, len(col2))
	}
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
	g.impSubURLEd.SingleLine = true
	g.impSubURLEd.Submit = true
	g.impSubSaltEd.SingleLine = true
	g.impSubSaltEd.Submit = true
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

	// Re-focus listenEd by clicking its outer left padding (4dp inside left border at x=696), edit, then click the "保存" button.
	clickAt(700, 205)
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
	clickAt(902, 205) // "保存" button right of listenEd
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
	clickAt(906, 355)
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

func TestImportModalSubscriptionURLInteraction(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgHK := makeTestNodeConfig(t, "203.0.113.10:443")
	cfgUS := makeTestNodeConfig(t, "198.51.100.20:443")
	uriHK, err := rill.FormatClientURI(cfgHK)
	if err != nil {
		t.Fatal(err)
	}
	uriUS, err := rill.FormatClientURI(cfgUS)
	if err != nil {
		t.Fatal(err)
	}
	bundleJSON, _ := json.Marshal(rill.ClientBundle{
		Active: "sub-hk",
		Nodes: map[string]rill.ClientConfig{
			"sub-hk": cfgHK,
			"sub-us": cfgUS,
		},
	})
	b64Sub := base64.StdEncoding.EncodeToString([]byte(uriUS + "#b64-us\n"))
	const encPath = "/obfuscated-enc-sub-path-xyz"
	const encSalt = "gui-exclusive-salt-99"
	encBundle, err := rill.EncryptSubscription(bundleJSON, encPath, encSalt)
	if err != nil {
		t.Fatal(err)
	}

	blockCh := make(chan struct{})
	cfgPath := filepath.Join(t.TempDir(), "nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
	mgr.subHTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/bundle.json":
				return makeHTTPResp(200, string(bundleJSON)), nil
			case "/b64.txt":
				return makeHTTPResp(200, b64Sub), nil
			case encPath:
				return makeHTTPResp(200, encBundle), nil
			case "/fail":
				return makeHTTPResp(502, "bad gateway"), nil
			case "/slow":
				select {
				case <-req.Context().Done():
					return nil, req.Context().Err()
				case <-blockCh:
					return makeHTTPResp(200, uriHK+"#slow-hk\n"), nil
				}
			default:
				return makeHTTPResp(404, "not found"), nil
			}
		}),
	}
	defer close(blockCh)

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
	g.impNameEd.SingleLine = true
	g.impSubURLEd.SingleLine = true
	g.impSubURLEd.Submit = true
	g.impSubSaltEd.SingleLine = true
	g.impSubSaltEd.Submit = true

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
	waitIdle := func() {
		deadline := time.Now().Add(2 * time.Second)
		for g.isImportBusy() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if g.isImportBusy() {
			t.Fatalf("import fetch remained busy past timeout")
		}
	}

	// 1. Existing direct rill:// paste mode continues to work unchanged.
	g.openImportModal()
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(0)
	g.impNameEd.SetText("direct-hk")
	g.impPayloadEd.SetText(uriHK)
	clickAt(695, 470) // "导入" button
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		t.Fatalf("expected direct rill:// import to close modal, got modal=%v", g.modal)
	}
	frame(220 * time.Millisecond) // let exit animation complete
	if st := mgr.BuildState(); len(st.Nodes) != 1 || st.Nodes[0].Name != "direct-hk" {
		t.Fatalf("unexpected direct import state: %+v", st.Nodes)
	}

	// 2. Switch to "订阅链接" tab via real mouse click, type URL, and submit with Enter.
	g.openImportModal()
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)

	clickAt(690, 178) // "订阅链接" pill in modal header
	frame(16 * time.Millisecond)
	if g.impMode != 1 {
		t.Fatalf("clicking 订阅链接 pill did not switch impMode to 1 (got %d)", g.impMode)
	}

	// Click subscription URL editor in Mode 1 (impSubURLEd y=214..253), type JSON bundle URL, press Enter.
	clickAt(450, 234)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	if !router.Source().Focused(&g.impSubURLEd) {
		t.Fatalf("real click on impSubURLEd in Mode 1 failed to focus it")
	}
	router.Queue(
		key.EditEvent{Text: "https://sub.example.com/bundle.json"},
		key.Event{Name: key.NameReturn, State: key.Press},
	)
	frame(16 * time.Millisecond)
	waitIdle()
	frame(16 * time.Millisecond) // consume impCloseModal -> starts exit animation
	if g.modal != modalNone {
		t.Fatalf("expected subscription URL import to close modal, got modal=%v", g.modal)
	}
	frame(80 * time.Millisecond)
	if g.modalShown != modalImport || !(g.modalAnim.val > 0 && g.modalAnim.val < 1) {
		t.Fatalf("expected subscription import close to play exit animation, shown=%v anim=%v", g.modalShown, g.modalAnim.val)
	}
	frame(200 * time.Millisecond)
	if st := mgr.BuildState(); len(st.Nodes) != 3 {
		t.Fatalf("expected 3 nodes after bundle subscription import, got %d (%+v)", len(st.Nodes), st.Nodes)
	}

	// 2b. Encrypted RILLSUB1 subscription via real clicks on impSubURLEd + impSubSaltEd:
	// wrong salt keeps modal open with error toast, right salt decrypts & closes with exit animation.
	g.openImportModal()
	g.impMode = 1
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)

	clickAt(450, 234) // impSubURLEd (center y=234)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	router.Queue(key.EditEvent{Text: "https://sub.example.com" + encPath})
	frame(16 * time.Millisecond)

	clickAt(450, 307) // impSubSaltEd (center y=307)
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	if !router.Source().Focused(&g.impSubSaltEd) {
		t.Fatalf("real click on impSubSaltEd in Mode 1 failed to focus it")
	}
	router.Queue(
		key.EditEvent{Text: "bad-salt"},
		key.Event{Name: key.NameReturn, State: key.Press},
	)
	frame(16 * time.Millisecond)
	waitIdle()
	frame(16 * time.Millisecond)
	if g.modal != modalImport {
		t.Fatalf("wrong salt should keep modal open, got modal=%v", g.modal)
	}
	if msg, _, _ := g.snackState(); !strings.Contains(msg, "解密失败") {
		t.Fatalf("expected decrypt failure toast on wrong salt, got %q", msg)
	}

	// Replace salt with the correct exclusive salt and click "导入".
	g.impSubSaltEd.SetText(encSalt)
	clickAt(695, 508) // "导入" button in Mode 1 (y=489..527)
	frame(16 * time.Millisecond)
	waitIdle()
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		msg, _, _ := g.snackState()
		t.Fatalf("correct salt encrypted import should close modal, got modal=%v snack=%q url=%q salt=%q", g.modal, msg, g.impSubURLEd.Text(), g.impSubSaltEd.Text())
	}
	frame(220 * time.Millisecond)

	// 3. Failed HTTP subscription keeps modal open and surfaces error toast.
	g.openImportModal()
	g.impMode = 1
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	g.impSubURLEd.SetText("https://sub.example.com/fail")
	clickAt(695, 508) // "导入" button in sub mode
	frame(16 * time.Millisecond)
	waitIdle()
	frame(16 * time.Millisecond)
	if g.modal != modalImport {
		t.Fatalf("failed subscription fetch should keep modal open, got modal=%v", g.modal)
	}
	if msg, _, _ := g.snackState(); !strings.Contains(msg, "HTTP 502") {
		t.Fatalf("expected HTTP 502 error toast, got %q", msg)
	}

	// 4. Smart auto-detection: pasting an HTTP(S) subscription URL directly in mode 0 fetches & imports it.
	g.openImportModal()
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	g.impPayloadEd.SetText("https://sub.example.com/b64.txt")
	clickAt(695, 470)
	frame(16 * time.Millisecond)
	waitIdle()
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		t.Fatalf("expected auto-detected subscription URL in mode 0 to close modal, got %v", g.modal)
	}
	frame(220 * time.Millisecond)
	foundB64 := false
	for _, n := range mgr.BuildState().Nodes {
		if n.Name == "b64-us" {
			foundB64 = true
		}
	}
	if !foundB64 {
		t.Fatalf("expected b64-us imported via mode 0 subscription URL auto-detect")
	}

	// 5. Clicking Cancel while fetching cancels the in-flight request cleanly without racing.
	g.openImportModal()
	g.impMode = 1
	g.modalShown = modalImport
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	g.impSubURLEd.SetText("https://sub.example.com/slow")
	clickAt(695, 508)
	frame(16 * time.Millisecond)
	if !g.isImportBusy() {
		t.Fatalf("expected slow fetch to mark impBusy=true")
	}
	clickAt(614, 508) // "取消" button while fetching
	frame(16 * time.Millisecond)
	waitIdle()
	if g.modal != modalNone {
		t.Fatalf("clicking Cancel while fetching should close modal, got %v", g.modal)
	}
}

func TestTrafficTabInteraction(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgPath := filepath.Join(t.TempDir(), "nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))

	now := time.Date(2026, 12, 27, 16, 20, 0, 0, time.Local)
	mgr.traffic.Record(now, "hk", 120<<20, 24<<20)
	mgr.traffic.Record(now.Add(-3*time.Hour), "us", 60<<20, 12<<20)
	mgr.traffic.Record(now.AddDate(0, 0, -2), "fr", 200<<20, 40<<20)

	pal := md3Light
	g := &guiApp{
		mgr:             mgr,
		th:              newMD3MaterialTheme(pal),
		pal:             pal,
		tab:             tabProxy,
		nodeClicks:      make(map[string]*nodeRowWidgets),
		editorAnims:     make(map[*widget.Editor]*editorFieldState),
		trafficHoverIdx: -1,
		trafficNow:      func() time.Time { return now },
	}
	g.proxyScroll.Axis = layout.Vertical
	g.subScroll.Axis = layout.Vertical
	g.trafficScroll.Axis = layout.Vertical
	g.logScroll.Axis = layout.Vertical
	g.settingsScroll.Axis = layout.Vertical
	g.trafficAnim.SetImmediate(1)

	var ops op.Ops
	var router input.Router
	tClock := time.Unix(1_700_000_000, 0)
	frame := func(dt time.Duration) {
		tClock = tClock.Add(dt)
		ops.Reset()
		gtx := layout.Context{
			Ops:         &ops,
			Now:         tClock,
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

	frame(0)
	// 1. Click "订阅" item (index 1: y=130..178) then "流量" item (index 2: y=182..230) in the left navigation drawer.
	clickAt(100, 154)
	frame(16 * time.Millisecond)
	if g.tab != tabSubscriptions {
		t.Fatalf("clicking 订阅 nav item did not switch to tabSubscriptions (got tab=%d)", g.tab)
	}
	clickAt(100, 206)
	frame(16 * time.Millisecond)
	if g.tab != tabTraffic {
		t.Fatalf("clicking 流量 nav item did not switch to tabTraffic (got tab=%d)", g.tab)
	}
	frame(300 * time.Millisecond)

	// 2. Hover over the bar chart plot area (plotLeft ~ 346, right ~ 926, top ~ 256..442) and verify hover index updates.
	router.Queue(pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: f32.Pt(910, 350)})
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	if g.trafficHoverIdx < 20 || g.trafficHoverIdx > 23 {
		t.Fatalf("expected hovering right end of 24H chart to select late bucket (20..23), got %d", g.trafficHoverIdx)
	}

	// 3. Switch ranges via real clicks on the segmented switcher (header y ~ 46) and verify
	// BOTH the MD3 pill indicator glide/width-morph AND bar growth animation animate smoothly.
	startPillX := g.trafficSegAnim.xAnim.val
	startPillW := g.trafficSegAnim.wAnim.val
	clickAt(820, 46) // "周"
	frame(16 * time.Millisecond)
	if g.trafficRange != TrafficRangeWeek {
		t.Fatalf("real mouse click on 周 pill did not switch trafficRange to Week (got %d)", g.trafficRange)
	}
	frame(80 * time.Millisecond)
	midPillX := g.trafficSegAnim.xAnim.val
	midPillW := g.trafficSegAnim.wAnim.val
	if !(midPillX > startPillX && midPillX < g.trafficSegAnim.xAnim.to) {
		t.Fatalf("expected segmented pill X to glide mid-transition (%v < %v < %v)", startPillX, midPillX, g.trafficSegAnim.xAnim.to)
	}
	if !(midPillW < startPillW && midPillW > g.trafficSegAnim.wAnim.to) {
		t.Fatalf("expected segmented pill width to morph smoothly from 24小时 (%v) -> 周 (%v), mid=%v", startPillW, g.trafficSegAnim.wAnim.to, midPillW)
	}
	if !(g.trafficAnim.val > 0 && g.trafficAnim.val < 1) {
		t.Fatalf("expected range switch to animate bar height (0,1), got %v", g.trafficAnim.val)
	}
	frame(240 * time.Millisecond)
	if g.trafficAnim.val != 1 || g.trafficSegAnim.xAnim.val != g.trafficSegAnim.xAnim.to {
		t.Fatalf("expected range bar & pill animation settled, bar=%v pillX=%v/%v", g.trafficAnim.val, g.trafficSegAnim.xAnim.val, g.trafficSegAnim.xAnim.to)
	}

	// Verify switching to Day and Month updates report point counts cleanly.
	g.selectTrafficRange(TrafficRangeDay)
	frame(16 * time.Millisecond)
	if got := len(g.currentTrafficReport().Points); got != 24 {
		t.Fatalf("expected 24 hourly slots in Day mode, got %d", got)
	}
	g.selectTrafficRange(TrafficRangeMonth)
	frame(16 * time.Millisecond)
	if got := len(g.currentTrafficReport().Points); got != 30 {
		t.Fatalf("expected 30 daily slots in Month mode, got %d", got)
	}

	// 3b. Verify auto-hiding gutter scrollbar: hidden at rest, fades in on scroll, fades out after idle.
	mgr.traffic.Record(now, "in", 80<<20, 16<<20)
	mgr.traffic.Record(now, "sg", 40<<20, 8<<20)
	g.selectTrafficRange(TrafficRangeMonth)
	frame(300 * time.Millisecond)
	sbSt := g.scrollState(&g.trafficScroll)
	if sbSt.fadeAnim.val != 0 {
		t.Fatalf("expected scrollbar hidden at rest (alpha=0), got %v", sbSt.fadeAnim.val)
	}
	router.Queue(pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: f32.Pt(500, 400), Scroll: f32.Pt(0, 80)})
	frame(16 * time.Millisecond)
	frame(16 * time.Millisecond)
	frame(140 * time.Millisecond)
	if sbSt.fadeAnim.val < 0.9 {
		t.Fatalf("expected scrollbar faded in while scrolling, got %v", sbSt.fadeAnim.val)
	}
	frame(950 * time.Millisecond)
	frame(260 * time.Millisecond)
	if sbSt.fadeAnim.val != 0 {
		t.Fatalf("expected scrollbar auto-hidden after idle, got %v", sbSt.fadeAnim.val)
	}

	// 4. Click "清空" button (rightmost in header, x ~ 922, y ~ 46) -> opens confirmation modal -> confirm clears stats.
	clickAt(922, 46)
	frame(16 * time.Millisecond)
	if g.modal != modalConfirmClearTraffic {
		t.Fatalf("clicking 清空 did not open modalConfirmClearTraffic (got modal=%v)", g.modal)
	}
	frame(250 * time.Millisecond)
	// Confirm "清空" button in centered 380dp modal (right-aligned bottom action).
	clickAt(620, 382)
	frame(16 * time.Millisecond)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		msg, _, _ := g.snackState()
		if mgr.TrafficReport(TrafficRangeMonth).TotalBytes == 0 && strings.Contains(msg, "已清空") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := mgr.TrafficReport(TrafficRangeMonth).TotalBytes; got != 0 {
		t.Fatalf("expected traffic stats cleared to 0 after confirm, got %d", got)
	}
}

func TestSubscriptionsTabInteraction(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgHK := makeTestNodeConfig(t, "203.0.113.10:443")
	cfgJP := makeTestNodeConfig(t, "198.51.100.30:443")
	uriHK, err := rill.FormatClientURI(cfgHK)
	if err != nil {
		t.Fatal(err)
	}
	uriJP, err := rill.FormatClientURI(cfgJP)
	if err != nil {
		t.Fatal(err)
	}

	version := 1
	cfgPath := filepath.Join(t.TempDir(), "nodes.json")
	mgr := newAppManager(cfgPath, AppSettings{Listen: "127.0.0.1:0", Mode: "single"}, newLogBuffer(64, io.Discard))
	mgr.subHTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if version == 1 {
				return makeHTTPResp(200, uriHK+"#sub-hk\n"), nil
			}
			return makeHTTPResp(200, uriJP+"#sub-jp\n"), nil
		}),
	}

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
	g.subScroll.Axis = layout.Vertical
	g.trafficScroll.Axis = layout.Vertical
	g.logScroll.Axis = layout.Vertical
	g.settingsScroll.Axis = layout.Vertical
	g.subAddNameEd.SingleLine = true
	g.subAddURLEd.SingleLine = true
	g.subAddURLEd.Submit = true
	g.subAddSaltEd.SingleLine = true
	g.subAddSaltEd.Submit = true

	var ops op.Ops
	var router input.Router
	tClock := time.Unix(1_700_000_000, 0)
	frame := func(dt time.Duration) {
		tClock = tClock.Add(dt)
		ops.Reset()
		gtx := layout.Context{
			Ops:         &ops,
			Now:         tClock,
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
	waitIdle := func() {
		deadline := time.Now().Add(2 * time.Second)
		for (g.isImportBusy() || g.isSubBusy()) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if g.isImportBusy() || g.isSubBusy() {
			t.Fatalf("subscription operation remained busy past timeout")
		}
	}

	frame(0)
	// 1. Switch to 订阅 tab via left drawer (index 1: y=130..178).
	clickAt(100, 154)
	frame(16 * time.Millisecond)
	if g.tab != tabSubscriptions {
		t.Fatalf("expected tabSubscriptions, got %d", g.tab)
	}

	// 2. Open Add Subscription modal via top-right "添加订阅" button (x ~ 905, y ~ 46).
	clickAt(905, 46)
	frame(16 * time.Millisecond)
	if g.modal != modalAddSub {
		t.Fatalf("clicking 添加订阅 did not open modalAddSub (got %v)", g.modal)
	}
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)

	// Fill name and URL, submit via Return key.
	g.subAddNameEd.SetText("自建节点")
	g.subAddURLEd.SetText("https://sub.example.com/list")
	router.Source().Execute(key.FocusCmd{Tag: &g.subAddURLEd})
	frame(16 * time.Millisecond)
	router.Queue(key.Event{Name: key.NameReturn, State: key.Press})
	frame(16 * time.Millisecond)
	waitIdle()
	frame(16 * time.Millisecond)
	if g.modal != modalNone {
		msg, _, _ := g.snackState()
		t.Fatalf("expected modalAddSub to close after save, got modal=%v snack=%q", g.modal, msg)
	}
	frame(220 * time.Millisecond)
	st := mgr.BuildState()
	if len(st.Subscriptions) != 1 || st.Subscriptions[0].Name != "自建节点" || len(st.Nodes) != 1 || st.Nodes[0].Name != "sub-hk" {
		t.Fatalf("unexpected state after add sub: subs=%+v nodes=%+v", st.Subscriptions, st.Nodes)
	}

	// 3. Refresh all subscriptions when upstream switches sub-hk -> sub-jp.
	version = 2
	clickAt(815, 46) // "全部更新" button
	frame(16 * time.Millisecond)
	waitIdle()
	frame(16 * time.Millisecond)
	st = mgr.BuildState()
	if len(st.Nodes) != 1 || st.Nodes[0].Name != "sub-jp" {
		t.Fatalf("expected refresh all to swap sub-hk -> sub-jp, got %+v", st.Nodes)
	}

	// 4. Open Delete Subscription modal and confirm deleting subscription + its nodes.
	subID := st.Subscriptions[0].ID
	g.getSubWidgets(subID).delete.Click()
	frame(16 * time.Millisecond)
	if g.modal != modalConfirmDeleteSub {
		t.Fatalf("expected modalConfirmDeleteSub, got %v", g.modal)
	}
	g.modalAnim.SetImmediate(1)
	frame(16 * time.Millisecond)
	g.modalPrimaryBtn.Click()
	frame(16 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for len(mgr.BuildState().Subscriptions) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	st = mgr.BuildState()
	if len(st.Subscriptions) != 0 || len(st.Nodes) != 0 {
		t.Fatalf("expected subscription and its node deleted, subs=%+v nodes=%+v", st.Subscriptions, st.Nodes)
	}
}
