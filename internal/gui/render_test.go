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

	"gioui.org/gpu/headless"
	"gioui.org/io/input"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/paint"
	"gioui.org/unit"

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

	render := func(name string, dark bool, tab uiTab, snackMsg string) {
		pal := md3Light
		if dark {
			pal = md3Dark
		}
		g := &guiApp{
			mgr:        mgr,
			th:         newMD3MaterialTheme(pal),
			dark:       dark,
			pal:        pal,
			tab:        tab,
			nodeClicks: make(map[string]*nodeRowWidgets),
		}
		if dark {
			g.themeAnim.SetImmediate(1)
		} else {
			g.themeAnim.SetImmediate(0)
		}
		g.navAnim.SetImmediate(float32(tab))
		g.tabAnim.SetImmediate(1)
		g.connAnim.SetImmediate(1)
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
		gtx := layout.Context{
			Ops:         &ops,
			Constraints: layout.Exact(image.Pt(wPx, hPx)),
			Metric:      unit.Metric{PxPerDp: 2, PxPerSp: 2},
			Source:      router.Source(),
		}
		g.layout(gtx)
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

	render("gio_light_proxy.png", false, tabProxy, "")
	render("gio_dark_settings.png", true, tabSettings, "")
	render("gio_light_settings_toast.png", false, tabSettings, "设置已应用")
	render("gio_dark_settings_long_toast.png", true, tabSettings, "写入 LaunchAgent 失败: open /Users/demo/Library/LaunchAgents/com.chuyuuuu.rill.plist: permission denied")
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
