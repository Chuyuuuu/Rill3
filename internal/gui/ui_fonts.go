//go:build !ttyonly

package gui

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"runtime"
	"runtime/debug"
	"sync"

	"gioui.org/font"
	fontapi "github.com/go-text/typesetting/font"
	ot "github.com/go-text/typesetting/font/opentype"
)

//go:embed assets/fonts/GoogleSans-VF.ttf.gz
var googleSansVFGZ []byte

//go:embed assets/fonts/GoogleSansCode-VF.ttf.gz
var googleSansCodeVFGZ []byte

//go:embed assets/fonts/NotoSansSC-VF.ttf.gz
var notoSansSCVFGZ []byte

var wghtAxisTag = ot.MustNewTag("wght")

// variableFontFace wraps a parsed variable OpenType font instantiated at a
// specific wght axis value. Each weight registers a shallow copy of fontapi.Font
// (sharing all immutable glyph/table slices with zero RAM duplication) so Gio's
// shaper faceToIndex/metaCache maps keyed by *fontapi.Font treat every weight
// as an independent face.
type variableFontFace struct {
	ft   *fontapi.Font
	wght float32
}

func (v variableFontFace) Face() *fontapi.Face {
	f := fontapi.NewFace(v.ft)
	if v.wght > 0 {
		f.SetVariations([]fontapi.Variation{{Tag: wghtAxisTag, Value: v.wght}})
	}
	return f
}

var (
	fontColMu     sync.Mutex
	fontColLoaded bool
	fontColData   []font.FontFace
	fontColHasSC  bool
)

func parseEmbeddedGzipFont(gzData []byte) (*fontapi.Font, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		return nil, err
	}
	ld, err := ot.NewLoader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return fontapi.NewFont(ld)
}

func appendVariableWeights(dst []font.FontFace, typeface font.Typeface, ft *fontapi.Font) []font.FontFace {
	if ft == nil {
		return dst
	}
	weights := []struct {
		gioW font.Weight
		axis float32
	}{
		{font.Normal, 400},
		{font.Medium, 500},
		{font.SemiBold, 600},
	}
	for _, w := range weights {
		// Shallow copy of the immutable read-only Font struct gives Gio a unique
		// *fontapi.Font key per weight while sharing 100% of underlying glyph tables.
		ftCopy := *ft
		dst = append(dst, font.FontFace{
			Font: font.Font{
				Typeface: typeface,
				Style:    font.Regular,
				Weight:   w.gioW,
			},
			Face: variableFontFace{
				ft:   &ftCopy,
				wght: w.axis,
			},
		})
	}
	return dst
}

// loadAppFontCollection loads the bundled Google Fonts variable collection:
//   - Google Sans (UI sans-serif: Latin, Greek, Cyrillic, symbols)
//   - Google Sans Code (monospace: endpoints, telemetry, logs, JSON, URIs)
//   - Noto Sans SC (Simplified + Traditional Chinese, Kana, CJK punctuation)
//
// All three fonts share harmonized vertical metrics (966 / -286 / 0 @ 1000 upem)
// and provide genuine 400/500/600 weights from a single parsed table per family
// (~16 MiB total while open, fully released when the window closes to tray).
func loadAppFontCollection() ([]font.FontFace, bool) {
	fontColMu.Lock()
	defer fontColMu.Unlock()
	if fontColLoaded {
		return fontColData, fontColHasSC
	}

	col := make([]font.FontFace, 0, 9)
	if ft, err := parseEmbeddedGzipFont(googleSansVFGZ); err == nil {
		col = appendVariableWeights(col, "Google Sans", ft)
	}
	if ft, err := parseEmbeddedGzipFont(googleSansCodeVFGZ); err == nil {
		col = appendVariableWeights(col, "Google Sans Code", ft)
	}
	hasSC := false
	if ft, err := parseEmbeddedGzipFont(notoSansSCVFGZ); err == nil {
		col = appendVariableWeights(col, "Noto Sans SC", ft)
		hasSC = true
	}

	fontColData = col
	fontColHasSC = hasSC
	fontColLoaded = true
	// Immediately reclaim transient gzip + OpenType parse buffers back to OS.
	runtime.GC()
	debug.FreeOSMemory()
	return fontColData, fontColHasSC
}

// releaseAppFontCollection drops cached OpenType font tables when the desktop
// window is destroyed to system tray / menu bar so background RAM stays minimal.
func releaseAppFontCollection() {
	fontColMu.Lock()
	fontColData = nil
	fontColLoaded = false
	fontColHasSC = false
	fontColMu.Unlock()
}
