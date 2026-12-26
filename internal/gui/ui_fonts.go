//go:build !ttyonly

package gui

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"

	"gioui.org/font"
	"gioui.org/font/opentype"
	fontapi "github.com/go-text/typesetting/font"
	ot "github.com/go-text/typesetting/font/opentype"
	"golang.org/x/image/font/gofont/gomedium"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
)

type parsedFontFace struct {
	ft *fontapi.Font
}

func (p parsedFontFace) Face() *fontapi.Face {
	return fontapi.NewFace(p.ft)
}

var (
	fontColMu     sync.Mutex
	fontColLoaded bool
	fontColData   []font.FontFace
	fontColHasSC  bool
)

// loadAppFontCollection combines a lean subset of Go fonts (Regular/Medium/Mono,
// ~1.1 MiB vs 5.5 MiB for full gofont.Collection) with a single OS Simplified
// Chinese sans-serif face (~14 MiB vs ~29 MiB for two weights). The cache is
// released completely when the window closes to tray / menu bar.
func loadAppFontCollection() ([]font.FontFace, bool) {
	fontColMu.Lock()
	defer fontColMu.Unlock()
	if fontColLoaded {
		return fontColData, fontColHasSC
	}
	sc := loadSystemSCFaces()
	fontColHasSC = len(sc) > 0
	col := make([]font.FontFace, 0, len(sc)+3)
	col = append(col, sc...)
	for _, ttf := range [][]byte{goregular.TTF, gomedium.TTF, gomono.TTF} {
		if f, err := opentype.Parse(ttf); err == nil {
			col = append(col, font.FontFace{Font: f.Font(), Face: f})
		}
	}
	fontColData = col
	fontColLoaded = true
	// Immediately reclaim transient OpenType table parse buffers back to OS.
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

func loadSystemSCFaces() []font.FontFace {
	var regularFace font.Face

	// Stream TTC/TTF headers directly from disk via *os.File and inspect only the
	// lightweight name/OS2 tables via fontapi.Describe, then parse glyph outlines
	// ONLY for the single selected Simplified Chinese Regular face (~14 MiB instead
	// of ~350 MiB parsing all 24 faces of PingFang.ttc).
	tryFile := func(path string, preferSubstr string, forceWeight font.Weight) {
		if path == "" || regularFace != nil {
			return
		}
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()

		lds, err := ot.NewLoaders(f)
		if err != nil || len(lds) == 0 {
			return
		}

		type cand struct {
			ld *ot.Loader
			md font.Font
		}
		cands := make([]cand, 0, len(lds))
		var descBuf []byte
		for _, ld := range lds {
			var desc fontapi.Description
			desc, descBuf = fontapi.Describe(ld, descBuf)
			cands = append(cands, cand{
				ld: ld,
				md: opentype.DescriptionToFont(desc),
			})
		}

		var regLd *ot.Loader
		// First pass: prefer Regular weight matching Simplified Chinese typeface name
		// (e.g. "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC").
		pickFrom := func(requireMatch bool, allowAnyWeight bool) {
			for _, c := range cands {
				if regLd != nil {
					return
				}
				if c.md.Style != font.Regular {
					continue
				}
				tf := strings.ToLower(string(c.md.Typeface))
				if requireMatch && preferSubstr != "" && !strings.Contains(tf, strings.ToLower(preferSubstr)) {
					continue
				}
				w := c.md.Weight
				if forceWeight != 0 {
					w = forceWeight
				}
				if allowAnyWeight || w <= font.Normal {
					regLd = c.ld
				}
			}
		}
		if preferSubstr != "" {
			pickFrom(true, false)
			pickFrom(true, true)
		}
		pickFrom(false, false)
		pickFrom(false, true)

		if regLd != nil {
			if ft, err := fontapi.NewFont(regLd); err == nil {
				regularFace = parsedFontFace{ft: ft}
			}
		}
	}

	switch runtime.GOOS {
	case "darwin":
		// macOS 15+ stores PingFang.ttc under MobileAsset Font bundles; older macOS under /System/Library/Fonts
		if matches, _ := filepath.Glob("/System/Library/AssetsV2/com_apple_MobileAsset_Font*/*/AssetData/PingFang.ttc"); len(matches) > 0 {
			for _, p := range matches {
				tryFile(p, "pingfang sc", 0)
			}
		}
		tryFile("/System/Library/Fonts/PingFang.ttc", "pingfang sc", 0)
		tryFile("/System/Library/Fonts/STHeiti Light.ttc", "", font.Normal)
		tryFile("/System/Library/Fonts/Hiragino Sans GB.ttc", "", 0)

	case "windows":
		winDir := os.Getenv("WINDIR")
		if winDir == "" {
			winDir = `C:\Windows`
		}
		fdir := filepath.Join(winDir, "Fonts")
		tryFile(filepath.Join(fdir, "msyh.ttc"), "microsoft yahei", font.Normal)
		tryFile(filepath.Join(fdir, "msyh.ttf"), "", font.Normal)
		tryFile(filepath.Join(fdir, "simhei.ttf"), "", font.Normal)

	case "linux":
		if _, err := exec.LookPath("fc-match"); err == nil {
			if out, err := exec.Command("fc-match", "-f", "%{file}", ":lang=zh-cn:weight=regular").Output(); err == nil {
				tryFile(strings.TrimSpace(string(out)), "sc", font.Normal)
			}
		}
		linuxCandidates := []struct {
			path string
			sub  string
			w    font.Weight
		}{
			{"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", "sc", font.Normal},
			{"/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", "sc", font.Normal},
			{"/usr/share/fonts/truetype/noto/NotoSansSC-Regular.ttf", "", font.Normal},
			{"/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", "", font.Normal},
			{"/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", "", font.Normal},
		}
		for _, c := range linuxCandidates {
			tryFile(c.path, c.sub, c.w)
		}
	}

	if regularFace == nil {
		return nil
	}
	// Share the single SC face for both Normal and Medium weights so we never
	// hold two 14+ MiB CJK glyph tables in RAM simultaneously.
	return []font.FontFace{
		{Font: font.Font{Typeface: "RillSC", Weight: font.Normal}, Face: regularFace},
		{Font: font.Font{Typeface: "RillSC", Weight: font.Medium}, Face: regularFace},
	}
}
