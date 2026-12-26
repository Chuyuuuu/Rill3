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
	"gioui.org/font/gofont"
	"gioui.org/font/opentype"
	fontapi "github.com/go-text/typesetting/font"
	ot "github.com/go-text/typesetting/font/opentype"
)

type parsedFontFace struct {
	ft *fontapi.Font
}

func (p parsedFontFace) Face() *fontapi.Face {
	return fontapi.NewFace(p.ft)
}

var (
	fontColOnce  sync.Once
	fontColData  []font.FontFace
	fontColHasSC bool
)

// loadAppFontCollection combines gofont (for Go Mono / Latin) with the OS's
// native Simplified Chinese sans-serif fonts (Regular + Medium) so every CJK
// glyph renders crisply on macOS, Windows, and Linux with zero missing-glyph boxes.
func loadAppFontCollection() ([]font.FontFace, bool) {
	fontColOnce.Do(func() {
		sc := loadSystemSCFaces()
		fontColHasSC = len(sc) > 0
		col := make([]font.FontFace, 0, len(sc)+16)
		col = append(col, sc...)
		col = append(col, gofont.Collection()...)
		fontColData = col
		// Immediately reclaim transient OpenType table parse buffers back to OS.
		runtime.GC()
		debug.FreeOSMemory()
	})
	return fontColData, fontColHasSC
}

func loadSystemSCFaces() []font.FontFace {
	var regularFace, mediumFace font.Face

	// Stream TTC/TTF headers directly from disk via *os.File and inspect only the
	// lightweight name/OS2 tables via fontapi.Describe, then parse glyph outlines
	// ONLY for the 1-2 selected Simplified Chinese faces. This avoids loading 75+ MiB
	// PingFang.ttc / 37+ MiB msyh.ttc into heap and parsing all 24 faces (~350 MiB spike!).
	tryFile := func(path string, preferSubstr string, forceWeight font.Weight) {
		if path == "" || (regularFace != nil && mediumFace != nil) {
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

		var regLd, medLd *ot.Loader
		// First pass: prefer faces matching Simplified Chinese typeface name (e.g. "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC")
		pickFrom := func(requireMatch bool) {
			for _, c := range cands {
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
				if w <= font.Normal && regularFace == nil && regLd == nil {
					regLd = c.ld
				} else if w > font.Normal && w <= font.Bold && mediumFace == nil && medLd == nil {
					medLd = c.ld
				}
			}
		}
		if preferSubstr != "" {
			pickFrom(true)
		}
		pickFrom(false)

		if regLd != nil {
			if ft, err := fontapi.NewFont(regLd); err == nil {
				regularFace = parsedFontFace{ft: ft}
			}
		}
		if medLd != nil {
			if medLd == regLd && regularFace != nil {
				mediumFace = regularFace
			} else if ft, err := fontapi.NewFont(medLd); err == nil {
				mediumFace = parsedFontFace{ft: ft}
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
		tryFile("/System/Library/Fonts/STHeiti Medium.ttc", "", font.Medium)
		tryFile("/System/Library/Fonts/Hiragino Sans GB.ttc", "", 0)

	case "windows":
		winDir := os.Getenv("WINDIR")
		if winDir == "" {
			winDir = `C:\Windows`
		}
		fdir := filepath.Join(winDir, "Fonts")
		tryFile(filepath.Join(fdir, "msyh.ttc"), "microsoft yahei", font.Normal)
		tryFile(filepath.Join(fdir, "msyhbd.ttc"), "microsoft yahei", font.Medium)
		tryFile(filepath.Join(fdir, "msyh.ttf"), "", font.Normal)
		tryFile(filepath.Join(fdir, "simhei.ttf"), "", font.Normal)

	case "linux":
		if _, err := exec.LookPath("fc-match"); err == nil {
			if out, err := exec.Command("fc-match", "-f", "%{file}", ":lang=zh-cn:weight=regular").Output(); err == nil {
				tryFile(strings.TrimSpace(string(out)), "sc", font.Normal)
			}
			if out, err := exec.Command("fc-match", "-f", "%{file}", ":lang=zh-cn:weight=medium").Output(); err == nil {
				tryFile(strings.TrimSpace(string(out)), "sc", font.Medium)
			}
			if out, err := exec.Command("fc-match", "-f", "%{file}", ":lang=zh-cn:weight=bold").Output(); err == nil {
				tryFile(strings.TrimSpace(string(out)), "sc", font.Medium)
			}
		}
		linuxCandidates := []struct {
			path string
			sub  string
			w    font.Weight
		}{
			{"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", "sc", font.Normal},
			{"/usr/share/fonts/opentype/noto/NotoSansCJK-Medium.ttc", "sc", font.Medium},
			{"/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc", "sc", font.Medium},
			{"/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", "sc", font.Normal},
			{"/usr/share/fonts/noto-cjk/NotoSansCJK-Medium.ttc", "sc", font.Medium},
			{"/usr/share/fonts/truetype/noto/NotoSansSC-Regular.ttf", "", font.Normal},
			{"/usr/share/fonts/truetype/noto/NotoSansSC-Medium.ttf", "", font.Medium},
			{"/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", "", font.Normal},
			{"/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", "", font.Normal},
		}
		for _, c := range linuxCandidates {
			tryFile(c.path, c.sub, c.w)
		}
	}

	var out []font.FontFace
	if regularFace != nil {
		out = append(out, font.FontFace{
			Font: font.Font{Typeface: "RillSC", Weight: font.Normal},
			Face: regularFace,
		})
	}
	if mediumFace != nil {
		out = append(out, font.FontFace{
			Font: font.Font{Typeface: "RillSC", Weight: font.Medium},
			Face: mediumFace,
		})
	} else if regularFace != nil {
		// Map Medium to Regular Simplified Chinese rather than falling back to a Japanese font.
		out = append(out, font.FontFace{
			Font: font.Font{Typeface: "RillSC", Weight: font.Medium},
			Face: regularFace,
		})
	}
	if regularFace == nil && mediumFace != nil {
		out = append(out, font.FontFace{
			Font: font.Font{Typeface: "RillSC", Weight: font.Normal},
			Face: mediumFace,
		})
	}
	return out
}
