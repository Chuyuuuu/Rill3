//go:build !ttyonly

package gui

import (
	"image/color"

	"gioui.org/font"
	"gioui.org/text"
	"gioui.org/widget/material"
)

// md3Palette defines authentic Google Material Design 3 baseline blue tokens.
type md3Palette struct {
	Bg                 color.NRGBA
	DrawerBg           color.NRGBA
	Surface            color.NRGBA
	SurfaceLow         color.NRGBA
	SurfaceHigh        color.NRGBA
	Primary            color.NRGBA
	OnPrimary          color.NRGBA
	PrimaryContainer   color.NRGBA
	OnPrimaryContainer color.NRGBA
	OnSurface          color.NRGBA
	OnSurfaceVariant   color.NRGBA
	Outline            color.NRGBA
	OutlineVariant     color.NRGBA
	Success            color.NRGBA
	SuccessContainer   color.NRGBA
	OnSuccessContainer color.NRGBA
	Warning            color.NRGBA
	Error              color.NRGBA
	ErrorContainer     color.NRGBA
	OnErrorContainer   color.NRGBA
	Hover              color.NRGBA
	Scrim              color.NRGBA
	SnackbarBg         color.NRGBA
	SnackbarFg         color.NRGBA
}

func rgb(hex uint32) color.NRGBA {
	return color.NRGBA{
		R: uint8((hex >> 16) & 0xFF),
		G: uint8((hex >> 8) & 0xFF),
		B: uint8(hex & 0xFF),
		A: 0xFF,
	}
}

func rgba(hex uint32, alpha uint8) color.NRGBA {
	c := rgb(hex)
	c.A = alpha
	return c
}

var md3Light = md3Palette{
	Bg:                 rgb(0xF8FAFD),
	DrawerBg:           rgb(0xEDF2FA),
	Surface:            rgb(0xFFFFFF),
	SurfaceLow:         rgb(0xF3F6FC),
	SurfaceHigh:        rgb(0xE3EAF6),
	Primary:            rgb(0x0B57D0),
	OnPrimary:          rgb(0xFFFFFF),
	PrimaryContainer:   rgb(0xD3E3FD),
	OnPrimaryContainer: rgb(0x041E49),
	OnSurface:          rgb(0x1F1F1F),
	OnSurfaceVariant:   rgb(0x5F6368),
	Outline:            rgb(0x747775),
	OutlineVariant:     rgb(0xE0E3E7),
	Success:            rgb(0x146C2E),
	SuccessContainer:   rgb(0xC4EED0),
	OnSuccessContainer: rgb(0x072711),
	Warning:            rgb(0xB06000),
	Error:              rgb(0xB3261E),
	ErrorContainer:     rgb(0xF9DEDC),
	OnErrorContainer:   rgb(0x410E0B),
	Hover:              rgba(0x1F1F1F, 0x10),
	Scrim:              rgba(0x000000, 0x5C),
	SnackbarBg:         rgb(0x303134),
	SnackbarFg:         rgb(0xF8FAFD),
}

var md3Dark = md3Palette{
	Bg:                 rgb(0x111318),
	DrawerBg:           rgb(0x1C2028),
	Surface:            rgb(0x191C23),
	SurfaceLow:         rgb(0x171A21),
	SurfaceHigh:        rgb(0x262B36),
	Primary:            rgb(0xA8C7FA),
	OnPrimary:          rgb(0x062E6F),
	PrimaryContainer:   rgb(0x0842A0),
	OnPrimaryContainer: rgb(0xD3E3FD),
	OnSurface:          rgb(0xE3E3E3),
	OnSurfaceVariant:   rgb(0x9AA0A6),
	Outline:            rgb(0x8E918F),
	OutlineVariant:     rgb(0x2C303A),
	Success:            rgb(0x6DD58C),
	SuccessContainer:   rgb(0x0F5223),
	OnSuccessContainer: rgb(0xC4EED0),
	Warning:            rgb(0xFBBC04),
	Error:              rgb(0xF2B8B5),
	ErrorContainer:     rgb(0x8C1D18),
	OnErrorContainer:   rgb(0xF9DEDC),
	Hover:              rgba(0xE3E3E3, 0x14),
	Scrim:              rgba(0x000000, 0x8C),
	SnackbarBg:         rgb(0xE3E3E3),
	SnackbarFg:         rgb(0x1F1F1F),
}

func newMD3MaterialTheme(pal md3Palette) *material.Theme {
	th := material.NewTheme()
	col, hasSC := loadAppFontCollection()
	opts := []text.ShaperOption{text.WithCollection(col)}
	if hasSC {
		// Skip scanning OS font directories (e.g. C:\Windows\Fonts) on startup
		// since our embedded Google Fonts Latin + Monospace + CJK bundle is complete.
		opts = append(opts, text.NoSystemFonts())
	}
	th.Shaper = text.NewShaper(opts...)
	th.Face = "Google Sans, Noto Sans SC"
	applyMD3ToTheme(th, pal)
	return th
}

func applyMD3ToTheme(th *material.Theme, pal md3Palette) {
	th.Bg = pal.Bg
	th.Fg = pal.OnSurface
	th.ContrastBg = pal.Primary
	th.ContrastFg = pal.OnPrimary
}

var (
	// Google Fonts Material Design 3 typography roles:
	//   - UI Sans: Google Sans (Latin/Numbers/Symbols) + Noto Sans SC (CJK)
	//   - Mono / Telemetry: Google Sans Code + Noto Sans SC (CJK)
	fontRegular  = font.Font{Typeface: "Google Sans, Noto Sans SC", Weight: font.Normal}
	fontMedium   = font.Font{Typeface: "Google Sans, Noto Sans SC", Weight: font.Medium}
	fontSemiBold = font.Font{Typeface: "Google Sans, Noto Sans SC", Weight: font.SemiBold}
	fontMono     = font.Font{Typeface: "Google Sans Code, Noto Sans SC", Weight: font.Normal}
	fontMonoMed  = font.Font{Typeface: "Google Sans Code, Noto Sans SC", Weight: font.Medium}
)
