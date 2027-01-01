//go:build !ttyonly

package gui

import (
	"image"
	"image/color"
	"math"

	"gioui.org/f32"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
)

type iconKind uint8

const (
	icoGlobe iconKind = iota
	icoSub
	icoTraffic
	icoLog
	icoSettings
	icoMoon
	icoSun
	icoPower
	icoShield
	icoShieldCheck
	icoCopy
	icoSpeed
	icoShare
	icoEdit
	icoTrash
	icoCheck
	icoRefresh
	icoLock
)

// drawVectorIcon paints a crisp anti-aliased 24x24 Material-style vector icon at any DPI.
func drawVectorIcon(gtx layout.Context, kind iconKind, sizeDp unit.Dp, col color.NRGBA) layout.Dimensions {
	px := gtx.Dp(sizeDp)
	if px <= 0 {
		return layout.Dimensions{}
	}
	s := float32(px) / 24.0
	sw := float32(math.Max(1.3, float64(1.8*s)))

	pt := func(x, y float32) f32.Point { return f32.Pt(x*s, y*s) }
	strokePath := func(fn func(p *clip.Path), width float32) {
		var p clip.Path
		p.Begin(gtx.Ops)
		fn(&p)
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: width}.Op())
	}
	fillCircle := func(cx, cy, r float32) {
		rect := image.Rect(
			int(math.Round(float64((cx-r)*s))),
			int(math.Round(float64((cy-r)*s))),
			int(math.Round(float64((cx+r)*s))),
			int(math.Round(float64((cy+r)*s))),
		)
		paint.FillShape(gtx.Ops, col, clip.Ellipse(rect).Op(gtx.Ops))
	}
	strokeCircle := func(cx, cy, r, w float32) {
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(cx+r, cy))
			p.ArcTo(pt(cx, cy), pt(cx, cy), 2*math.Pi)
		}, w)
	}

	switch kind {
	case icoGlobe:
		strokeCircle(12, 12, 8.5, sw)
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(3.8, 12))
			p.LineTo(pt(20.2, 12))
			p.MoveTo(pt(12, 3.5))
			p.QuadTo(pt(16.8, 12), pt(12, 20.5))
			p.MoveTo(pt(12, 3.5))
			p.QuadTo(pt(7.2, 12), pt(12, 20.5))
		}, sw*0.9)

	case icoSub:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(4.5, 6.5))
			p.LineTo(pt(19.5, 6.5))
			p.MoveTo(pt(4.5, 11.5))
			p.LineTo(pt(15.0, 11.5))
			p.MoveTo(pt(4.5, 16.5))
			p.LineTo(pt(11.5, 16.5))
			startAng := -math.Pi * 0.25
			sweep := math.Pi * 1.5
			sx := 16.8 + float32(3.1*math.Cos(startAng))
			sy := 16.2 + float32(3.1*math.Sin(startAng))
			p.MoveTo(pt(sx, sy))
			p.ArcTo(pt(16.8, 16.2), pt(16.8, 16.2), float32(sweep))
			p.MoveTo(pt(19.7, 13.0))
			p.LineTo(pt(19.9, 15.8))
			p.LineTo(pt(17.1, 15.6))
		}, sw)

	case icoTraffic:
		strokePath(func(p *clip.Path) {
			// Clean Material Symbols-style 3-bar analytics icon on baseline
			p.MoveTo(pt(4.0, 19.5))
			p.LineTo(pt(20.0, 19.5))
			p.MoveTo(pt(7.2, 19.5))
			p.LineTo(pt(7.2, 13.0))
			p.MoveTo(pt(12.0, 19.5))
			p.LineTo(pt(12.0, 6.0))
			p.MoveTo(pt(16.8, 19.5))
			p.LineTo(pt(16.8, 10.2))
		}, sw*1.1)

	case icoLog:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(6, 3.5))
			p.LineTo(pt(14.5, 3.5))
			p.LineTo(pt(18.5, 7.5))
			p.LineTo(pt(18.5, 20.5))
			p.LineTo(pt(6, 20.5))
			p.Close()
			p.MoveTo(pt(14, 3.5))
			p.LineTo(pt(14, 8))
			p.LineTo(pt(18.5, 8))
			p.MoveTo(pt(8.8, 12))
			p.LineTo(pt(15.6, 12))
			p.MoveTo(pt(8.8, 15.8))
			p.LineTo(pt(15.6, 15.8))
		}, sw)

	case icoSettings:
		strokeCircle(12, 12, 3.2, sw)
		strokeCircle(12, 12, 7.2, sw)
		strokePath(func(p *clip.Path) {
			for i := 0; i < 8; i++ {
				ang := float64(i) * math.Pi / 4.0
				x0 := 12 + float32(7.0*math.Cos(ang))
				y0 := 12 + float32(7.0*math.Sin(ang))
				x1 := 12 + float32(9.6*math.Cos(ang))
				y1 := 12 + float32(9.6*math.Sin(ang))
				p.MoveTo(pt(x0, y0))
				p.LineTo(pt(x1, y1))
			}
		}, sw*1.05)

	case icoMoon:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(19.2, 14.4))
			p.CubeTo(pt(17.6, 18.0), pt(13.8, 20.2), pt(9.8, 19.6))
			p.CubeTo(pt(5.5, 18.8), pt(3.2, 14.5), pt(4.5, 10.2))
			p.CubeTo(pt(5.4, 7.0), pt(8.1, 4.8), pt(11.4, 4.4))
			p.CubeTo(pt(9.6, 7.5), pt(10.2, 11.4), pt(13.0, 13.4))
			p.CubeTo(pt(14.8, 14.7), pt(17.2, 15.0), pt(19.2, 14.4))
			p.Close()
		}, sw)

	case icoSun:
		strokeCircle(12, 12, 4.2, sw)
		strokePath(func(p *clip.Path) {
			for i := 0; i < 8; i++ {
				ang := float64(i) * math.Pi / 4.0
				x0 := 12 + float32(6.8*math.Cos(ang))
				y0 := 12 + float32(6.8*math.Sin(ang))
				x1 := 12 + float32(9.4*math.Cos(ang))
				y1 := 12 + float32(9.4*math.Sin(ang))
				p.MoveTo(pt(x0, y0))
				p.LineTo(pt(x1, y1))
			}
		}, sw)

	case icoPower:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(12, 3.5))
			p.LineTo(pt(12, 11.5))
		}, sw*1.1)
		strokePath(func(p *clip.Path) {
			startAng := -math.Pi/2 + 0.58
			sweep := 2*math.Pi - 1.16
			sx := 12 + float32(7.6*math.Cos(startAng))
			sy := 12 + float32(7.6*math.Sin(startAng))
			p.MoveTo(pt(sx, sy))
			p.ArcTo(pt(12, 12), pt(12, 12), float32(sweep))
		}, sw*1.05)

	case icoShield, icoShieldCheck:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(12, 3.0))
			p.LineTo(pt(19.5, 6.2))
			p.LineTo(pt(19.5, 11.8))
			p.CubeTo(pt(19.5, 16.4), pt(16.2, 19.6), pt(12, 21.0))
			p.CubeTo(pt(7.8, 19.6), pt(4.5, 16.4), pt(4.5, 11.8))
			p.LineTo(pt(4.5, 6.2))
			p.Close()
		}, sw*1.05)
		if kind == icoShieldCheck {
			strokePath(func(p *clip.Path) {
				p.MoveTo(pt(8.5, 12.2))
				p.LineTo(pt(11.0, 14.8))
				p.LineTo(pt(15.8, 9.6))
			}, sw*1.15)
		}

	case icoCopy:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(9, 8.5))
			p.LineTo(pt(18.5, 8.5))
			p.LineTo(pt(18.5, 19.5))
			p.LineTo(pt(9, 19.5))
			p.Close()
			p.MoveTo(pt(6, 15.5))
			p.LineTo(pt(5.5, 15.5))
			p.LineTo(pt(5.5, 4.5))
			p.LineTo(pt(15, 4.5))
			p.LineTo(pt(15, 6))
		}, sw*0.95)

	case icoSpeed:
		strokePath(func(p *clip.Path) {
			startAng := math.Pi * 0.85
			sweep := math.Pi * 1.30
			sx := 12 + float32(8.0*math.Cos(startAng))
			sy := 13.5 + float32(8.0*math.Sin(startAng))
			p.MoveTo(pt(sx, sy))
			p.ArcTo(pt(12, 13.5), pt(12, 13.5), float32(sweep))
			p.MoveTo(pt(12, 13.5))
			p.LineTo(pt(16.8, 9.2))
		}, sw)
		fillCircle(12, 13.5, 1.5)

	case icoShare:
		fillCircle(17.5, 5.5, 2.3)
		fillCircle(6.5, 12.0, 2.3)
		fillCircle(17.5, 18.5, 2.3)
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(8.5, 10.8))
			p.LineTo(pt(15.5, 6.7))
			p.MoveTo(pt(8.5, 13.2))
			p.LineTo(pt(15.5, 17.3))
		}, sw*0.9)

	case icoEdit:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(4.5, 19.5))
			p.LineTo(pt(5.6, 15.2))
			p.LineTo(pt(15.8, 5.0))
			p.LineTo(pt(19.0, 8.2))
			p.LineTo(pt(8.8, 18.4))
			p.Close()
			p.MoveTo(pt(13.6, 7.2))
			p.LineTo(pt(16.8, 10.4))
		}, sw*0.95)

	case icoTrash:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(5.0, 7.0))
			p.LineTo(pt(19.0, 7.0))
			p.MoveTo(pt(9.2, 7.0))
			p.LineTo(pt(9.8, 4.5))
			p.LineTo(pt(14.2, 4.5))
			p.LineTo(pt(14.8, 7.0))
			p.MoveTo(pt(7.0, 7.0))
			p.LineTo(pt(7.8, 19.5))
			p.LineTo(pt(16.2, 19.5))
			p.LineTo(pt(17.0, 7.0))
			p.MoveTo(pt(10.3, 10.5))
			p.LineTo(pt(10.3, 16.5))
			p.MoveTo(pt(13.7, 10.5))
			p.LineTo(pt(13.7, 16.5))
		}, sw*0.95)

	case icoCheck:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(5.5, 12.5))
			p.LineTo(pt(10.0, 17.0))
			p.LineTo(pt(18.5, 7.5))
		}, sw*1.35)

	case icoRefresh:
		strokePath(func(p *clip.Path) {
			startAng := -math.Pi * 0.22
			sweep := math.Pi * 1.62
			sx := 12 + float32(7.4*math.Cos(startAng))
			sy := 12 + float32(7.4*math.Sin(startAng))
			p.MoveTo(pt(sx, sy))
			p.ArcTo(pt(12, 12), pt(12, 12), float32(sweep))
			p.MoveTo(pt(18.8, 4.8))
			p.LineTo(pt(19.0, 9.2))
			p.LineTo(pt(14.6, 8.8))
		}, sw)

	case icoLock:
		strokePath(func(p *clip.Path) {
			p.MoveTo(pt(8.2, 10.5))
			p.LineTo(pt(8.2, 7.8))
			p.CubeTo(pt(8.2, 4.8), pt(15.8, 4.8), pt(15.8, 7.8))
			p.LineTo(pt(15.8, 10.5))
			p.MoveTo(pt(6.0, 10.5))
			p.LineTo(pt(18.0, 10.5))
			p.LineTo(pt(18.0, 19.5))
			p.LineTo(pt(6.0, 19.5))
			p.Close()
		}, sw)
		fillCircle(12, 15.0, 1.3)
	}

	return layout.Dimensions{Size: image.Pt(px, px)}
}
