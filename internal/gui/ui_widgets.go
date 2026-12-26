//go:build !ttyonly

package gui

import (
	"image"
	"image/color"
	"math"
	"time"

	"gioui.org/font"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

type animatedSwitch struct {
	btn  widget.Clickable
	anim animFloat
}

func fillBackground(gtx layout.Context, col color.NRGBA) {
	paint.FillShape(gtx.Ops, col, clip.Rect{Max: gtx.Constraints.Max}.Op())
}

func roundedCard(gtx layout.Context, radiusDp unit.Dp, bg color.NRGBA, w layout.Widget) layout.Dimensions {
	macro := op.Record(gtx.Ops)
	dims := w(gtx)
	call := macro.Stop()

	r := gtx.Dp(radiusDp)
	rr := clip.UniformRRect(image.Rectangle{Max: dims.Size}, r)
	paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
	stack := rr.Push(gtx.Ops)
	call.Add(gtx.Ops)
	stack.Pop()
	return dims
}

func hairlineDivider(gtx layout.Context, col color.NRGBA) layout.Dimensions {
	h := gtx.Dp(1)
	if h < 1 {
		h = 1
	}
	sz := image.Pt(gtx.Constraints.Max.X, h)
	paint.FillShape(gtx.Ops, col, clip.Rect{Max: sz}.Op())
	return layout.Dimensions{Size: sz}
}

func labelText(gtx layout.Context, th *material.Theme, txt string, size unit.Sp, col color.NRGBA, f font.Font) layout.Dimensions {
	lbl := material.Label(th, size, txt)
	lbl.Color = col
	lbl.Font = f
	return lbl.Layout(gtx)
}

func labelSingleLine(gtx layout.Context, th *material.Theme, txt string, size unit.Sp, col color.NRGBA, f font.Font) layout.Dimensions {
	lbl := material.Label(th, size, txt)
	lbl.Color = col
	lbl.Font = f
	lbl.MaxLines = 1
	return lbl.Layout(gtx)
}

func pillButton(gtx layout.Context, th *material.Theme, pal md3Palette, btn *widget.Clickable, text string, bg, fg color.NRGBA, hPad unit.Dp, height unit.Dp) layout.Dimensions {
	return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		macro := op.Record(gtx.Ops)
		dims := layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: hPad, Right: hPad}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, th, text, unit.Sp(14), fg, fontMedium)
		})
		call := macro.Stop()

		origH := dims.Size.Y
		minH := gtx.Dp(height)
		if dims.Size.Y < minH {
			dims.Size.Y = minH
		}
		rad := dims.Size.Y / 2
		rr := clip.UniformRRect(image.Rectangle{Max: dims.Size}, rad)
		if bg.A > 0 {
			paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
		}
		if btn.Pressed() {
			paint.FillShape(gtx.Ops, scaleAlpha(pal.Hover, 1.5), rr.Op(gtx.Ops))
		} else if btn.Hovered() {
			paint.FillShape(gtx.Ops, pal.Hover, rr.Op(gtx.Ops))
		}
		stack := rr.Push(gtx.Ops)
		pointer.CursorPointer.Add(gtx.Ops)
		dy := (dims.Size.Y - origH) / 2
		if dy > 0 {
			off := op.Offset(image.Pt(0, dy)).Push(gtx.Ops)
			call.Add(gtx.Ops)
			off.Pop()
		} else {
			call.Add(gtx.Ops)
		}
		stack.Pop()
		return dims
	})
}

func iconCircleButton(gtx layout.Context, pal md3Palette, btn *widget.Clickable, kind iconKind, sizeDp unit.Dp, col, hoverBg color.NRGBA) layout.Dimensions {
	return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		box := gtx.Dp(sizeDp)
		sz := image.Pt(box, box)
		rr := clip.UniformRRect(image.Rectangle{Max: sz}, box/2)
		if btn.Pressed() {
			paint.FillShape(gtx.Ops, scaleAlpha(hoverBg, 1.4), rr.Op(gtx.Ops))
		} else if btn.Hovered() {
			paint.FillShape(gtx.Ops, hoverBg, rr.Op(gtx.Ops))
		}
		stack := rr.Push(gtx.Ops)
		pointer.CursorPointer.Add(gtx.Ops)
		icoDp := unit.Dp(18)
		icoPx := gtx.Dp(icoDp)
		off := (box - icoPx) / 2
		t := op.Offset(image.Pt(off, off)).Push(gtx.Ops)
		drawVectorIcon(gtx, kind, icoDp, col)
		t.Pop()
		stack.Pop()
		return layout.Dimensions{Size: sz}
	})
}

// md3AnimatedSwitch renders a silky 60/120Hz Material Design 3 52x32 switch with
// elastic thumb expansion (16dp <-> 24dp), track color morph, and checkmark fade.
func md3AnimatedSwitch(gtx layout.Context, pal md3Palette, sw *animatedSwitch, on bool) layout.Dimensions {
	target := float32(0)
	if on {
		target = 1
	}
	t := sw.anim.Value(gtx, target, 200*time.Millisecond)

	return sw.btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		w := gtx.Dp(52)
		h := gtx.Dp(32)
		sz := image.Pt(w, h)
		trackRR := clip.UniformRRect(image.Rectangle{Max: sz}, h/2)

		trackCol := lerpColor(pal.SurfaceHigh, pal.Primary, t)
		paint.FillShape(gtx.Ops, trackCol, trackRR.Op(gtx.Ops))

		if t < 0.99 {
			borderCol := scaleAlpha(pal.Outline, 1-t)
			borderW := float32(gtx.Dp(2))
			inset := gtx.Dp(1)
			strokeRR := clip.UniformRRect(image.Rect(inset, inset, w-inset, h-inset), (h-2*inset)/2)
			paint.FillShape(gtx.Ops, borderCol, clip.Stroke{Path: strokeRR.Path(gtx.Ops), Width: borderW}.Op())
		}

		stack := trackRR.Push(gtx.Ops)
		pointer.CursorPointer.Add(gtx.Ops)

		// Elastic thumb diameter: 16dp (off) -> 24dp (on), subtle 2dp expand while pressed
		baseD := lerpF32(float32(gtx.Dp(16)), float32(gtx.Dp(24)), t)
		if sw.btn.Pressed() {
			baseD += float32(gtx.Dp(2))
		}
		thumbD := int(math.Round(float64(baseD)))
		// Center X glides smoothly from 16dp (off center) to 36dp (on center)
		cx := lerpF32(float32(gtx.Dp(16)), float32(w-gtx.Dp(16)), t)
		tx := int(math.Round(float64(cx))) - thumbD/2
		ty := (h - thumbD) / 2

		thumbCol := lerpColor(pal.Outline, pal.OnPrimary, t)
		paint.FillShape(gtx.Ops, thumbCol, clip.Ellipse(image.Rect(tx, ty, tx+thumbD, ty+thumbD)).Op(gtx.Ops))

		if t > 0.25 {
			chkAlpha := (t - 0.25) / 0.75
			chkCol := scaleAlpha(pal.Primary, chkAlpha)
			chkDp := unit.Dp(14)
			chkPx := gtx.Dp(chkDp)
			off := op.Offset(image.Pt(tx+(thumbD-chkPx)/2, ty+(thumbD-chkPx)/2)).Push(gtx.Ops)
			drawVectorIcon(gtx, icoCheck, chkDp, chkCol)
			off.Pop()
		}

		stack.Pop()
		return layout.Dimensions{Size: sz}
	})
}

func md3Radio(gtx layout.Context, pal md3Palette, active, running bool) layout.Dimensions {
	d := gtx.Dp(20)
	sz := image.Pt(d, d)
	ringCol := pal.Outline
	if active {
		ringCol = pal.Primary
	}
	if running {
		ringCol = pal.Success
	}
	inset := gtx.Dp(1)
	ringRR := clip.UniformRRect(image.Rect(inset, inset, d-inset, d-inset), (d-2*inset)/2)
	paint.FillShape(gtx.Ops, ringCol, clip.Stroke{Path: ringRR.Path(gtx.Ops), Width: float32(gtx.Dp(2))}.Op())
	if active || running {
		dot := gtx.Dp(10)
		o := (d - dot) / 2
		paint.FillShape(gtx.Ops, ringCol, clip.Ellipse(image.Rect(o, o, o+dot, o+dot)).Op(gtx.Ops))
	}
	return layout.Dimensions{Size: sz}
}

func md3EditorField(gtx layout.Context, th *material.Theme, pal md3Palette, ed *widget.Editor, hint string, mono bool, minH unit.Dp) layout.Dimensions {
	focused := gtx.Focused(ed)
	borderCol := pal.OutlineVariant
	borderW := float32(gtx.Dp(1))
	if focused {
		borderCol = pal.Primary
		borderW = float32(gtx.Dp(2))
	}
	macro := op.Record(gtx.Ops)
	dims := layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		if minH > 0 {
			mpx := gtx.Dp(minH) - gtx.Dp(20)
			if mpx > 0 && gtx.Constraints.Min.Y < mpx {
				gtx.Constraints.Min.Y = mpx
			}
		}
		e := material.Editor(th, ed, hint)
		e.Color = pal.OnSurface
		e.HintColor = pal.OnSurfaceVariant
		e.SelectionColor = pal.PrimaryContainer
		if mono {
			e.Font = fontMono
			e.TextSize = unit.Sp(12.5)
		} else {
			e.Font = fontRegular
			e.TextSize = unit.Sp(14)
		}
		return e.Layout(gtx)
	})
	call := macro.Stop()

	rad := gtx.Dp(12)
	rr := clip.UniformRRect(image.Rectangle{Max: dims.Size}, rad)
	paint.FillShape(gtx.Ops, pal.Surface, rr.Op(gtx.Ops))
	paint.FillShape(gtx.Ops, borderCol, clip.Stroke{Path: rr.Path(gtx.Ops), Width: borderW}.Op())
	stack := rr.Push(gtx.Ops)
	call.Add(gtx.Ops)
	stack.Pop()
	return dims
}

// navDrawerItem renders one navigation destination (active pill background is drawn
// smoothly as a gliding indicator behind the stack by layoutDrawer).
func navDrawerItem(gtx layout.Context, th *material.Theme, pal md3Palette, btn *widget.Clickable, kind iconKind, label string, active bool) layout.Dimensions {
	return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		h := gtx.Dp(48)
		w := gtx.Constraints.Max.X
		sz := image.Pt(w, h)
		rr := clip.UniformRRect(image.Rectangle{Max: sz}, h/2)

		fg := pal.OnSurfaceVariant
		if active {
			fg = pal.OnPrimaryContainer
		} else if btn.Hovered() {
			paint.FillShape(gtx.Ops, pal.Hover, rr.Op(gtx.Ops))
			fg = pal.OnSurface
		}

		stack := rr.Push(gtx.Ops)
		pointer.CursorPointer.Add(gtx.Ops)
		gtx.Constraints = layout.Exact(sz)
		layout.W.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			gtx.Constraints.Min = image.Point{}
			return layout.Inset{Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return drawVectorIcon(gtx, kind, unit.Dp(20), fg)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, th, label, unit.Sp(14), fg, fontMedium)
					}),
				)
			})
		})
		stack.Pop()
		return layout.Dimensions{Size: sz}
	})
}
