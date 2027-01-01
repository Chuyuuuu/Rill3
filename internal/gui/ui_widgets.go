//go:build !ttyonly

package gui

import (
	"image"
	"image/color"
	"math"
	"time"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/key"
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

type segmentedControlState struct {
	xAnim animFloat
	wAnim animFloat
	tAnim []animFloat
}

func (s *segmentedControlState) reset() {
	s.xAnim.init = false
	s.wAnim.init = false
	for i := range s.tAnim {
		s.tAnim[i].init = false
	}
}

type segmentedOption struct {
	btn   *widget.Clickable
	label string
}

// md3SegmentedControl renders a flat Material Design 3 segmented pill switcher
// whose solid PrimaryContainer indicator glides smoothly in X and morphs width
// across variable-width labels (e.g. "24小时" <-> "天" / "周" / "月").
func md3SegmentedControl(
	gtx layout.Context,
	th *material.Theme,
	pal md3Palette,
	st *segmentedControlState,
	selected int,
	hPad unit.Dp,
	height unit.Dp,
	opts ...segmentedOption,
) layout.Dimensions {
	if len(opts) == 0 {
		return layout.Dimensions{}
	}
	if selected < 0 || selected >= len(opts) {
		selected = 0
	}
	if len(st.tAnim) < len(opts) {
		next := make([]animFloat, len(opts))
		copy(next, st.tAnim)
		st.tAnim = next
	}

	return roundedCard(gtx, unit.Dp(20), pal.DrawerBg, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(3), Right: unit.Dp(3)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			minH := gtx.Dp(height)
			type measured struct {
				x, w, h int
				origH   int
				call    op.CallOp
			}
			items := make([]measured, len(opts))
			curX := 0
			maxH := minH

			// 1. Measure every option's label and record its text draw op with animated color.
			for i, opt := range opts {
				targetT := float32(0)
				if i == selected {
					targetT = 1
				}
				selT := st.tAnim[i].ValueWith(gtx, targetT, 200*time.Millisecond, easeMD3Standard)
				fg := lerpColor(pal.OnSurfaceVariant, pal.OnPrimaryContainer, selT)

				lblGtx := gtx
				lblGtx.Constraints.Min = image.Point{}
				macro := op.Record(gtx.Ops)
				d := layout.Inset{Top: unit.Dp(8), Bottom: unit.Dp(8), Left: hPad, Right: hPad}.Layout(lblGtx, func(gtx layout.Context) layout.Dimensions {
					return labelSingleLine(gtx, th, opt.label, unit.Sp(14), fg, fontMedium)
				})
				call := macro.Stop()

				h := d.Size.Y
				if h < minH {
					h = minH
				}
				if h > maxH {
					maxH = h
				}
				items[i] = measured{x: curX, w: d.Size.X, h: h, origH: d.Size.Y, call: call}
				curX += d.Size.X
			}

			// 2. Smoothly glide X and morph width of the solid PrimaryContainer capsule.
			sel := items[selected]
			indX := st.xAnim.ValueWith(gtx, float32(sel.x), 240*time.Millisecond, easeMD3Emphasized)
			indW := st.wAnim.ValueWith(gtx, float32(sel.w), 240*time.Millisecond, easeMD3Emphasized)
			ix0 := int(math.Round(float64(indX)))
			iw := int(math.Round(float64(indW)))
			if iw < 1 {
				iw = sel.w
			}
			indRect := image.Rect(ix0, 0, ix0+iw, maxH)
			indRR := clip.UniformRRect(indRect, maxH/2)
			paint.FillShape(gtx.Ops, pal.PrimaryContainer, indRR.Op(gtx.Ops))

			// 3. Lay out clickable option targets & text on top of the gliding indicator.
			for i, opt := range opts {
				m := items[i]
				off := op.Offset(image.Pt(m.x, 0)).Push(gtx.Ops)
				itemGtx := gtx
				itemGtx.Constraints = layout.Exact(image.Pt(m.w, maxH))
				opt.btn.Layout(itemGtx, func(gtx layout.Context) layout.Dimensions {
					sz := image.Pt(m.w, maxH)
					rr := clip.UniformRRect(image.Rectangle{Max: sz}, maxH/2)
					if opt.btn.Pressed() {
						paint.FillShape(gtx.Ops, scaleAlpha(pal.Hover, 1.5), rr.Op(gtx.Ops))
					} else if opt.btn.Hovered() {
						paint.FillShape(gtx.Ops, pal.Hover, rr.Op(gtx.Ops))
					}
					stack := rr.Push(gtx.Ops)
					pointer.CursorPointer.Add(gtx.Ops)
					dy := (maxH - m.origH) / 2
					if dy > 0 {
						t := op.Offset(image.Pt(0, dy)).Push(gtx.Ops)
						m.call.Add(gtx.Ops)
						t.Pop()
					} else {
						m.call.Add(gtx.Ops)
					}
					stack.Pop()
					return layout.Dimensions{Size: sz}
				})
				off.Pop()
			}

			return layout.Dimensions{Size: image.Pt(curX, maxH)}
		})
	})
}

type editorFieldState struct {
	focusAnim animFloat
	hoverAnim animFloat
	hovered   bool
	boxTag    struct{}
}

func (st *editorFieldState) stepFocus(gtx layout.Context, focused bool) float32 {
	target := float32(0)
	dur := 200 * time.Millisecond
	if focused {
		target = 1
		dur = 280 * time.Millisecond
	}
	return st.focusAnim.ValueWith(gtx, target, dur, easeMD3Standard)
}

func (st *editorFieldState) reset() {
	st.focusAnim.SetImmediate(0)
	st.hoverAnim.SetImmediate(0)
	st.hovered = false
}

func fillBackground(gtx layout.Context, col color.NRGBA) {
	paint.FillShape(gtx.Ops, col, clip.Rect{Max: gtx.Constraints.Max}.Op())
}

func roundedCard(gtx layout.Context, radiusDp unit.Dp, bg color.NRGBA, w layout.Widget) layout.Dimensions {
	return roundedCardSurface(gtx, radiusDp, bg, nil, false, w)
}

func roundedCardSurface(gtx layout.Context, radiusDp unit.Dp, bg color.NRGBA, tag event.Tag, passThrough bool, w layout.Widget) layout.Dimensions {
	macro := op.Record(gtx.Ops)
	dims := w(gtx)
	call := macro.Stop()

	r := gtx.Dp(radiusDp)
	rr := clip.UniformRRect(image.Rectangle{Max: dims.Size}, r)
	paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
	if tag != nil {
		// Register background click target in its own popped sibling clip BEFORE
		// the child clip stack so clicks on editors/buttons inside the card do
		// not bubble up to this card's background blur handler.
		bgStack := rr.Push(gtx.Ops)
		if passThrough {
			pass := pointer.PassOp{}.Push(gtx.Ops)
			event.Op(gtx.Ops, tag)
			pass.Pop()
		} else {
			event.Op(gtx.Ops, tag)
		}
		bgStack.Pop()
	}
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

type scrollBarFadeState struct {
	init        bool
	lastFirst   int
	lastOffset  int
	activeUntil time.Time
	fadeAnim    animFloat
}

// md3List lays out a scrollable list with a sleek auto-hiding Material Design 3
// scrollbar placed cleanly in the outer right margin (10dp outside card edges):
// invisible at rest, smoothly fading in while scrolling or hovering the track,
// and fading back out 900ms after scrolling stops.
func md3List(gtx layout.Context, th *material.Theme, pal md3Palette, list *widget.List, st *scrollBarFadeState, length int, elem layout.ListElement) layout.Dimensions {
	listDims := list.List.Layout(gtx, length, elem)
	if length <= 0 || listDims.Size.X <= 0 || listDims.Size.Y <= 0 {
		return listDims
	}

	// Track scroll movement and scrollbar hover/drag to drive smooth auto-hide.
	hovered := list.Scrollbar.IndicatorHovered() || list.Scrollbar.Dragging()
	var alpha float32
	if st != nil {
		if !st.init {
			st.init = true
			st.lastFirst = list.Position.First
			st.lastOffset = list.Position.Offset
			st.fadeAnim.SetImmediate(0)
		} else if list.Position.First != st.lastFirst || list.Position.Offset != st.lastOffset {
			st.lastFirst = list.Position.First
			st.lastOffset = list.Position.Offset
			st.activeUntil = gtx.Now.Add(900 * time.Millisecond)
		}
		target := float32(0)
		if hovered {
			target = 1
			st.activeUntil = gtx.Now.Add(600 * time.Millisecond)
		} else if !st.activeUntil.IsZero() && gtx.Now.Before(st.activeUntil) {
			target = 1
			gtx.Execute(op.InvalidateCmd{At: st.activeUntil})
		}
		dur := 220 * time.Millisecond
		if target > 0.5 {
			dur = 120 * time.Millisecond
		}
		alpha = st.fadeAnim.ValueWith(gtx, target, dur, easeMD3Standard)
	} else if hovered {
		alpha = 1
	}

	// Compute viewport range [start, end] matching Gio's material.List logic.
	lp := list.Position
	if lp.Length <= 0 {
		return listDims
	}
	lengthEstPx := float32(lp.Length)
	elemEstPx := lengthEstPx / float32(length)
	vStart := clamp01((float32(lp.First)*elemEstPx + float32(lp.Offset)) / lengthEstPx)
	vEnd := clamp01((float32(lp.First+lp.Count)*elemEstPx + float32(lp.OffsetLast)) / lengthEstPx)
	vFrac := vEnd - vStart
	visFrac := float32(listDims.Size.Y) / lengthEstPx
	if vFrac < 1 {
		diff := visFrac - vFrac
		vStart = clamp01(vStart - (vStart/(1-vFrac))*diff)
		vEnd = clamp01(vEnd + ((1-vEnd)/(1-vFrac))*diff)
	}
	if math.IsNaN(float64(vStart)) || math.IsNaN(float64(vEnd)) || vEnd <= vStart || vEnd-vStart >= 0.999 {
		return listDims
	}

	sb := material.Scrollbar(th, &list.Scrollbar)
	sb.Track.MajorPadding = unit.Dp(4)
	sb.Track.MinorPadding = unit.Dp(2)
	sb.Track.Color = color.NRGBA{}
	sb.Indicator.MajorMinLen = unit.Dp(32)
	sb.Indicator.MinorWidth = unit.Dp(4)
	sb.Indicator.CornerRadius = unit.Dp(2)
	sb.Indicator.Color = scaleAlpha(pal.OnSurfaceVariant, 0.34*alpha)
	sb.Indicator.HoverColor = scaleAlpha(pal.OnSurfaceVariant, 0.52*alpha)

	// Place the slim 4dp track in the right margin (+10dp outside the cards) so
	// it never overlaps rounded card surfaces even while scrolling.
	gutter := gtx.Dp(10)
	sbOff := op.Offset(image.Pt(gutter, 0)).Push(gtx.Ops)
	sbGtx := gtx
	sbGtx.Constraints.Min = listDims.Size
	sbGtx.Constraints.Max = listDims.Size
	layout.E.Layout(sbGtx, func(gtx layout.Context) layout.Dimensions {
		return sb.Layout(gtx, list.Axis, vStart, vEnd)
	})
	sbOff.Pop()

	if delta := list.ScrollDistance(); delta != 0 {
		list.List.ScrollBy(delta * float32(length))
		if st != nil {
			st.activeUntil = gtx.Now.Add(900 * time.Millisecond)
		}
	}
	return listDims
}

func clamp01(v float32) float32 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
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

// md3FilterChip renders a compact Material Design 3 filter chip for selecting local NICs.
func md3FilterChip(gtx layout.Context, th *material.Theme, pal md3Palette, btn *widget.Clickable, text string, selected bool) layout.Dimensions {
	return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		fg := pal.OnSurfaceVariant
		bg := pal.DrawerBg
		if selected {
			fg = pal.OnPrimaryContainer
			bg = pal.PrimaryContainer
		}
		macro := op.Record(gtx.Ops)
		dims := layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			if selected {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return drawVectorIcon(gtx, icoCheck, unit.Dp(14), fg)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, th, text, unit.Sp(12.5), fg, fontMonoMed)
					}),
				)
			}
			return labelSingleLine(gtx, th, text, unit.Sp(12.5), fg, fontMono)
		})
		call := macro.Stop()

		minH := gtx.Dp(32)
		origH := dims.Size.Y
		if dims.Size.Y < minH {
			dims.Size.Y = minH
		}
		rad := gtx.Dp(10)
		rr := clip.UniformRRect(image.Rectangle{Max: dims.Size}, rad)
		paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
		if !selected {
			inset := gtx.Dp(1)
			strokeRR := clip.UniformRRect(image.Rect(inset, inset, dims.Size.X-inset, dims.Size.Y-inset), rad-inset)
			paint.FillShape(gtx.Ops, pal.OutlineVariant, clip.Stroke{Path: strokeRR.Path(gtx.Ops), Width: float32(gtx.Dp(1))}.Op())
		}
		if btn.Pressed() {
			paint.FillShape(gtx.Ops, scaleAlpha(pal.Hover, 1.5), rr.Op(gtx.Ops))
		} else if btn.Hovered() {
			paint.FillShape(gtx.Ops, pal.Hover, rr.Op(gtx.Ops))
		}
		stack := rr.Push(gtx.Ops)
		pointer.CursorPointer.Add(gtx.Ops)
		if dy := (dims.Size.Y - origH) / 2; dy > 0 {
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

func md3EditorField(gtx layout.Context, th *material.Theme, pal md3Palette, ed *widget.Editor, st *editorFieldState, hint string, mono bool, minH unit.Dp) layout.Dimensions {
	var focusT float32
	if st != nil {
		focusT = st.stepFocus(gtx, gtx.Focused(ed))
	} else if gtx.Focused(ed) {
		focusT = 1
	}
	return md3EditorFieldAnimated(gtx, th, pal, ed, st, focusT, hint, mono, minH)
}

func md3EditorFieldAnimated(gtx layout.Context, th *material.Theme, pal md3Palette, ed *widget.Editor, st *editorFieldState, focusT float32, hint string, mono bool, minH unit.Dp) layout.Dimensions {
	var hoverT float32
	if st != nil {
		for {
			ev, ok := gtx.Event(pointer.Filter{
				Target: &st.boxTag,
				Kinds:  pointer.Enter | pointer.Leave | pointer.Cancel | pointer.Press | pointer.Release,
			})
			if !ok {
				break
			}
			pe, ok := ev.(pointer.Event)
			if !ok {
				continue
			}
			switch pe.Kind {
			case pointer.Enter:
				st.hovered = true
			case pointer.Leave, pointer.Cancel:
				st.hovered = false
			case pointer.Press:
				if !gtx.Focused(ed) {
					gtx.Execute(key.FocusCmd{Tag: ed})
				}
			}
		}
		hoverTarget := float32(0)
		if st.hovered && focusT < 0.99 {
			hoverTarget = 1
		}
		hoverT = st.hoverAnim.Value(gtx, hoverTarget, 150*time.Millisecond)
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

	pxPerDp := gtx.Metric.PxPerDp
	if pxPerDp <= 0 {
		pxPerDp = 1
	}
	// Pure Material Design 3 Outlined Text Field tokens:
	// flat Surface fill + crisp solid 1dp resting outline + active 2dp Primary
	// outline sweeping symmetrically from bottom-center around all 4 rounded corners.
	idleCol := lerpColor(pal.OutlineVariant, pal.Outline, hoverT)
	baseW := 1.0 * pxPerDp
	activeW := 2.0 * pxPerDp

	rad := gtx.Dp(12)
	rr := clip.UniformRRect(image.Rectangle{Max: dims.Size}, rad)
	paint.FillShape(gtx.Ops, pal.Surface, rr.Op(gtx.Ops))

	stack := rr.Push(gtx.Ops)
	if st != nil {
		pointer.CursorText.Add(gtx.Ops)
		event.Op(gtx.Ops, &st.boxTag)
	}
	call.Add(gtx.Ops)

	// Resting 1dp solid outline (drawn inside clipped RRect so outer edge never clips).
	if focusT < 0.999 {
		paint.FillShape(gtx.Ops, idleCol, clip.Stroke{Path: rr.Path(gtx.Ops), Width: baseW * 2}.Op())
	}
	// Active 2dp solid MD3 Primary outline: sweeps symmetrically outward from
	// bottom-center, wraps corners, rises along both sides, and meets at top-center.
	if focusT >= 0.999 {
		paint.FillShape(gtx.Ops, pal.Primary, clip.Stroke{Path: rr.Path(gtx.Ops), Width: activeW * 2}.Op())
	} else if focusT > 0.005 {
		sweepSpec := buildRRectSweepPath(gtx.Ops, dims.Size, float32(rad), focusT)
		paint.FillShape(gtx.Ops, pal.Primary, clip.Stroke{Path: sweepSpec, Width: activeW * 2}.Op())
	}
	stack.Pop()
	return dims
}

// buildRRectSweepPath constructs two symmetric solid-stroke half-perimeters on
// [0, sz.X] x [0, sz.Y] with corner radius r, expanding smoothly from
// bottom-center (w/2, h) around the rounded corners and meeting at top-center (w/2, 0).
func buildRRectSweepPath(ops *op.Ops, sz image.Point, r float32, t float32) clip.PathSpec {
	w := float32(sz.X)
	h := float32(sz.Y)
	maxR := w * 0.5
	if h*0.5 < maxR {
		maxR = h * 0.5
	}
	if r > maxR {
		r = maxR
	}
	if r < 0 {
		r = 0
	}

	halfHoriz := w*0.5 - r
	if halfHoriz < 0 {
		halfHoriz = 0
	}
	vert := h - 2*r
	if vert < 0 {
		vert = 0
	}
	arcLen := float32(math.Pi*0.5) * r
	halfPerim := halfHoriz + arcLen + vert + arcLen + halfHoriz
	targetDist := halfPerim * t

	var p clip.Path
	p.Begin(ops)

	traceHalf := func(sign float32) {
		rem := targetDist
		p.MoveTo(f32.Pt(w*0.5, h))
		if rem <= 0 {
			return
		}
		// 1. Bottom half-edge from center toward bottom corner
		d := minF32(rem, halfHoriz)
		p.LineTo(f32.Pt(w*0.5+sign*d, h))
		rem -= d
		if rem <= 0 {
			return
		}
		// 2. Bottom corner arc (right half: CCW = -angle; left half: CW = +angle)
		if arcLen > 0 {
			d = minF32(rem, arcLen)
			ang := -sign * (d / r)
			cx := r
			if sign > 0 {
				cx = w - r
			}
			c := f32.Pt(cx, h-r)
			p.ArcTo(c, c, ang)
			rem -= d
			if rem <= 0 {
				return
			}
		}
		// 3. Vertical side edge going upward
		d = minF32(rem, vert)
		edgeX := float32(0)
		if sign > 0 {
			edgeX = w
		}
		p.LineTo(f32.Pt(edgeX, h-r-d))
		rem -= d
		if rem <= 0 {
			return
		}
		// 4. Top corner arc
		if arcLen > 0 {
			d = minF32(rem, arcLen)
			ang := -sign * (d / r)
			cx := r
			if sign > 0 {
				cx = w - r
			}
			c := f32.Pt(cx, r)
			p.ArcTo(c, c, ang)
			rem -= d
			if rem <= 0 {
				return
			}
		}
		// 5. Top half-edge heading inward to top-center
		d = minF32(rem, halfHoriz)
		cornerX := r
		if sign > 0 {
			cornerX = w - r
		}
		p.LineTo(f32.Pt(cornerX-sign*d, 0))
	}

	traceHalf(1)  // right half
	traceHalf(-1) // left half
	return p.End()
}

func minF32(a, b float32) float32 {
	if a < b {
		return a
	}
	return b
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
