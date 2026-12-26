//go:build !ttyonly

package gui

import (
	"image/color"
	"math"
	"time"

	"gioui.org/layout"
	"gioui.org/op"
)

// animFloat smoothly interpolates a float32 value using MD3 cubic-bezier easing.
// It schedules GPU redraws ONLY while transitioning and uses 0% CPU when idle.
type animFloat struct {
	init  bool
	val   float32
	from  float32
	to    float32
	start time.Time
	dur   time.Duration
}

func (a *animFloat) SetImmediate(v float32) {
	a.init = true
	a.val = v
	a.from = v
	a.to = v
	a.dur = 0
}

func (a *animFloat) Value(gtx layout.Context, target float32, dur time.Duration) float32 {
	return a.ValueWith(gtx, target, dur, easeMD3Emphasized)
}

func (a *animFloat) ValueWith(gtx layout.Context, target float32, dur time.Duration, ease func(float32) float32) float32 {
	if !a.init {
		a.SetImmediate(target)
		return target
	}
	if target != a.to {
		a.from = a.val
		a.to = target
		a.start = gtx.Now
		a.dur = dur
		if a.dur <= 0 || gtx.Now.IsZero() {
			a.val = target
			return target
		}
		gtx.Execute(op.InvalidateCmd{})
		return a.val
	}
	if a.val == a.to || a.dur <= 0 || gtx.Now.IsZero() {
		a.val = a.to
		return a.val
	}
	elapsed := gtx.Now.Sub(a.start)
	if elapsed >= a.dur {
		a.val = a.to
		return a.val
	}
	if elapsed < 0 {
		elapsed = 0
	}
	p := float32(elapsed) / float32(a.dur)
	if ease == nil {
		ease = easeMD3Emphasized
	}
	eased := ease(p)
	a.val = a.from + (a.to-a.from)*eased
	gtx.Execute(op.InvalidateCmd{})
	return a.val
}

func (a *animFloat) Active() bool {
	return a.init && a.val != a.to
}

// easeMD3Emphasized approximates Material Design 3 Emphasized Decelerate (cubic-bezier(0.05, 0.7, 0.1, 1.0)).
func easeMD3Emphasized(t float32) float32 {
	if t <= 0 {
		return 0
	}
	if t >= 1 {
		return 1
	}
	// Smooth cubic-bezier solver for (0.12, 0.85, 0.18, 1.0): snappy acceleration, buttery settle.
	return solveCubicBezier(0.12, 0.85, 0.18, 1.0, t)
}

// easeMD3Standard implements Material Design 3 Standard easing (cubic-bezier(0.2, 0.0, 0.0, 1.0)).
func easeMD3Standard(t float32) float32 {
	if t <= 0 {
		return 0
	}
	if t >= 1 {
		return 1
	}
	return solveCubicBezier(0.2, 0.0, 0.0, 1.0, t)
}

// easeMD3EmphasizedAccelerate implements Material Design 3 Emphasized Accelerate
// (cubic-bezier(0.3, 0.0, 0.8, 0.15)) for crisp dialog exit transitions.
func easeMD3EmphasizedAccelerate(t float32) float32 {
	if t <= 0 {
		return 0
	}
	if t >= 1 {
		return 1
	}
	return solveCubicBezier(0.3, 0.0, 0.8, 0.15, t)
}

func solveCubicBezier(x1, y1, x2, y2, x float32) float32 {
	u := x
	for i := 0; i < 6; i++ {
		cx := cubicEval(x1, x2, u) - x
		dx := cubicDeriv(x1, x2, u)
		if math.Abs(float64(dx)) < 1e-5 {
			break
		}
		u -= cx / dx
		if u < 0 {
			u = 0
		} else if u > 1 {
			u = 1
		}
	}
	return cubicEval(y1, y2, u)
}

func cubicEval(p1, p2, t float32) float32 {
	inv := 1 - t
	return 3*inv*inv*t*p1 + 3*inv*t*t*p2 + t*t*t
}

func cubicDeriv(p1, p2, t float32) float32 {
	inv := 1 - t
	return 3*inv*inv*p1 + 6*inv*t*(p2-p1) + 3*t*t*(1-p2)
}

func lerpF32(a, b, t float32) float32 {
	return a + (b-a)*t
}

func lerpU8(a, b uint8, t float32) uint8 {
	v := float32(a) + (float32(b)-float32(a))*t
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(math.Round(float64(v)))
}

func lerpColor(a, b color.NRGBA, t float32) color.NRGBA {
	if t <= 0 {
		return a
	}
	if t >= 1 {
		return b
	}
	return color.NRGBA{
		R: lerpU8(a.R, b.R, t),
		G: lerpU8(a.G, b.G, t),
		B: lerpU8(a.B, b.B, t),
		A: lerpU8(a.A, b.A, t),
	}
}

func scaleAlpha(c color.NRGBA, factor float32) color.NRGBA {
	if factor <= 0 {
		c.A = 0
		return c
	}
	if factor >= 1 {
		return c
	}
	c.A = lerpU8(0, c.A, factor)
	return c
}

func lerpPalette(a, b md3Palette, t float32) md3Palette {
	if t <= 0 {
		return a
	}
	if t >= 1 {
		return b
	}
	return md3Palette{
		Bg:                 lerpColor(a.Bg, b.Bg, t),
		DrawerBg:           lerpColor(a.DrawerBg, b.DrawerBg, t),
		Surface:            lerpColor(a.Surface, b.Surface, t),
		SurfaceLow:         lerpColor(a.SurfaceLow, b.SurfaceLow, t),
		SurfaceHigh:        lerpColor(a.SurfaceHigh, b.SurfaceHigh, t),
		Primary:            lerpColor(a.Primary, b.Primary, t),
		OnPrimary:          lerpColor(a.OnPrimary, b.OnPrimary, t),
		PrimaryContainer:   lerpColor(a.PrimaryContainer, b.PrimaryContainer, t),
		OnPrimaryContainer: lerpColor(a.OnPrimaryContainer, b.OnPrimaryContainer, t),
		OnSurface:          lerpColor(a.OnSurface, b.OnSurface, t),
		OnSurfaceVariant:   lerpColor(a.OnSurfaceVariant, b.OnSurfaceVariant, t),
		Outline:            lerpColor(a.Outline, b.Outline, t),
		OutlineVariant:     lerpColor(a.OutlineVariant, b.OutlineVariant, t),
		Success:            lerpColor(a.Success, b.Success, t),
		SuccessContainer:   lerpColor(a.SuccessContainer, b.SuccessContainer, t),
		OnSuccessContainer: lerpColor(a.OnSuccessContainer, b.OnSuccessContainer, t),
		Warning:            lerpColor(a.Warning, b.Warning, t),
		Error:              lerpColor(a.Error, b.Error, t),
		ErrorContainer:     lerpColor(a.ErrorContainer, b.ErrorContainer, t),
		OnErrorContainer:   lerpColor(a.OnErrorContainer, b.OnErrorContainer, t),
		Hover:              lerpColor(a.Hover, b.Hover, t),
		Scrim:              lerpColor(a.Scrim, b.Scrim, t),
		SnackbarBg:         lerpColor(a.SnackbarBg, b.SnackbarBg, t),
		SnackbarFg:         lerpColor(a.SnackbarFg, b.SnackbarFg, t),
	}
}
