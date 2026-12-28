//go:build !ttyonly

package gui

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"time"

	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
)

var trafficRangeLabels = [4]string{"24小时", "天", "周", "月"}

func (g *guiApp) currentTrafficReport() TrafficReport {
	now := time.Now()
	if g.trafficNow != nil {
		now = g.trafficNow()
	}
	g.mgr.mu.Lock()
	ts := g.mgr.traffic
	g.mgr.mu.Unlock()
	if ts == nil {
		return TrafficReport{Range: g.trafficRange}
	}
	return ts.Query(now, g.trafficRange)
}

func (g *guiApp) selectTrafficRange(rng TrafficRange) {
	if g.trafficRange == rng {
		return
	}
	g.trafficRange = rng
	g.trafficHoverIdx = -1
	g.trafficAnim.SetImmediate(0)
}

func (g *guiApp) layoutTrafficTab(gtx layout.Context, state stateResponse) layout.Dimensions {
	for i := range g.trafficRangeBtns {
		if g.trafficRangeBtns[i].Clicked(gtx) {
			g.selectTrafficRange(TrafficRange(i))
		}
	}
	if g.trafficClearBtn.Clicked(gtx) {
		g.modal = modalConfirmClearTraffic
	}

	report := g.currentTrafficReport()
	if g.trafficCopyBtn.Clicked(gtx) {
		g.copyText(gtx, formatTrafficReportText(report), "流量报表")
	}

	return md3List(gtx, g.th, g.pal, &g.trafficScroll, g.scrollState(&g.trafficScroll), 5, func(gtx layout.Context, idx int) layout.Dimensions {
		switch idx {
		case 0:
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, "流量", unit.Sp(22), g.pal.OnSurface, fontMedium)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return g.layoutTrafficRangeSwitcher(gtx)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillButton(gtx, g.th, g.pal, &g.trafficClearBtn, "清空", g.pal.Bg, g.pal.Primary, unit.Dp(12), unit.Dp(34))
							}),
						)
					}),
				)
			})
		case 1:
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return g.layoutTrafficSummaryCards(gtx, state, report)
			})
		case 2:
			return g.layoutTrafficChartCard(gtx, report)
		case 3:
			return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(6), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, "节点流量分布", unit.Sp(13.5), g.pal.OnSurfaceVariant, fontMedium)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.trafficCopyBtn, "复制报表", g.pal.Bg, g.pal.Primary, unit.Dp(10), unit.Dp(30))
					}),
				)
			})
		default:
			return g.layoutTrafficNodesCard(gtx, report)
		}
	})
}

func (g *guiApp) layoutTrafficRangeSwitcher(gtx layout.Context) layout.Dimensions {
	return md3SegmentedControl(
		gtx, g.th, g.pal, &g.trafficSegAnim, int(g.trafficRange),
		unit.Dp(13), unit.Dp(30),
		segmentedOption{btn: &g.trafficRangeBtns[0], label: trafficRangeLabels[0]},
		segmentedOption{btn: &g.trafficRangeBtns[1], label: trafficRangeLabels[1]},
		segmentedOption{btn: &g.trafficRangeBtns[2], label: trafficRangeLabels[2]},
		segmentedOption{btn: &g.trafficRangeBtns[3], label: trafficRangeLabels[3]},
	)
}

func (g *guiApp) layoutTrafficSummaryCards(gtx layout.Context, state stateResponse, rep TrafficReport) layout.Dimensions {
	peakSub := rep.RangeLabel + " · 暂无峰值"
	if rep.PeakBytes > 0 {
		peakSub = fmt.Sprintf("峰值 %s (%s)", formatBytes(rep.PeakBytes), rep.PeakLabel)
	}

	rxShare, txShare := 0.0, 0.0
	if rep.TotalBytes > 0 {
		rxShare = float64(rep.TotalRx) * 100 / float64(rep.TotalBytes)
		txShare = float64(rep.TotalTx) * 100 / float64(rep.TotalBytes)
	}
	rxSub := fmt.Sprintf("占比 %.1f%%", rxShare)
	txSub := fmt.Sprintf("占比 %.1f%%", txShare)
	if state.Connected {
		rxSub = fmt.Sprintf("实时 %.1f Mbps", state.DownMbps)
		txSub = fmt.Sprintf("实时 %.1f Mbps", state.UpMbps)
	}

	metricCard := func(title, badge string, accent color.NRGBA, hasDot bool, value, sub string) layout.Widget {
		return func(gtx layout.Context) layout.Dimensions {
			return roundedCard(gtx, unit.Dp(20), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									if !hasDot {
										return labelSingleLine(gtx, g.th, title, unit.Sp(12), g.pal.OnSurfaceVariant, fontMedium)
									}
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											d := gtx.Dp(8)
											paint.FillShape(gtx.Ops, accent, clip.Ellipse(image.Rect(0, 0, d, d)).Op(gtx.Ops))
											return layout.Dimensions{Size: image.Pt(d, d)}
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return labelSingleLine(gtx, g.th, title, unit.Sp(12), g.pal.OnSurfaceVariant, fontMedium)
										}),
									)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									if badge == "" {
										return layout.Dimensions{}
									}
									return labelSingleLine(gtx, g.th, badge, unit.Sp(11), g.pal.OnSurfaceVariant, fontRegular)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							valCol := g.pal.OnSurface
							if hasDot {
								valCol = accent
							}
							return labelSingleLine(gtx, g.th, value, unit.Sp(20), valCol, fontMonoMed)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, sub, unit.Sp(11.5), g.pal.OnSurfaceVariant, fontRegular)
						}),
					)
				})
			})
		}
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		layout.Flexed(1, metricCard("总流量", rep.RangeLabel, g.pal.OnSurface, false, formatBytes(rep.TotalBytes), peakSub)),
		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
		layout.Flexed(1, metricCard("下载", "", g.pal.Primary, true, formatBytes(rep.TotalRx), rxSub)),
		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
		layout.Flexed(1, metricCard("上传", "", g.pal.Success, true, formatBytes(rep.TotalTx), txSub)),
	)
}

func (g *guiApp) layoutTrafficChartCard(gtx layout.Context, rep TrafficReport) layout.Dimensions {
	animT := g.trafficAnim.ValueWith(gtx, 1, 260*time.Millisecond, easeMD3Emphasized)

	return roundedCard(gtx, unit.Dp(24), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(14), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Header row: chart title on left, hover readout pill OR flat legend on right
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, rep.ChartTitle, unit.Sp(14.5), g.pal.OnSurface, fontMedium)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							if g.trafficHoverIdx >= 0 && g.trafficHoverIdx < len(rep.Points) {
								pt := rep.Points[g.trafficHoverIdx]
								txt := fmt.Sprintf("%s  总计 %s  ↓ %s  ↑ %s",
									pt.TitleLabel, formatBytes(pt.Total()), formatBytes(pt.RxBytes), formatBytes(pt.TxBytes))
								return roundedCard(gtx, unit.Dp(12), g.pal.DrawerBg, func(gtx layout.Context) layout.Dimensions {
									return layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
										return labelSingleLine(gtx, g.th, txt, unit.Sp(11.5), g.pal.OnSurface, fontMono)
									})
								})
							}
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									d := gtx.Dp(8)
									paint.FillShape(gtx.Ops, g.pal.Primary, clip.Ellipse(image.Rect(0, 0, d, d)).Op(gtx.Ops))
									return layout.Dimensions{Size: image.Pt(d, d)}
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, "下载", unit.Sp(12), g.pal.OnSurfaceVariant, fontRegular)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									d := gtx.Dp(8)
									paint.FillShape(gtx.Ops, g.pal.Success, clip.Ellipse(image.Rect(0, 0, d, d)).Op(gtx.Ops))
									return layout.Dimensions{Size: image.Pt(d, d)}
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, "上传", unit.Sp(12), g.pal.OnSurfaceVariant, fontRegular)
								}),
							)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return g.layoutTrafficBarCanvas(gtx, rep, animT)
				}),
			)
		})
	})
}

func (g *guiApp) layoutTrafficBarCanvas(gtx layout.Context, rep TrafficReport, animT float32) layout.Dimensions {
	totalW := gtx.Constraints.Max.X
	if totalW <= 0 {
		totalW = gtx.Dp(600)
	}
	yAxisW := gtx.Dp(58)
	yAxisGap := gtx.Dp(10)
	plotLeft := yAxisW + yAxisGap
	plotW := totalW - plotLeft
	if plotW < gtx.Dp(120) {
		plotW = gtx.Dp(120)
	}
	topPad := gtx.Dp(6)
	plotH := gtx.Dp(148)
	xAxisGap := gtx.Dp(6)
	xAxisH := gtx.Dp(16)
	totalH := topPad + plotH + xAxisGap + xAxisH

	n := len(rep.Points)
	if n == 0 {
		return layout.Dimensions{Size: image.Pt(totalW, totalH)}
	}

	// Process hover/press events mapped to the plot rectangle.
	plotRect := image.Rect(plotLeft, topPad, plotLeft+plotW, topPad+plotH)
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &g.trafficChartTag,
			Kinds:  pointer.Move | pointer.Press | pointer.Leave | pointer.Cancel,
		})
		if !ok {
			break
		}
		pe, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		switch pe.Kind {
		case pointer.Leave, pointer.Cancel:
			g.trafficHoverIdx = -1
		case pointer.Move, pointer.Press:
			relX := pe.Position.X - float32(plotLeft)
			if relX < 0 || relX >= float32(plotW) {
				g.trafficHoverIdx = -1
			} else {
				idx := int(relX * float32(n) / float32(plotW))
				if idx < 0 {
					idx = 0
				}
				if idx >= n {
					idx = n - 1
				}
				g.trafficHoverIdx = idx
			}
		}
	}

	// Register pointer area over plot rectangle.
	hitStack := clip.Rect(plotRect).Push(gtx.Ops)
	event.Op(gtx.Ops, &g.trafficChartTag)
	hitStack.Pop()

	ceiling := niceByteCeiling(rep.PeakBytes)
	hairline := gtx.Dp(1)
	if hairline < 1 {
		hairline = 1
	}

	// 1. Horizontal MD3 hairline gridlines + Y-axis labels (0%, 25%, 50%, 75%, 100%).
	const levels = 4
	for lv := 0; lv <= levels; lv++ {
		frac := float64(lv) / float64(levels)
		y := topPad + plotH - int(math.Round(frac*float64(plotH)))
		lineCol := g.pal.OutlineVariant
		paint.FillShape(gtx.Ops, lineCol, clip.Rect(image.Rect(plotLeft, y, plotLeft+plotW, y+hairline)).Op())

		val := uint64(math.Round(float64(ceiling) * frac))
		tickTxt := formatBytesCompact(val)
		lblGtx := gtx
		lblGtx.Constraints = layout.Constraints{Max: image.Pt(yAxisW, gtx.Dp(18))}
		macro := op.Record(gtx.Ops)
		d := labelSingleLine(lblGtx, g.th, tickTxt, unit.Sp(11), g.pal.OnSurfaceVariant, fontMono)
		call := macro.Stop()
		offX := yAxisW - d.Size.X
		if offX < 0 {
			offX = 0
		}
		offY := y - d.Size.Y/2
		if offY < 0 {
			offY = 0
		}
		tr := op.Offset(image.Pt(offX, offY)).Push(gtx.Ops)
		call.Add(gtx.Ops)
		tr.Pop()
	}

	// 2. Stacked flat MD3 bars (bottom = Primary Download, top = Success Upload).
	slotW := float32(plotW) / float32(n)
	barRatio := float32(0.56)
	if n <= 7 {
		barRatio = 0.42
	} else if n >= 28 {
		barRatio = 0.62
	}
	barW := int(math.Round(float64(slotW * barRatio)))
	if barW < gtx.Dp(4) {
		barW = gtx.Dp(4)
	}
	maxBarW := gtx.Dp(34)
	if barW > maxBarW {
		barW = maxBarW
	}
	barRad := gtx.Dp(4)
	if barW <= gtx.Dp(10) {
		barRad = gtx.Dp(3)
	} else if barW >= gtx.Dp(24) {
		barRad = gtx.Dp(6)
	}
	segGap := gtx.Dp(1)
	if segGap < 1 {
		segGap = 1
	}
	minVisH := gtx.Dp(3)

	baseY := topPad + plotH
	for i, pt := range rep.Points {
		x0 := plotLeft + int(math.Round(float64(float32(i)*slotW)))
		x1 := plotLeft + int(math.Round(float64(float32(i+1)*slotW)))
		cx := (x0 + x1) / 2
		bx0 := cx - barW/2
		bx1 := bx0 + barW

		hovered := g.trafficHoverIdx == i
		if hovered {
			hlPad := gtx.Dp(2)
			hlRect := image.Rect(x0+hlPad, topPad, x1-hlPad, baseY)
			if hlRect.Dx() < barW+gtx.Dp(4) {
				hlRect = image.Rect(bx0-gtx.Dp(2), topPad, bx1+gtx.Dp(2), baseY)
			}
			hlRR := clip.UniformRRect(hlRect, gtx.Dp(6))
			paint.FillShape(gtx.Ops, g.pal.SurfaceLow, hlRR.Op(gtx.Ops))
		}

		tot := pt.Total()
		if tot == 0 {
			// Subtle flat baseline tick so every time slot stays legible.
			tickH := gtx.Dp(2)
			if tickH < 2 {
				tickH = 2
			}
			tickCol := g.pal.OutlineVariant
			if pt.IsCurrent {
				tickCol = scaleAlpha(g.pal.Primary, 0.4)
			}
			paint.FillShape(gtx.Ops, tickCol, clip.Rect(image.Rect(bx0, baseY-tickH, bx1, baseY)).Op())
			continue
		}

		totalFrac := float32(tot) / float32(ceiling)
		if totalFrac > 1 {
			totalFrac = 1
		}
		barH := int(math.Round(float64(totalFrac * float32(plotH) * animT)))
		if barH < minVisH {
			barH = minVisH
		}

		rxCol := g.pal.Primary
		txCol := g.pal.Success
		if g.trafficHoverIdx >= 0 && !hovered {
			rxCol = scaleAlpha(rxCol, 0.42)
			txCol = scaleAlpha(txCol, 0.42)
		}

		topY := baseY - barH
		barClip := clip.RRect{
			Rect: image.Rect(bx0, topY, bx1, baseY),
			NW:   barRad,
			NE:   barRad,
		}.Push(gtx.Ops)

		if pt.RxBytes > 0 && pt.TxBytes > 0 {
			rxFrac := float64(pt.RxBytes) / float64(tot)
			rxH := int(math.Round(rxFrac * float64(barH)))
			if rxH < 2 {
				rxH = 2
			}
			if rxH > barH-2-segGap {
				rxH = barH - 2 - segGap
			}
			if rxH < 0 {
				rxH = 0
			}
			txBottom := baseY - rxH - segGap
			if txBottom > topY {
				paint.FillShape(gtx.Ops, txCol, clip.Rect(image.Rect(bx0, topY, bx1, txBottom)).Op())
			}
			paint.FillShape(gtx.Ops, rxCol, clip.Rect(image.Rect(bx0, baseY-rxH, bx1, baseY)).Op())
		} else if pt.RxBytes > 0 {
			paint.FillShape(gtx.Ops, rxCol, clip.Rect(image.Rect(bx0, topY, bx1, baseY)).Op())
		} else {
			paint.FillShape(gtx.Ops, txCol, clip.Rect(image.Rect(bx0, topY, bx1, baseY)).Op())
		}
		barClip.Pop()
	}

	// 3. Clean empty-state prompt on a flat Surface pill so gridlines never strike through text.
	if rep.TotalBytes == 0 {
		msg := "连接节点产生流量后将自动按小时记录并统计"
		msgGtx := gtx
		msgGtx.Constraints = layout.Constraints{Max: image.Pt(plotW, gtx.Dp(32))}
		macro := op.Record(gtx.Ops)
		d := roundedCard(msgGtx, unit.Dp(10), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return labelSingleLine(gtx, g.th, msg, unit.Sp(12.5), g.pal.OnSurfaceVariant, fontRegular)
			})
		})
		call := macro.Stop()
		tr := op.Offset(image.Pt(plotLeft+(plotW-d.Size.X)/2, topPad+(plotH-d.Size.Y)/2)).Push(gtx.Ops)
		call.Add(gtx.Ops)
		tr.Pop()
	}

	// 4. X-axis labels aligned beneath bar centers.
	tickIndices := trafficXAxisIndices(rep.Range, n)
	axisY := baseY + xAxisGap
	for _, idx := range tickIndices {
		if idx < 0 || idx >= n {
			continue
		}
		pt := rep.Points[idx]
		cx := plotLeft + int(math.Round(float64((float32(idx)+0.5)*slotW)))
		lblCol := g.pal.OnSurfaceVariant
		lblFont := fontMono
		if g.trafficHoverIdx == idx || (g.trafficHoverIdx < 0 && pt.IsCurrent) {
			lblCol = g.pal.Primary
			lblFont = fontMonoMed
		}
		lblGtx := gtx
		lblGtx.Constraints = layout.Constraints{Max: image.Pt(gtx.Dp(64), xAxisH)}
		macro := op.Record(gtx.Ops)
		d := labelSingleLine(lblGtx, g.th, pt.AxisLabel, unit.Sp(11), lblCol, lblFont)
		call := macro.Stop()
		lx := cx - d.Size.X/2
		if lx < plotLeft {
			lx = plotLeft
		}
		if lx+d.Size.X > totalW {
			lx = totalW - d.Size.X
		}
		tr := op.Offset(image.Pt(lx, axisY)).Push(gtx.Ops)
		call.Add(gtx.Ops)
		tr.Pop()
	}

	return layout.Dimensions{Size: image.Pt(totalW, totalH)}
}

func trafficXAxisIndices(rng TrafficRange, n int) []int {
	if n <= 0 {
		return nil
	}
	switch rng {
	case TrafficRangeWeek:
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out
	case TrafficRangeMonth:
		if n >= 30 {
			return []int{0, 7, 14, 21, 29}
		}
	default:
		if n == 24 {
			return []int{0, 6, 12, 18, 23}
		}
	}
	return []int{0, n / 2, n - 1}
}

func (g *guiApp) layoutTrafficNodesCard(gtx layout.Context, rep TrafficReport) layout.Dimensions {
	return roundedCard(gtx, unit.Dp(20), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
		if len(rep.Nodes) == 0 {
			return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(20), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return labelSingleLine(gtx, g.th, "该时段暂无节点流量记录", unit.Sp(13), g.pal.OnSurfaceVariant, fontRegular)
				})
			})
		}

		children := make([]layout.FlexChild, 0, len(rep.Nodes)*2)
		for i, node := range rep.Nodes {
			n := node
			if i > 0 {
				children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return hairlineDivider(gtx, g.pal.OutlineVariant)
				}))
			}
			children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(11), Bottom: unit.Dp(11), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							detail := fmt.Sprintf("↓ %s  ↑ %s  ·  %s (%.1f%%)",
								formatBytes(n.RxBytes), formatBytes(n.TxBytes), formatBytes(n.Total), n.Share*100)
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, n.Name, unit.Sp(14), g.pal.OnSurface, fontMedium)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, detail, unit.Sp(12), g.pal.OnSurfaceVariant, fontMono)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(7)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							w := gtx.Constraints.Max.X
							h := gtx.Dp(6)
							rad := h / 2
							trackRR := clip.UniformRRect(image.Rectangle{Max: image.Pt(w, h)}, rad)
							paint.FillShape(gtx.Ops, g.pal.DrawerBg, trackRR.Op(gtx.Ops))

							fillW := int(math.Round(n.Share * float64(w)))
							if fillW < h && n.Total > 0 {
								fillW = h
							}
							if fillW > w {
								fillW = w
							}
							if fillW > 0 {
								st := clip.UniformRRect(image.Rectangle{Max: image.Pt(fillW, h)}, rad).Push(gtx.Ops)
								rxW := int(math.Round((float64(n.RxBytes) / float64(n.Total)) * float64(fillW)))
								if rxW > 0 {
									paint.FillShape(gtx.Ops, g.pal.Primary, clip.Rect(image.Rect(0, 0, rxW, h)).Op())
								}
								if fillW > rxW {
									paint.FillShape(gtx.Ops, g.pal.Success, clip.Rect(image.Rect(rxW, 0, fillW, h)).Op())
								}
								st.Pop()
							}
							return layout.Dimensions{Size: image.Pt(w, h)}
						}),
					)
				})
			}))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
	})
}
