//go:build !ttyonly

package gui

import (
	"fmt"
	"image"
	"math"
	"time"

	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"

	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

func (g *guiApp) layoutProxyTab(gtx layout.Context, state stateResponse) layout.Dimensions {
	return md3List(gtx, g.th, g.pal, &g.proxyScroll, g.scrollState(&g.proxyScroll), 3, func(gtx layout.Context, index int) layout.Dimensions {
		switch index {
		case 0:
			return g.layoutHeroCard(gtx, state)
		case 1:
			return layout.Inset{Top: unit.Dp(26), Bottom: unit.Dp(10), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				title := "节点"
				if len(state.Nodes) > 0 {
					title = fmt.Sprintf("节点 (%d)", len(state.Nodes))
				}
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, title, unit.Sp(14), g.pal.OnSurfaceVariant, fontMedium)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillButton(gtx, g.th, g.pal, &g.probeAllBtn, "测速", g.pal.Bg, g.pal.Primary, unit.Dp(12), unit.Dp(34))
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillButton(gtx, g.th, g.pal, &g.importBtn, "导入", g.pal.Bg, g.pal.Primary, unit.Dp(12), unit.Dp(34))
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillButton(gtx, g.th, g.pal, &g.addNodeBtn, "新建", g.pal.Bg, g.pal.Primary, unit.Dp(12), unit.Dp(34))
							}),
						)
					}),
				)
			})
		default:
			return g.layoutNodesCard(gtx, state)
		}
	})
}

func (g *guiApp) layoutHeroCard(gtx layout.Context, state stateResponse) layout.Dimensions {
	connTarget := float32(0)
	if state.Connected {
		connTarget = 1
	}
	connT := g.connAnim.Value(gtx, connTarget, 220*time.Millisecond)

	return roundedCard(gtx, unit.Dp(24), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(22), Bottom: unit.Dp(20), Left: unit.Dp(24), Right: unit.Dp(24)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Top row: animated status badge + title + connect/disconnect pill button
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									box := gtx.Dp(48)
									bg := lerpColor(g.pal.DrawerBg, g.pal.SuccessContainer, connT)
									fg := lerpColor(g.pal.OnSurfaceVariant, g.pal.OnSuccessContainer, connT)
									ico := icoShield
									if connT >= 0.5 {
										ico = icoShieldCheck
									}
									rr := clip.UniformRRect(image.Rectangle{Max: image.Pt(box, box)}, gtx.Dp(16))
									paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
									icoPx := gtx.Dp(22)
									off := (box - icoPx) / 2
									t := op.Offset(image.Pt(off, off)).Push(gtx.Ops)
									drawVectorIcon(gtx, ico, unit.Dp(22), fg)
									t.Pop()
									return layout.Dimensions{Size: image.Pt(box, box)}
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
								layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
									heading := "未连接"
									if state.Connected {
										if state.MihomoSubOn {
											heading = "Mihomo 伴侣运行中"
										} else if state.Settings.Mode == "all" {
											heading = "全部节点运行中"
										} else {
											heading = "已连接"
										}
									}
									nodeName := state.ActiveNode
									if nodeName == "" {
										nodeName = "未选择节点"
									}
									addr := state.ActiveListen
									if addr == "" {
										addr = state.Settings.Listen
									}
									if addr == "" {
										addr = "127.0.0.1:18780"
									}
									return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return labelSingleLine(gtx, g.th, heading, unit.Sp(20), g.pal.OnSurface, fontSemiBold)
										}),
										layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return labelSingleLine(gtx, g.th, nodeName, unit.Sp(13), g.pal.OnSurfaceVariant, fontMedium)
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
												layout.Rigid(func(gtx layout.Context) layout.Dimensions {
													return g.copyAddrBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
														macro := op.Record(gtx.Ops)
														d := layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(10), Right: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
															return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
																layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																	return labelSingleLine(gtx, g.th, addr, unit.Sp(12), g.pal.OnSurfaceVariant, fontMono)
																}),
																layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
																layout.Rigid(func(gtx layout.Context) layout.Dimensions {
																	return drawVectorIcon(gtx, icoCopy, unit.Dp(13), g.pal.OnSurfaceVariant)
																}),
															)
														})
														call := macro.Stop()
														rr := clip.UniformRRect(image.Rectangle{Max: d.Size}, d.Size.Y/2)
														bg := g.pal.DrawerBg
														if g.copyAddrBtn.Hovered() {
															bg = g.pal.SurfaceHigh
														}
														paint.FillShape(gtx.Ops, bg, rr.Op(gtx.Ops))
														stack := rr.Push(gtx.Ops)
														pointer.CursorPointer.Add(gtx.Ops)
														call.Add(gtx.Ops)
														stack.Pop()
														return d
													})
												}),
											)
										}),
									)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							btnBg := lerpColor(g.pal.Primary, g.pal.ErrorContainer, connT)
							btnFg := lerpColor(g.pal.OnPrimary, g.pal.OnErrorContainer, connT)
							label := "连接"
							if state.Connected {
								label = "断开"
							}
							return pillButton(gtx, g.th, g.pal, &g.connectBtn, label, btnBg, btnFg, unit.Dp(25), unit.Dp(40))
						}),
					)
				}),

				layout.Rigid(layout.Spacer{Height: unit.Dp(18)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return hairlineDivider(gtx, g.pal.OutlineVariant)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),

				// Bottom row: clean live speeds + animated MD3 system proxy switch
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					st := state.PrimaryStats
					rtt := st.AvgRTTMs
					if rtt <= 0 {
						rtt = st.MinRTTMs
					}
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							children := []layout.FlexChild{
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, "下载", unit.Sp(13), g.pal.OnSurfaceVariant, fontRegular)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, fmt.Sprintf("%.1f Mbps", state.DownMbps), unit.Sp(13), g.pal.OnSurface, fontMonoMed)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(22)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, "上传", unit.Sp(13), g.pal.OnSurfaceVariant, fontRegular)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, fmt.Sprintf("%.1f Mbps", state.UpMbps), unit.Sp(13), g.pal.OnSurface, fontMonoMed)
								}),
							}
							if state.Connected && rtt > 0 {
								children = append(children,
									layout.Rigid(layout.Spacer{Width: unit.Dp(22)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return labelSingleLine(gtx, g.th, "延迟", unit.Sp(13), g.pal.OnSurfaceVariant, fontRegular)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										return labelSingleLine(gtx, g.th, fmt.Sprintf("%d ms", int(math.Round(rtt))), unit.Sp(13), g.pal.OnSurface, fontMonoMed)
									}),
								)
							}
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, children...)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, "系统代理", unit.Sp(14), g.pal.OnSurface, fontRegular)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return md3AnimatedSwitch(gtx, g.pal, &g.sysProxySw, state.SysProxyOn)
								}),
							)
						}),
					)
				}),
			)
		})
	})
}

func (g *guiApp) layoutNodesCard(gtx layout.Context, state stateResponse) layout.Dimensions {
	return roundedCard(gtx, unit.Dp(24), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
		if len(state.Nodes) == 0 {
			return layout.Inset{Top: unit.Dp(42), Bottom: unit.Dp(42), Left: unit.Dp(24), Right: unit.Dp(24)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, "还没有配置节点", unit.Sp(14), g.pal.OnSurfaceVariant, fontRegular)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.emptyImpBtn, "导入节点", g.pal.PrimaryContainer, g.pal.OnPrimaryContainer, unit.Dp(20), unit.Dp(38))
					}),
				)
			})
		}

		children := make([]layout.FlexChild, 0, len(state.Nodes)*2)
		for i, node := range state.Nodes {
			n := node
			if i > 0 {
				children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return hairlineDivider(gtx, g.pal.OutlineVariant)
				}))
			}
			children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return g.layoutNodeRow(gtx, state, n)
			}))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
	})
}

func (g *guiApp) layoutNodeRow(gtx layout.Context, state stateResponse, n nodeView) layout.Dimensions {
	w := g.getNodeWidgets(n.Name)

	if w.probe.Clicked(gtx) {
		name := n.Name
		g.showSnack("正在测速 " + name + "...")
		go func() {
			r := g.mgr.ProbeNode(name)
			if r.OK {
				g.showSnack(fmt.Sprintf("%s %d ms", name, r.LatencyMs))
			} else {
				g.showSnack(name + " 测速失败")
			}
		}()
	}
	if w.share.Clicked(gtx) {
		g.openExportModal(n.Name)
	}
	if w.edit.Clicked(gtx) {
		cfg := n.Config
		g.openEditModal(n.Name, &cfg)
	}
	if w.delete.Clicked(gtx) {
		g.confirmTarget = n.Name
		g.modal = modalConfirmDelete
	}
	if w.row.Clicked(gtx) {
		name := n.Name
		go func() {
			if err := g.mgr.SelectNode(name); err != nil {
				g.showSnack(err.Error())
			} else {
				g.showSnack("已切换到 " + name)
			}
		}()
	}

	bg := g.pal.Surface
	if n.Active {
		bg = g.pal.SurfaceLow
	}

	return layout.Stack{}.Layout(gtx,
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			return w.row.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				sz := gtx.Constraints.Min
				if bg != g.pal.Surface {
					paint.FillShape(gtx.Ops, bg, clip.Rect{Max: sz}.Op())
				}
				if w.row.Hovered() {
					paint.FillShape(gtx.Ops, g.pal.Hover, clip.Rect{Max: sz}.Op())
				}
				stack := clip.Rect{Max: sz}.Push(gtx.Ops)
				pointer.CursorPointer.Add(gtx.Ops)
				stack.Pop()
				return layout.Dimensions{Size: sz}
			})
		}),
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			ep := n.Config.Server
			if ep == "" {
				ep = n.Config.Reality
			}
			if ep == "" && len(n.Config.Entries) > 0 {
				ep = n.Config.Entries[0].Server
				if ep == "" {
					ep = n.Config.Entries[0].Reality
				}
			}
			if len(n.Config.Entries) > 1 {
				ep = fmt.Sprintf("%s (+%d 入口)", ep, len(n.Config.Entries)-1)
			}
			if n.Running && n.ListenAddr != "" && state.Settings.Mode == "all" {
				ep = fmt.Sprintf("%s  ->  %s", ep, n.ListenAddr)
			}

			return layout.Inset{Top: unit.Dp(13), Bottom: unit.Dp(13), Left: unit.Dp(20), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return md3Radio(gtx, g.pal, n.Active, n.Running)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return labelSingleLine(gtx, g.th, n.Name, unit.Sp(15), g.pal.OnSurface, fontMedium)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return labelSingleLine(gtx, g.th, ep, unit.Sp(12.5), g.pal.OnSurfaceVariant, fontMono)
							}),
						)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						if n.Probe == nil {
							return layout.Dimensions{}
						}
						txt := "超时"
						col := g.pal.Error
						probeFont := fontMedium
						if n.Probe.OK {
							txt = fmt.Sprintf("%d ms", n.Probe.LatencyMs)
							probeFont = fontMonoMed
							switch {
							case n.Probe.LatencyMs < 700:
								col = g.pal.Success
							case n.Probe.LatencyMs < 1500:
								col = g.pal.Warning
							default:
								col = g.pal.Error
							}
						}
						return layout.Inset{Left: unit.Dp(8), Right: unit.Dp(10)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, txt, unit.Sp(13), col, probeFont)
						})
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return iconCircleButton(gtx, g.pal, &w.probe, icoSpeed, unit.Dp(34), g.pal.OnSurfaceVariant, g.pal.Hover)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return iconCircleButton(gtx, g.pal, &w.share, icoShare, unit.Dp(34), g.pal.OnSurfaceVariant, g.pal.Hover)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return iconCircleButton(gtx, g.pal, &w.edit, icoEdit, unit.Dp(34), g.pal.OnSurfaceVariant, g.pal.Hover)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return iconCircleButton(gtx, g.pal, &w.delete, icoTrash, unit.Dp(34), g.pal.OnSurfaceVariant, g.pal.ErrorContainer)
					}),
				)
			})
		}),
	)
}

func (g *guiApp) layoutLogsTab(gtx layout.Context) layout.Dimensions {
	entries := g.mgr.logs.Snapshot()
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(18)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, "日志", unit.Sp(24), g.pal.OnSurface, fontMedium)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.clearLogsBtn, "清空", g.pal.Bg, g.pal.Primary, unit.Dp(14), unit.Dp(36))
					}),
				)
			})
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return roundedCard(gtx, unit.Dp(24), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(16), Left: unit.Dp(20), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					if len(entries) == 0 {
						return labelSingleLine(gtx, g.th, "暂无日志", unit.Sp(13), g.pal.OnSurfaceVariant, fontRegular)
					}
					return md3List(gtx, g.th, g.pal, &g.logScroll, g.scrollState(&g.logScroll), len(entries), func(gtx layout.Context, i int) layout.Dimensions {
						e := entries[i]
						return layout.Inset{Bottom: unit.Dp(6)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return labelSingleLine(gtx, g.th, e.Time, unit.Sp(12), g.pal.OnSurfaceVariant, fontMono)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
								layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
									return labelText(gtx, g.th, e.Msg, unit.Sp(12.5), g.pal.OnSurface, fontMono)
								}),
							)
						})
					})
				})
			})
		}),
	)
}

func (g *guiApp) layoutSettingsTab(gtx layout.Context, state stateResponse) layout.Dimensions {
	return md3List(gtx, g.th, g.pal, &g.settingsScroll, g.scrollState(&g.settingsScroll), 8, func(gtx layout.Context, idx int) layout.Dimensions {
		switch idx {
		case 0:
			return layout.Inset{Bottom: unit.Dp(18)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return labelSingleLine(gtx, g.th, "设置", unit.Sp(24), g.pal.OnSurface, fontMedium)
			})
		case 1:
			return g.layoutSettingsCard(gtx, state)
		case 2:
			return layout.Inset{Top: unit.Dp(26), Bottom: unit.Dp(10), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return labelSingleLine(gtx, g.th, "多网卡聚合 (Multihoming)", unit.Sp(14), g.pal.OnSurfaceVariant, fontMedium)
			})
		case 3:
			return g.layoutMultihomeCard(gtx, state)
		case 4:
			return layout.Inset{Top: unit.Dp(26), Bottom: unit.Dp(10), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return labelSingleLine(gtx, g.th, "Mihomo 与后台常驻", unit.Sp(14), g.pal.OnSurfaceVariant, fontMedium)
			})
		case 5:
			return g.layoutMihomoCard(gtx, state)
		case 6:
			return layout.Inset{Top: unit.Dp(26), Bottom: unit.Dp(10), Left: unit.Dp(4), Right: unit.Dp(4)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, "手动接入片段", unit.Sp(14), g.pal.OnSurfaceVariant, fontMedium)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillButton(gtx, g.th, g.pal, &g.copyEnvBtn, "复制终端变量", g.pal.Bg, g.pal.Primary, unit.Dp(12), unit.Dp(34))
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return pillButton(gtx, g.th, g.pal, &g.copyMihomoBtn, "复制 Mihomo 片段", g.pal.Bg, g.pal.Primary, unit.Dp(12), unit.Dp(34))
							}),
						)
					}),
				)
			})
		default:
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return roundedCard(gtx, unit.Dp(16), g.pal.DrawerBg, func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return labelText(gtx, g.th, buildEnvSnippet(state), unit.Sp(12.5), g.pal.OnSurface, fontMono)
						})
					})
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return roundedCard(gtx, unit.Dp(16), g.pal.DrawerBg, func(gtx layout.Context) layout.Dimensions {
						return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
							return labelText(gtx, g.th, buildMihomoSnippet(state), unit.Sp(12.5), g.pal.OnSurface, fontMono)
						})
					})
				}),
			)
		}
	})
}

func (g *guiApp) settingRowWidget(title, desc string, right layout.Widget) layout.Widget {
	return func(gtx layout.Context) layout.Dimensions {
		return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(16), Left: unit.Dp(22), Right: unit.Dp(22)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, title, unit.Sp(14.5), g.pal.OnSurface, fontMedium)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelText(gtx, g.th, desc, unit.Sp(12.5), g.pal.OnSurfaceVariant, fontRegular)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
				layout.Rigid(right),
			)
		})
	}
}

func (g *guiApp) layoutSettingsCard(gtx layout.Context, state stateResponse) layout.Dimensions {
	cfgDesc := state.ConfigPath
	if cfgDesc == "" {
		cfgDesc = "导入或选择 JSON 后自动保存"
	}

	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &g.settingsBlurTag,
			Kinds:  pointer.Press,
		})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok && pe.Kind == pointer.Press {
			gtx.Execute(key.FocusCmd{Tag: nil})
		}
	}

	return roundedCardSurface(gtx, unit.Dp(24), g.pal.Surface, &g.settingsBlurTag, true, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(g.settingRowWidget("配置文件", cfgDesc, func(gtx layout.Context) layout.Dimensions {
				return pillButton(gtx, g.th, g.pal, &g.pickConfigBtn, "选择 JSON", g.pal.PrimaryContainer, g.pal.OnPrimaryContainer, unit.Dp(20), unit.Dp(38))
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("本地代理地址", "单节点模式监听地址，支持混合 SOCKS5 与 HTTP", func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Dp(172)
						gtx.Constraints.Max.X = gtx.Dp(172)
						return md3EditorField(gtx, g.th, g.pal, &g.listenEd, g.editorState(&g.listenEd), "127.0.0.1:18780", true, unit.Dp(38))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.saveListenBtn, "保存", g.pal.Surface, g.pal.Primary, unit.Dp(12), unit.Dp(36))
					}),
				)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("运行模式", "单节点统一切换，或为全部节点分别监听端口", func(gtx layout.Context) layout.Dimensions {
				sel := 0
				if state.Settings.Mode == "all" {
					sel = 1
				}
				return md3SegmentedControl(
					gtx, g.th, g.pal, &g.modeSegAnim, sel,
					unit.Dp(14), unit.Dp(32),
					segmentedOption{btn: &g.modeSingleBtn, label: "单节点"},
					segmentedOption{btn: &g.modeAllBtn, label: "全部并发"},
				)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("允许局域网接入", "允许监听非回环地址供局域网设备使用", func(gtx layout.Context) layout.Dimensions {
				return md3AnimatedSwitch(gtx, g.pal, &g.allowLANSw, state.Settings.AllowLAN)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("仅 SOCKS5", "关闭同端口 HTTP 代理自动识别", func(gtx layout.Context) layout.Dimensions {
				return md3AnimatedSwitch(gtx, g.pal, &g.socksOnlySw, state.Settings.SocksOnly)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("TCP 兜底 (HTTP/2 / REALITY)", func() string {
				if state.Settings.TCPFallback {
					return "已开启：UDP 被封锁或持续劣化时自动尝试 TCP 8443/HTTPS 兜底"
				}
				return "已禁用（默认）：仅使用高速 UDP 多通道，避免弱网 TCP 队首阻塞拖慢速度"
			}(), func(gtx layout.Context) layout.Dimensions {
				return md3AnimatedSwitch(gtx, g.pal, &g.tcpFallbackSw, state.Settings.TCPFallback)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("检查更新", func() string {
				if g.isUpdateBusy() {
					return "正在从 GitHub Release 检查更新..."
				}
				return "当前版本 " + update.CurrentVersion + " · 自动扫描 GitHub Release"
			}(), func(gtx layout.Context) layout.Dimensions {
				lbl := "检查更新"
				if g.isUpdateBusy() {
					lbl = "检查中..."
				}
				return pillButton(gtx, g.th, g.pal, &g.checkUpdateBtn, lbl, g.pal.PrimaryContainer, g.pal.OnPrimaryContainer, unit.Dp(18), unit.Dp(38))
			})),
		)
	})
}

func (g *guiApp) layoutMultihomeCard(gtx layout.Context, state stateResponse) layout.Dimensions {
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &g.multihomeBlurTag,
			Kinds:  pointer.Press,
		})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok && pe.Kind == pointer.Press {
			gtx.Execute(key.FocusCmd{Tag: nil})
		}
	}

	selectedSet := make(map[string]bool, len(state.Settings.Interfaces))
	for _, name := range state.Settings.Interfaces {
		selectedSet[name] = true
	}

	statusDesc := "将加密车道并发分散到本机多张物理网卡（如以太网 + Wi-Fi / 多网口主机），按网卡独立调度与隔离拥塞组"
	if state.Settings.Multihome {
		switch {
		case len(state.Settings.Interfaces) > 0:
			statusDesc = fmt.Sprintf("已启用 · 绑定 %d 张网卡（%s）", len(state.Settings.Interfaces), joinIfaces(state.Settings.Interfaces))
		case len(state.LocalInterfaces) >= 2:
			statusDesc = fmt.Sprintf("已启用 · 自动使用检测到的 %d 张物理网卡", len(state.LocalInterfaces))
		default:
			statusDesc = fmt.Sprintf("已启用（自动模式）· 当前仅检测到 %d 张物理网卡，可点击下方或手动填写", len(state.LocalInterfaces))
		}
	}

	// Process clicks on discovered NIC chips before layout so toggle feedback is immediate.
	for _, nic := range state.LocalInterfaces {
		btn := g.getIfaceBtn(nic.Name)
		if btn.Clicked(gtx) {
			next := state.Settings
			if selectedSet[nic.Name] {
				filtered := make([]string, 0, len(next.Interfaces))
				for _, existing := range next.Interfaces {
					if existing != nic.Name {
						filtered = append(filtered, existing)
					}
				}
				next.Interfaces = filtered
			} else {
				next.Interfaces = append(append([]string(nil), next.Interfaces...), nic.Name)
				next.Multihome = true
			}
			g.ifacesSynced = joinIfaces(next.Interfaces)
			g.ifacesEd.SetText(g.ifacesSynced)
			go g.applySettings(next)
		}
	}

	return roundedCardSurface(gtx, unit.Dp(24), g.pal.Surface, &g.multihomeBlurTag, true, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(g.settingRowWidget("开启多网卡并发", statusDesc, func(gtx layout.Context) layout.Dimensions {
				return md3AnimatedSwitch(gtx, g.pal, &g.multihomeSw, state.Settings.Multihome)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(16), Left: unit.Dp(22), Right: unit.Dp(22)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
								layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
									return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return labelSingleLine(gtx, g.th, "本机可用网卡", unit.Sp(14.5), g.pal.OnSurface, fontMedium)
										}),
										layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
										layout.Rigid(func(gtx layout.Context) layout.Dimensions {
											return labelText(gtx, g.th, "点击网卡勾选/取消；全部不选且开启开关时自动并发全部物理网卡", unit.Sp(12.5), g.pal.OnSurfaceVariant, fontRegular)
										}),
									)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return pillButton(gtx, g.th, g.pal, &g.refreshIfacesBtn, "刷新网卡", g.pal.Surface, g.pal.Primary, unit.Dp(12), unit.Dp(34))
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							if len(state.LocalInterfaces) == 0 {
								return labelText(gtx, g.th, "未检测到可用物理网卡，可在下方手动输入网卡名", unit.Sp(12.5), g.pal.OnSurfaceVariant, fontRegular)
							}
							return g.layoutIfaceChipsWrap(gtx, state.LocalInterfaces, selectedSet)
						}),
					)
				})
			}),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("自定义出口网卡", "支持逗号分隔多个网卡名（留空即自动模式，节点级配置优先）", func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						gtx.Constraints.Min.X = gtx.Dp(196)
						gtx.Constraints.Max.X = gtx.Dp(196)
						return md3EditorField(gtx, g.th, g.pal, &g.ifacesEd, g.editorState(&g.ifacesEd), "en0,en7 或 eth0,eth1", true, unit.Dp(38))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.saveIfacesBtn, "保存", g.pal.Surface, g.pal.Primary, unit.Dp(12), unit.Dp(36))
					}),
				)
			})),
		)
	})
}

func (g *guiApp) layoutIfaceChipsWrap(gtx layout.Context, ifaces []rill.MultihomeInterface, selected map[string]bool) layout.Dimensions {
	const maxPerRow = 3
	rows := make([]layout.FlexChild, 0, (len(ifaces)+maxPerRow-1)/maxPerRow*2)
	for start := 0; start < len(ifaces); start += maxPerRow {
		end := start + maxPerRow
		if end > len(ifaces) {
			end = len(ifaces)
		}
		slice := ifaces[start:end]
		if start > 0 {
			rows = append(rows, layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout))
		}
		rows = append(rows, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			cols := make([]layout.FlexChild, 0, len(slice)*2)
			for i, nic := range slice {
				n := nic
				if i > 0 {
					cols = append(cols, layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout))
				}
				cols = append(cols, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return md3FilterChip(gtx, g.th, g.pal, g.getIfaceBtn(n.Name), n.Summary(), selected[n.Name])
				}))
			}
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, cols...)
		}))
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
}

func joinIfaces(list []string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

func (g *guiApp) layoutMihomoCard(gtx layout.Context, state stateResponse) layout.Dimensions {
	subDesc := "后台多节点分端口运行并关闭 Rill 系统代理，避免与 Clash Verge / FlClash 冲突"
	if state.MihomoSubOn {
		subDesc = "本地订阅运行中：" + state.MihomoSubURL
	}

	asOn, asMethod := g.getAutostartCache()
	asDesc := "开机自动在后台静默启动并保持代理与本地订阅可用"
	if asOn && asMethod != "" {
		asDesc = "已启用（" + asMethod + "），开机不弹主窗口"
	}

	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &g.mihomoBlurTag,
			Kinds:  pointer.Press,
		})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok && pe.Kind == pointer.Press {
			gtx.Execute(key.FocusCmd{Tag: nil})
		}
	}

	return roundedCardSurface(gtx, unit.Dp(24), g.pal.Surface, &g.mihomoBlurTag, true, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(g.settingRowWidget("Mihomo 伴侣模式", subDesc, func(gtx layout.Context) layout.Dimensions {
				return md3AnimatedSwitch(gtx, g.pal, &g.mihomoCompSw, state.Settings.MihomoCompanion)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("一键插入订阅", "自动附带内置分流规则与防 TUN 环路规则", func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.copyProvURLBtn, "Provider", g.pal.Surface, g.pal.Primary, unit.Dp(10), unit.Dp(36))
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.copySubURLBtn, "复制订阅", g.pal.Surface, g.pal.Primary, unit.Dp(10), unit.Dp(36))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return pillButton(gtx, g.th, g.pal, &g.importClashBtn, "一键导入 Clash", g.pal.PrimaryContainer, g.pal.OnPrimaryContainer, unit.Dp(16), unit.Dp(38))
					}),
				)
			})),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions { return hairlineDivider(gtx, g.pal.OutlineVariant) }),

			layout.Rigid(g.settingRowWidget("开机静默启动", asDesc, func(gtx layout.Context) layout.Dimensions {
				return md3AnimatedSwitch(gtx, g.pal, &g.autostartSw, asOn)
			})),
		)
	})
}
