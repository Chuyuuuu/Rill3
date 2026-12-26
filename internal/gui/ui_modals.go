//go:build !ttyonly

package gui

import (
	"fmt"
	"image"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

func (g *guiApp) openImportModal() {
	g.impNameEd.SetText("")
	g.impPayloadEd.SetText("")
	g.modal = modalImport
}

func (g *guiApp) openEditModal(name string, cfg *rill.ClientConfig) {
	g.editOldName = name
	g.editShowAdv = false
	g.edName.SetText(name)
	if cfg != nil {
		g.edServer.SetText(cfg.Server)
		g.edAlternate.SetText(cfg.Alternate)
		g.edReality.SetText(cfg.Reality)
		g.edClientKey.SetText(cfg.ClientKey)
		g.edServerPub.SetText(cfg.ServerPub)
		g.edListen.SetText(cfg.Listen)
		g.edSNI.SetText(cfg.SNI)
		g.edCover.SetText(cfg.Cover)
		g.edTcpRail.SetText(cfg.TCPMode)
		g.edStealth.SetText(cfg.Stealth)
		g.edLanes.SetText(strconv.Itoa(cfg.Lanes))
		g.edInitial.SetText(strconv.FormatFloat(cfg.InitialMbps, 'f', -1, 64))
		g.edMax.SetText(strconv.FormatFloat(cfg.MaxMbps, 'f', -1, 64))
		g.edTarget.SetText(strconv.FormatFloat(cfg.TargetMbps, 'f', -1, 64))
		g.edPSK.SetText(cfg.PSK)
		g.edIdentity.SetText(cfg.Identity)
		g.editElastic = cfg.Elastic
	} else {
		g.edServer.SetText("")
		g.edAlternate.SetText("")
		g.edReality.SetText("")
		g.edClientKey.SetText("")
		g.edServerPub.SetText("")
		g.edListen.SetText("127.0.0.1:18785")
		g.edSNI.SetText("www.apple.com")
		g.edCover.SetText("mimic")
		g.edTcpRail.SetText("auto")
		g.edStealth.SetText("standard")
		g.edLanes.SetText("4")
		g.edInitial.SetText("80")
		g.edMax.SetText("400")
		g.edTarget.SetText("0")
		g.edPSK.SetText("")
		g.edIdentity.SetText("")
		g.editElastic = true
	}
	g.modal = modalEdit
}

func (g *guiApp) openExportModal(name string) {
	uri, rawJSON, err := g.mgr.ExportNode(name)
	if err != nil {
		g.showSnack(err.Error())
		return
	}
	if uri == "" {
		uri = "未包含内嵌密钥，无法生成 rill:// 链接"
	}
	g.exportTitle = "分享 " + name
	g.exportURI = uri
	g.exportJSON = rawJSON
	g.modal = modalExport
}

func (g *guiApp) layoutModal(gtx layout.Context, _ stateResponse) {
	if g.modalCancelBtn.Clicked(gtx) {
		g.modal = modalNone
		return
	}

	mT := g.modalAnim.Value(gtx, 1, 180*time.Millisecond)
	slideY := int(math.Round(float64((1 - mT) * float32(gtx.Dp(16)))))

	// Backdrop scrim fades smoothly in and blocks pointer events behind modal
	layout.Stack{Alignment: layout.Center}.Layout(gtx,
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			return g.scrimClick.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				paint.FillShape(gtx.Ops, scaleAlpha(g.pal.Scrim, mT), clip.Rect{Max: gtx.Constraints.Max}.Op())
				return layout.Dimensions{Size: gtx.Constraints.Max}
			})
		}),
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			if slideY > 0 {
				defer op.Offset(image.Pt(0, slideY)).Push(gtx.Ops).Pop()
			}
			maxW := gtx.Dp(520)
			if g.modal == modalConfirmDelete || g.modal == modalConfirmQuit {
				maxW = gtx.Dp(380)
			}
			if gtx.Constraints.Max.X-gtx.Dp(48) < maxW {
				maxW = gtx.Constraints.Max.X - gtx.Dp(48)
			}
			maxH := gtx.Constraints.Max.Y - gtx.Dp(64)
			gtx.Constraints.Min.X = maxW
			gtx.Constraints.Max.X = maxW
			gtx.Constraints.Max.Y = maxH

			return roundedCard(gtx, unit.Dp(28), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(24), Bottom: unit.Dp(20), Left: unit.Dp(24), Right: unit.Dp(24)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					switch g.modal {
					case modalImport:
						return g.layoutImportModalBody(gtx)
					case modalEdit:
						return g.layoutEditModalBody(gtx)
					case modalExport:
						return g.layoutExportModalBody(gtx)
					case modalConfirmDelete:
						return g.layoutConfirmModalBody(gtx, "删除节点", fmt.Sprintf("确定删除节点「%s」？", g.confirmTarget), "删除", true, func() {
							name := g.confirmTarget
							g.modal = modalNone
							go func() {
								if err := g.mgr.DeleteNode(name); err != nil {
									g.showSnack(err.Error())
								} else {
									g.showSnack("已删除 " + name)
								}
							}()
						})
					case modalConfirmQuit:
						return g.layoutConfirmModalBody(gtx, "退出 Rill", "退出应用并自动关闭系统代理？", "退出", true, func() {
							g.modal = modalNone
							go g.shutdown()
						})
					case modalPickPath:
						return g.layoutPickPathModalBody(gtx)
					default:
						return layout.Dimensions{}
					}
				})
			})
		}),
	)

	if g.scrimClick.Clicked(gtx) {
		g.modal = modalNone
	}
}

func (g *guiApp) fieldBlock(gtx layout.Context, label string, ed *widget.Editor, hint string, mono bool, minH unit.Dp) layout.Dimensions {
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, label, unit.Sp(12.5), g.pal.OnSurfaceVariant, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(5)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return md3EditorField(gtx, g.th, g.pal, ed, hint, mono, minH)
		}),
	)
}

func (g *guiApp) layoutImportModalBody(gtx layout.Context) layout.Dimensions {
	if g.modalPrimaryBtn.Clicked(gtx) {
		name := strings.TrimSpace(g.impNameEd.Text())
		payload := strings.TrimSpace(g.impPayloadEd.Text())
		if payload == "" {
			g.showSnack("导入内容不能为空")
		} else {
			added, err := g.mgr.importPayload(payload, name)
			if err != nil {
				g.showSnack(err.Error())
			} else {
				g.modal = modalNone
				g.mgr.notifyChange()
				g.showSnack("已导入 " + strings.Join(added, "、"))
			}
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, "导入节点", unit.Sp(20), g.pal.OnSurface, fontRegular)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.fieldBlock(gtx, "节点名称（可选）", &g.impNameEd, "留空自动命名", false, unit.Dp(40))
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.fieldBlock(gtx, "粘贴 rill:// 链接或 JSON 配置", &g.impPayloadEd, "rill://... 或 JSON", true, unit.Dp(120))
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(20)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "取消", g.pal.Surface, g.pal.Primary, unit.Dp(16), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, "导入", g.pal.Primary, g.pal.OnPrimary, unit.Dp(22), unit.Dp(38))
				}),
			)
		}),
	)
}

func (g *guiApp) layoutEditModalBody(gtx layout.Context) layout.Dimensions {
	if g.editAdvBtn.Clicked(gtx) {
		g.editShowAdv = !g.editShowAdv
	}
	if g.editElastSw.btn.Clicked(gtx) {
		g.editElastic = !g.editElastic
	}
	if g.modalPrimaryBtn.Clicked(gtx) {
		lanes, _ := strconv.Atoi(strings.TrimSpace(g.edLanes.Text()))
		if lanes <= 0 {
			lanes = 4
		}
		initMbps, _ := strconv.ParseFloat(strings.TrimSpace(g.edInitial.Text()), 64)
		maxMbps, _ := strconv.ParseFloat(strings.TrimSpace(g.edMax.Text()), 64)
		targetMbps, _ := strconv.ParseFloat(strings.TrimSpace(g.edTarget.Text()), 64)
		sni := strings.TrimSpace(g.edSNI.Text())
		if sni == "" {
			sni = "www.apple.com"
		}
		cover := strings.TrimSpace(g.edCover.Text())
		if cover == "" {
			cover = "mimic"
		}
		cfg := rill.ClientConfig{
			Server:      strings.TrimSpace(g.edServer.Text()),
			Alternate:   strings.TrimSpace(g.edAlternate.Text()),
			Reality:     strings.TrimSpace(g.edReality.Text()),
			TCPMode:     strings.TrimSpace(g.edTcpRail.Text()),
			SNI:         sni,
			Listen:      strings.TrimSpace(g.edListen.Text()),
			Cover:       cover,
			Stealth:     strings.TrimSpace(g.edStealth.Text()),
			Lanes:       lanes,
			InitialMbps: initMbps,
			MaxMbps:     maxMbps,
			TargetMbps:  targetMbps,
			PSK:         strings.TrimSpace(g.edPSK.Text()),
			ClientKey:   strings.TrimSpace(g.edClientKey.Text()),
			ServerPub:   strings.TrimSpace(g.edServerPub.Text()),
			Identity:    strings.TrimSpace(g.edIdentity.Text()),
			Elastic:     g.editElastic,
		}
		oldName := g.editOldName
		newName := strings.TrimSpace(g.edName.Text())
		if err := g.mgr.SaveNode(oldName, newName, cfg); err != nil {
			g.showSnack(err.Error())
		} else {
			g.modal = modalNone
			g.showSnack("已保存节点")
		}
	}

	title := "新建节点"
	if g.editOldName != "" {
		title = "编辑 " + g.editOldName
	}

	advLabel := "展开高级传输与本地选项"
	if g.editShowAdv {
		advLabel = "收起高级传输与本地选项"
	}

	rowPair := func(l1 string, e1 *widget.Editor, h1 string, m1 bool, l2 string, e2 *widget.Editor, h2 string, m2 bool) layout.Widget {
		return func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return g.fieldBlock(gtx, l1, e1, h1, m1, unit.Dp(38))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						return g.fieldBlock(gtx, l2, e2, h2, m2, unit.Dp(38))
					}),
				)
			})
		}
	}

	items := []layout.Widget{
		rowPair("名称", &g.edName, "hk", false, "服务器地址", &g.edServer, "203.0.113.10:443", true),
		rowPair("备用双栈（可选）", &g.edAlternate, "[IPv6]:443", true, "REALITY TCP（可选）", &g.edReality, "host:8443", true),
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "客户端密钥 (client_key)", &g.edClientKey, "", true, unit.Dp(38))
			})
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "服务端公钥 (server_pub)", &g.edServerPub, "", true, unit.Dp(38))
			})
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return pillButton(gtx, g.th, g.pal, &g.editAdvBtn, advLabel, g.pal.Surface, g.pal.Primary, unit.Dp(6), unit.Dp(32))
			})
		},
	}

	if g.editShowAdv {
		items = append(items,
			rowPair("独立端口（并发模式）", &g.edListen, "127.0.0.1:18785", true, "拟态 SNI", &g.edSNI, "www.apple.com", true),
			rowPair("外壳模式 (mimic/auto)", &g.edCover, "mimic", true, "TCP 轨道 (auto/always/off)", &g.edTcpRail, "auto", true),
			rowPair("整形等级 (standard/high)", &g.edStealth, "standard", true, "通道数 (1-16)", &g.edLanes, "4", true),
			rowPair("起步速率 Mbps", &g.edInitial, "80", true, "上限速率 Mbps", &g.edMax, "400", true),
			rowPair("目标速率 Mbps", &g.edTarget, "0", true, "PSK（可选）", &g.edPSK, "", true),
			func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return g.fieldBlock(gtx, "本地 Identity 目录（与密钥二选一）", &g.edIdentity, "~/.config/rill", true, unit.Dp(38))
				})
			},
			func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, "弹性通道伸缩", unit.Sp(13.5), g.pal.OnSurface, fontRegular)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return md3AnimatedSwitch(gtx, g.pal, &g.editElastSw, g.editElastic)
						}),
					)
				})
			},
		)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return labelSingleLine(gtx, g.th, title, unit.Sp(20), g.pal.OnSurface, fontRegular)
			})
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return material.List(g.th, &g.modalScroll).Layout(gtx, len(items), func(gtx layout.Context, i int) layout.Dimensions {
				return items[i](gtx)
			})
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "取消", g.pal.Surface, g.pal.Primary, unit.Dp(16), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, "保存", g.pal.Primary, g.pal.OnPrimary, unit.Dp(22), unit.Dp(38))
				}),
			)
		}),
	)
}

func (g *guiApp) layoutExportModalBody(gtx layout.Context) layout.Dimensions {
	if g.modalPrimaryBtn.Clicked(gtx) {
		g.copyText(gtx, g.exportURI, "分享链接")
	}
	if g.modalAuxBtn.Clicked(gtx) {
		g.copyText(gtx, g.exportJSON, " JSON")
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, g.exportTitle, unit.Sp(20), g.pal.OnSurface, fontRegular)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, "分享链接", unit.Sp(12.5), g.pal.OnSurfaceVariant, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return roundedCard(gtx, unit.Dp(14), g.pal.DrawerBg, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return labelText(gtx, g.th, g.exportURI, unit.Sp(12), g.pal.OnSurface, fontMono)
				})
			})
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, "JSON 配置", unit.Sp(12.5), g.pal.OnSurfaceVariant, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return roundedCard(gtx, unit.Dp(14), g.pal.DrawerBg, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return material.List(g.th, &g.modalScroll).Layout(gtx, 1, func(gtx layout.Context, _ int) layout.Dimensions {
						return labelText(gtx, g.th, g.exportJSON, unit.Sp(12), g.pal.OnSurface, fontMono)
					})
				})
			})
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalAuxBtn, "复制 JSON", g.pal.Surface, g.pal.Primary, unit.Dp(14), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, "复制链接", g.pal.PrimaryContainer, g.pal.OnPrimaryContainer, unit.Dp(18), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "完成", g.pal.Surface, g.pal.Primary, unit.Dp(14), unit.Dp(38))
				}),
			)
		}),
	)
}

func (g *guiApp) layoutConfirmModalBody(gtx layout.Context, title, msg, okLabel string, danger bool, onOK func()) layout.Dimensions {
	if g.modalPrimaryBtn.Clicked(gtx) {
		onOK()
	}
	okBg, okFg := g.pal.Primary, g.pal.OnPrimary
	if danger {
		okBg, okFg = g.pal.ErrorContainer, g.pal.OnErrorContainer
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, title, unit.Sp(19), g.pal.OnSurface, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelText(gtx, g.th, msg, unit.Sp(14), g.pal.OnSurfaceVariant, fontRegular)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(22)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "取消", g.pal.Surface, g.pal.Primary, unit.Dp(16), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, okLabel, okBg, okFg, unit.Dp(20), unit.Dp(38))
				}),
			)
		}),
	)
}

func (g *guiApp) layoutPickPathModalBody(gtx layout.Context) layout.Dimensions {
	submit := g.modalPrimaryBtn.Clicked(gtx)
	for {
		ev, ok := g.pathEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submit = true
		}
	}
	if submit {
		p := strings.TrimSpace(g.pathEd.Text())
		if err := g.mgr.SwitchConfigFile(p); err != nil {
			g.showSnack(err.Error())
		} else {
			g.modal = modalNone
			g.showSnack("已自动应用配置：" + filepath.Base(p))
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, "选择 JSON 配置文件", unit.Sp(19), g.pal.OnSurface, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.fieldBlock(gtx, "JSON 文件路径（支持 ~）", &g.pathEd, "~/.config/rill/rill3-nodes.json", true, unit.Dp(40))
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(20)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "取消", g.pal.Surface, g.pal.Primary, unit.Dp(16), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, "应用", g.pal.Primary, g.pal.OnPrimary, unit.Dp(22), unit.Dp(38))
				}),
			)
		}),
	)
}
