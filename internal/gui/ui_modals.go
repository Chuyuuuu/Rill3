//go:build !ttyonly

package gui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"

	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

func (g *guiApp) openImportModal() {
	g.cancelImportFetch()
	g.impMode = 0
	g.impSaveAsSub = true
	g.impSegAnim.reset()
	g.impNameEd.SetText("")
	g.impPayloadEd.SetText("")
	g.impSubURLEd.SetText("")
	g.impSubSaltEd.SetText("")
	g.resetEditorAnims(&g.impNameEd, &g.impPayloadEd, &g.impSubURLEd, &g.impSubSaltEd)
	g.modal = modalImport
}

func (g *guiApp) openAddSubModal() {
	g.cancelImportFetch()
	g.subAddNameEd.SetText("")
	g.subAddURLEd.SetText("")
	g.subAddSaltEd.SetText("")
	g.resetEditorAnims(&g.subAddNameEd, &g.subAddURLEd, &g.subAddSaltEd)
	g.modal = modalAddSub
}

func (g *guiApp) openEditModal(name string, cfg *rill.ClientConfig) {
	g.editOldName = name
	g.editShowAdv = false
	g.editBaseCfg = nil
	if cfg != nil {
		cp := *cfg
		g.editBaseCfg = &cp
	}
	g.resetEditorAnims(
		&g.edName, &g.edServer, &g.edAlternate, &g.edReality, &g.edEntries,
		&g.edClientKey, &g.edServerPub, &g.edListen, &g.edSNI,
		&g.edCover, &g.edTcpRail, &g.edStealth, &g.edSplit, &g.edLanes,
		&g.edInitial, &g.edMax, &g.edTarget, &g.edMasquePath, &g.edIfaces,
		&g.edCAFile, &g.edPSK, &g.edIdentity,
	)
	g.edName.SetText(name)
	if cfg != nil {
		g.edServer.SetText(cfg.Server)
		g.edAlternate.SetText(cfg.Alternate)
		g.edReality.SetText(cfg.Reality)
		g.edEntries.SetText(rill.FormatEntryList(cfg.Entries))
		g.edClientKey.SetText(cfg.ClientKey)
		g.edServerPub.SetText(cfg.ServerPub)
		g.edListen.SetText(cfg.Listen)
		g.edSNI.SetText(cfg.SNI)
		g.edCover.SetText(cfg.Cover)
		g.edTcpRail.SetText(cfg.TCPMode)
		g.edStealth.SetText(cfg.Stealth)
		g.edSplit.SetText(cfg.HandshakeSplit)
		g.edLanes.SetText(strconv.Itoa(cfg.Lanes))
		g.edInitial.SetText(strconv.FormatFloat(cfg.InitialMbps, 'f', -1, 64))
		g.edMax.SetText(strconv.FormatFloat(cfg.MaxMbps, 'f', -1, 64))
		g.edTarget.SetText(strconv.FormatFloat(cfg.TargetMbps, 'f', -1, 64))
		g.edMasquePath.SetText(cfg.MasquePath)
		g.edIfaces.SetText(strings.Join(cfg.Interfaces, ","))
		g.edCAFile.SetText(cfg.CAFile)
		g.edPSK.SetText(cfg.PSK)
		g.edIdentity.SetText(cfg.Identity)
		g.editElastic = cfg.Elastic
		g.editInsecure = cfg.TLSInsecure
	} else {
		g.edServer.SetText("")
		g.edAlternate.SetText("")
		g.edReality.SetText("")
		g.edEntries.SetText("")
		g.edClientKey.SetText("")
		g.edServerPub.SetText("")
		g.edListen.SetText("127.0.0.1:18785")
		g.edSNI.SetText(rill.DefaultRealitySNI)
		g.edCover.SetText("reality")
		g.edTcpRail.SetText("auto")
		g.edStealth.SetText("standard")
		g.edSplit.SetText("auto")
		g.edLanes.SetText("4")
		g.edInitial.SetText("80")
		g.edMax.SetText("400")
		g.edTarget.SetText("0")
		g.edMasquePath.SetText("")
		g.edIfaces.SetText("")
		g.edCAFile.SetText("")
		g.edPSK.SetText("")
		g.edIdentity.SetText("")
		g.editElastic = true
		g.editInsecure = false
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
	closing := g.modal == modalNone
	if !closing && (g.modal == modalImport || g.modal == modalAddSub) && g.consumeImportClose() {
		g.modal = modalNone
		gtx.Execute(key.FocusCmd{Tag: nil})
		closing = true
	}
	if !closing && (g.modalCancelBtn.Clicked(gtx) || g.scrimClick.Clicked(gtx)) {
		if g.modal == modalImport || g.modal == modalAddSub {
			g.cancelImportFetch()
		}
		g.modal = modalNone
		gtx.Execute(key.FocusCmd{Tag: nil})
		closing = true
	}

	kind := g.modal
	if kind == modalNone {
		kind = g.modalShown
	}
	if kind == modalNone {
		return
	}

	target := float32(1)
	dur := 220 * time.Millisecond
	ease := easeMD3Emphasized
	if closing {
		target = 0
		dur = 180 * time.Millisecond
		ease = easeMD3EmphasizedAccelerate
	}
	mT := g.modalAnim.ValueWith(gtx, target, dur, ease)
	if closing && mT <= 0.01 {
		g.modalShown = modalNone
		return
	}

	scale := lerpF32(0.92, 1.0, mT)
	slideY := lerpF32(float32(gtx.Dp(16)), 0, mT)

	// Backdrop scrim fades smoothly in on open and smoothly out on dismiss.
	layout.Stack{Alignment: layout.Center}.Layout(gtx,
		layout.Expanded(func(gtx layout.Context) layout.Dimensions {
			drawScrim := func(gtx layout.Context) layout.Dimensions {
				paint.FillShape(gtx.Ops, scaleAlpha(g.pal.Scrim, mT), clip.Rect{Max: gtx.Constraints.Max}.Op())
				return layout.Dimensions{Size: gtx.Constraints.Max}
			}
			if closing {
				return drawScrim(gtx)
			}
			return g.scrimClick.Layout(gtx, drawScrim)
		}),
		layout.Stacked(func(gtx layout.Context) layout.Dimensions {
			maxW := gtx.Dp(520)
			if kind == modalConfirmDelete || kind == modalConfirmDeleteSub || kind == modalConfirmQuit || kind == modalConfirmClearTraffic {
				maxW = gtx.Dp(380)
			}
			if gtx.Constraints.Max.X-gtx.Dp(48) < maxW {
				maxW = gtx.Constraints.Max.X - gtx.Dp(48)
			}
			maxH := gtx.Constraints.Max.Y - gtx.Dp(64)
			gtx.Constraints.Min.X = maxW
			gtx.Constraints.Max.X = maxW
			gtx.Constraints.Max.Y = maxH

			var cardTag any
			bodyGtx := gtx
			if closing {
				bodyGtx = gtx.Disabled()
			} else {
				cardTag = &g.modalCardTag
				for {
					ev, ok := gtx.Event(pointer.Filter{
						Target: &g.modalCardTag,
						Kinds:  pointer.Press,
					})
					if !ok {
						break
					}
					if pe, ok := ev.(pointer.Event); ok && pe.Kind == pointer.Press {
						gtx.Execute(key.FocusCmd{Tag: nil})
					}
				}
			}

			macro := op.Record(gtx.Ops)
			dims := roundedCardSurface(bodyGtx, unit.Dp(28), g.pal.Surface, cardTag, false, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(24), Bottom: unit.Dp(20), Left: unit.Dp(24), Right: unit.Dp(24)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					switch kind {
					case modalImport:
						return g.layoutImportModalBody(gtx)
					case modalAddSub:
						return g.layoutAddSubModalBody(gtx)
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
					case modalConfirmDeleteSub:
						return g.layoutConfirmDeleteSubModalBody(gtx)
					case modalConfirmQuit:
						return g.layoutConfirmModalBody(gtx, "退出 Rill", "退出应用并自动关闭系统代理？", "退出", true, func() {
							g.modal = modalNone
							go g.shutdown()
						})
					case modalConfirmClearTraffic:
						return g.layoutConfirmModalBody(gtx, "清空流量统计", "确定清空全部历史流量记录？", "清空", true, func() {
							g.modal = modalNone
							go func() {
								if err := g.mgr.ClearTrafficStats(); err != nil {
									g.showSnack(err.Error())
								} else {
									g.showSnack("已清空流量统计")
								}
							}()
						})
					case modalPickPath:
						return g.layoutPickPathModalBody(gtx)
					case modalUpdate:
						return g.layoutUpdateModalBody(gtx)
					default:
						return layout.Dimensions{}
					}
				})
			})
			call := macro.Stop()

			// If a button inside the modal just closed it this frame, immediately
			// blur any focused input and kick off the exit animation on next frame.
			if !closing && g.modal == modalNone {
				gtx.Execute(key.FocusCmd{Tag: nil})
				gtx.Execute(op.InvalidateCmd{})
			}

			if mT < 0.999 {
				center := f32.Pt(float32(dims.Size.X)*0.5, float32(dims.Size.Y)*0.5)
				tr := op.Affine(f32.AffineId().Scale(center, f32.Pt(scale, scale)).Offset(f32.Pt(0, slideY))).Push(gtx.Ops)
				opac := paint.PushOpacity(gtx.Ops, mT)
				call.Add(gtx.Ops)
				opac.Pop()
				tr.Pop()
			} else {
				call.Add(gtx.Ops)
			}
			return dims
		}),
	)
}

func (g *guiApp) fieldBlock(gtx layout.Context, label string, ed *widget.Editor, hint string, mono bool, minH unit.Dp) layout.Dimensions {
	st := g.editorState(ed)
	focusT := st.stepFocus(gtx, gtx.Focused(ed))
	lblCol := lerpColor(g.pal.OnSurfaceVariant, g.pal.Primary, focusT)
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, label, unit.Sp(12.5), lblCol, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(5)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return md3EditorFieldAnimated(gtx, g.th, g.pal, ed, st, focusT, hint, mono, minH)
		}),
	)
}

func (g *guiApp) layoutImportModalBody(gtx layout.Context) layout.Dimensions {
	busy := g.isImportBusy()
	if !busy {
		if g.impModeRawBtn.Clicked(gtx) {
			g.impMode = 0
		}
		if g.impModeSubBtn.Clicked(gtx) {
			g.impMode = 1
		}
	}

	submit := g.modalPrimaryBtn.Clicked(gtx)
	if g.impMode == 1 {
		for {
			ev, ok := g.impSubURLEd.Update(gtx)
			if !ok {
				break
			}
			if _, isSub := ev.(widget.SubmitEvent); isSub {
				submit = true
			}
		}
		for {
			ev, ok := g.impSubSaltEd.Update(gtx)
			if !ok {
				break
			}
			if _, isSub := ev.(widget.SubmitEvent); isSub {
				submit = true
			}
		}
	}

	if !busy && g.impSaveAsSubSw.btn.Clicked(gtx) {
		g.impSaveAsSub = !g.impSaveAsSub
	}

	if submit && !busy {
		name := strings.TrimSpace(g.impNameEd.Text())
		if g.impMode == 1 {
			subURL := strings.TrimSpace(g.impSubURLEd.Text())
			subSalt := strings.TrimSpace(g.impSubSaltEd.Text())
			if subURL == "" {
				g.showSnack("订阅链接不能为空")
			} else if !isHTTPSubscriptionURL(subURL) {
				g.showSnack("请输入有效的 http:// 或 https:// 订阅链接")
			} else {
				g.startSubscriptionImport(subURL, name, subSalt, g.impSaveAsSub)
			}
		} else {
			payload := strings.TrimSpace(g.impPayloadEd.Text())
			if payload == "" {
				g.showSnack("导入内容不能为空")
			} else if isHTTPSubscriptionURL(payload) {
				g.startSubscriptionImport(payload, name, "", g.impSaveAsSub)
			} else {
				added, err := g.mgr.importPayload(payload, name)
				if err != nil {
					g.showSnack(err.Error())
				} else {
					g.modal = modalNone
					g.mgr.notifyChange()
					g.showSnack(formatImportedSnack(added))
				}
			}
		}
	}

	primaryLabel := "导入"
	primaryBg, primaryFg := g.pal.Primary, g.pal.OnPrimary
	if busy {
		primaryLabel = "拉取中..."
		primaryBg, primaryFg = g.pal.SurfaceHigh, g.pal.OnSurfaceVariant
	}

	children := []layout.FlexChild{
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return labelSingleLine(gtx, g.th, "导入节点", unit.Sp(20), g.pal.OnSurface, fontMedium)
				}),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return md3SegmentedControl(
						gtx, g.th, g.pal, &g.impSegAnim, int(g.impMode),
						unit.Dp(12), unit.Dp(30),
						segmentedOption{btn: &g.impModeRawBtn, label: "链接 / JSON"},
						segmentedOption{btn: &g.impModeSubBtn, label: "订阅链接"},
					)
				}),
			)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
	}

	if g.impMode == 1 {
		children = append(children,
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "订阅链接", &g.impSubURLEd, "https://IP:端口/混淆路径", true, unit.Dp(40))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "专属 Salt / 解密密钥（可选）", &g.impSubSaltEd, "加密订阅必填，明文订阅留空", true, unit.Dp(40))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return labelText(gtx, g.th, "支持 RILLSUB1 加密及明文/Base64 rill://、JSON；直连 IP 自签 HTTPS 仅信任加密", unit.Sp(12), g.pal.OnSurfaceVariant, fontRegular)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "订阅名称（可选）", &g.impNameEd, "保存为订阅时作为名称，留空自动命名", false, unit.Dp(40))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, "保存到「订阅」标签方便日后一键刷新", unit.Sp(13), g.pal.OnSurface, fontRegular)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return md3AnimatedSwitch(gtx, g.pal, &g.impSaveAsSubSw, g.impSaveAsSub)
					}),
				)
			}),
		)
	} else {
		children = append(children,
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "节点名称（可选）", &g.impNameEd, "留空自动命名", false, unit.Dp(40))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "粘贴 rill:// 链接、JSON 或订阅链接", &g.impPayloadEd, "rill://... / JSON / https://...", true, unit.Dp(120))
			}),
		)
		if isHTTPSubscriptionURL(g.impPayloadEd.Text()) {
			children = append(children,
				layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, "保存到「订阅」标签方便日后一键刷新", unit.Sp(13), g.pal.OnSurface, fontRegular)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return md3AnimatedSwitch(gtx, g.pal, &g.impSaveAsSubSw, g.impSaveAsSub)
						}),
					)
				}),
			)
		}
	}

	children = append(children,
		layout.Rigid(layout.Spacer{Height: unit.Dp(20)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "取消", g.pal.Surface, g.pal.Primary, unit.Dp(16), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, primaryLabel, primaryBg, primaryFg, unit.Dp(22), unit.Dp(38))
				}),
			)
		}),
	)

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
}

func (g *guiApp) layoutAddSubModalBody(gtx layout.Context) layout.Dimensions {
	busy := g.isImportBusy()
	submit := g.modalPrimaryBtn.Clicked(gtx)
	for {
		ev, ok := g.subAddURLEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submit = true
		}
	}
	for {
		ev, ok := g.subAddSaltEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			submit = true
		}
	}
	if submit && !busy {
		name := strings.TrimSpace(g.subAddNameEd.Text())
		subURL := strings.TrimSpace(g.subAddURLEd.Text())
		subSalt := strings.TrimSpace(g.subAddSaltEd.Text())
		if subURL == "" {
			g.showSnack("订阅链接不能为空")
		} else if !isHTTPSubscriptionURL(subURL) {
			g.showSnack("请输入有效的 http:// 或 https:// 订阅链接")
		} else {
			g.startSubscriptionImport(subURL, name, subSalt, true)
		}
	}

	primaryLabel := "拉取并保存"
	primaryBg, primaryFg := g.pal.Primary, g.pal.OnPrimary
	if busy {
		primaryLabel = "拉取中..."
		primaryBg, primaryFg = g.pal.SurfaceHigh, g.pal.OnSurfaceVariant
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, "添加订阅", unit.Sp(20), g.pal.OnSurface, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.fieldBlock(gtx, "订阅名称（可选）", &g.subAddNameEd, "例如：我的节点池，留空自动命名", false, unit.Dp(40))
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.fieldBlock(gtx, "订阅链接 (http:// 或 https://)", &g.subAddURLEd, "https://example.com/sub#fp=...", true, unit.Dp(40))
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return g.fieldBlock(gtx, "专属 Salt / 解密密钥（可选）", &g.subAddSaltEd, "RILLSUB1 加密订阅若需要请填写", true, unit.Dp(40))
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelText(gtx, g.th, "支持标准 HTTP(S) 订阅、#fp= 证书指纹校验与 RILLSUB1 AEAD 加密订阅", unit.Sp(12), g.pal.OnSurfaceVariant, fontRegular)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(20)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "取消", g.pal.Surface, g.pal.Primary, unit.Dp(16), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, primaryLabel, primaryBg, primaryFg, unit.Dp(22), unit.Dp(38))
				}),
			)
		}),
	)
}

func (g *guiApp) layoutConfirmDeleteSubModalBody(gtx layout.Context) layout.Dimensions {
	if g.delSubRemoveSw.btn.Clicked(gtx) {
		g.delSubRemoveNodes = !g.delSubRemoveNodes
	}
	if g.modalPrimaryBtn.Clicked(gtx) {
		sub := g.delSubTarget
		rmNodes := g.delSubRemoveNodes
		g.modal = modalNone
		go func() {
			if err := g.mgr.DeleteSubscription(sub.ID, rmNodes); err != nil {
				g.showSnack(err.Error())
			} else {
				g.showSnack("已删除订阅：" + sub.Name)
			}
		}()
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, "删除订阅", unit.Sp(19), g.pal.OnSurface, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelText(gtx, g.th, fmt.Sprintf("确定从订阅列表移除「%s」？", g.delSubTarget.Name), unit.Sp(14), g.pal.OnSurfaceVariant, fontRegular)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
				layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
					return labelText(gtx, g.th, fmt.Sprintf("同时删除该订阅导入的 %d 个节点", len(g.delSubTarget.NodeNames)), unit.Sp(13), g.pal.OnSurface, fontRegular)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return md3AnimatedSwitch(gtx, g.pal, &g.delSubRemoveSw, g.delSubRemoveNodes)
				}),
			)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(22)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "取消", g.pal.Surface, g.pal.Primary, unit.Dp(16), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, "删除", g.pal.ErrorContainer, g.pal.OnErrorContainer, unit.Dp(20), unit.Dp(38))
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
	if g.editInsecSw.btn.Clicked(gtx) {
		g.editInsecure = !g.editInsecure
	}
	if g.modalPrimaryBtn.Clicked(gtx) {
		entries, eerr := rill.ParseEntryList(g.edEntries.Text())
		if eerr != nil {
			g.showSnack("多入口格式错误：" + eerr.Error())
		} else {
			lanes, _ := strconv.Atoi(strings.TrimSpace(g.edLanes.Text()))
			if lanes <= 0 {
				lanes = 4
			}
			initMbps, _ := strconv.ParseFloat(strings.TrimSpace(g.edInitial.Text()), 64)
			maxMbps, _ := strconv.ParseFloat(strings.TrimSpace(g.edMax.Text()), 64)
			targetMbps, _ := strconv.ParseFloat(strings.TrimSpace(g.edTarget.Text()), 64)
			sni := strings.TrimSpace(g.edSNI.Text())
			if sni == "" {
				sni = rill.DefaultRealitySNI
			}
			cover := strings.TrimSpace(g.edCover.Text())
			if cover == "" {
				cover = "reality"
			}
			var cfg rill.ClientConfig
			if g.editBaseCfg != nil {
				cfg = *g.editBaseCfg
			}
			cfg.Server = strings.TrimSpace(g.edServer.Text())
			cfg.Alternate = strings.TrimSpace(g.edAlternate.Text())
			cfg.Reality = strings.TrimSpace(g.edReality.Text())
			cfg.Entries = entries
			cfg.TCPMode = strings.TrimSpace(g.edTcpRail.Text())
			cfg.SNI = sni
			cfg.MasquePath = strings.TrimSpace(g.edMasquePath.Text())
			cfg.CAFile = strings.TrimSpace(g.edCAFile.Text())
			cfg.TLSInsecure = g.editInsecure
			cfg.Listen = strings.TrimSpace(g.edListen.Text())
			cfg.Cover = cover
			cfg.Stealth = strings.TrimSpace(g.edStealth.Text())
			cfg.HandshakeSplit = strings.TrimSpace(g.edSplit.Text())
			cfg.Lanes = lanes
			cfg.InitialMbps = initMbps
			cfg.MaxMbps = maxMbps
			cfg.TargetMbps = targetMbps
			cfg.PSK = strings.TrimSpace(g.edPSK.Text())
			cfg.ClientKey = strings.TrimSpace(g.edClientKey.Text())
			cfg.ServerPub = strings.TrimSpace(g.edServerPub.Text())
			cfg.Identity = strings.TrimSpace(g.edIdentity.Text())
			cfg.Interfaces = rill.ParseInterfaceList(g.edIfaces.Text())
			cfg.Elastic = g.editElastic

			oldName := g.editOldName
			newName := strings.TrimSpace(g.edName.Text())
			if err := g.mgr.SaveNode(oldName, newName, cfg); err != nil {
				g.showSnack(err.Error())
			} else {
				g.modal = modalNone
				g.showSnack("已保存节点")
			}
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
		rowPair("名称", &g.edName, "hk", false, "主服务器地址", &g.edServer, "203.0.113.10:443", true),
		rowPair("备用双栈（可选）", &g.edAlternate, "[IPv6]:443", true, "HTTPS/REALITY TCP（可选）", &g.edReality, "host:443", true),
		func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return g.fieldBlock(gtx, "多入口中继列表（可选，逗号分隔 host:port[@sni]）", &g.edEntries, "edge1.example.com:443@edge1.example.com,edge2.example.com:443", true, unit.Dp(38))
			})
		},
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
			rowPair("独立端口（并发模式）", &g.edListen, "127.0.0.1:18785", true, "TLS SNI", &g.edSNI, "edge.example.com", true),
			rowPair("外层协议 (reality/masque/upgen/quic)", &g.edCover, "reality", true, "TCP 兜底模式 (需设置开启 TCP 兜底)", &g.edTcpRail, "auto/always/off", true),
			rowPair("整形等级 (standard/high)", &g.edStealth, "standard", true, "首包拆分 (auto/bwr/off)", &g.edSplit, "auto", true),
			rowPair("通道数 (1-16)", &g.edLanes, "4", true, "起步速率 Mbps", &g.edInitial, "80", true),
			rowPair("上限速率 Mbps", &g.edMax, "400", true, "目标底噪 Mbps", &g.edTarget, "0", true),
			rowPair("MASQUE 路径（留空自动派生）", &g.edMasquePath, "/api/v1/s/...", true, "PSK（可选）", &g.edPSK, "", true),
			rowPair("节点网卡覆盖（留空跟全局）", &g.edIfaces, "en0,en7", true, "自定义 CA PEM（可选）", &g.edCAFile, "/path/to/ca.pem", true),
			func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return g.fieldBlock(gtx, "本地 Identity 目录（与密钥二选一）", &g.edIdentity, "~/.config/rill", true, unit.Dp(38))
				})
			},
			func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, "弹性通道伸缩 (elastic)", unit.Sp(13.5), g.pal.OnSurface, fontRegular)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return md3AnimatedSwitch(gtx, g.pal, &g.editElastSw, g.editElastic)
						}),
					)
				})
			},
			func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, "跳过外层 CA 校验 (仍保留 Ed25519 双向认证)", unit.Sp(13.5), g.pal.OnSurface, fontRegular)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return md3AnimatedSwitch(gtx, g.pal, &g.editInsecSw, g.editInsecure)
						}),
					)
				})
			},
		)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				return labelSingleLine(gtx, g.th, title, unit.Sp(20), g.pal.OnSurface, fontMedium)
			})
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return md3List(gtx, g.th, g.pal, &g.modalScroll, g.scrollState(&g.modalScroll), len(items), func(gtx layout.Context, i int) layout.Dimensions {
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
			return labelSingleLine(gtx, g.th, g.exportTitle, unit.Sp(20), g.pal.OnSurface, fontMedium)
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
					return md3List(gtx, g.th, g.pal, &g.modalScroll, g.scrollState(&g.modalScroll), 1, func(gtx layout.Context, _ int) layout.Dimensions {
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

func (g *guiApp) layoutUpdateModalBody(gtx layout.Context) layout.Dimensions {
	info := g.currentUpdateInfo()
	if info == nil {
		g.modal = modalNone
		return layout.Dimensions{}
	}

	if g.modalPrimaryBtn.Clicked(gtx) {
		dlURL := info.DownloadURL
		if dlURL == "" {
			dlURL = info.ReleaseURL
		}
		g.modal = modalNone
		go func() {
			if err := update.OpenBrowser(dlURL); err != nil {
				g.showSnack("打开浏览器失败：" + err.Error())
			} else {
				g.showSnack("已打开 GitHub 下载链接")
			}
		}()
	}
	if g.modalAuxBtn.Clicked(gtx) {
		tag := info.LatestVersion
		g.modal = modalNone
		g.mgr.IgnoreUpdate(tag)
		g.showSnack("已忽略版本 " + tag)
	}

	sub := fmt.Sprintf("当前版本 %s → 最新版本 %s", info.CurrentVersion, info.LatestVersion)
	if info.AssetName != "" {
		sz := update.FormatSize(info.AssetSize)
		if sz != "" {
			sub += fmt.Sprintf(" · %s (%s)", info.AssetName, sz)
		} else {
			sub += " · " + info.AssetName
		}
	}
	notes := strings.TrimSpace(info.Notes)
	if notes == "" {
		notes = "GitHub Release 已发布新版本，点击下方按钮前往 GitHub 下载更新。"
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelSingleLine(gtx, g.th, "发现新版本 "+info.LatestVersion, unit.Sp(20), g.pal.OnSurface, fontMedium)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return labelText(gtx, g.th, sub, unit.Sp(12.5), g.pal.OnSurfaceVariant, fontRegular)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return roundedCard(gtx, unit.Dp(14), g.pal.DrawerBg, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return md3List(gtx, g.th, g.pal, &g.modalScroll, g.scrollState(&g.modalScroll), 1, func(gtx layout.Context, _ int) layout.Dimensions {
						return labelText(gtx, g.th, notes, unit.Sp(12.5), g.pal.OnSurface, fontRegular)
					})
				})
			})
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(18)}.Layout),
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceStart}.Layout(gtx,
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalAuxBtn, "忽略此版本", g.pal.Surface, g.pal.OnSurfaceVariant, unit.Dp(14), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalCancelBtn, "稍后", g.pal.Surface, g.pal.Primary, unit.Dp(14), unit.Dp(38))
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return pillButton(gtx, g.th, g.pal, &g.modalPrimaryBtn, "前往 GitHub 下载", g.pal.Primary, g.pal.OnPrimary, unit.Dp(18), unit.Dp(38))
				}),
			)
		}),
	)
}
