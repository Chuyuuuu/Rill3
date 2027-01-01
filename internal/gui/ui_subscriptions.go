//go:build !ttyonly

package gui

import (
	"context"
	"fmt"
	"time"

	"gioui.org/layout"
	"gioui.org/unit"
)

func (g *guiApp) isSubBusy() bool {
	g.subBusyMu.Lock()
	defer g.subBusyMu.Unlock()
	return g.subBusy
}

func (g *guiApp) setSubBusy(v bool) {
	g.subBusyMu.Lock()
	g.subBusy = v
	g.subBusyMu.Unlock()
	g.invalidate()
}

func (g *guiApp) getSubWidgets(id string) *subRowWidgets {
	if g.subClicks == nil {
		g.subClicks = make(map[string]*subRowWidgets)
	}
	w, ok := g.subClicks[id]
	if !ok {
		w = &subRowWidgets{}
		g.subClicks[id] = w
	}
	return w
}

func (g *guiApp) triggerRefreshSubscription(id, name string) {
	if g.isSubBusy() {
		return
	}
	g.setSubBusy(true)
	g.showSnack("正在更新订阅 " + name + "...")
	go func() {
		defer g.setSubBusy(false)
		ctx, cancel := context.WithTimeout(context.Background(), subscriptionHTTPTimeout)
		defer cancel()
		updated, added, err := g.mgr.RefreshSubscription(ctx, id)
		if err != nil {
			g.showSnack("订阅更新失败：" + err.Error())
			return
		}
		g.showSnack(fmt.Sprintf("订阅「%s」已更新（%d 个节点）", updated.Name, len(added)))
	}()
}

func (g *guiApp) triggerRefreshAllSubscriptions() {
	if g.isSubBusy() {
		return
	}
	g.setSubBusy(true)
	g.showSnack("正在更新全部订阅...")
	go func() {
		defer g.setSubBusy(false)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		okCount, total := g.mgr.RefreshAllSubscriptions(ctx)
		if total == 0 {
			g.showSnack("暂无已保存的订阅")
			return
		}
		g.showSnack(fmt.Sprintf("已完成订阅更新（%d/%d 成功）", okCount, total))
	}()
}

func (g *guiApp) layoutSubscriptionsTab(gtx layout.Context, state stateResponse) layout.Dimensions {
	busy := g.isSubBusy() || g.isImportBusy()

	if !busy && (g.subAddBtn.Clicked(gtx) || g.subEmptyAddBtn.Clicked(gtx)) {
		g.openAddSubModal()
	}
	if !busy && g.subRefreshAllBtn.Clicked(gtx) {
		g.triggerRefreshAllSubscriptions()
	}

	return md3List(gtx, g.th, g.pal, &g.subScroll, g.scrollState(&g.subScroll), 2, func(gtx layout.Context, index int) layout.Dimensions {
		if index == 0 {
			return layout.Inset{Bottom: unit.Dp(18)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
				title := "订阅管理"
				if len(state.Subscriptions) > 0 {
					title = fmt.Sprintf("订阅管理 (%d)", len(state.Subscriptions))
				}
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, title, unit.Sp(24), g.pal.OnSurface, fontMedium)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						var btns []layout.FlexChild
						if len(state.Subscriptions) > 0 {
							refLbl := "全部更新"
							refFg := g.pal.Primary
							if busy {
								refLbl = "更新中..."
								refFg = g.pal.OnSurfaceVariant
							}
							btns = append(btns,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return pillButton(gtx, g.th, g.pal, &g.subRefreshAllBtn, refLbl, g.pal.Bg, refFg, unit.Dp(14), unit.Dp(36))
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							)
						}
						btns = append(btns, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return pillButton(gtx, g.th, g.pal, &g.subAddBtn, "添加订阅", g.pal.PrimaryContainer, g.pal.OnPrimaryContainer, unit.Dp(18), unit.Dp(36))
						}))
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, btns...)
					}),
				)
			})
		}

		if len(state.Subscriptions) == 0 {
			return roundedCard(gtx, unit.Dp(24), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
				return layout.Inset{Top: unit.Dp(42), Bottom: unit.Dp(42), Left: unit.Dp(28), Right: unit.Dp(28)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelSingleLine(gtx, g.th, "暂无订阅链接", unit.Sp(15), g.pal.OnSurface, fontMedium)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelText(gtx, g.th, "支持标准 HTTP(S) 订阅、#fp= 证书指纹校验，以及 RILLSUB1 AEAD 加密订阅", unit.Sp(13), g.pal.OnSurfaceVariant, fontRegular)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(18)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return pillButton(gtx, g.th, g.pal, &g.subEmptyAddBtn, "添加订阅", g.pal.PrimaryContainer, g.pal.OnPrimaryContainer, unit.Dp(20), unit.Dp(38))
						}),
					)
				})
			})
		}

		return roundedCard(gtx, unit.Dp(24), g.pal.Surface, func(gtx layout.Context) layout.Dimensions {
			children := make([]layout.FlexChild, 0, len(state.Subscriptions)*2)
			for i, sub := range state.Subscriptions {
				s := sub
				if i > 0 {
					children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return hairlineDivider(gtx, g.pal.OutlineVariant)
					}))
				}
				children = append(children, layout.Rigid(func(gtx layout.Context) layout.Dimensions {
					return g.layoutSubscriptionRow(gtx, s, busy)
				}))
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
		})
	})
}

func (g *guiApp) layoutSubscriptionRow(gtx layout.Context, sub SubscriptionItem, busy bool) layout.Dimensions {
	w := g.getSubWidgets(sub.ID)
	if !busy && w.refresh.Clicked(gtx) {
		g.triggerRefreshSubscription(sub.ID, sub.Name)
	}
	if !busy && w.delete.Clicked(gtx) {
		g.delSubTarget = sub
		g.delSubRemoveNodes = true
		g.modal = modalConfirmDeleteSub
	}

	timeStr := "尚未更新"
	if sub.LastUpdatedMs > 0 {
		timeStr = time.UnixMilli(sub.LastUpdatedMs).Local().Format("01-02 15:04")
	}
	metaLine := fmt.Sprintf("%d 个节点 · 上次更新 %s", len(sub.NodeNames), timeStr)

	return layout.Inset{Top: unit.Dp(16), Bottom: unit.Dp(16), Left: unit.Dp(22), Right: unit.Dp(14)}.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
				rows := []layout.FlexChild{
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						titleItems := []layout.FlexChild{
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								return labelSingleLine(gtx, g.th, sub.Name, unit.Sp(15), g.pal.OnSurface, fontMedium)
							}),
						}
						if subscriptionHasSalt(sub) {
							titleItems = append(titleItems,
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									return drawVectorIcon(gtx, icoLock, unit.Dp(14), g.pal.Primary)
								}),
							)
						}
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, titleItems...)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, displayRedactedSubURL(sub.URL), unit.Sp(12.5), g.pal.OnSurfaceVariant, fontMono)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						return labelSingleLine(gtx, g.th, metaLine, unit.Sp(12), g.pal.OnSurfaceVariant, fontRegular)
					}),
				}
				if sub.LastError != "" {
					rows = append(rows,
						layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							return labelText(gtx, g.th, "错误："+sub.LastError, unit.Sp(12), g.pal.Error, fontRegular)
						}),
					)
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				fg := g.pal.OnSurfaceVariant
				if busy {
					fg = scaleAlpha(fg, 0.45)
				}
				return iconCircleButton(gtx, g.pal, &w.refresh, icoRefresh, unit.Dp(34), fg, g.pal.Hover)
			}),
			layout.Rigid(func(gtx layout.Context) layout.Dimensions {
				fg := g.pal.OnSurfaceVariant
				if busy {
					fg = scaleAlpha(fg, 0.45)
				}
				return iconCircleButton(gtx, g.pal, &w.delete, icoTrash, unit.Dp(34), fg, g.pal.ErrorContainer)
			}),
		)
	})
}
