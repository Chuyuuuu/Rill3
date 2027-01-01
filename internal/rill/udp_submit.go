package rill

import (
	"errors"
	"syscall"
	"time"
)

// Winsock 使用独立的错误码；其他平台直接匹配 syscall.EMSGSIZE。
var udpSizeError error = syscall.EMSGSIZE

// 一旦确认双向 MTU 不对称，只允许本端发出的探测提升发送上限。
func (s *Session) observePeerSize(l *laneState, size int) {
	if !s.server || size <= int(l.mtu.Load()) || size > MaxWireDatagram || l.txMTULimited.Load() {
		return
	}
	s.stateMu.Lock()
	if !l.txMTULimited.Load() && size > int(l.mtu.Load()) {
		l.mtu.Store(int32(size))
		l.probedMid = size > MinSafeDatagram
	}
	s.stateMu.Unlock()
}

// txLoop 是唯一发送者。先保留包号、在途量和发送时钟，便于极早的 ACK 命中；
// 同一临界区内暂扣字节，避免 CC 采样观察到未提交的发送量或计数回退。
func (l *laneState) reserveWrite(first, tracked uint64) {
	if tracked != 0 {
		l.cc.SentBytes -= tracked
		l.pendingFrom = first
	}
}

func (s *Session) finishWrite(l *laneState, pkts []TxPacket, wire, tracked uint64, now time.Time, grp *GroupCC, n int, err error) int {
	n = max(0, min(n, len(pkts)))
	if n < len(pkts) {
		s.Stats.UDPUnsent.Add(uint64(len(pkts) - n))
	}
	var retry []LostSymEvent
	if tracked != 0 || n < len(pkts) {
		s.stateMu.Lock()
		// 只遍历未提交后缀。即使短写没有 errno，也不能让它进入丢包统计。
		for i := n; i < len(pkts); i++ {
			wire -= uint64(len(pkts[i].Data))
			if l.pendingFrom == 0 {
				continue
			}
			pn := l.pendingFrom + uint64(i)
			slot := l.getSent(pn)
			if slot == nil {
				continue
			}
			meta := slot.meta
			tracked -= uint64(meta.Bytes)
			if !meta.Acked && !meta.Lost {
				l.cc.Inflight -= int64(meta.Bytes)
				if meta.SymID != 0 {
					retry = append(retry, LostSymEvent{ID: meta.SymID, SentAt: meta.SentAt})
				}
			}
			*slot = sentSlot{}
			l.deleteOverflow(pn)
		}
		l.pendingFrom = 0
		if rate := l.pendingGroupRate; rate > 0 {
			l.pendingGroupRate = 0
			if tracked != 0 {
				// 组内借用只发生在没有批量流争用时。交还时所有成员使用
				// 同一个下次可发时刻，短提交的后缀不消耗组额度。
				next := now.Add(time.Duration(float64(tracked) / rate * float64(time.Second)))
				for _, path := range s.lanes {
					if path.phase == laneActive && path.cc != nil && path.cc.GroupID == l.cc.GroupID && path.cc.NextSend.Before(next) {
						path.cc.NextSend = next
					}
				}
			}
		}
		if tracked != 0 {
			l.cc.SentBytes += tracked
			if grp == nil {
				grp = s.fabric.GroupFor(l)
			}
			if grp != nil {
				if q := l.caps.outq; q != nil {
					q.submitted(grp)
				}
				grp.submitted += tracked
				grp.OnPacketSent(now)
			}
		}
		if n < len(pkts) && (errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, udpSizeError)) {
			s.Stats.UDPTooLarge.Add(uint64(len(pkts) - n))
			mtu := int(l.mtu.Load())
			if len(pkts[n].Data) <= mtu && (!l.txMTULimited.Load() || mtu > MinSafeDatagram) {
				l.txMTULimited.Store(true)
				l.mtu.Store(MinSafeDatagram)
				l.probedMid, l.probedWide = false, false
				l.midProbeTok, l.wideProbeTok = 0, 0
				l.probeTries = 0
				l.nextProbeAt = now.Add(l.cc.SRTT)
			} else if len(pkts[n].Data) > mtu {
				// Synchronous kernel EMSGSIZE on an active DPLPMTUD probe proves the local
				// route MTU (e.g. IPv6 1472) rejects this probe size; stop retrying immediately
				// instead of burning all remaining probeTries with repeated EMSGSIZE errors.
				if l.probedMid && !l.probedWide {
					l.probedWide = true
					l.wideProbeTok = 0
				} else if !l.probedMid {
					l.probedMid = true
					l.probedWide = true
					l.midProbeTok = 0
				}
			}
		}
		s.stateMu.Unlock()
	}
	l.txBytes.Add(wire)
	s.Stats.WireTxBytes.Add(wire)
	if len(retry) != 0 {
		s.arqTx.Feedback(nil, retry)
	}
	return n
}
