package rill

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// 同一报文中的一条路径出现集中缺包，其他路径正常。无论先解析哪条，
// 组控制器都应看到同一批交付，不能用首帧决定整个组降速。
func TestCoalescedPathACKOrder(t *testing.T) {
	for _, badFirst := range []bool{true, false} {
		s := NewPlainSession(context.Background(), false, 1, SessionOptions{InitialMbps: 80})
		start := s.epoch
		now := start.Add(100 * time.Millisecond)
		add := func(id uint32, count int) *laneState {
			l := newLaneState(id, 0, nil, netip.AddrPort{}, false, SocketCaps{}, s.makePathCC(start), laneActive, start)
			s.attachLaneLocked(l, start, false)
			for range count {
				l.cc.OnPacketSent(start, MinSafeDatagram)
				l.storeSent(sentSlot{meta: SentPktMeta{PktNum: l.nextPktNum, SentAt: start, Bytes: MinSafeDatagram}})
				l.nextPktNum++
			}
			return l
		}
		l := add(1, 26)
		add(2, 56)
		g := s.fabric.GroupFor(l)
		before := now.Add(-maxAckDelay)
		g.OnAckPacket(before, &SentPktMeta{SentAt: start, Bytes: MinSafeDatagram})
		g.OnAckPacket(before, &SentPktMeta{SentAt: start, Bytes: MinSafeDatagram})
		bad := AppendPathAck(nil, 1, 26, 0, 0, 0, 1, nil)
		good := AppendPathAck(nil, 2, 56, 56, 0, 0, 0, nil)
		if !badFirst {
			bad, good = good, bad
		}
		s.processPlainDatagram(l, 1, append(bad, good...), netip.AddrPort{}, now)
		s.Close()
		s.arqTx.Close()
		if !g.reducedAt.IsZero() || g.sample.delivered != 60*MinSafeDatagram || s.Stats.PktsAcked.Load() != 58 {
			t.Fatalf("badFirst=%v reduced=%v delivered=%v acked=%v", badFirst, !g.reducedAt.IsZero(), g.sample.delivered, s.Stats.PktsAcked.Load())
		}
	}
}

func TestCoalescedPathACKRanges(t *testing.T) {
	// 两帧复用解析器的区间缓存。后一帧补上前一帧之外的更早包，
	// 收齐两帧前不能判丢它们，解析第二帧也不能覆盖第一帧的区间。
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{})
	defer s.Close()
	defer s.arqTx.Close()
	l := newLaneState(1, 0, nil, netip.AddrPort{}, false, SocketCaps{}, s.makePathCC(s.epoch), laneActive, s.epoch)
	s.attachLaneLocked(l, s.epoch, false)
	for pn := uint64(1); pn <= 70; pn++ {
		l.cc.OnPacketSent(s.epoch, MinSafeDatagram)
		l.storeSent(sentSlot{meta: SentPktMeta{PktNum: pn, SentAt: s.epoch, Bytes: MinSafeDatagram}})
		l.nextPktNum++
	}
	packet := AppendPathAck(nil, 1, 70, 0, 0, 0, ^uint64(0), []AckRange{{Len: 2}})
	packet = AppendPathAck(packet, 1, 70, 0, 0, 0, ^uint64(0), []AckRange{{Gap: 2, Len: 3}})
	s.processPlainDatagram(l, 1, packet, netip.AddrPort{}, s.epoch.Add(time.Second))
	if l.cc.Inflight != 0 || s.Stats.PktsLost.Load() != 0 || s.Stats.PktsAcked.Load() != 70 {
		t.Fatalf("inflight=%v lost=%v acked=%v", l.cc.Inflight, s.Stats.PktsLost.Load(), s.Stats.PktsAcked.Load())
	}
}
