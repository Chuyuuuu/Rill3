package rill

import (
	"math"
	"testing"
	"time"
)

func TestReorderedFlightStillDelivers(t *testing.T) {
	s, l := newAckScheduleSession(t)
	defer s.arqTx.Close()
	now := s.epoch
	last := uint64(2 * packetLossThreshold)
	for pn := uint64(1); pn <= last; pn++ {
		id, ok := s.arqTx.Register([]byte("x"), false, l.id, now)
		if !ok {
			t.Fatal("no credit")
		}
		l.cc.recordSent(now, MinSafeDatagram)
		l.storeSent(sentSlot{meta: SentPktMeta{PktNum: pn, SymID: id, SentAt: now, Bytes: MinSafeDatagram}})
		l.nextPktNum++
	}
	at := now.Add(80 * time.Millisecond)
	ack := Frame{LaneID: l.id, LargestAcked: last}
	s.processPathAcks([]Frame{ack}, at)
	if s.arqTx.HasLostPending() || s.gapDeadline.IsZero() {
		t.Fatal("sparse ACK needs a timer, not a mass repair")
	}
	ack.AckBitmap = 1<<(packetLossThreshold-1) - 1
	s.processPathAcks([]Frame{ack}, at.Add(time.Millisecond))
	if !s.arqTx.HasLostPending() {
		t.Fatal("missing gap after enough confirmed successors")
	}
	g := s.fabric.GroupFor(l)
	if g.short.dropped == 0 {
		t.Fatal("expected provisional loss")
	}
	ack.CumAcked = last
	s.processPathAcks([]Frame{ack}, at.Add(2*time.Millisecond))
	s.processPathAcks([]Frame{ack}, at.Add(3*time.Millisecond))
	for _, a := range []ackSample{g.short, g.sample} {
		if a.dropped != 0 || a.packets != last || a.delivered != last*MinSafeDatagram {
			t.Fatalf("double counted reordered packets: %+v", a)
		}
	}
	if l.cc.Inflight != 0 || s.arqTx.HasLostPending() || s.arqTx.InflightCount() != 0 {
		t.Fatal("repeated release or obsolete repairs after cumulative ACK")
	}
	p := l.cc
	if p.FastLoss != 0 || p.FastDecided != int(last) || p.winLostPkts != 0 ||
		p.winAckPkts != int(last) || p.DeliveredBytes != last*MinSafeDatagram || p.winAckBytes != p.DeliveredBytes {
		t.Fatalf("path retained loss or counted late ACK twice: fast=%v decided=%d ack=%d lost=%d bytes=%d",
			p.FastLoss, p.FastDecided, p.winAckPkts, p.winLostPkts, p.DeliveredBytes)
	}
}

func TestPathReorderMixedWithPTO(t *testing.T) {
	s, l := newAckScheduleSession(t)
	defer s.arqTx.Close()
	p := l.cc
	p.FastLoss = 0.25
	start := s.epoch
	for pn := uint64(1); pn <= 9; pn++ {
		id, ok := s.arqTx.Register([]byte("x"), false, l.id, start)
		if !ok {
			t.Fatal("no credit")
		}
		p.recordSent(start, MinSafeDatagram)
		l.storeSent(sentSlot{meta: SentPktMeta{PktNum: pn, SymID: id, SentAt: start, Bytes: MinSafeDatagram}})
		l.nextPktNum++
	}
	// 3..7 提前到，1、2 被五个后继包触发判丢。8、9 无后继，等 PTO。
	frame := Frame{LaneID: l.id, LargestAcked: 7, AckBitmap: 0b1111}
	s.processPathAcks([]Frame{frame}, start.Add(80*time.Millisecond))
	fast := p.FastLoss
	at := start.Add(time.Second)
	s.checkPathPTO(at)
	if p.FastLoss != fast || p.winLostPkts != 4 || p.Inflight != 0 || s.arqTx.pending.Load() != 4 {
		t.Fatalf("PTO changed fast loss or failed to schedule repairs: fast=%v lost=%d", p.FastLoss, p.winLostPkts)
	}
	// 9 迟到时不得扣除 1、2 的快速估计。保留新的在途包验证不会二次扣账。
	p.recordSent(at, MinSafeDatagram)
	l.storeSent(sentSlot{meta: SentPktMeta{PktNum: 10, SentAt: at, Bytes: MinSafeDatagram}})
	l.nextPktNum++
	rtt := p.SRTT
	frame.LargestAcked, frame.AckBitmap = 9, 0
	s.processPathAcks([]Frame{frame, frame}, at.Add(time.Millisecond))
	if p.FastLoss != fast || p.winLostPkts != 3 || p.FastDecided != 9 || p.Inflight != MinSafeDatagram || p.SRTT != rtt {
		t.Fatal("late PTO ACK charged a different loss batch or changed flight/RTT")
	}
	frame.CumAcked = 1
	s.processPathAcks([]Frame{frame}, at.Add(2*time.Millisecond))
	decay := math.Pow(0.95, 7)
	if math.Abs(p.FastLoss-(0.25*decay+(1-decay)/7)) > 1e-14 {
		t.Fatalf("expected exactly one provisional fast loss, got %v", p.FastLoss)
	}
	frame.CumAcked = 9
	s.processPathAcks([]Frame{frame}, at.Add(3*time.Millisecond))
	if math.Abs(p.FastLoss-0.25*decay) > 1e-14 || p.winLostPkts != 0 || p.winAckPkts != 9 ||
		p.DeliveredBytes != 9*MinSafeDatagram || p.Inflight != MinSafeDatagram || s.arqTx.HasLostPending() {
		t.Fatal("late PTO ACK damaged prior loss estimate, credit, or repair queue")
	}
}

func TestPathLateAckAcrossBatchesAndWindows(t *testing.T) {
	t0 := time.Now()
	p := NewPathCC(1e6, t0)
	// 首批 2/4、次批 1/3、第三批 0/2。迟到时当前批已确认一包，
	// 权重的衰减只能算到第三批结束。
	first := SentPktMeta{PktNum: 1, Bytes: MinSafeDatagram}
	next := SentPktMeta{PktNum: 2, Bytes: MinSafeDatagram}
	p.OnPacketLost(&first)
	p.OnPacketLost(&next)
	ack := func(n int) {
		for range n {
			p.OnAckPacketOWD(t0, &first, 0, false, 0, time.Time{})
		}
	}
	ack(2)
	p.ApplyBatchLoss(2, 2, t0)
	p.OnPacketLost(&SentPktMeta{PktNum: 5, Bytes: MinSafeDatagram})
	ack(2)
	p.ApplyBatchLoss(2, 1, t0)
	ack(2)
	p.ApplyBatchLoss(2, 0, t0)
	ack(1)
	p.onLateAck(&first)
	want := (1-math.Pow(0.95, 4))/4*math.Pow(0.95, 5) + (1-math.Pow(0.95, 3))/3*math.Pow(0.95, 2)
	if math.Abs(p.FastLoss-want) > 1e-14 {
		t.Fatalf("wrong age correction: got %v want %v", p.FastLoss, want)
	}
	ack(2)
	p.ApplyBatchLoss(3, 0, t0.Add(time.Second))
	if p.winLostPkts != 0 || p.LossRate == 0 || p.LastDelivBW != 10*MinSafeDatagram {
		t.Fatal("window did not close with corrected bytes")
	}
	p.OnPacketLost(&SentPktMeta{PktNum: 13, Bytes: MinSafeDatagram})
	p.ApplyBatchLoss(0, 1, t0.Add(time.Second))
	slow, fast, decided := p.LossRate, p.FastLoss, p.FastDecided
	p.onLateAck(&next)
	if p.winLostPkts != 1 || p.winAckBytes != 0 || p.winAckPkts != 0 || p.DeliveredBytes != 11*MinSafeDatagram ||
		p.LossRate != slow || p.FastLoss != fast || p.FastDecided != decided {
		t.Fatal("late ACK reopened closed window or credited the wrong flight")
	}
}

func TestReorderDoesNotReopenClosedWindow(t *testing.T) {
	t0 := time.Now()
	g := NewGroupCC(1, false, false, 50, 100, 0, t0)
	first := SentPktMeta{SentAt: t0, Bytes: MinSafeDatagram}
	second := first
	g.OnPacketLost(&first)
	g.OnAckPacket(t0, &second)
	g.OnAckPacket(t0.Add(maxAckDelay), &second)
	g.resetOnOverload(t0.Add(maxAckDelay))
	g.OnPacketLost(&second)
	g.onLateAck(t0.Add(2*maxAckDelay), &first)
	if g.short.dropped != MinSafeDatagram || g.short.delivered != 0 || g.sample.dropped != MinSafeDatagram || g.sample.delivered != 3*MinSafeDatagram {
		t.Fatal("changed loss belonging to a different sample")
	}
	g.OnPacketSent(t0)
	g.horizon = maxAckDelay
	g.OnPacketSent(t0.Add(4 * maxAckDelay))
	current := SentPktMeta{SentAt: t0.Add(4 * maxAckDelay), Bytes: MinSafeDatagram, train: g.train}
	g.OnPacketLost(&current)
	g.onLateAck(t0.Add(5*maxAckDelay), &second)
	if g.sample.dropped != MinSafeDatagram || g.sample.delivered != 0 || g.short.delivered != 0 {
		t.Fatal("late confirmation crossed an idle boundary")
	}
}

func TestPathLateAckHistoryWrap(t *testing.T) {
	now := time.Now()
	p := NewPathCC(1e6, now)
	n := len(p.lossHistory.batches) + 1
	for i := 1; i <= n; i++ {
		p.OnPacketLost(&SentPktMeta{PktNum: uint64(i), Bytes: MinSafeDatagram})
		p.ApplyBatchLoss(0, 1, now)
	}
	// 最早的批次已被覆盖。只能修正慢窗，不能误扣环中最新的判丢。
	fast := p.FastLoss
	p.onLateAck(&SentPktMeta{PktNum: 1, Bytes: MinSafeDatagram})
	if p.FastLoss != fast || p.winLostPkts != n-1 {
		t.Fatal("overwritten batch aliased a newer loss")
	}
	for i := n; i >= 2; i-- {
		p.onLateAck(&SentPktMeta{PktNum: uint64(i), Bytes: MinSafeDatagram})
	}
	if p.FastLoss != 0 || p.winLostPkts != 0 || p.winAckPkts != n {
		t.Fatal("all decisions corrected but provisional loss remained")
	}
}
