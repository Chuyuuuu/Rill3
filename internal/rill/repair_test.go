package rill

import (
	"net/netip"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

func TestRepairTailPTODeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, l := newAckScheduleSession(t)
		s.opts.DisableRacing = true
		l.cc.SRTT = 100 * time.Millisecond
		l.rttVar = 0
		want := l.cc.SRTT + 2*maxAckDelay
		s.arqTx.Register([]byte("unconfirmed"), false, l.id, s.epoch)
		l.railSend = func([]byte) error {
			s.cancel()
			return nil
		}
		time.AfterFunc(2*want, s.cancel)
		s.txLoop()
		if elapsed := time.Since(s.epoch); elapsed != want || s.Stats.Retransmits.Load() != 1 {
			t.Fatalf("tail sent at %v, want %v, repairs=%d", elapsed, want, s.Stats.Retransmits.Load())
		}
	})
}

func TestRepairRepeatedLossLetsFreshDataProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, l := newAckScheduleSession(t)
		s.opts.DisableRacing = true
		l.cc.SRTT = 100 * time.Millisecond
		st := newStream(s, 1, true)
		s.streams[st.id], s.streamOrder = st, []*Stream{st}
		if _, err := st.Write([]byte("fresh")); err != nil {
			t.Fatal(err)
		}
		id, _ := s.arqTx.Register([]byte("lost"), false, l.id, s.epoch)
		s.arqTx.Feedback(nil, []LostSymEvent{{id, s.epoch}})
		calls := 0
		l.railSend = func([]byte) error {
			calls++
			// 第一次修复刚提交就有了新的判丢证据，下一批仍须能发首发流。
			if calls == 1 {
				if s.arqTx.next != nextSym(id) {
					t.Fatal("fresh data displaced the first repair")
				}
				s.arqTx.Feedback(nil, []LostSymEvent{{id, s.arqTx.ring[id].sentAt}})
				// 此用例只验证队列选择。虚拟时钟不会在微秒级忙等中前进。
				l.cc.NextSend = s.epoch
			} else {
				s.cancel()
			}
			return nil
		}
		time.AfterFunc(l.cc.SRTT, s.cancel)
		s.txLoop()
		if calls != 2 || s.Stats.Retransmits.Load() != 1 || st.txEnd == 0 {
			t.Fatalf("calls=%d repairs=%d fresh=%d", calls, s.Stats.Retransmits.Load(), st.txEnd)
		}
	})
}

func TestRepairCancelledDuringLaneSelection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, l := newAckScheduleSession(t)
		s.opts.DisableRacing = true
		l.cc.SRTT = 100 * time.Millisecond
		st := newStream(s, 1, true)
		s.streams[st.id], s.streamOrder = st, []*Stream{st}
		if _, err := st.Write([]byte("pending")); err != nil {
			t.Fatal(err)
		}
		// 假设本次调度由新数据唤醒。选路期间另一路的迟到确认撤销了修复。
		select {
		case <-s.txWakeCh:
		default:
		}
		id, _ := s.arqTx.Register([]byte("previous"), false, l.id, s.epoch)
		s.arqTx.Feedback(nil, []LostSymEvent{{id, s.epoch}})
		l.railCanSend = func() bool {
			s.arqTx.Feedback([]uint32{id}, nil)
			return true
		}
		sent := false
		l.railSend = func([]byte) error {
			sent = true
			s.cancel()
			return nil
		}
		time.AfterFunc(maxAckDelay, s.cancel)
		s.txLoop()
		if !sent || s.Stats.Retransmits.Load() != 0 || time.Since(s.epoch) != 0 {
			t.Fatalf("cancelled repair delayed data: sent=%v elapsed=%v", sent, time.Since(s.epoch))
		}
	})
}

func TestRepairLaneUsesExpectedDelivery(t *testing.T) {
	now := time.Now()
	var fabric PathFabric
	lane := func(id uint32, rtt time.Duration) *laneState {
		cc := NewPathCC(1e6, now)
		cc.SRTT = rtt
		return newLaneState(id, 0, nil, netip.AddrPort{}, false, SocketCaps{}, cc, laneActive, now)
	}
	prev := lane(1, 40*time.Millisecond)
	other := lane(2, 100*time.Millisecond)
	pick := func(want *laneState) {
		t.Helper()
		for _, lanes := range [][]*laneState{{prev, other}, {other, prev}} {
			got := fabric.PickRepairLane(lanes, now, prev.id, MinSafeDatagram, false)
			if got != want {
				t.Fatalf("wrong repair lane: original RTT=%v queue=%v loss=%v, alternate RTT=%v, want original=%v",
					prev.cc.SRTT, prev.cc.QueueDelay, prev.cc.EffectiveLoss(), other.cc.SRTT, want == prev)
			}
		}
	}
	// 原路径已有一次判丢，但当前预计 20 ms 到达，另一路需 50 ms。
	pick(prev)
	prev.cc.LossRate = 0.5
	pick(other)
	prev.cc.LossRate = 0
	prev.cc.QueueDelay = prev.cc.SRTT
	pick(other)
	prev.cc.QueueDelay = 0
	other.cc.SRTT = prev.cc.SRTT
	pick(other)
	other.cc.NextSend = now.Add(time.Millisecond)
	pick(prev)
	lanes := []*laneState{prev, other}
	prev.cc.SRTT = 100 * time.Millisecond
	checkTail := func(want *laneState, at time.Time) {
		t.Helper()
		got, ready := fabric.pickRepairPath(lanes, now, prev.id, MinSafeDatagram, false, true)
		if got != want || ready != at {
			t.Fatal("tail should compare wait plus expected delivery")
		}
	}
	checkTail(nil, other.cc.NextSend)
	prev.cc.SRTT = 0
	prev.cc.TrialMode = true
	checkTail(nil, other.cc.NextSend)
	prev.cc.SRTT = 100 * time.Millisecond
	prev.cc.TrialMode = false
	other.cc.NextSend = now.Add(prev.cc.SRTT)
	checkTail(prev, time.Time{})
	prev.cc.Inflight = prev.cc.InflightCap
	pick(nil)
	other.cc.Inflight = other.cc.InflightCap
	checkTail(nil, time.Time{})
}

func TestRepairIndexAcrossWrap(t *testing.T) {
	for _, first := range []uint32{arqWindow - 65, ^uint32(0) - 65} {
		tx := newARQSender()
		tx.oldest, tx.next = first, first
		now := time.Now()
		var ids [256]uint32
		for i := range ids {
			ids[i], _ = tx.Register([]byte("x"), false, uint32(i%2+1), now)
		}
		loss := func(i int) {
			tx.Feedback(nil, []LostSymEvent{{ID: ids[i], SentAt: now}})
		}
		take := func(i int) {
			t.Helper()
			if got, _, _ := tx.NextLost(); got != ids[i] {
				t.Fatalf("first=%d got %d want %d", first, got, ids[i])
			}
			if _, got := tx.Retransmit(nil, MaxPlaintext, 3, now.Add(time.Second)); got != ids[i] {
				t.Fatalf("repair %d != %d", got, ids[i])
			}
		}
		loss(255)
		loss(2)
		loss(64)
		loss(66)
		tx.Feedback([]uint32{ids[2]}, nil)
		take(64)
		// 后确认的更早缺口必须插队，旧发送尝试的判丢不能重复入队。
		loss(1)
		loss(64)
		take(1)
		take(66)
		take(255)
		if tx.HasLostPending() {
			t.Fatal("duplicate repair or stale pending bit")
		}
		tx.Close()
	}
}

func BenchmarkRepairGaps(b *testing.B) {
	for _, gap := range []int{1, 64, 4096} {
		b.Run(strconv.Itoa(gap), func(b *testing.B) {
			tx := newARQSender()
			defer tx.Close()
			now := time.Now()
			for range gap + 1 {
				tx.Register([]byte("x"), false, 1, now)
			}
			lost := []LostSymEvent{{1, now}, {uint32(gap + 1), now}}
			var buf [MaxPlaintext]byte
			b.ReportAllocs()
			for b.Loop() {
				tx.Feedback(nil, lost)
				tx.Retransmit(buf[:0], MaxPlaintext, 2, now)
				tx.Retransmit(buf[:0], MaxPlaintext, 2, now)
			}
		})
	}
}
