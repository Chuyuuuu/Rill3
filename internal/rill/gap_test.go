package rill

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestSilentPathGap(t *testing.T) {
	for _, name := range []string{"timeout", "reordered", "trailing", "retry"} {
		t.Run(name, func(t *testing.T) {
			s := NewPlainSession(context.Background(), false, 1, SessionOptions{})
			defer s.Close()
			start := s.epoch
			const rtt = 100 * time.Millisecond
			l := newLaneState(1, 0, nil, netip.AddrPort{}, false, SocketCaps{}, s.makePathCC(start), laneActive, start)
			s.attachLaneLocked(l, start, false)
			for pn := uint64(1); pn <= 4; pn++ {
				id, ok := s.arqTx.Register([]byte("abc"), false, l.id, start)
				if !ok {
					t.Fatal("failed to register symbol")
				}
				l.storeSent(sentSlot{meta: SentPktMeta{PktNum: pn, SymID: id, SentAt: start, Bytes: MinSafeDatagram}})
				l.nextPktNum++
			}
			// 同批 1、3、4 已到达，随后没有新的 ACK 来触发判丢。
			ack := Frame{LaneID: l.id, LargestAcked: 4, CumAcked: 1, AckBitmap: 1}
			if name == "trailing" {
				ack.LargestAcked, ack.CumAcked = 3, 3
			}
			s.processPathAcks([]Frame{ack}, start.Add(rtt))
			if name == "trailing" {
				if !s.gapDeadline.IsZero() || s.arqTx.HasLostPending() {
					t.Fatal("unconfirmed tail must wait for PTO")
				}
				return
			}
			at := start.Add(rtt * 9 / 8)
			if !s.gapDeadline.Equal(at) || s.arqTx.HasLostPending() {
				t.Fatalf("wrong gap deadline: %v", s.gapDeadline.Sub(start))
			}
			check := func(now time.Time) {
				s.stateMu.Lock()
				lost := s.checkGapsLocked(now)
				s.stateMu.Unlock()
				if len(lost) > 0 {
					s.arqTx.Feedback(nil, lost)
				}
			}
			check(at.Add(-time.Nanosecond))
			if s.arqTx.HasLostPending() {
				t.Fatal("premature retry")
			}
			ack.CumAcked = 4
			if name == "reordered" {
				s.processPathAcks([]Frame{ack}, at.Add(-time.Nanosecond))
			}
			if name == "retry" {
				s.arqTx.Feedback(nil, []LostSymEvent{{ID: 2, SentAt: start}})
				if _, id := s.arqTx.Retransmit(nil, MaxPlaintext, 2, at.Add(-time.Nanosecond)); id != 2 {
					t.Fatal("failed to move symbol to another path")
				}
			}
			check(at)
			check(at.Add(rtt))
			if !s.gapDeadline.IsZero() {
				t.Fatal("stale gap deadline")
			}
			if name == "timeout" {
				if id, _, _ := s.arqTx.NextLost(); id != 2 || s.Stats.PktsLost.Load() != 1 {
					t.Fatalf("expected exactly one loss of symbol 2, got %d", id)
				}
				s.processPathAcks([]Frame{ack}, at.Add(rtt))
			}
			if s.arqTx.HasLostPending() || name == "reordered" && s.Stats.PktsLost.Load() != 0 {
				t.Fatal("stale or duplicate retry")
			}
		})
	}
}
