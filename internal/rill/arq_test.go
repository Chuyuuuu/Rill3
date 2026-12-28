package rill

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

func TestARQBurstRecovery(t *testing.T) {
	for _, tc := range []struct {
		name     string
		received []uint32
		missing  []uint32
	}{
		{"burst", []uint32{1, 2, 3, 4, 9, 10, 11, 12, 13, 14, 15, 16}, []uint32{5, 6, 7, 8}},
		{"reordered", []uint32{8, 9, 10, 11, 12, 13, 14, 15, 16, 1, 2, 3, 4}, []uint32{5, 6, 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := newARQSender()
			defer tx.Close()
			var rx arqReceiver
			now := time.Now()
			var source [17][]byte
			for i := 1; i < len(source); i++ {
				body := make([]byte, 17+((i-1)*197)%1300)
				_, _ = rand.Read(body)
				id, ok := tx.Register(body, false, 1, now)
				if !ok || id != uint32(i) {
					t.Fatalf("register %d: id=%d ok=%t", i, id, ok)
				}
				source[i] = bytes.Clone(body)
				clear(body)
			}
			for _, id := range tc.received {
				if !rx.OnSource(id) {
					t.Fatalf("discarded original %d", id)
				}
			}
			cum, hi, bm, ok := rx.SnapshotSymAck(now)
			if !ok || cum != 4 || hi != 16 {
				t.Fatalf("unexpected SACK: %d %d %x", cum, hi, bm)
			}
			tx.ApplySymAck(cum, bm)
			var lost []LostSymEvent
			for id := uint32(1); id <= 16; id++ {
				lost = append(lost, LostSymEvent{id, now})
			}
			tx.Feedback(nil, lost)
			later := now.Add(time.Second)
			for _, want := range tc.missing {
				retry, id := tx.Retransmit(nil, MaxPlaintext, 2, later)
				if id != want {
					t.Fatalf("retry id=%d want=%d", id, want)
				}
				if !bytes.Equal(retry, AppendSymTail(nil, id, source[id])) {
					t.Fatalf("retry changed frame %d", id)
				}
				if !rx.OnSource(id) || rx.OnSource(id) {
					t.Fatalf("retry %d must be delivered exactly once", id)
				}
			}
			tx.Feedback(nil, lost)
			if tx.HasLostPending() || tx.MarkPathDead(1) != 0 {
				t.Fatal("old loss event requeued retransmitted data")
			}
			cum, _, bm, ok = rx.SnapshotSymAck(later)
			if !ok || cum != 16 || bm != 0 {
				t.Fatalf("burst not recovered: cum=%d bm=%x", cum, bm)
			}
			tx.ApplySymAck(cum, bm)
			if tx.InflightCount() != 0 {
				t.Fatal("sender did not release recovered burst")
			}
		})
	}
}

func TestARQAckCadence(t *testing.T) {
	var rx arqReceiver
	now := time.Now()
	for id := uint32(1); id <= 63; id++ {
		if !rx.OnSource(id) || rx.NeedsSymAck(now) || rx.HasGap() {
			t.Fatalf("in-order frame %d forced immediate ACK", id)
		}
	}
	rx.OnSource(65)
	if !rx.NeedsSymAck(now) {
		t.Fatal("first gap was not reported")
	}
	cum, hi, bm, ok := rx.SnapshotSymAck(now)
	if !ok || cum != 63 || hi != 65 || bm != 2 {
		t.Fatalf("wrong SACK at bitmap boundary: %d %d %x", cum, hi, bm)
	}
	rx.OnSource(64)
	if !rx.NeedsSymAck(now) || rx.HasGap() {
		t.Fatal("closing gap did not trigger immediate ACK")
	}
	rx.SnapshotSymAck(now)
	rx.OnSource(66)
	if rx.NeedsSymAck(now) {
		t.Fatal("normal ACK cadence did not resume")
	}
}

func TestARQRetryLossAndLateAck(t *testing.T) {
	tx := newARQSender()
	defer tx.Close()
	now := time.Now()
	id, _ := tx.Register([]byte("test"), false, 1, now)
	if !tx.Feedback(nil, []LostSymEvent{{id, now}}) {
		t.Fatal("first loss did not wake sender")
	}
	later := now.Add(time.Second)
	if _, got := tx.Retransmit(nil, MaxPlaintext, 2, later); got != id {
		t.Fatal("missing first retry")
	}
	if !tx.Feedback(nil, []LostSymEvent{{id, later}}) {
		t.Fatal("retry loss did not wake sender")
	}
	tx.Feedback([]uint32{id}, nil)
	if _, got := tx.Retransmit(nil, MaxPlaintext, 3, later); got != 0 || tx.HasLostPending() {
		t.Fatal("late ACK did not cancel retry")
	}
}

func TestARQLateCumulativeAck(t *testing.T) {
	now := time.Now()
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{})
	defer s.Close()
	defer s.arqTx.Close()
	l := newLaneState(1, 0, nil, netip.AddrPort{}, false, SocketCaps{}, s.makePathCC(now), laneActive, now)
	s.attachLaneLocked(l, now, false)
	last := uint64(1 + packetLossThreshold)
	for pn := uint64(1); pn <= last; pn++ {
		id, _ := s.arqTx.Register([]byte("abc"), false, l.id, now)
		l.storeSent(sentSlot{meta: SentPktMeta{PktNum: pn, SymID: id, SentAt: now, Bytes: MinSafeDatagram}})
		l.nextPktNum++
	}
	ack := Frame{LaneID: l.id, LargestAcked: last, AckBitmap: (1 << (last - 2)) - 1}
	s.processPathAcks([]Frame{ack}, now.Add(time.Second))
	if id, _, _ := s.arqTx.NextLost(); id != 1 {
		t.Fatalf("missing first gap, got %d", id)
	}
	ack.CumAcked = last
	s.processPathAcks([]Frame{ack}, now.Add(time.Second))
	if s.arqTx.HasLostPending() || s.arqTx.InflightCount() != 0 {
		t.Fatal("cumulative ACK did not cancel stale retry")
	}
}

func TestARQExactBitmapWidth(t *testing.T) {
	var l laneState
	now := time.Now()
	l.recordRxPkt(2, true, now)
	l.recordRxPkt(66, true, now)
	_, _, _, _, bm, _, _ := l.snapshotAckBudget(now, now, nil)
	if bm != uint64(1)<<63 {
		t.Fatalf("oldest representable packet missing: %x", bm)
	}
}

func TestARQPathTimers(t *testing.T) {
	tx := newARQSender()
	defer tx.Close()
	now := time.Now()
	for _, path := range []uint32{1, 2, 1, 1, 2} {
		tx.Register([]byte("pkt"), false, path, now)
	}
	tx.Feedback([]uint32{3, 5}, nil)
	limits := map[uint32]time.Duration{1: time.Second, 2: 2 * time.Second}
	tx.SweepPTO(now.Add(time.Second), limits, 3*time.Second)
	for _, want := range []uint32{1, 4} {
		if _, id := tx.Retransmit(nil, MaxPlaintext, 2, now.Add(time.Second)); id != want {
			t.Fatalf("expired %d, want %d", id, want)
		}
	}
	if tx.HasLostPending() {
		t.Fatal("slow path expired too early")
	}
	tx.SweepPTO(now.Add(2*time.Second), limits, 3*time.Second)
	if id, _, _ := tx.NextLost(); id != 2 {
		t.Fatalf("expected only original id 2, got %d", id)
	}
	tx.Feedback([]uint32{1, 2}, nil)
	if tx.MarkPathDead(2) != 1 {
		t.Fatal("stale timer on retired path")
	}
	tx.Feedback([]uint32{4}, nil)
	if tx.HasLostPending() || tx.InflightCount() != 0 {
		t.Fatal("leaked timer or retry")
	}
}

func TestARQPathAckHistory(t *testing.T) {
	var l laneState
	now := time.Now()
	var buf [MaxAckRanges]AckRange
	for pn := uint64(2); pn <= 160; pn++ {
		if pn != 4 {
			l.recordRxPkt(pn, true, now)
		}
		if pn%16 == 0 {
			_, cum, _, _, _, ranges, _ := l.snapshotAckBudget(now, now, buf[:])
			if cum != 0 || len(ranges) != 0 {
				t.Fatal("old gaps inflated steady ACKs")
			}
		}
	}
	// 包 4 在 64 位图之外迟到，仍应在扩展 SACK 报告；缺失的包 1 不能被确认。
	l.recordRxPkt(4, true, now)
	_, cum, _, _, _, ranges, _ := l.snapshotAckBudget(now, now, buf[:])
	if cum != 0 || len(ranges) != 1 || ranges[0].Gap != 0 || ranges[0].Len != 92 {
		t.Fatalf("late packet was not reported: cum=%d ranges=%+v", cum, ranges)
	}
}

func TestARQSkipSurvivesLoss(t *testing.T) {
	tx := newARQSender()
	defer tx.Close()
	now := time.Now()
	payload := bytes.Repeat([]byte("x"), MidProbeDatagram)
	id, _ := tx.Register(payload, false, 1, now)
	tx.MarkPathDead(1)
	if _, got := tx.Retransmit(nil, MinSafeDatagram, 2, now); got != 0 {
		t.Fatal("oversized packet sent")
	}
	if !bytes.Equal(payload, tx.ExtractAndSkip(id)) || tx.ExtractAndSkip(id) != nil {
		t.Fatal("split must keep the original exactly once")
	}
	for i := 0; i < 2; i++ {
		frame, got := tx.Retransmit(nil, MinSafeDatagram, 2, now)
		if got != id || !bytes.Equal(frame, AppendSymSkip(nil, id)) {
			t.Fatal("skip was not retransmitted")
		}
		now = now.Add(time.Second)
		tx.SweepPTO(now, nil, time.Second)
	}
	tx.Feedback([]uint32{id}, nil)
	if tx.InflightCount() != 0 || tx.HasLostPending() {
		t.Fatal("skip ACK did not release window")
	}
}

func TestARQSplitRespectsMTUAndFIN(t *testing.T) {
	tx := newARQSender()
	defer tx.Close()
	s := Session{arqTx: tx}
	now := time.Now()
	// 拆分后偏移量跨过两字节变长编码的边界。
	const start = (1 << 14) - 1
	const limit = MinSafeDatagram - MaxWireOverhead
	payload := make([]byte, MidProbeDatagram)
	_, _ = rand.Read(payload)
	id, ok := tx.Register(AppendStreamData(nil, 1, true, start, payload, true), false, 1, now)
	if !ok || tx.MarkPathDead(1) != 1 {
		t.Fatal("failed to queue lost frame")
	}
	s.rescueOversizedSymbol(id, limit)
	if len(s.retryQ) < 2 {
		t.Fatal("oversized frame was not split")
	}
	var assembled []byte
	for i, item := range s.retryQ {
		if item.offset != uint64(start+len(assembled)) || item.streamID != 1 ||
			(item.flags&StreamFlagFIN != 0) != (i == len(s.retryQ)-1) {
			t.Fatalf("split changed offset, stream or FIN at chunk %d", i)
		}
		if itemWireSize(item)+tx.HeaderLen() > limit {
			t.Fatalf("split chunk %d exceeds MTU", i)
		}
		assembled = append(assembled, item.data...)
	}
	if !bytes.Equal(assembled, payload) {
		t.Fatal("split changed payload")
	}
}
