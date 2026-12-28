package rill

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestAckRangeParseLifetime(t *testing.T) {
	first := []AckRange{{Gap: 2, Len: 3}, {Gap: 4, Len: 5}}
	a := AppendPathAck(nil, 1, 90, 1, 0, 1, 0, first)
	b := AppendPathAck(nil, 2, 91, 1, 0, 1, 0, []AckRange{{Len: 1}})
	var retained []AckRange
	if err := ParseFrames(a, func(f Frame) error {
		retained = f.AckRanges
		return ParseFrames(b, func(Frame) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(retained, first) {
		t.Fatal("another parse overwrote retained ranges")
	}
	stop := errors.New("stop")
	calls := 0
	if err := ParseFrames(append(a, b...), func(Frame) error {
		calls++
		return stop
	}); err != stop || calls != 1 {
		t.Fatal("callback error did not stop parsing")
	}
	if err := ParseFrames(a[:len(a)-1], func(Frame) error {
		t.Fatal("truncated ACK reached callback")
		return nil
	}); err != errWire {
		t.Fatalf("truncated ACK returned %v", err)
	}
}

func TestAckRangeBudgetWireBytes(t *testing.T) {
	// 最大包号 90 的前 64 个包均收到。位图之外从 25 逆序分为三段。
	ranges := []AckRange{{Len: 5}, {Gap: 1, Len: 11}, {Gap: 1, Len: 5}}
	epoch := time.Now()
	now := epoch.Add(time.Microsecond)
	for n := 0; n <= len(ranges); n++ {
		l := &laneState{id: 1, phase: laneActive}
		s := &Session{epoch: epoch, lanes: []*laneState{l}}
		for pn := uint64(1); pn <= 90; pn++ {
			if pn != 2 && pn != 8 && pn != 20 {
				l.recordRxPkt(pn, true, now)
			}
		}
		got := s.appendPendingAcks(nil, 26+4*n, now, true)
		want := AppendPathAck(nil, 1, 90, 1, 0, 1, ^uint64(0), ranges[:n])
		if !bytes.Equal(got, want) || len(s.appendPendingAcks(nil, MaxPlaintext, now, true)) != 0 {
			t.Fatalf("unexpected ACK bytes or stale state for %d ranges", n)
		}
	}
}

func (l *laneState) snapshotAckBudget(now, epoch time.Time, rangeDst []AckRange) (largest, cumAck uint64, delayUS, rxMonoUS uint32, bitmap uint64, ranges []AckRange, dirty bool) {
	var count int
	largest, cumAck, delayUS, rxMonoUS, bitmap, count, dirty = l.snapshotAckInto(now, epoch, rangeDst)
	if count != 0 {
		ranges = rangeDst[:count]
	}
	return
}
