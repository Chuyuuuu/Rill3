package rill

import (
	"math"
	"testing"
	"time"
)

func TestReplayFilterHistory(t *testing.T) {
	// 用完整接收历史作对照，窗口宽度取线协议规定值，独立于位图布局。
	const window = 16384
	var filter ReplayFilter
	var high uint64
	history := make(map[uint64]bool)
	check := func(n uint64) {
		t.Helper()
		want := n != 0 && !history[n] && (high < window || n > high-window)
		got := filter.Accept(n)
		if got != want {
			t.Fatalf("top=%d Accept(%d)=%t, want %t", high, n, got, want)
		}
		if want {
			high = max(high, n)
			history[n] = true
		}
		if filter.top != high {
			t.Fatalf("after %d top=%d, want %d", n, filter.top, high)
		}
	}

	check(0)
	// 非字对齐的窗口首尾、乱序填空及多轮槽位复用。
	for start := uint64(1); start <= 3*window; start += 64 {
		check(start)
		check(start + window - 1)
		check(start)
		check(start + 1)
		check(start + window)
		check(start)
		check(start + 1)
	}
	for _, n := range []uint64{high + window, high + 2*window + 1,
		math.MaxUint64 - 1, math.MaxUint64, math.MaxUint64 - window,
		math.MaxUint64 - window + 1, math.MaxUint64 - 1, math.MaxUint64, 0} {
		check(n)
	}
}

func TestReplayWindowCumulativeAck(t *testing.T) {
	var lane laneState
	now := time.Now()
	// 跨过整个环后，新包和缺失的 1 号包复用一个位置，不能推进累计确认。
	if !lane.recordRxPkt(1+uint64(len(lane.rxReplay.seen))*64, true, now) || lane.rxCumAck != 0 {
		t.Fatalf("unexpected cumulative ACK %d", lane.rxCumAck)
	}
}
