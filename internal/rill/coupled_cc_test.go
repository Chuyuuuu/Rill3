package rill

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestDeliveryFeedbackAndIdle(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 8, 32, 0, now)
	span := 100 * time.Millisecond
	a := ackSample{delivered: 100000, sent: 100000, packets: 100, elapsed: span,
		firstACK: now, lastACK: now.Add(span / 2), firstSent: now, lastSent: now.Add(span)}
	if a.deliveryRate() != g.InitialRate {
		t.Fatal("compressed ACKs inflated the rate")
	}
	g.control(a, 0, span.Seconds(), false)
	peak := g.Rate
	if peak <= g.InitialRate || peak > 2*g.InitialRate {
		t.Fatalf("unexpected probe %v", peak)
	}
	a.sent = 0
	a.delivered = 100
	g.control(a, 0, span.Seconds(), true)
	if g.Rate != peak {
		t.Fatal("idle tail collapsed the send rate")
	}
}

func TestAggregatePacingAcrossFamilies(t *testing.T) {
	now := time.Now()
	f := NewPathFabric(SessionOptions{InitialMbps: 8, MaxMbps: 8, HasAlternate: true}, now)
	lanes := []*laneState{{phase: laneActive, cc: NewPathCC(1e6, now)}, {phase: laneActive, isV6: true, cc: NewPathCC(1e6, now)}}
	for _, l := range lanes {
		g := f.AssignGroup(l, now)
		g.Rate = 1e6
		g.distributeToPaths([]*PathCC{l.cc}, time.Second, time.Second)
	}
	for i := 0; i < 10; i++ {
		f.GroupFor(lanes[0]).distributeToPaths([]*PathCC{lanes[0].cc}, time.Second, time.Second)
		f.limitUDP(lanes)
		if lanes[0].cc.PacingRate != 5e5 || lanes[1].cc.PacingRate != 5e5 {
			t.Fatal("asymmetric feedback broke the aggregate cap")
		}
	}
	lanes[1].phase = laneRetired
	f.limitUDP(lanes)
	if lanes[0].cc.PacingRate != 1e6 {
		t.Fatal("retired group kept consuming the budget")
	}
}

func TestJoiningLaneSharesBudgetBeforeFirstAck(t *testing.T) {
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{Lanes: 2})
	defer s.Close()
	defer s.arqTx.Close()
	add := func(id uint32, phase lanePhase) *laneState {
		return s.AddLane(id, 0, nil, netip.AddrPort{}, false, SocketCaps{}, phase)
	}
	first := add(1, laneActive)
	budget := first.cc.PacingRate
	second := add(2, laneJoining)
	if first.cc.PacingRate != budget {
		t.Fatal("joining lane consumed bandwidth before activation")
	}
	if add(2, laneActive) != second || first.cc.PacingRate != budget/2 || second.cc.PacingRate != budget/2 {
		t.Fatalf("rate before first ACK: %v + %v, budget %v", first.cc.PacingRate, second.cc.PacingRate, budget)
	}
}

func TestStableLossProbeExceedsMeasurementError(t *testing.T) {
	// 满载返回 95% 的流量，探测步长已缩到单轮分辨率。
	// 此时即使新增流量全部按原比例交付，也应能识别容量增长。
	now := time.Now()
	a := ackSample{packets: 1000, sent: 1000000, delivered: 950000, dropped: 50000,
		elapsed: time.Second, firstACK: now, lastACK: now.Add(time.Second)}
	g := NewGroupCC(1, false, false, 8, 32, 0, now)
	g.State = CCProbeBW
	g.peakDelivery, g.peakWire, g.BaseRandomLoss = a.deliveryRate(), g.Rate, a.loss()
	g.prev, g.flatRounds, g.gain = a, 1, 0
	g.control(a, 0, 1, false)
	previous := g.peakDelivery
	a.sent = uint64(g.Rate)
	a.dropped = a.sent / 20
	a.delivered = a.sent - a.dropped
	g.control(a, 0, 1, false)
	if g.peakDelivery <= previous || g.Rate > g.CeilingRate {
		t.Fatalf("peak stuck at %v, rate %v", g.peakDelivery, g.Rate)
	}
}
