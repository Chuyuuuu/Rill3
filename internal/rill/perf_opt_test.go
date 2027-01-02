package rill

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestTrialMode_DecisiveResolutionAndGuaranteedPrimaryLane(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 4, InitialMbps: 40, MaxMbps: 500}, now)
	mk := func(id uint32, trial bool, fastLoss float64, decided int) *laneState {
		cc := NewPathCC(20e6/8, now)
		cc.SRTT = 90 * time.Millisecond
		cc.MinRTT = 90 * time.Millisecond
		cc.TrialMode = trial
		cc.FastLoss = fastLoss
		cc.LossRate = fastLoss
		cc.FastDecided = decided
		l := newLaneState(id, uint64(id), nil, netip.MustParseAddrPort("1.2.3.4:443"), false, SocketCaps{}, cc, laneActive, now.Add(-5*time.Second))
		l.lastRxNano.Store(now.UnixNano())
		fab.AssignGroup(l, now)
		return l
	}

	// Lane 2 sits in the old (bestSib+0.05, bestSib+0.18) limbo band at 32 decided packets.
	// It must decisively exit TrialMode instead of remaining capped at trial rate forever.
	l1 := mk(1, false, 0.14, 64)
	l2 := mk(2, true, 0.24, 32)
	fab.EvaluateFabric([]*laneState{l1, l2}, now, now, nil, 0)
	if l2.cc.TrialMode {
		t.Fatal("lane 2 remained trapped in TrialMode limbo after 32 decided packets")
	}
	if l2.cc.Quarantined {
		t.Fatal("lane 2 should not be quarantined when within +0.15 of sibling loss")
	}

	// Even if all lanes in a group are in TrialMode, EvaluateFabric must promote the cleanest
	// lane to primary so aggregate group pacing cannot collapse to trial-only rates.
	t1 := mk(3, true, 0.20, 4)
	t2 := mk(4, true, 0.10, 4)
	fab2 := NewPathFabric(SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 500}, now)
	fab2.AssignGroup(t1, now)
	fab2.AssignGroup(t2, now)
	fab2.EvaluateFabric([]*laneState{t1, t2}, now, now, nil, 0)
	if t2.cc.TrialMode {
		t.Fatal("cleanest trial lane was not promoted when group had zero primary lanes")
	}
}

func TestGroupInflightBudget_InteractiveAndTailBorrowing(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 4, InitialMbps: 40, MaxMbps: 500}, now)
	var lanes []*laneState
	for i := uint32(1); i <= 4; i++ {
		cc := NewPathCC(1.25e6, now)
		cc.SRTT = 80 * time.Millisecond
		cc.MinRTT = 80 * time.Millisecond
		cc.InflightCap = 46080
		cc.NextSend = now
		l := newLaneState(i, uint64(i), nil, netip.MustParseAddrPort("1.2.3.4:443"), false, SocketCaps{}, cc, laneActive, now)
		l.lastRxNano.Store(now.UnixNano())
		fab.AssignGroup(l, now)
		lanes = append(lanes, l)
	}
	// Lane 1 has already reached its own per-lane InflightCap (46 KiB), while siblings 2..4 are idle.
	lanes[0].cc.Inflight = 46080
	lanes[0].cc.SRTT = 75 * time.Millisecond // Slightly faster than siblings.

	// When alone=true, interactive stream must borrow the group's aggregate InflightCap (4*46 KiB)
	// and keep sending on lane 1 without choking at 46 KiB!
	picked, _, rate, gInf, gCap := fab.pickStreamPathBudget(lanes, now, true, true)
	if picked != lanes[0] || rate <= 0 || gInf != 46080 || gCap != 4*46080 {
		t.Fatalf("unexpected group-borrowed interactive pick: picked=%v rate=%.0f gInf=%d gCap=%d", picked, rate, gInf, gCap)
	}

	// When alone=false (bulk competing), lane 1 must NOT exceed its own InflightCap.
	picked2, _, rate2, _, _ := fab.pickStreamPathBudget(lanes, now, false, true)
	if picked2 == lanes[0] || rate2 != 0 {
		t.Fatalf("expected non-alone pick to respect per-lane InflightCap, got picked=%v rate=%.0f", picked2, rate2)
	}

	// Tail repair borrowing must likewise borrow group InflightCap onto lane 1.
	rep, _, rRate, rInf, rCap := fab.pickRepairPathBudget(lanes, now, 99, 1000, true, true)
	if rep != lanes[0] || rRate <= 0 || rInf != 46080 || rCap != 4*46080 {
		t.Fatalf("unexpected tail repair group borrow: rep=%v rate=%.0f rInf=%d rCap=%d", rep, rRate, rInf, rCap)
	}
}

func TestECFSlowPathBlocked_RespectsCanSendAndBulkSharing(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 500, HasAlternate: true}, now)
	mk := func(id uint32, v6 bool, rtt time.Duration, pace float64, full bool) *laneState {
		cc := NewPathCC(pace, now)
		cc.SRTT = rtt
		cc.MinRTT = rtt
		cc.InflightCap = 200 << 10
		if full {
			cc.Inflight = cc.InflightCap
		}
		l := newLaneState(id, uint64(id), nil, netip.MustParseAddrPort("1.2.3.4:443"), v6, SocketCaps{}, cc, laneActive, now)
		fab.AssignGroup(l, now)
		return l
	}

	fast := mk(1, false, 80*time.Millisecond, 10e6, false) // 80 Mbps v4
	slow := mk(2, true, 340*time.Millisecond, 10e6, false) // 340 ms v6

	// 64 KiB remaining finishes on fast path in ~40ms + 6.4ms = 46ms << 170ms on slow path -> block slow!
	if !fab.ecfSlowPathBlocked(slow, []*laneState{fast, slow}, now, 64<<10, 1, true) {
		t.Fatal("expected 340ms slow path to be blocked for 64 KiB tail when 80ms fast path can finish first")
	}

	// If fast path is CWND-full (!CanSend), slow path must NOT be blocked!
	fast.cc.Inflight = fast.cc.InflightCap
	if fab.ecfSlowPathBlocked(slow, []*laneState{fast, slow}, now, 64<<10, 1, true) {
		t.Fatal("must not block slow path when faster path cannot send (CWND full)")
	}

	// With 4 competing bulk streams sharing a 1 MB/s fast lane (250 KB/s per stream),
	// 128 KiB takes 512ms > 130ms arrival delta -> must NOT block slow path!
	fast.cc.Inflight = 0
	fast.cc.PacingRate = 1e6
	if fab.ecfSlowPathBlocked(slow, []*laneState{fast, slow}, now, 128<<10, 4, true) {
		t.Fatal("must account for activeBulkCnt sharing fastRate")
	}
}

func TestSharedStreamMTU_IgnoresUnprobedColdAndOtherFamily(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 4, InitialMbps: 40, MaxMbps: 500, HasAlternate: true}, now)
	mk := func(id uint32, v6 bool, mtu int32, probedMid bool) *laneState {
		cc := NewPathCC(5e6, now)
		cc.SRTT = 100 * time.Millisecond
		l := newLaneState(id, uint64(id), nil, netip.MustParseAddrPort("1.2.3.4:443"), v6, SocketCaps{}, cc, laneActive, now)
		l.mtu.Store(mtu)
		l.probedMid = probedMid
		fab.AssignGroup(l, now)
		return l
	}

	v4Probed := mk(1, false, 1440, true)
	v4Cold := mk(2, false, 1200, false)
	v6Narrow := mk(3, true, 1280, true)
	lanes := []*laneState{v4Probed, v4Cold, v6Narrow}

	if got := sharedStreamMTU(v4Probed, lanes); got != 1440 {
		t.Fatalf("expected 1440 for probed v4 lane (ignoring cold v4 and v6), got %d", got)
	}
	// Once another probed lane in the SAME group has 1360, sharedStreamMTU respects it.
	v4Mid := mk(4, false, 1360, true)
	lanes = append(lanes, v4Mid)
	if got := sharedStreamMTU(v4Probed, lanes); got != 1360 {
		t.Fatalf("expected 1360 across probed same-group lanes, got %d", got)
	}
}

func TestGroupCC_IdleExitsDrainAndWarmsRotatedLanes(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 40, 1000, 0, now)
	g.horizon = 100 * time.Millisecond
	g.State = CCDrain
	g.recoverRate = 50e6
	g.lastSent = now
	g.OnPacketSent(now.Add(500 * time.Millisecond))
	if g.State != CCProbeBW {
		t.Fatalf("expected idle to clear stale CCDrain -> CCProbeBW, got %v", g.State)
	}
	if g.recoverRate != 0 {
		t.Fatalf("expected idle to clear stale recoverRate, got %v", g.recoverRate)
	}

	// Warm newly-scaled/rotated lane with proven group peakDelivery instead of choking at InitialRate/budget.
	g.Rate = 25e6         // 200 Mbps
	g.peakDelivery = 25e6 // 200 Mbps proven
	p1 := NewPathCC(12.5e6, now)
	p1.MinRTT, p1.SRTT = 200*time.Millisecond, 200*time.Millisecond
	p1.DeliveredBytes = 2 << 20
	p2 := NewPathCC(12.5e6, now) // Newly added lane with 0 DeliveredBytes
	p2.MinRTT, p2.SRTT = 200*time.Millisecond, 200*time.Millisecond
	g.distributeToPaths([]*PathCC{p1, p2}, 200*time.Millisecond, 200*time.Millisecond)
	if p2.InflightCap < int64(10e6*0.20) {
		t.Fatalf("newly-scaled lane starved at %d bytes despite 200 Mbps proven group delivery", p2.InflightCap)
	}
}

func TestGroupCC_ShortUnderfedAppLimitedDoesNotTriggerOverload(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 400, 1000, 0, now)
	p := NewPathCC(g.Rate, now)
	p.MinRTT, p.SRTT = 100*time.Millisecond, 100*time.Millisecond
	g.peakDelivery = g.Rate

	// Simulate sparse app-limited tail/control trickle with 80% loss (service << span).
	end := now.Add(100 * time.Millisecond)
	g.short = ackSample{
		delivered: 10 * 1200,
		dropped:   40 * 1200,
		packets:   50,
		service:   0.002, // 2ms of budget over 100ms span -> strictly underfed
		firstSent: now,
		lastSent:  end,
		firstACK:  now,
		lastACK:   end,
	}
	g.Tick(end, []*PathCC{p}, true)
	if g.Rate < g.InitialRate {
		t.Fatalf("sparse app-limited short window wiped 400 Mbps rate down to %.1f Mbps", g.Rate*8/1e6)
	}
}

func TestFastQUIC_OpenDatagramZeroAllocs(t *testing.T) {
	txSec := make([]byte, 32)
	rxSec := make([]byte, 32)
	for i := range txSec {
		txSec[i] = byte(i + 1)
		rxSec[i] = byte(i + 65)
	}
	var cCID, sCID [4]byte
	copy(cCID[:], []byte{1, 2, 3, 4})
	copy(sCID[:], []byte{5, 6, 7, 8})
	cli, err := newFastQUICCrypto(0x1301, txSec, rxSec, sCID, cCID, stdFast1RTTStartPN)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newFastQUICCrypto(0x1301, rxSec, txSec, cCID, sCID, stdFast1RTTStartPN)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 1200)
	wire := make([]byte, 1500)
	work := make([]byte, 1500)
	var pn uint64 = 1
	sealed, err := cli.SealDatagram(wire, pn, payload, 1500)
	if err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(200, func() {
		pn++
		s, err := cli.SealDatagram(wire, pn, payload, 1500)
		if err != nil {
			t.Fatal(err)
		}
		copy(work, s)
		_, _, isFast, _, ok := srv.OpenDatagram(work[:len(s)])
		if !isFast || !ok {
			t.Fatal("OpenDatagram failed")
		}
	})
	_ = sealed
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on FastQUIC Seal+Open hot path, got %.2f", allocs)
	}
}

func TestSetLaneLocalIP_LockFreeCache(t *testing.T) {
	s := NewPlainSession(context.Background(), true, 1, SessionOptions{})
	defer s.Close()
	defer s.arqTx.Close()
	l := newLaneState(1, 1, nil, netip.MustParseAddrPort("1.2.3.4:5678"), false, SocketCaps{}, s.makePathCC(s.epoch), laneActive, s.epoch)
	ip1 := netip.MustParseAddr("198.51.100.10")
	ip2 := netip.MustParseAddr("198.51.100.11")
	s.SetLaneLocalIP(l, ip1)
	if got := s.laneLocalIP(l); got != ip1 {
		t.Fatalf("want %v, got %v", ip1, got)
	}
	// Repeat call hits lock-free atomic cache with 0 allocs.
	allocs := testing.AllocsPerRun(100, func() {
		s.SetLaneLocalIP(l, ip1)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs on cached SetLaneLocalIP, got %.2f", allocs)
	}
	s.SetLaneLocalIP(l, ip2)
	if got := s.laneLocalIP(l); got != ip2 {
		t.Fatalf("want %v after update, got %v", ip2, got)
	}
}

func TestGroupCC_HighLossNarrowbandRecoveryAndPolicerSafety(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 40, 1000, 0, now)
	g.State = CCProbeBW
	g.peakDelivery = 750_000 // 6 Mbps proven earlier
	g.peakWire = 1_100_000
	g.Rate = 200_000 // dipped to 1.6 Mbps
	g.highLossRounds = 4
	g.nonCongestLoss = 0.30

	mkSample := func(t0 time.Time, wireBps, loss float64, pkts uint64) ackSample {
		dur := 200 * time.Millisecond
		tot := wireBps * dur.Seconds()
		drop := uint64(tot * loss)
		deliv := uint64(tot) - drop
		return ackSample{
			delivered: deliv,
			dropped:   drop,
			sent:      deliv + drop,
			packets:   pkts,
			service:   dur.Seconds(),
			elapsed:   dur,
			firstSent: t0,
			lastSent:  t0.Add(dur),
			firstACK:  t0,
			lastACK:   t0.Add(dur),
		}
	}

	// 1. A single 1-RTT jitter spike (rising && !standing) must NOT nuke proven highLossEscalated.
	s0 := mkSample(now, 200_000, 0.30, 16)
	g.control(s0, 0.020, 0.190, false)
	if !g.highLossEscalated() {
		t.Fatalf("single jitter blip wiped highLossEscalated (rounds=%d)", g.highLossRounds)
	}

	// 2. Standing congestion (2 consecutive queued rounds) MUST exit highLossEscalated immediately.
	s1 := mkSample(now.Add(200*time.Millisecond), 200_000, 0.30, 16)
	g.control(s1, 0.025, 0.190, false)
	if g.highLossEscalated() {
		t.Fatalf("standing queue failed to exit highLossEscalated (rounds=%d)", g.highLossRounds)
	}

	// 3. Once queue clears at low narrowband rate (16 pkts/RTT < 24, x.wire < peakDelivery),
	// 2 zero-queue rounds of 30% random loss must cleanly re-escalate instead of starving forever.
	g.previousQueue = 0
	g.prev = mkSample(now.Add(400*time.Millisecond), 200_000, 0.30, 16)
	g.control(mkSample(now.Add(600*time.Millisecond), 200_000, 0.30, 16), 0, 0.190, false)
	g.control(mkSample(now.Add(800*time.Millisecond), 200_000, 0.30, 16), 0, 0.190, false)
	if !g.highLossEscalated() {
		t.Fatalf("narrowband 30%% random-loss link failed to re-escalate (rounds=%d nonCongest=%.2f)", g.highLossRounds, g.nonCongestLoss)
	}

	// 4. Hard policer cliff (x.wire >= peakDelivery, x.good << peakDelivery) must NOT falsely escalate.
	gp := NewGroupCC(2, false, false, 40, 1000, 0, now)
	gp.State = CCProbeBW
	gp.peakDelivery = 3_000_000 // 24 Mbps initial burst
	gp.peakWire = 3_000_000
	gp.Rate = 3_000_000
	gp.prev = mkSample(now, 3_000_000, 0.55, 200) // policer drops to 10.8 Mbps
	gp.control(mkSample(now.Add(200*time.Millisecond), 3_000_000, 0.55, 200), 0, 0.190, false)
	gp.control(mkSample(now.Add(400*time.Millisecond), 3_000_000, 0.55, 200), 0, 0.190, false)
	if gp.highLossEscalated() {
		t.Fatalf("hard policer cliff falsely escalated to highLoss (rounds=%d)", gp.highLossRounds)
	}
}
