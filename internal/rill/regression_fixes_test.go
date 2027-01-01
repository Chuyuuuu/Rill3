package rill

import (
	"context"
	"crypto/rand"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestBuildUDPDialCandidates_RespectsPreferFamilyAcrossSeqs(t *testing.T) {
	c := &Client{
		Server:    "45.95.172.11:51913",
		Alternate: "[2a01:7a7:2:3343::d53e:b45a]:51913",
	}
	for seq := 0; seq < 8; seq++ {
		cands6 := c.buildUDPDialCandidates(6, seq)
		if len(cands6) != 2 || endpointFamily(cands6[0].endpoint) != 6 || endpointFamily(cands6[1].endpoint) != 4 {
			t.Fatalf("seq=%d preferFamily=6 got %+v", seq, cands6)
		}
		cands4 := c.buildUDPDialCandidates(4, seq)
		if len(cands4) != 2 || endpointFamily(cands4[0].endpoint) != 4 || endpointFamily(cands4[1].endpoint) != 6 {
			t.Fatalf("seq=%d preferFamily=4 got %+v", seq, cands4)
		}
	}
	// preferFamily==0 still alternates across IPv4 and IPv6 as laneDialSeq advances.
	c0 := c.buildUDPDialCandidates(0, 0)
	c1 := c.buildUDPDialCandidates(0, 1)
	if endpointFamily(c0[0].endpoint) == endpointFamily(c1[0].endpoint) {
		t.Fatalf("expected preferFamily=0 to alternate families: seq0=%v seq1=%v", c0[0].endpoint, c1[0].endpoint)
	}
}

func TestPickSendLane_KeepsUDPFlowletLeaseWithoutActiveTCP(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 500}, now)

	mkLane := func(id uint32, loss float64, rtt time.Duration) *laneState {
		cc := NewPathCC(20e6/8, now)
		cc.SRTT = rtt
		cc.MinRTT = rtt
		cc.LossRate = loss
		cc.FastLoss = loss
		cc.FastDecided = 32
		cc.InflightCap = 2 << 20
		cc.NextSend = now
		l := newLaneState(id, uint64(id), nil, netip.MustParseAddrPort("188.209.141.6:51911"), false, SocketCaps{}, cc, laneActive, now.Add(-5*time.Second))
		l.lastRxNano.Store(now.UnixNano())
		fab.AssignGroup(l, now)
		return l
	}

	// Both lanes are lossy UDP (>=12% loss), no TCP rail present.
	l1 := mkLane(1, 0.18, 90*time.Millisecond)
	l2 := mkLane(2, 0.14, 80*time.Millisecond)
	fab.lastFlowletLane = l1.id
	fab.flowletRemain = 8

	picked, _ := fab.PickSendLane([]*laneState{l1, l2}, now, false, false, 0, 0, 44, false)
	if picked != l1 {
		t.Fatalf("without active TCP rail, flowlet lease must stay on lane %d, got lane %v", l1.id, picked)
	}
	if fab.flowletRemain != 7 {
		t.Fatalf("expected flowletRemain=7, got %d", fab.flowletRemain)
	}

	// Once an active TCP rescue rail exists, degraded UDP must break the flowlet lease immediately.
	tcpCC := NewPathCC(20e6/8, now)
	tcpCC.SRTT = 85 * time.Millisecond
	tcpCC.MinRTT = 85 * time.Millisecond
	tcpCC.InflightCap = 2 << 20
	tcpCC.NextSend = now
	tcpLane := newLaneState(3, 3, nil, netip.AddrPort{}, false, SocketCaps{}, tcpCC, laneActive, now.Add(-5*time.Second))
	tcpLane.lastRxNano.Store(now.UnixNano())
	tcpLane.isTCP = true
	tcpLane.railSend = func([]byte) error { return nil }
	fab.AssignGroup(tcpLane, now)

	fab.lastFlowletLane = l1.id
	fab.flowletRemain = 8
	picked, _ = fab.PickSendLane([]*laneState{l1, l2, tcpLane}, now, false, false, 0, 0, 44, false)
	if picked != tcpLane {
		t.Fatalf("with active TCP rail and 18%% UDP loss, expected TCP rail takeover, got lane %v", picked)
	}
}

func TestEvaluateFabric_IdleGapDoesNotExhaustExpansion(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 8, InitialMbps: 40, MaxMbps: 500}, now)
	mk := func(id uint32) *laneState {
		cc := NewPathCC(20e6/8, now)
		cc.SRTT = 80 * time.Millisecond
		cc.MinRTT = 80 * time.Millisecond
		l := newLaneState(id, uint64(id), nil, netip.MustParseAddrPort("188.209.141.6:51911"), false, SocketCaps{}, cc, laneActive, now.Add(-10*time.Second))
		l.lastRxNano.Store(now.UnixNano())
		fab.AssignGroup(l, now)
		return l
	}
	l1, l2 := mk(1), mk(2)
	l1.rxBytes.Store(5 << 20)
	fab.lastExpandAt = now.Add(-10 * time.Second)
	fab.preExpandAggDeliv = 10 << 20
	fab.preExpandBytes = 5 << 20
	fab.preExpandLanes = 1

	// Simulate an inter-request idle pause (>2s since lastDataAt), then resume with 10 MiB transferred.
	fab.EvaluateFabric([]*laneState{l1, l2}, now, now.Add(-3*time.Second), nil, 0)
	l1.rxBytes.Store(16 << 20)
	fab.EvaluateFabric([]*laneState{l1, l2}, now.Add(2*time.Second), now.Add(2*time.Second), nil, 0)
	if fab.expansionExhausted {
		t.Fatal("inter-request idle gap must not falsely mark expansionExhausted")
	}
}

func TestRealityKnock_ClockSkewToleranceAndReplayBound(t *testing.T) {
	if realityReplayTTL < time.Duration(2*realityTimeBucketWindow+1)*realityTimeBucketSec*time.Second {
		t.Fatalf("realityReplayTTL (%v) must cover entire accepted time bucket window", realityReplayTTL)
	}
	_, srvID := testIdentities(t, "clock-skew-test")
	knockKey := deriveRealityKnockKey(srvID)
	keys := [][32]byte{knockKey}

	base := time.Unix(1800000000, 0)
	var salt [realityQUICSaltLen]byte
	_, _ = rand.Read(salt[:])

	// Client 90s ahead or behind server (like France VPS -73.7s drift) MUST be accepted.
	for _, skew := range []time.Duration{-90 * time.Second, -75 * time.Second, 0, 75 * time.Second, 90 * time.Second} {
		var random32 [32]byte
		copy(random32[:realityQUICSaltLen], salt[:])
		pre := computeQuicRealityPreTag(knockKey, realityTimeBucket(base.Add(skew)), salt)
		copy(random32[realityQUICSaltLen:realityQUICSaltLen+realityQUICPreTagLen], pre[:])
		if _, ok := verifyQuicRealityPreTag(keys, random32[:], base); !ok {
			t.Fatalf("expected clock skew %v to be accepted", skew)
		}
	}

	// Client drifted far outside the window (±240s) MUST be rejected.
	for _, skew := range []time.Duration{-240 * time.Second, 240 * time.Second} {
		var random32 [32]byte
		copy(random32[:realityQUICSaltLen], salt[:])
		pre := computeQuicRealityPreTag(knockKey, realityTimeBucket(base.Add(skew)), salt)
		copy(random32[realityQUICSaltLen:realityQUICSaltLen+realityQUICPreTagLen], pre[:])
		if _, ok := verifyQuicRealityPreTag(keys, random32[:], base); ok {
			t.Fatalf("expected excessive clock skew %v to be rejected", skew)
		}
	}
}

func TestGroupCC_HighLossEscalationSoftPolicerAndHardCap(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 80, 1000, 0, now)
	span := 100 * time.Millisecond
	mkRound := func(wireBps, loss float64) ackSample {
		tot := uint64(wireBps * span.Seconds())
		drop := uint64(float64(tot) * loss)
		deliv := tot - drop
		return ackSample{
			sent: tot, delivered: deliv, dropped: drop, packets: max(uint64(40), tot/1200),
			elapsed: span, service: span.Seconds(),
			firstSent: now, lastSent: now.Add(span), firstACK: now, lastACK: now.Add(span),
		}
	}

	// Simulate soft ISP UDP policer (zero standing queue, loss climbs 25% -> 33% -> 40% while goodput rises 75 -> 100 -> 120 Mbps).
	g.control(mkRound(100e6/8, 0.25), 0, span.Seconds(), false)
	if g.highLossEscalated() {
		t.Fatal("should not escalate after only 1 round")
	}
	g.control(mkRound(150e6/8, 0.33), 0, span.Seconds(), false)
	if !g.highLossEscalated() {
		t.Fatalf("expected controlled high-loss escalation after 2 productive non-queued rounds (rounds=%d base=%.3f)", g.highLossRounds, g.nonCongestLoss)
	}
	g.control(mkRound(200e6/8, 0.40), 0, span.Seconds(), false)
	if g.Rate <= 200e6/8 {
		t.Fatalf("expected rate to continue probing productive soft policer, got %.1f Mbps", g.Rate*8/1e6)
	}
	// Hard amplification cap MUST never exceed highLossMaxProbeMult (2.25x) of peakDelivery.
	if g.Rate > g.peakDelivery*highLossMaxProbeMult+1 {
		t.Fatalf("rate %.1f exceeded hard ceiling %.1f", g.Rate, g.peakDelivery*highLossMaxProbeMult)
	}

	// Hitting a hard cliff (zero extra goodput, loss jumps to 55%) MUST back off cleanly and not raise nonCongestLoss.
	baseBefore := g.nonCongestLoss
	rateBefore := g.Rate
	g.control(mkRound(260e6/8, 0.55), 0, span.Seconds(), false)
	if g.State != CCDrain || g.Rate >= rateBefore {
		t.Fatalf("expected clean backoff at policer cliff: state=%v rate=%.1f before=%.1f", g.State, g.Rate, rateBefore)
	}
	if g.nonCongestLoss > baseBefore+1e-9 {
		t.Fatalf("cliff drop should not inflate nonCongestLoss: before=%.3f after=%.3f", baseBefore, g.nonCongestLoss)
	}
}

func TestGroupCC_StandingQueueDeescalatesAndHardCutNeverEscalates(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 80, 1000, 0, now)
	span := 100 * time.Millisecond
	mkRound := func(wireBps, loss float64) ackSample {
		tot := uint64(wireBps * span.Seconds())
		drop := uint64(float64(tot) * loss)
		return ackSample{
			sent: tot, delivered: tot - drop, dropped: drop, packets: max(uint64(40), tot/1200),
			elapsed: span, service: span.Seconds(),
			firstSent: now, lastSent: now.Add(span), firstACK: now, lastACK: now.Add(span),
		}
	}

	// Enter escalated mode on pure 30% non-queued loss.
	g.control(mkRound(100e6/8, 0.30), 0, span.Seconds(), false)
	g.control(mkRound(120e6/8, 0.30), 0, span.Seconds(), false)
	if !g.highLossEscalated() {
		t.Fatal("expected escalation on pure 30% non-queued random loss")
	}

	// Standing queue MUST immediately de-escalate and enter drain.
	g.control(mkRound(120e6/8, 0.30), 4*maxAckDelay.Seconds(), span.Seconds(), false)
	if g.highLossEscalated() {
		t.Fatal("rising queue should immediately de-escalate high-loss mode")
	}
	g.control(mkRound(120e6/8, 0.30), 4*maxAckDelay.Seconds(), span.Seconds(), false)
	if g.State != CCDrain || g.highLossEscalated() {
		t.Fatalf("expected CCDrain and non-escalated on standing queue: state=%v esc=%v", g.State, g.highLossEscalated())
	}

	// Hard capacity cut with zero queue (100 -> 65 Mbps delivered at same wire) MUST NEVER escalate.
	g2 := NewGroupCC(1, false, false, 100, 1000, 0, now)
	g2.State = CCProbeBW
	g2.control(mkRound(100e6/8, 0.0), 0, span.Seconds(), false)
	g2.control(mkRound(100e6/8, 0.35), 0, span.Seconds(), false)
	g2.control(mkRound(100e6/8, 0.35), 0, span.Seconds(), false)
	if g2.highLossEscalated() {
		t.Fatalf("hard capacity drop must never falsely escalate high-loss mode (rounds=%d)", g2.highLossRounds)
	}
}

func TestGroupCC_HighLossOverloadResistsMinorBurstAndPreservesBaseline(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 160, 1000, 0, now)
	g.highLossRounds = 3
	g.nonCongestLoss = 0.32
	g.BaseRandomLoss = 0.30
	g.peakDelivery = 110e6 / 8
	g.peakWire = 160e6 / 8

	// On a 32% base-loss line, a short 12ms micro-burst at 54% loss (within overloadFloor+resolution) must NOT guillotine rate.
	end := now.Add(2 * maxAckDelay)
	g.short = ackSample{
		delivered: 23 * 1200, dropped: 27 * 1200, packets: 50,
		firstSent: now, lastSent: end, firstACK: now, lastACK: end,
	}
	if g.resetOnOverload(end) {
		t.Fatal("minor 54% burst on 32% base-loss line should not trigger overload guillotine")
	}

	// Genuine collapse (80% loss over 100 packets) MUST still cut rate cleanly AND preserve a discounted nonCongestLoss.
	end2 := now.Add(100 * time.Millisecond)
	g.short = ackSample{
		delivered: 40 * 1200, dropped: 160 * 1200, packets: 200,
		firstSent: now, lastSent: end2, firstACK: now, lastACK: end2,
	}
	if !g.resetOnOverload(end2) || g.State != CCDrain {
		t.Fatalf("expected genuine 80%% collapse to trigger drain, state=%v", g.State)
	}
	if g.nonCongestLoss <= 0 || g.Rate <= g.LastDeliveredBps {
		t.Fatalf("expected discounted baseline preservation on high-loss overload: nonCongest=%.3f rate=%.1f deliv=%.1f",
			g.nonCongestLoss, g.Rate, g.LastDeliveredBps)
	}
}

func TestGroupCC_LossAwareInflightHeadroomOnlyWhenNonQueuedHighLoss(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 160, 1000, 0, now)
	p := NewPathCC(g.Rate, now)
	p.MinRTT, p.SRTT = 40*time.Millisecond, 45*time.Millisecond
	p.DeliveredBytes = uint64(g.Rate)

	// Clean path (<10% loss): exact MinRTT + maxAckDelay window.
	p.LossRate, p.FastLoss, p.FastDecided = 0.02, 0.02, 100
	g.distributeToPaths([]*PathCC{p}, p.MinRTT, p.SRTT)
	cleanCap := p.InflightCap
	expectedClean := int64(p.PacingRate * (p.MinRTT + maxAckDelay).Seconds())
	if cleanCap != expectedClean {
		t.Fatalf("clean inflight cap changed: got %d want %d", cleanCap, expectedClean)
	}

	// Non-queued 30% loss path: gets bounded headroom above cleanCap.
	p.LossRate, p.FastLoss, p.QueueDelay = 0.30, 0.30, 4*time.Millisecond
	g.distributeToPaths([]*PathCC{p}, p.MinRTT, p.SRTT)
	lossyCap := p.InflightCap
	if lossyCap <= cleanCap {
		t.Fatalf("expected loss-aware inflight headroom: clean=%d lossy=%d", cleanCap, lossyCap)
	}

	// Queued 30% loss path: MUST NOT expand inflight cap!
	p.QueueDelay = 60 * time.Millisecond
	g.distributeToPaths([]*PathCC{p}, p.MinRTT, p.SRTT)
	if p.InflightCap > cleanCap {
		t.Fatalf("queued path must not expand inflight cap: queued=%d clean=%d", p.InflightCap, cleanCap)
	}
}

func TestPlanBalancedDialFamilies_SplitsEvenlyForConcurrentScaleUp(t *testing.T) {
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{Lanes: 8, HasAlternate: true})
	defer s.Close()
	defer s.arqTx.Close()
	s.AddLane(1, 0, nil, netip.AddrPort{}, false, SocketCaps{}, laneActive) // 1 v4 active

	s.stateMu.Lock()
	fams := s.planBalancedDialFamiliesLocked(7)
	s.stateMu.Unlock()
	v4, v6 := 1, 0
	for _, f := range fams {
		switch f {
		case 4:
			v4++
		case 6:
			v6++
		default:
			t.Fatalf("unexpected family %d in %v", f, fams)
		}
	}
	if v4 != 4 || v6 != 4 {
		t.Fatalf("expected exact 4/4 dual-stack split, got v4=%d v6=%d (%v)", v4, v6, fams)
	}
}

func TestBuildUDPDialCandidates_DomainWithIPv6AlternateRespectsPreferFamily(t *testing.T) {
	c := &Client{
		Server:    "us-phx-rill.linkfrp.tech:443",
		Alternate: "[2603:c020:22:ec00:0:c8c9:61ea:c011]:443",
	}
	for seq := 0; seq < 8; seq++ {
		cands4 := c.buildUDPDialCandidates(4, seq)
		if len(cands4) != 2 || cands4[0].endpoint != c.Server || cands4[0].targetFamily != 4 || cands4[1].targetFamily != 6 {
			t.Fatalf("seq=%d preferFamily=4 got %+v", seq, cands4)
		}
		cands6 := c.buildUDPDialCandidates(6, seq)
		if len(cands6) != 2 || cands6[0].endpoint != c.Alternate || cands6[0].targetFamily != 6 || cands6[1].targetFamily != 4 {
			t.Fatalf("seq=%d preferFamily=6 got %+v", seq, cands6)
		}
	}
}

func TestSyncTCPPaths_MeasuresRealDeliveryAndCapsCoexistInflight(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 4, InitialMbps: 120, MaxMbps: 400}, now)
	udpCC := NewPathCC(50e6/8, now)
	udpCC.SRTT, udpCC.MinRTT = 210*time.Millisecond, 210*time.Millisecond
	udpCC.LastDelivBW = 6 * 1024 * 1024
	udpLane := newLaneState(1, 1, nil, netip.MustParseAddrPort("141.148.134.168:443"), false, SocketCaps{}, udpCC, laneActive, now)
	udpLane.lastRxNano.Store(now.UnixNano())
	fab.AssignGroup(udpLane, now)

	tcpCC := NewPathCC(120e6/8, now)
	tcpCC.SRTT, tcpCC.MinRTT = 220*time.Millisecond, 210*time.Millisecond
	tcpCC.winStart = now
	tcpCC.winAckPkts = 10
	tcpCC.winAckBytes = 20 * 1024 // ~20 KB/s (160 Kbps CUBIC collapse)
	tcpCC.DeliveredBytes = 200 * 1024
	tcpLane := newLaneState(2, 2, nil, netip.AddrPort{}, false, SocketCaps{}, tcpCC, laneActive, now)
	tcpLane.isTCP = true
	tcpLane.railSend = func([]byte) error { return nil }
	fab.AssignGroup(tcpLane, now)

	fab.TickGroup(tcpLane, []*laneState{udpLane, tcpLane}, now.Add(time.Second), false)
	if tcpCC.LastDelivBW < 15*1024 || tcpCC.LastDelivBW > 25*1024 {
		t.Fatalf("expected measured TCP LastDelivBW ~20KB/s, got %.1f", tcpCC.LastDelivBW)
	}
	if tcpCC.PacingRate > 128*1024 {
		t.Fatalf("expected collapsed TCP PacingRate bounded near measured delivery, got %.1f B/s", tcpCC.PacingRate)
	}
	if tcpCC.InflightCap > 64*1024 {
		t.Fatalf("expected collapsed coexist TCP InflightCap <= 64KiB, got %d", tcpCC.InflightCap)
	}

	// Under 18% stochastic UDP loss, collapsed 20KB/s TCP rail must still be demoted behind 6MB/s UDP!
	udpCC.LossRate, udpCC.FastLoss, udpCC.FastDecided = 0.18, 0.18, 64
	fab.SetPeerQoSHint(QoSHintWantTCP)
	udpCC.NextSend = now
	tcpCC.NextSend = now
	picked, _ := fab.PickSendLane([]*laneState{udpLane, tcpLane}, now, false, false, 0, 0, 44, true)
	if picked != udpLane {
		t.Fatalf("expected 6MB/s UDP to beat collapsed 20KB/s TCP rail, got lane %v", picked)
	}
}

func TestCheckPathPTO_RescuesStalledTCPSymbolsOntoSiblingUDP(t *testing.T) {
	s := NewPlainSession(context.Background(), true, 99, SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 400})
	defer s.Close()
	defer s.arqTx.Close()
	now := s.epoch

	udpLane := s.AddLane(1, 1, nil, netip.MustParseAddrPort("127.0.0.1:443"), false, SocketCaps{}, laneActive)
	udpLane.lastRxNano.Store(now.UnixNano())
	tcpLane := s.AddPlainRail(2, 2, false, WideProbeDatagram, func([]byte) error { return nil }, nil, nil)
	tcpLane.cc.SRTT = 200 * time.Millisecond

	symID, ok := s.arqTx.Register([]byte("stalled-head-chunk"), false, tcpLane.id, now)
	if !ok {
		t.Fatal("register failed")
	}
	s.stateMu.Lock()
	tcpLane.cc.OnPacketSent(now, 1200)
	tcpLane.storeSent(sentSlot{meta: SentPktMeta{PktNum: 1, SentAt: now, Bytes: 1200, SymID: symID}})
	tcpLane.nextPktNum = 2
	tcpLane.oldestUnacked = 1
	s.stateMu.Unlock()

	// After >3*SRTT (700ms), checkPathPTO must enqueue symID for UDP rescue while preserving TCP inflight.
	s.checkPathPTO(now.Add(700 * time.Millisecond))
	if !s.arqTx.HasLostPending() {
		t.Fatal("expected stalled TCP symbol to be rescued into ARQ retry queue")
	}
	if _, gotID := s.arqTx.Retransmit(nil, MaxPlaintext, udpLane.id, now.Add(700*time.Millisecond)); gotID != symID {
		t.Fatalf("expected rescued symID=%d, got %d", symID, gotID)
	}
	if tcpLane.cc.Inflight != 1200 {
		t.Fatalf("TCP rescue must preserve TCP inflight accounting until real TCP ACK, got %d", tcpLane.cc.Inflight)
	}
}

func TestTCPRailAutoController_RetiresSlowTCPEvenUnderStochasticLossAndQoSHint(t *testing.T) {
	ctrl := newTCPRailAutoController()
	t0 := time.Now()
	ctrl.onAttachSucceeded(t0)

	// Past minHold: server sent QoSHintWantTCP and UDP shows 18% random loss, yet UDP vastly outperforms TCP.
	tStart := t0.Add(ctrl.minHold + time.Second)
	retired := false
	for i := range 22 {
		_, ret := ctrl.step(tStart.Add(time.Duration(i)*500*time.Millisecond), tcpRailHealthSnapshot{
			hasTCP:           true,
			udpActive:        4,
			udpAllLossy:      true,
			peerQoSHint:      QoSHintWantTCP,
			hasActiveStreams: true,
			udpRateBps:       5 * 1024 * 1024,
			tcpRateBps:       20 * 1024,
			tcpUnderperforms: true,
		})
		if ret {
			retired = true
			break
		}
	}
	if !retired {
		t.Fatal("expected slow TCP rail to retire when live UDP outperforms it even under baseline random loss/QoSHint")
	}
}

func TestDPLPMTUD_StopsWideProbeImmediatelyOnKernelEMSGSIZE(t *testing.T) {
	s := NewPlainSession(context.Background(), false, 12, SessionOptions{})
	defer s.Close()
	defer s.arqTx.Close()
	now := s.epoch
	l := newLaneState(1, 0, nil, netip.AddrPort{}, true, SocketCaps{DontFragment: true}, s.makePathCC(now), laneActive, now)
	s.attachLaneLocked(l, now, false)
	l.mtu.Store(int32(l.midProbeSize))
	l.probedMid = true

	// Simulate synchronous kernel EMSGSIZE when probing WideProbeDatagram over IPv6 MTU 1472.
	pkt := TxPacket{Data: make([]byte, l.wideProbeSize)}
	s.finishWrite(l, []TxPacket{pkt}, uint64(len(pkt.Data)), 0, now, nil, 0, syscall.EMSGSIZE)
	if !l.probedWide {
		t.Fatal("expected kernel EMSGSIZE on wide probe to stop further wide probe retries")
	}
	if int(l.mtu.Load()) != l.midProbeSize {
		t.Fatalf("expected verified mid MTU %d to be preserved, got %d", l.midProbeSize, l.mtu.Load())
	}
}
