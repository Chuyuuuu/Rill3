package rill

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestFrameQoSHint_WireRoundTripAndQueueCoalescing(t *testing.T) {
	var buf []byte
	buf = AppendQoSHint(buf, QoSHintWantTCP|QoSHintUDPDegraded)
	buf = AppendQoSHint(buf, 0)

	var got []byte
	if err := ParseFrames(buf, func(f Frame) error {
		if f.Type != FrameQoSHint {
			t.Fatalf("unexpected frame type 0x%02x", f.Type)
		}
		got = append(got, f.QoSHint)
		return nil
	}); err != nil {
		t.Fatalf("ParseFrames failed: %v", err)
	}
	if len(got) != 2 || got[0] != (QoSHintWantTCP|QoSHintUDPDegraded) || got[1] != 0 {
		t.Fatalf("unexpected parsed QoSHint sequence: %v", got)
	}

	// Truncated QoSHint must fail with errWire.
	if err := ParseFrames([]byte{FrameQoSHint}, func(Frame) error { return nil }); err == nil {
		t.Fatal("expected errWire for truncated FrameQoSHint")
	}

	// Verify queueControl coalesces consecutive FrameQoSHint updates into the latest mask.
	sess := NewPlainSession(context.Background(), true, 42, SessionOptions{Lanes: 2})
	defer sess.Close()
	sess.queueControl(txItem{kind: FrameQoSHint, status: QoSHintWantTCP})
	sess.queueControl(txItem{kind: FrameQoSHint, status: QoSHintWantTCP | QoSHintUDPDegraded})
	sess.queueControl(txItem{kind: FrameQoSHint, status: 0})

	sess.txQMu.Lock()
	nCtrl := len(sess.ctrlQ)
	var latest byte
	if nCtrl > 0 {
		latest = sess.ctrlQ[0].status
	}
	sess.txQMu.Unlock()
	if nCtrl != 1 || latest != 0 {
		t.Fatalf("expected 1 coalesced QoSHint with latest=0, got count=%d status=0x%02x", nCtrl, latest)
	}
}

func TestQoSProfiler_ServerDownloadProactiveRotationAndGroupIsolation(t *testing.T) {
	now := time.Now()
	sess := NewPlainSession(context.Background(), true, 99, SessionOptions{
		Lanes:        4,
		InitialMbps:  40,
		MaxMbps:      400,
		HasAlternate: true,
	})
	defer sess.Close()

	// Two IPv4 lanes (group 1) + one IPv6 lane (group 2).
	v4cc1 := NewPathCC(4e6/8, now)
	v4cc2 := NewPathCC(4e6/8, now)
	v6cc := NewPathCC(4e6/8, now)

	// Sub-12Mbps link (~4 Mbps = 500 KiB/s): lane 1 drops to 100 KiB/s while sibling stays 500 KiB/s.
	v4cc1.PeakCleanBW = 500 * 1024
	v4cc1.HadCleanHighBw = true
	v4cc1.LastDelivBW = 100 * 1024
	v4cc1.DeliveredBytes = 4 << 20
	v4cc1.Inflight = v4cc1.InflightCap / 2
	v4cc1.LossRate = 0.10
	v4cc1.FastLoss = 0.10
	v4cc1.FastDecided = 40
	v4cc1.LastSentAt = now

	v4cc2.PeakCleanBW = 500 * 1024
	v4cc2.HadCleanHighBw = true
	v4cc2.LastDelivBW = 500 * 1024
	v4cc2.DeliveredBytes = 4 << 20
	v4cc2.Inflight = v4cc2.InflightCap / 2
	v4cc2.LossRate = 0.01
	v4cc2.FastLoss = 0.01
	v4cc2.FastDecided = 40
	v4cc2.LastSentAt = now

	v6cc.PeakCleanBW = 800 * 1024
	v6cc.HadCleanHighBw = true
	v6cc.LastDelivBW = 800 * 1024
	v6cc.DeliveredBytes = 8 << 20
	v6cc.Inflight = v6cc.InflightCap / 2
	v6cc.LossRate = 0.0
	v6cc.FastLoss = 0.0
	v6cc.FastDecided = 40
	v6cc.LastSentAt = now

	l1 := newLaneState(1, 101, nil, netip.MustParseAddrPort("127.0.0.1:4001"), false, SocketCaps{}, v4cc1, laneActive, now.Add(-6*time.Second))
	l2 := newLaneState(2, 102, nil, netip.MustParseAddrPort("127.0.0.1:4002"), false, SocketCaps{}, v4cc2, laneActive, now.Add(-6*time.Second))
	l6 := newLaneState(3, 103, nil, netip.MustParseAddrPort("[::1]:4003"), true, SocketCaps{}, v6cc, laneActive, now.Add(-6*time.Second))
	l1.txBytes.Store(4 << 20)
	l2.txBytes.Store(2 << 20)
	l6.txBytes.Store(8 << 20) // Heavy healthy IPv6 lane
	l1.proactiveJitter = 1.0
	l2.proactiveJitter = 1.0
	l6.proactiveJitter = 1.0

	sess.stateMu.Lock()
	sess.fabric.AssignGroup(l1, now)
	sess.fabric.AssignGroup(l2, now)
	sess.fabric.AssignGroup(l6, now)
	sess.lanes = []*laneState{l1, l2, l6}
	sess.lastDataActivity.Store(now.UnixNano())

	// 1. Verify relative PeakCleanBW detects single-lane QoS even below 12 Mbps!
	dec := sess.fabric.EvaluateFabric(sess.lanes, now, now, sess.qosProf, 0)
	if dec.RotateLaneID != l1.id || !dec.RotateQoS {
		sess.stateMu.Unlock()
		t.Fatalf("expected relative PeakCleanBW to detect QoS on lane 1, got %+v", dec)
	}

	// 2. Verify full-group slowdown (both v4 lanes throttled together) is NOT misclassified as per-5-tuple QoS!
	v4cc2.LastDelivBW = 120 * 1024
	decBoth := sess.fabric.EvaluateFabric(sess.lanes, now, now, sess.qosProf, 0)
	if decBoth.RotateQoS {
		sess.stateMu.Unlock()
		t.Fatalf("group-wide slowdown must not pollute per-5-tuple QoSProfiler: got %+v", decBoth)
	}
	v4cc2.LastDelivBW = 500 * 1024

	// 3. Teach IPv4 group's QoSProfiler a 4 MiB throttle point (2 samples -> 0.80x = 3.2 MiB quota).
	g4 := sess.fabric.GroupFor(l1)
	g6 := sess.fabric.GroupFor(l6)
	g4.QoSProf.RecordThrottle(4<<20, 6*time.Second)
	g4.QoSProf.RecordThrottle(4<<20, 6*time.Second)
	if !g4.QoSProf.HasObservedThrottle() || g6.QoSProf.HasObservedThrottle() {
		sess.stateMu.Unlock()
		t.Fatalf("expected IPv4 group throttled and IPv6 group isolated: g4=%v g6=%v",
			g4.QoSProf.HasObservedThrottle(), g6.QoSProf.HasObservedThrottle())
	}

	// Make both IPv4 lanes currently clean so reactive isQoS does not fire; set l2 above 3.2 MiB quota
	// while l6 is at 8 MiB (well above IPv4's 3.2 MiB quota!).
	v4cc1.LastDelivBW = 500 * 1024
	v4cc1.LossRate = 0.01
	v4cc1.FastLoss = 0.01
	l1.txBytes.Store(1 << 20)
	l2.txBytes.Store(3600 << 10) // > 3.2 MiB IPv4 quota
	l6.txBytes.Store(8 << 20)    // Healthy IPv6 must NOT be proactively rotated
	sess.stateMu.Unlock()

	var nextProactive time.Time
	sess.runFabricMaintenance(now, &nextProactive, false)

	// Server must proactively enqueue FrameLaneRetire for l2 (IPv4), NEVER for l6 (IPv6)!
	sess.txQMu.Lock()
	var retiredIDs []uint32
	for _, it := range sess.ctrlQ {
		if it.kind == FrameLaneRetire {
			retiredIDs = append(retiredIDs, it.streamID)
		}
	}
	sess.txQMu.Unlock()
	if len(retiredIDs) != 1 || retiredIDs[0] != l2.id {
		t.Fatalf("expected server download proactive rotation of IPv4 lane %d only, got %v", l2.id, retiredIDs)
	}
}

func TestRotateAllLossy_GainVerificationBackoffAndDegradedRecovery(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 4, InitialMbps: 40, MaxMbps: 400}, now)

	mkLane := func(id uint32, loss float64, trial bool) *laneState {
		cc := NewPathCC(20e6/8, now)
		cc.SRTT = 80 * time.Millisecond
		cc.MinRTT = 80 * time.Millisecond
		cc.LossRate = loss
		cc.FastLoss = loss
		cc.FastDecided = 48
		cc.TrialMode = trial
		cc.DeliveredBytes = 256 << 10
		cc.LastSentAt = now
		l := newLaneState(id, uint64(id), nil, netip.MustParseAddrPort("127.0.0.1:443"), false, SocketCaps{}, cc, laneActive, now.Add(-12*time.Second))
		fab.AssignGroup(l, now)
		return l
	}

	l1 := mkLane(1, 0.52, false)
	l2 := mkLane(2, 0.50, false)
	g := fab.GroupFor(l1)

	// First all-lossy decision uses initial 6s cooldown.
	dec1 := fab.EvaluateFabric([]*laneState{l1, l2}, now, now, nil, 0)
	if !dec1.RotateAllLossy || dec1.RotateCooldown != ecmpAllLossyCooldown {
		t.Fatalf("expected RotateAllLossy with initial 6s cooldown, got %+v", dec1)
	}
	fab.RecordAllLossyRotation(dec1.RotateGroupID, 0.52)

	// Attempt 1 replacement TrialMode lane still suffers 50% loss -> backoff kicks in!
	l3 := mkLane(3, 0.50, true)
	l3.cc.FastDecided = 20
	_ = fab.EvaluateFabric([]*laneState{l1, l2, l3}, now.Add(2*time.Second), now.Add(2*time.Second), nil, 0)
	if g.AllLossyNoGain != 1 || g.AllLossyCooldown < 18*time.Second || g.Degraded {
		t.Fatalf("after 1st no-gain all-lossy trial: noGain=%d cooldown=%v degraded=%v", g.AllLossyNoGain, g.AllLossyCooldown, g.Degraded)
	}

	// Attempt 2 replacement TrialMode lane STILL suffers 48% loss -> group marked Degraded & cooldown >= 60s!
	fab.RecordAllLossyRotation(g.ID, 0.50)
	l4 := mkLane(4, 0.48, true)
	l4.cc.FastDecided = 20
	t2 := now.Add(25 * time.Second)
	l1.cc.LastSentAt, l2.cc.LastSentAt, l4.cc.LastSentAt = t2, t2, t2
	_ = fab.EvaluateFabric([]*laneState{l1, l2, l4}, t2, t2, nil, 0)
	if g.AllLossyNoGain != 2 || !g.Degraded || g.AllLossyCooldown < 60*time.Second {
		t.Fatalf("after 2nd no-gain all-lossy trial: noGain=%d cooldown=%v degraded=%v", g.AllLossyNoGain, g.AllLossyCooldown, g.Degraded)
	}

	// Next EvaluateFabric must propagate the backed-off cooldown (>= 60s).
	dec2 := fab.EvaluateFabric([]*laneState{l1, l2}, t2, t2, nil, 0)
	if dec2.RotateAllLossy && dec2.RotateCooldown < 60*time.Second {
		t.Fatalf("expected exponential backoff cooldown >= 60s, got %v", dec2.RotateCooldown)
	}

	// Once active lanes recover cleanly for >=10s under load, Degraded clears and cooldown resets.
	tRecover := t2.Add(12 * time.Second)
	l1.cc.LossRate, l1.cc.FastLoss, l1.cc.QueueDelay, l1.cc.LastSentAt = 0.01, 0.01, 5*time.Millisecond, tRecover
	l2.cc.LossRate, l2.cc.FastLoss, l2.cc.QueueDelay, l2.cc.LastSentAt = 0.01, 0.01, 5*time.Millisecond, tRecover
	_ = fab.EvaluateFabric([]*laneState{l1, l2}, tRecover, tRecover, nil, 0)
	if g.Degraded || g.AllLossyNoGain != 0 || g.AllLossyCooldown != ecmpAllLossyCooldown {
		t.Fatalf("expected Degraded flag to clear after loaded clean recovery: degraded=%v noGain=%d cd=%v",
			g.Degraded, g.AllLossyNoGain, g.AllLossyCooldown)
	}
}

func TestTCPDemotionLiftedUnderMildUDPPolicingAndQoSHint(t *testing.T) {
	now := time.Now()
	fab := NewPathFabric(SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 400}, now)

	udpCC := NewPathCC(20e6/8, now)
	udpCC.SRTT, udpCC.MinRTT = 60*time.Millisecond, 60*time.Millisecond
	udpCC.NextSend = now
	udpLane := newLaneState(1, 1, nil, netip.MustParseAddrPort("127.0.0.1:443"), false, SocketCaps{}, udpCC, laneActive, now.Add(-5*time.Second))
	udpLane.lastRxNano.Store(now.UnixNano())
	fab.AssignGroup(udpLane, now)

	tcpCC := NewPathCC(40e6/8, now)
	tcpCC.SRTT, tcpCC.MinRTT = 60*time.Millisecond, 60*time.Millisecond
	tcpCC.Inflight = 96 << 10 // > 48 KiB threshold that triggers demotion when UDP is healthy!
	tcpCC.InflightCap = 2 << 20
	tcpCC.NextSend = now
	tcpLane := newLaneState(2, 2, nil, netip.AddrPort{}, false, SocketCaps{}, tcpCC, laneActive, now.Add(-5*time.Second))
	tcpLane.lastRxNano.Store(now.UnixNano())
	tcpLane.isTCP = true
	tcpLane.railSend = func([]byte) error { return nil }
	fab.AssignGroup(tcpLane, now)

	// 1. Healthy UDP -> TCP (>48 KiB inflight) MUST be demoted behind UDP.
	if !fab.isUDPHealthyForTCPDemotion(udpLane) {
		t.Fatal("expected clean UDP to qualify for TCP demotion")
	}
	picked, _ := fab.PickSendLane([]*laneState{udpLane, tcpLane}, now, false, false, 0, 0, 44, false)
	if picked != udpLane {
		t.Fatalf("expected healthy UDP to win over >48KiB TCP, got lane %v", picked)
	}

	// 2. Mild UDP policing (15% loss, neither Quarantined nor blackholed) -> lift TCP demotion!
	udpCC.LossRate = 0.15
	udpCC.FastLoss = 0.15
	udpCC.FastDecided = 24
	if fab.isUDPHealthyForTCPDemotion(udpLane) {
		t.Fatal("15% loss UDP must NOT demote rescue TCP rail")
	}
	// Put UDP slightly behind TCP on pacing/loss score -> TCP must be selectable as primary!
	udpCC.NextSend = now
	picked, _ = fab.PickSendLane([]*laneState{udpLane, tcpLane}, now, false, false, 0, 0, 44, false)
	if picked != tcpLane {
		t.Fatalf("expected TCP rail to take over under mild 15%% UDP policing, got lane %d", picked.id)
	}

	// 3. Peer FrameQoSHint(QoSHintWantTCP) lifts TCP demotion even if client TX UDP loss is 0%!
	udpCC.LossRate, udpCC.FastLoss = 0, 0
	fab.SetPeerQoSHint(QoSHintWantTCP)
	if fab.isUDPHealthyForTCPDemotion(udpLane) {
		t.Fatal("peer QoSHintWantTCP must lift TCP demotion even when local TX loss is 0%")
	}
	fab.SetPeerQoSHint(0)

	// 4. GroupCC.Degraded lifts TCP demotion!
	fab.GroupFor(udpLane).Degraded = true
	if fab.isUDPHealthyForTCPDemotion(udpLane) {
		t.Fatal("GroupCC.Degraded must lift TCP demotion")
	}
}

func TestServerEvaluateLocalQoSHint_DemandAwareAndAntiPingPong(t *testing.T) {
	now := time.Now()
	sess := NewPlainSession(context.Background(), true, 77, SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 400})
	defer sess.Close()

	cc := NewPathCC(20e6/8, now)
	cc.SRTT = 140 * time.Millisecond
	cc.MinRTT = 50 * time.Millisecond
	cc.QueueDelay = 90 * time.Millisecond // >= max(80ms, 0.8*50ms)
	cc.LossRate = 0.08
	cc.FastLoss = 0.08
	cc.FastDecided = 32
	cc.LastSentAt = now
	l := newLaneState(1, 1, nil, netip.MustParseAddrPort("127.0.0.1:5000"), false, SocketCaps{}, cc, laneActive, now.Add(-5*time.Second))

	sess.stateMu.Lock()
	g := sess.fabric.AssignGroup(l, now)
	g.PeakCleanGroupBW = 5 * 1024 * 1024
	g.LastDeliveredBps = 250 * 1024
	sess.lanes = []*laneState{l}

	// 1. App-limited (no active output streams) must NEVER raise QoSHintWantTCP.
	for i := range 15 {
		if h, changed := sess.evaluateLocalQoSHintLocked(now.Add(time.Duration(i)*200*time.Millisecond), now); changed || h != 0 {
			sess.stateMu.Unlock()
			t.Fatalf("app-limited session falsely raised QoSHint=0x%02x", h)
		}
	}

	// 2. Active server download (!appLimited) with mild policing raises QoSHintWantTCP after 2s (10 ticks).
	sess.activeOutStreams.Store(1)
	var raised bool
	var hint byte
	for i := range 10 {
		ts := now.Add(time.Duration(i) * 200 * time.Millisecond)
		cc.LastSentAt = ts
		h, ch := sess.evaluateLocalQoSHintLocked(ts, ts)
		if ch {
			raised = true
			hint = h
		}
	}
	if !raised || hint&QoSHintWantTCP == 0 {
		sess.stateMu.Unlock()
		t.Fatalf("expected QoSHintWantTCP after 2s of !appLimited mild policing, raised=%v hint=0x%02x", raised, hint)
	}

	// 3. When TCP absorbs traffic and UDP becomes idle (LastSentAt stale), hint MUST NOT prematurely clear!
	cc.LossRate, cc.FastLoss, cc.QueueDelay = 0, 0, 0
	tIdleUDP := now.Add(10 * time.Second)
	for i := range 30 {
		ts := tIdleUDP.Add(time.Duration(i) * 200 * time.Millisecond)
		if h, ch := sess.evaluateLocalQoSHintLocked(ts, ts); ch && h == 0 {
			sess.stateMu.Unlock()
			t.Fatal("QoSHintWantTCP falsely cleared while UDP was idle (anti-ping-pong violated)")
		}
	}

	// 4. Once UDP carries live clean traffic for 5s (25 ticks), hint cleanly clears to 0.
	tRec := now.Add(20 * time.Second)
	g.LastDeliveredBps = 4 * 1024 * 1024
	cleared := false
	for i := range 26 {
		ts := tRec.Add(time.Duration(i) * 200 * time.Millisecond)
		cc.LastSentAt = ts
		h, ch := sess.evaluateLocalQoSHintLocked(ts, ts)
		if ch && h == 0 {
			cleared = true
		}
	}
	sess.stateMu.Unlock()
	if !cleared {
		t.Fatal("expected QoSHintWantTCP to clear after 5s of loaded clean UDP delivery")
	}
}

func TestLaneRXLossAndRateEstimator(t *testing.T) {
	now := time.Now()
	l := newLaneState(1, 1, nil, netip.AddrPort{}, false, SocketCaps{}, NewPathCC(10e6/8, now), laneActive, now)

	// Simulate 100 packets sent over 1 second with 20% packet loss (drop every 5th packet).
	for pn := uint64(1); pn <= 100; pn++ {
		if pn%5 == 0 {
			continue
		}
		ts := now.Add(time.Duration(pn) * 10 * time.Millisecond)
		l.recordRxPktBytes(pn, 1200, true, ts)
	}
	loss := l.rxLossRate()
	rate := l.rxRateBps()
	if loss < 0.15 || loss > 0.25 {
		t.Fatalf("expected rxLossRate near 0.20, got %.3f", loss)
	}
	if rate <= 50*1024 {
		t.Fatalf("expected positive rxRateBps, got %.1f", rate)
	}
	if l.rxDecidedPkts.Load() < 50 {
		t.Fatalf("expected rxDecidedPkts >= 50, got %d", l.rxDecidedPkts.Load())
	}
}

func TestTCPRailAutoController_MildPolicingAndAntiPingPongHysteresis(t *testing.T) {
	ctrl := newTCPRailAutoController()
	t0 := time.Now()

	// 1. Mild token-bucket policing (low loss <15%, queued/throttled) triggers attach after 3s (6 ticks).
	attached := false
	for i := range 6 {
		att, ret := ctrl.step(t0.Add(time.Duration(i)*500*time.Millisecond), tcpRailHealthSnapshot{
			udpActive:        2,
			udpMildThrottled: true,
			hasActiveStreams: true,
		})
		if ret {
			t.Fatal("unexpected retire before attach")
		}
		if i < 5 && att {
			t.Fatalf("attached too early at tick %d", i)
		}
		if att {
			attached = true
		}
	}
	if !attached {
		t.Fatal("expected mild UDP policing to trigger TCP attach after 6 ticks")
	}
	tAttach := t0.Add(3 * time.Second)
	ctrl.onAttachSucceeded(tAttach)

	// 2. During minHold (25s), even loaded healthy UDP MUST NOT retire TCP (prevents 5s ping-pong).
	for i := 1; i <= 48; i++ { // 24s
		_, ret := ctrl.step(tAttach.Add(time.Duration(i)*500*time.Millisecond), tcpRailHealthSnapshot{
			hasTCP:           true,
			udpActive:        2,
			udpLoadedHealthy: true,
			hasActiveStreams: true,
		})
		if ret {
			t.Fatalf("TCP retired prematurely during minHold at +%ds", i/2)
		}
	}

	// 3. After minHold, EMPTY/idle UDP (udpLoadedHealthy=false) while streams are active MUST NOT retire TCP!
	tAfterHold := tAttach.Add(26 * time.Second)
	for i := range 30 {
		_, ret := ctrl.step(tAfterHold.Add(time.Duration(i)*500*time.Millisecond), tcpRailHealthSnapshot{
			hasTCP:           true,
			udpActive:        2,
			udpLoadedHealthy: false, // TCP is carrying all traffic
			hasActiveStreams: true,
		})
		if ret {
			t.Fatal("TCP falsely retired on empty/idle UDP (ping-pong regression)")
		}
	}

	// 4. After minHold, loaded healthy UDP + peerQoSHint==0 for 10s (20 ticks) cleanly retires TCP!
	tLoadedRec := tAfterHold.Add(20 * time.Second)
	retired := false
	for i := range 20 {
		_, ret := ctrl.step(tLoadedRec.Add(time.Duration(i)*500*time.Millisecond), tcpRailHealthSnapshot{
			hasTCP:           true,
			udpActive:        2,
			udpLoadedHealthy: true,
			hasActiveStreams: true,
		})
		if ret {
			retired = true
		}
	}
	if !retired {
		t.Fatal("expected TCP to retire after 10s of loaded healthy UDP recovery post-minHold")
	}

	// 5. Fast attach on server FrameQoSHint(QoSHintWantTCP) or dial failures (1 tick -> +2 >= 2!).
	attHint, _ := ctrl.step(tLoadedRec.Add(15*time.Second), tcpRailHealthSnapshot{
		udpActive:        2,
		peerQoSHint:      QoSHintWantTCP,
		hasActiveStreams: true,
	})
	if !attHint {
		t.Fatal("expected immediate TCP attach on server QoSHintWantTCP")
	}
	t2 := tLoadedRec.Add(15 * time.Second)
	ctrl.onAttachSucceeded(t2)

	// 6. Idle reclamation: when streams end and session stays idle for 45s, temporary TCP retires.
	idleRetired := false
	for i := 1; i <= 92; i++ {
		_, ret := ctrl.step(t2.Add(time.Duration(i)*500*time.Millisecond), tcpRailHealthSnapshot{
			hasTCP:           true,
			udpActive:        2,
			hasActiveStreams: false,
		})
		if ret {
			idleRetired = true
			break
		}
	}
	if !idleRetired {
		t.Fatal("expected temporary TCP rail to retire cleanly after 45s idle")
	}
}

// End-to-end verification: under 20% downlink UDP policing (strictly below the old 25% hard
// threshold where -tcp-rail auto never engaged), the client now automatically attaches the
// TLS 1.3 TCP rescue rail via downlink rxLoss / server FrameQoSHint and delivers 512 KiB cleanly.
func TestMildUDPPolicing_E2E_AutoTCPRescue(t *testing.T) {
	cliID, srvID := testIdentities(t, "mild-udp-tcp-rescue")

	// Origin server that streams 512 KiB download to the client upon connect.
	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	originLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer originLn.Close()
	go func() {
		for {
			c, aerr := originLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write(payload)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()

	srvUDP, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()
	realityLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer realityLn.Close()

	srv := &Server{
		Identity: srvID,
		Options:  SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 200, Cover: CoverStdQUIC, FastOpen: true},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvUDP) }()
	go func() { _ = srv.ServeRealityTCP(realityLn, "") }()
	defer srv.Close()

	// Lossy UDP forwarder: passes QUIC handshakes cleanly, then drops ~20% of 1-RTT Short Header packets
	// in both directions (specifically below the legacy 25% hard threshold).
	frontSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer frontSock.Close()
	srvAddr := srvUDP.LocalAddr().(*net.UDPAddr)

	var c2sShort, s2cShort atomic.Uint64
	stopProxy := make(chan struct{})
	defer close(stopProxy)
	go func() {
		upMap := make(map[netip.AddrPort]*net.UDPConn)
		var buf [2048]byte
		for {
			n, from, rerr := frontSock.ReadFromUDPAddrPort(buf[:])
			if rerr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			up := upMap[from]
			if up == nil {
				u, derr := net.DialUDP("udp4", nil, srvAddr)
				if derr != nil {
					continue
				}
				up = u
				upMap[from] = up
				go func(cliAP netip.AddrPort, upstream *net.UDPConn) {
					defer upstream.Close()
					var rb [2048]byte
					for {
						rn, e := upstream.Read(rb[:])
						if e != nil {
							return
						}
						if rn > 0 && rb[0]&0x80 == 0 { // 1-RTT Short Header
							idx := s2cShort.Add(1)
							if idx > 10 && idx%5 == 0 { // 20% downlink drop
								continue
							}
						}
						_, _ = frontSock.WriteToUDPAddrPort(rb[:rn], cliAP)
					}
				}(from, up)
			}
			if len(pkt) > 0 && pkt[0]&0x80 == 0 {
				idx := c2sShort.Add(1)
				if idx > 10 && idx%5 == 0 { // 20% uplink drop
					continue
				}
			}
			_, _ = up.Write(pkt)
		}
	}()

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity:    cliID,
		Server:      fmt.Sprintf("127.0.0.1:%d", frontSock.LocalAddr().(*net.UDPAddr).Port),
		RealityAddr: realityLn.Addr().String(),
		TCPMode:     "auto",
		Options:     SessionOptions{Lanes: 2, InitialMbps: 40, MaxMbps: 200, Cover: CoverStdQUIC, FastOpen: true},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Run repeated download transfers over 4s so the 20% loss window triggers -tcp-rail auto!
	tcpAttached := false
	deadline := time.Now().Add(10 * time.Second)
	for round := 0; round < 6 && time.Now().Before(deadline); round++ {
		conn := socks5Dial(t, socksLn.Addr().String(), originLn.Addr().String())
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		got, rerr := io.ReadAll(conn)
		_ = conn.Close()
		if rerr != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
			t.Fatalf("round %d download failed under 20%% UDP policing: err=%v got=%d/%d", round, rerr, len(got), len(payload))
		}
		cli.mu.Lock()
		s := cli.session
		cli.mu.Unlock()
		if s != nil {
			s.stateMu.Lock()
			for _, l := range s.lanes {
				if l.phase == laneActive && l.isTCP {
					tcpAttached = true
					break
				}
			}
			s.stateMu.Unlock()
		}
		if tcpAttached {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	if !tcpAttached {
		t.Fatal("expected -tcp-rail auto to attach TCP rescue rail under 20% bidirectional/downlink UDP policing")
	}
}
