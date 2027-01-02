package rill

import (
	"math"
	"sync/atomic"
	"time"
)

// 同族 UDP 共用一份预算。交互流优先低延迟路径，新数据按各路径
// 的发送时钟分配，异构路径可预取同一流的后续字节。丢包后的选择
// 独立于新数据调度，避免一次路径故障锁死整条流。

const (
	groupIDV4  uint32 = 1
	groupIDV6  uint32 = 2
	groupIDTCP uint32 = 3

	flowletBurstPkts      = 16 // Contiguous flowlet lease per path (maximizes GSO & eliminates single-pkt jitter)
	syncProbeInitCooldown = 10 * time.Second
)

// FabricDecision reports maintenance actions selected by the Elastic Path Fabric.
type FabricDecision struct {
	RotateLaneID    uint32
	RotateGroupID   uint32
	RotateCooldown  time.Duration
	RotateDead      bool
	RotateQoS       bool
	RotateSyncProbe bool // Single probe rotation when all sibling lanes drop together (distinguishes synced 5-tuple QoS vs full-IP QoS)
	RotateECMP      bool
	RotateAllLossy  bool
	WantExpand      bool // True when per-flow QoS gain suggests adding another same-stack path
}

// PathFabric owns BottleneckGroups, elastic path lifecycle, and DAPS arrival-time scheduling.
type PathFabric struct {
	groups         map[uint32]*GroupCC
	initialMbps    float64
	ceilingMbps    float64
	targetMbps     float64
	maxLanes       int
	hasAlternate   bool
	forceSplitWarm bool
	rotateInterval time.Duration
	peerQoSHint    atomic.Uint32 // Latest FrameQoSHint received from peer (lock-free read in hot path)

	// Flowlet lease state for single-stream DAPS scheduling.
	lastFlowletLane uint32
	flowletRemain   int

	// Per-flow QoS expansion tracking (proves whether adding lanes actually increased delivery).
	lastExpandAt       time.Time
	preExpandAggDeliv  float64
	preExpandBytes     uint64
	preExpandLanes     int
	expandNoGain       int
	expansionExhausted bool
	lastByteSampleAt   time.Time
	lastSampleTotBytes uint64
	smoothedTotalBps   float64
	lastProvenRandLoss bool
}

func NewPathFabric(opts SessionOptions, now time.Time) *PathFabric {
	return &PathFabric{
		groups:         make(map[uint32]*GroupCC, 4),
		initialMbps:    opts.InitialMbps,
		ceilingMbps:    opts.MaxMbps,
		targetMbps:     opts.TargetMbps,
		maxLanes:       opts.Lanes,
		hasAlternate:   opts.HasAlternate,
		forceSplitWarm: opts.HandshakeSplit == HandshakeSplitBWR,
		rotateInterval: opts.RotateInterval,
	}
}

func (f *PathFabric) SetPeerQoSHint(hint byte) {
	if f == nil {
		return
	}
	f.peerQoSHint.Store(uint32(hint))
}

func (f *PathFabric) PeerQoSHint() byte {
	if f == nil {
		return 0
	}
	return byte(f.peerQoSHint.Load())
}

// HasObservedThrottle reports whether any active UDP BottleneckGroup observed per-5-tuple QoS.
func (f *PathFabric) HasObservedThrottle() bool {
	if f == nil {
		return false
	}
	for _, g := range f.groups {
		if !g.IsTCP && g.QoSProf != nil && g.QoSProf.HasObservedThrottle() {
			return true
		}
	}
	return false
}

// GroupQoSProfiler returns the per-group QoSProfiler governing lane l (falling back to fallback).
func (f *PathFabric) GroupQoSProfiler(l *laneState, fallback *QoSProfiler) *QoSProfiler {
	if g := f.GroupFor(l); g != nil && g.QoSProf != nil {
		return g.QoSProf
	}
	return fallback
}

// RecordAllLossyRotation arms gain verification on the group owning laneID after a RotateAllLossy
// rotation so ineffective full-IP UDP rotations back off exponentially and mark the group Degraded.
func (f *PathFabric) RecordAllLossyRotation(groupID uint32, baselineLoss float64) {
	if f == nil || groupID == 0 {
		return
	}
	g := f.groups[groupID]
	if g == nil || g.IsTCP {
		return
	}
	g.pendingAllLossy = true
	g.preAllLossyLoss = baselineLoss
}

// RecordSyncProbeRotation arms gain verification on a single probe rotation when all sibling
// lanes in a group slowed down together. If the fresh 5-tuple recovers cleanly, QoSProfiler
// learns the synchronized per-5-tuple threshold; if it also throttles, the group escalates to Degraded.
func (f *PathFabric) RecordSyncProbeRotation(groupID uint32, baselineBW float64, laneBytes uint64, laneAge time.Duration) {
	if f == nil || groupID == 0 {
		return
	}
	g := f.groups[groupID]
	if g == nil || g.IsTCP {
		return
	}
	g.pendingSyncProbe = true
	g.preSyncProbeBW = baselineBW
	g.preSyncProbeBytes = laneBytes
	g.preSyncProbeAge = laneAge
}

// isUDPHealthyForTCPDemotion returns true only when UDP lane l is genuinely healthy enough to
// justify throttling/demoting a rescue TCP rail behind UDP. Mild link UDP policing, high queuing,
// group-wide degradation, or an explicit peer QoSHint immediately lifts TCP demotion.
func (f *PathFabric) isUDPHealthyForTCPDemotion(l *laneState) bool {
	if l == nil || l.isTCP || l.phase != laneActive || l.cc == nil {
		return false
	}
	if f.PeerQoSHint()&(QoSHintWantTCP|QoSHintUDPDegraded) != 0 {
		return false
	}
	if l.ptoBlackholes > 0 || l.cc.Quarantined || l.cc.TrialMode {
		return false
	}
	if g := f.groups[l.cc.GroupID]; g != nil && (g.Degraded || g.State == CCDrain) {
		return false
	}
	if l.cc.EffectiveLoss() >= 0.12 || l.cc.EffectiveQueueDelay() >= 60*time.Millisecond {
		return false
	}
	if l.rxDecidedPkts.Load() >= 16 && l.rxLossRate() >= 0.12 {
		return false
	}
	return true
}

// InitialTargetLanes keeps one lane per available address family while idle,
// or at least two hot lanes when explicit HandshakeSplitBWR demands first-stream splitting.
func (f *PathFabric) InitialTargetLanes(elasticIdle bool) int {
	if f.maxLanes <= 1 {
		return 1
	}
	if elasticIdle {
		if f.hasAlternate || f.forceSplitWarm {
			return min(2, f.maxLanes)
		}
		return 1
	}
	return f.maxLanes
}

// AssignGroup assigns a newly added lane to the appropriate BottleneckGroup.
// Distinct (entryID, ifaceID, family/proto) combinations receive distinct bottleneck groups
// so independent Entry ASNs and multihomed client access interfaces never falsely couple CC
// and receive full directional/group diversity in Phase-1 TrafficSliver splitting.
func (f *PathFabric) AssignGroup(l *laneState, now time.Time) *GroupCC {
	var base uint32
	switch {
	case l.isTCP:
		base = groupIDTCP
	case l.isV6:
		base = groupIDV6
	default:
		base = groupIDV4
	}
	// Preserve exact legacy group IDs (1/2/3) when entryID==0 && ifaceID==0; encode non-zero
	// entry/interface coordinates cleanly into upper bits so every physical path is isolated.
	gid := base
	if l.entryID != 0 || l.ifaceID != 0 {
		gid = base | (uint32(l.ifaceID&0xFF) << 4) | (uint32(l.entryID&0xFFF) << 12)
	}
	g, ok := f.groups[gid]
	if !ok {
		initMbps := f.initialMbps
		// Exact dual-stack / multi-path initial rate conservation: split initialMbps across
		// concurrent independent families so cold start never overshoots a shared uplink.
		if f.hasAlternate && !l.isTCP {
			initMbps = max(4.0, initMbps*0.5)
		}
		g = NewGroupCC(gid, l.isV6, l.isTCP, initMbps, f.ceilingMbps, f.targetMbps, now)
		g.QoSProf = NewQoSProfiler(laneByteRotateQuota, f.rotateInterval)
		f.groups[gid] = g
	}
	l.cc.GroupID = gid
	l.groupID.Store(gid)
	return g
}

// GroupFor returns the BottleneckGroup governing lane l.
func (f *PathFabric) GroupFor(l *laneState) *GroupCC {
	if l == nil || l.cc == nil {
		return nil
	}
	return f.groups[l.cc.GroupID]
}

// TickGroup evaluates the BottleneckGroup owning lane l using a zero-alloc stack buffer.
func (f *PathFabric) TickGroup(l *laneState, lanes []*laneState, now time.Time, appLimited bool) {
	g := f.GroupFor(l)
	if g == nil {
		return
	}
	var membersBuf [maxActiveLanes * 2]*PathCC
	n := 0
	for _, x := range lanes {
		if x.phase == laneActive && x.cc != nil && x.cc.GroupID == g.ID && n < len(membersBuf) {
			membersBuf[n] = x.cc
			n++
		}
	}
	if n == 0 {
		return
	}
	if g.IsTCP {
		hasActiveUDP := false
		for _, x := range lanes {
			if x.phase == laneActive && !x.isTCP && x.ptoBlackholes == 0 && (x.cc == nil || !x.cc.Quarantined) {
				hasActiveUDP = true
				break
			}
		}
		g.syncTCPPaths(now, membersBuf[:n], hasActiveUDP)
		return
	}
	g.Tick(now, membersBuf[:n], appLimited)
	f.limitUDP(lanes)
}

// 双栈的独立估计可能同时到达用户上限。只对活跃 UDP 路径按比例
// 收回超额预算，保留每组独立测得的交付率，以便另一组退出后恢复。
func (f *PathFabric) limitUDP(lanes []*laneState) {
	if f.ceilingMbps <= 0 || len(f.groups) < 2 {
		return
	}
	capacity := f.ceilingMbps * 1e6 / 8
	var total float64
	for _, l := range lanes {
		if l.phase == laneActive && !l.isTCP && l.cc != nil {
			total += l.cc.groupShare
		}
	}
	if total == 0 {
		return
	}
	scale := min(1., capacity/total)
	for _, l := range lanes {
		if l.phase == laneActive && !l.isTCP && l.cc != nil && l.cc.groupShare > 0 {
			l.cc.PacingRate = l.cc.groupShare * scale
		}
	}
}

// TXSnapshot holds all fabric-level CC/loss metrics computed in a single zero-alloc pass per TX tick.
type TXSnapshot struct {
	MaxRTT   time.Duration
	BulkLoss float64
	FastLoss float64
	Draining bool
}

// SnapshotTXState computes all TX-loop fabric metrics in ONE pass (replaces 6 redundant loops).
func (f *PathFabric) SnapshotTXState(lanes []*laneState) TXSnapshot {
	var out TXSnapshot
	var num, den, maxL float64
	for _, l := range lanes {
		if l.phase != laneActive || l.cc == nil {
			continue
		}
		if l.cc.SRTT > out.MaxRTT {
			out.MaxRTT = l.cc.SRTT
		}
	}
	if out.MaxRTT == 0 {
		out.MaxRTT = 150 * time.Millisecond
	}

	for _, g := range f.groups {
		if g.IsTCP {
			continue
		}
		hasAny := false
		hasPrimary := false
		var pSum, wSum float64
		var pFastMax float64
		for _, l := range lanes {
			if l.phase == laneActive && !l.isTCP && l.cc != nil && l.cc.GroupID == g.ID {
				hasAny = true
				if !l.cc.Quarantined {
					hasPrimary = true
					if g.State != CCDrain && l.cc.EffectiveQueueDelay() < 45*time.Millisecond {
						if l.cc.FastDecided >= 12 {
							lw := max(1.0, l.cc.EffectivePacingRate())
							pSum += l.cc.FastLoss * lw
							wSum += lw
						}
						if l.cc.FastDecided >= 4 && l.cc.FastLoss > pFastMax {
							pFastMax = l.cc.FastLoss
						}
					}
				}
			}
		}
		if !hasAny {
			continue
		}
		out.Draining = out.Draining || g.State == CCDrain
		if !hasPrimary {
			continue
		}
		p := g.effectiveBaseLoss()
		if g.State != CCDrain && wSum > 0 {
			fastAvg := min(0.48, pSum/wSum)
			if p == 0 {
				p = fastAvg * 0.90
			} else if fastAvg > p {
				p = 0.5*p + 0.5*fastAvg
			}
		}
		w := max(1.0, g.Rate)
		num += p * w
		den += w
		if p > maxL {
			maxL = p
		}
		if pFastMax > maxL {
			maxL = min(0.48, pFastMax)
		}
	}
	if den > 0 {
		out.BulkLoss = min(0.50, num/den)
	}
	out.FastLoss = min(0.50, max(out.BulkLoss, maxL))
	return out
}

func (f *PathFabric) GroupBaselineLoss(lanes []*laneState) (float64, float64) {
	snap := f.SnapshotTXState(lanes)
	return snap.BulkLoss, snap.FastLoss
}

// AggregatePacingRate returns total wire pacing rate (bytes/sec) across all active groups.
func (f *PathFabric) AggregatePacingRate(lanes []*laneState) float64 {
	sum := 0.0
	for _, l := range lanes {
		if l.phase == laneActive && l.cc != nil && !l.cc.Quarantined {
			sum += l.cc.EffectivePacingRate()
		}
	}
	return sum
}

// AggregateDelivRate returns sum of recent measured delivery rates across active UDP groups.
func (f *PathFabric) AggregateDelivRate(lanes []*laneState) float64 {
	sum := 0.0
	for _, g := range f.groups {
		if g.IsTCP {
			continue
		}
		sum += g.LastDeliveredBps
	}
	return sum
}

// PrimaryStateString returns a compact label of the primary active UDP group's CC state.
func (f *PathFabric) PrimaryStateString(lanes []*laneState) string {
	for _, g := range f.groups {
		if !g.IsTCP {
			return g.State.String()
		}
	}
	return "tcp"
}

// EvaluateFabric runs periodically (~200ms) under stateMu to:
//  1. Promote or reject TrialMode replacement paths (Trial-Before-Trust).
//  3. Split uncorrelated per-flow QoS paths and request elastic scale-up when justified.
//  4. Select dead / bad-ECMP / QoS-throttled paths for Make-Before-Break rotation.
func (f *PathFabric) EvaluateFabric(lanes []*laneState, now time.Time, lastDataAt time.Time, qosProf *QoSProfiler, rotateInterval time.Duration) FabricDecision {
	var dec FabricDecision
	dataIdle := now.Sub(lastDataAt) > 2*time.Second

	// 1. Evaluate TrialMode paths (promote once 16 decided pkts prove clean; quarantine if bad!).
	// Also evaluate RotateAllLossy gain: if newly rotated 5-tuples still suffer high loss,
	// classify the group as full-IP / group-wide UDP degradation and back off exponentially.
	for _, l := range lanes {
		if l.phase != laneActive || l.isTCP || l.cc == nil || !l.cc.TrialMode {
			continue
		}
		if l.cc.FastDecided < 16 {
			continue
		}
		g := f.groups[l.cc.GroupID]
		if g != nil && g.pendingAllLossy {
			g.pendingAllLossy = false
			if l.cc.FastLoss >= 0.25 && l.cc.FastLoss >= g.preAllLossyLoss-0.10 {
				g.AllLossyNoGain++
				if g.AllLossyCooldown < ecmpAllLossyCooldown {
					g.AllLossyCooldown = ecmpAllLossyCooldown
				}
				g.AllLossyCooldown = min(180*time.Second, max(20*time.Second, g.AllLossyCooldown*3))
				if g.AllLossyNoGain >= 2 {
					if !g.Degraded {
						g.Degraded = true
						g.DegradedSince = now
					}
					g.AllLossyCooldown = min(180*time.Second, max(60*time.Second, g.AllLossyCooldown))
				}
			} else if l.cc.FastLoss < 0.15 || l.cc.FastLoss < g.preAllLossyLoss-0.18 {
				g.AllLossyNoGain = 0
				g.Degraded = false
				g.DegradedSince = time.Time{}
				g.AllLossyCooldown = ecmpAllLossyCooldown
			}
		}
		if g != nil && g.pendingSyncProbe {
			g.pendingSyncProbe = false
			// Determine whether the fresh 5-tuple escaped the synchronized group slowdown.
			sibLoss := 0.0
			for _, sib := range lanes {
				if sib != l && sib.phase == laneActive && !sib.isTCP && sib.cc != nil && sib.cc.GroupID == l.cc.GroupID && !sib.cc.TrialMode {
					if el := sib.cc.EffectiveLoss(); el > sibLoss {
						sibLoss = el
					}
				}
			}
			bwImproved := g.preSyncProbeBW > 0 && l.cc.LastDelivBW >= g.preSyncProbeBW*1.8 && l.cc.FastLoss < 0.08
			cleanEscape := l.cc.FastLoss < 0.04 && l.cc.EffectiveQueueDelay() < 35*time.Millisecond && sibLoss >= 0.06
			if bwImproved || cleanEscape {
				// Proven synchronized per-5-tuple QoS! Teach QoSProfiler so proactive rotation kicks in.
				if g.QoSProf != nil {
					g.QoSProf.RecordThrottle(g.preSyncProbeBytes, g.preSyncProbeAge)
				}
				if qosProf != nil {
					qosProf.RecordThrottle(g.preSyncProbeBytes, g.preSyncProbeAge)
				}
				g.SyncProbeNoGain = 0
				g.SyncProbeCooldown = syncProbeInitCooldown
				g.Degraded = false
				g.DegradedSince = time.Time{}
			} else {
				// Fresh 5-tuple also throttled -> full-IP / group-wide UDP policing!
				g.SyncProbeNoGain++
				if g.SyncProbeCooldown < syncProbeInitCooldown {
					g.SyncProbeCooldown = syncProbeInitCooldown
				}
				g.SyncProbeCooldown = min(180*time.Second, max(30*time.Second, g.SyncProbeCooldown*3))
				if g.SyncProbeNoGain >= 2 || l.cc.FastLoss >= 0.12 {
					if !g.Degraded {
						g.Degraded = true
						g.DegradedSince = now
					}
				}
			}
		}
		bestSibLoss := 1.0
		for _, sib := range lanes {
			if sib != l && sib.phase == laneActive && !sib.isTCP && sib.cc != nil && sib.cc.GroupID == l.cc.GroupID && !sib.cc.TrialMode && !sib.cc.Quarantined && sib.cc.FastDecided >= 16 {
				if el := sib.cc.EffectiveLoss(); el < bestSibLoss {
					bestSibLoss = el
				}
			}
		}
		if bestSibLoss == 1.0 {
			if g != nil && g.effectiveBaseLoss() > 0 {
				bestSibLoss = g.effectiveBaseLoss()
			} else {
				bestSibLoss = 0.08
			}
		}
		if l.cc.FastLoss <= bestSibLoss+0.08 || l.cc.FastLoss < 0.06 {
			l.cc.TrialMode = false
			l.cc.Quarantined = false
		} else if l.cc.FastLoss >= bestSibLoss+0.18 && l.cc.FastLoss >= 0.20 {
			l.cc.TrialMode = false
			l.cc.Quarantined = true
		} else if l.cc.FastDecided >= 32 {
			// Decisive resolution after 32 decided packets so a lane never stays trapped
			// in TrialMode limbo on moderate/high baseline-loss links.
			l.cc.TrialMode = false
			l.cc.Quarantined = l.cc.FastLoss >= bestSibLoss+0.15 && l.cc.FastLoss >= 0.20
		}
	}

	// Ensure every active non-TCP group retains at least one primary (non-TrialMode) lane
	// so concurrent rotations can never collapse aggregate group pacing to trial-only rates.
	for _, g := range f.groups {
		if g.IsTCP {
			continue
		}
		hasPrimary := false
		var bestTrial *laneState
		for _, l := range lanes {
			if l.phase != laneActive || l.isTCP || l.cc == nil || l.cc.GroupID != g.ID || l.cc.Quarantined {
				continue
			}
			if !l.cc.TrialMode {
				hasPrimary = true
				break
			}
			if bestTrial == nil || l.cc.FastLoss < bestTrial.cc.FastLoss {
				bestTrial = l
			}
		}
		if !hasPrimary && bestTrial != nil {
			bestTrial.cc.TrialMode = false
		}
	}

	// 2. Clear Degraded flag once active non-trial lanes in a degraded group prove sustained clean delivery.
	for _, g := range f.groups {
		if g.IsTCP || !g.Degraded || dataIdle {
			continue
		}
		if !g.DegradedSince.IsZero() && now.Sub(g.DegradedSince) < 10*time.Second {
			continue
		}
		cleanActive := false
		for _, l := range lanes {
			if l.phase != laneActive || l.isTCP || l.cc == nil || l.cc.GroupID != g.ID || l.cc.TrialMode || l.cc.Quarantined {
				continue
			}
			if l.cc.FastDecided >= 24 && l.cc.EffectiveLoss() < 0.08 && l.cc.EffectiveQueueDelay() < 40*time.Millisecond &&
				!l.cc.LastSentAt.IsZero() && now.Sub(l.cc.LastSentAt) < 2*time.Second {
				cleanActive = true
				break
			}
		}
		if cleanActive {
			g.Degraded = false
			g.DegradedSince = time.Time{}
			g.AllLossyNoGain = 0
			g.AllLossyCooldown = ecmpAllLossyCooldown
			g.SyncProbeNoGain = 0
			g.SyncProbeCooldown = syncProbeInitCooldown
		}
	}

	// 3. Per-group best metrics & outlier / QoS / blackhole detection.
	type groupStats struct {
		bestRTT       time.Duration
		provenMinLoss float64
		provenClean   int
		bestBw        float64
		activeCnt     int
	}
	grpStats := make(map[uint32]*groupStats, len(f.groups)+2)
	getGS := func(gid uint32) *groupStats {
		gs := grpStats[gid]
		if gs == nil {
			gs = &groupStats{
				bestRTT:       time.Duration(math.MaxInt64),
				provenMinLoss: 1.0,
			}
			grpStats[gid] = gs
		}
		return gs
	}
	activeUDP := 0
	for _, l := range lanes {
		if l.phase != laneActive || l.isTCP || l.cc == nil {
			continue
		}
		activeUDP++
		c := l.cc
		gs := getGS(c.GroupID)
		gs.activeCnt++
		if c.SRTT > 0 && c.SRTT < gs.bestRTT {
			gs.bestRTT = c.SRTT
		}
		if c.LastDelivBW > gs.bestBw {
			gs.bestBw = c.LastDelivBW
		}
		if c.FastDecided >= 36 && (c.LossRate > 0 || c.DeliveredBytes >= 48*1024) {
			if el := c.EffectiveLoss(); el < gs.provenMinLoss {
				gs.provenMinLoss = el
			}
		}
	}
	for _, l := range lanes {
		if l.phase != laneActive || l.isTCP || l.cc == nil {
			continue
		}
		c := l.cc
		gs := getGS(c.GroupID)
		if c.FastDecided >= 36 && (c.LossRate > 0 || c.DeliveredBytes >= 48*1024) {
			el := c.EffectiveLoss()
			if gs.provenMinLoss < 0.12 && el <= gs.provenMinLoss+0.05 {
				gs.provenClean++
			}
		}
	}

	// Score degraded lanes for Make-Before-Break rotation.
	worstScore := 0.0
	for _, l := range lanes {
		if l.phase != laneActive || l.isTCP || l.cc == nil {
			continue
		}
		age := now.Sub(l.createdAt)
		retirePending := !l.retireRequestedAt.IsZero() && now.Sub(l.retireRequestedAt) < 4*time.Second
		if age < 1200*time.Millisecond || retirePending {
			continue
		}
		isIdle := dataIdle || l.cc.LastSentAt.IsZero() || now.Sub(l.cc.LastSentAt) > 2*time.Second
		if isIdle {
			continue
		}
		c := l.cc
		g := f.groups[c.GroupID]
		el := c.EffectiveLoss()
		gs := getGS(c.GroupID)
		famClean, famMinLoss, famBestBw, famBestRTT := gs.provenClean, gs.provenMinLoss, gs.bestBw, gs.bestRTT

		var oldestUnackAge time.Duration
		if l.oldestUnacked < l.nextPktNum {
			if slot := l.getSent(l.oldestUnacked); slot != nil && !slot.meta.Acked && !slot.meta.Lost && !slot.meta.SentAt.IsZero() {
				oldestUnackAge = now.Sub(slot.meta.SentAt)
			}
		}
		lastAckAge := now.Sub(time.Unix(0, l.lastRxNano.Load()))

		score := 0.0
		isDead, isQoS, isSyncProbe, isECMP, isAllLossy := false, false, false, false, false
		peakClean := c.PeakCleanBW
		if peakClean == 0 && c.HadCleanHighBw {
			peakClean = max(famBestBw, 1500*1024)
		}

		switch {
		case l.ptoBlackholes > 0 || (oldestUnackAge > max(3*time.Second, c.SRTT*8) && lastAckAge > max(3*time.Second, c.SRTT*8) && c.Inflight > 16*1024):
			score = 10.0
			isDead = true
		case c.Quarantined || (famClean >= 1 && famMinLoss < 0.12 && c.FastDecided >= 36 && c.LossRate >= 0.25 && el > famMinLoss+0.25 && el >= 0.35):
			// Severe same-group ECMP loss outlier!
			c.Quarantined = true
			score = 6.0 + el*2.0
			isECMP = true
		case gs.activeCnt >= 2 && famBestBw >= 300*1024 && peakClean >= 300*1024 && c.DeliveredBytes >= 256*1024 && age >= 2500*time.Millisecond &&
			c.LastDelivBW > 0 && c.LastDelivBW < peakClean*0.35 && c.LastDelivBW < famBestBw*0.40 &&
			c.Inflight >= c.InflightCap*25/100 && (el >= 0.08 || c.EffectiveQueueDelay() >= 50*time.Millisecond) &&
			(g == nil || g.State != CCDrain):
			// Uncorrelated single-lane stateful per-5-tuple stateful rate limiting (relative to each lane's
			// PeakCleanBW and sibling group best, never triggered when the entire IP/group drops together).
			score = 5.0 + (1.0 - c.LastDelivBW/famBestBw)
			isQoS = true
		case famBestRTT < time.Second && c.SRTT > famBestRTT*22/10+120*time.Millisecond && c.DeliveredBytes >= 128*1024:
			score = 2.5 + float64(c.SRTT-famBestRTT)/float64(time.Second)
			isECMP = true
		case gs.activeCnt >= 2 && peakClean >= 300*1024 && c.DeliveredBytes >= 256*1024 && age >= 4*time.Second &&
			c.LastDelivBW > 0 && c.LastDelivBW < peakClean*0.40 &&
			c.Inflight >= c.InflightCap*20/100 && (el >= 0.05 || c.EffectiveQueueDelay() >= 50*time.Millisecond) &&
			(g == nil || (g.State != CCDrain && !g.Degraded && !g.pendingSyncProbe)):
			// Synchronized group slowdown (all sibling lanes dropped together under moderate policing):
			// rotate the oldest/heaviest lane as a single probe WITHOUT prematurely polluting QoSProfiler.
			// If the fresh 5-tuple recovers, QoSProfiler learns the threshold; else escalate to Degraded!
			score = 2.0 + min(0.4, age.Seconds()*0.02)
			isSyncProbe = true
		case gs.activeCnt >= 2 && (g == nil || g.State != CCDrain) &&
			age >= 8*time.Second && c.FastDecided >= 40 && el >= 0.48:
			// Group-wide severe loss: subject to exponential backoff via g.AllLossyCooldown
			// once RotateAllLossy proves ineffective (full-IP UDP throttling).
			score = 1.5 + el
			isECMP = true
			isAllLossy = true
		}

		if !isDead && g != nil && g.State == CCDrain {
			score = 0
		}
		if score > worstScore {
			worstScore = score
			dec.RotateLaneID = l.id
			dec.RotateGroupID = c.GroupID
			dec.RotateDead = isDead
			dec.RotateQoS = isQoS
			dec.RotateSyncProbe = isSyncProbe
			dec.RotateECMP = isECMP
			dec.RotateAllLossy = isAllLossy
			if isAllLossy && g != nil && g.AllLossyCooldown > 0 {
				dec.RotateCooldown = g.AllLossyCooldown
			} else if isSyncProbe && g != nil && g.SyncProbeCooldown > 0 {
				dec.RotateCooldown = g.SyncProbeCooldown
			} else if isDead || (isECMP && !isAllLossy) {
				dec.RotateCooldown = ecmpHuntCooldown
			} else {
				dec.RotateCooldown = laneRotateCooldown
			}
		}
	}

	// 新路径只在有持续流量时评估。
	anyDraining := false
	anyProvenRand := false
	var txTot, rxTot uint64
	for _, l := range lanes {
		if l.phase == laneActive && !l.isTCP {
			txTot += l.txBytes.Load()
			rxTot += l.rxBytes.Load()
		}
	}
	totBytes := txTot + rxTot
	for _, g := range f.groups {
		if !g.IsTCP {
			if g.State == CCDrain {
				anyDraining = true
			}
			if g.ProvenRandomLoss {
				anyProvenRand = true
			}
		}
	}
	// Never let upload-side TX policer contraction block expansion on asymmetric download-dominated links!
	if rxTot > txTot*2 {
		anyDraining = false
	}
	if anyProvenRand != f.lastProvenRandLoss {
		f.lastProvenRandLoss = anyProvenRand
		f.expansionExhausted = false
		f.expandNoGain = 0
	}
	aggDeliv := f.AggregateDelivRate(lanes)
	if !f.lastByteSampleAt.IsZero() {
		if dt := now.Sub(f.lastByteSampleAt).Seconds(); dt >= 0.35 {
			if totBytes >= f.lastSampleTotBytes {
				instBps := float64(totBytes-f.lastSampleTotBytes) / dt
				if f.smoothedTotalBps == 0 {
					f.smoothedTotalBps = instBps
				} else {
					f.smoothedTotalBps = 0.65*f.smoothedTotalBps + 0.35*instBps
				}
			}
			f.lastByteSampleAt = now
			f.lastSampleTotBytes = totBytes
		}
	} else {
		f.lastByteSampleAt = now
		f.lastSampleTotBytes = totBytes
	}
	var maxRTT time.Duration
	for _, l := range lanes {
		if l.phase == laneActive && !l.isTCP && l.cc != nil && l.cc.SRTT > maxRTT {
			maxRTT = l.cc.SRTT
		}
	}
	if maxRTT == 0 {
		maxRTT = 150 * time.Millisecond
	}
	expandWait := max(1200*time.Millisecond, 6*maxRTT)
	effThroughput := max(aggDeliv, f.smoothedTotalBps)
	observedThrottle := f.HasObservedThrottle() || (qosProf != nil && qosProf.HasObservedThrottle())
	// Evaluate expansion gain ONLY when new lane(s) actually joined (activeUDP > preExpandLanes),
	// >=expandWait elapsed, AND >=8 MiB transferred! Never mark expansionExhausted if dial failed/skipped
	// or if an inter-request idle gap polluted the window elapsed time.
	if dataIdle && f.preExpandAggDeliv > 0 {
		f.preExpandAggDeliv = 0
	}
	if !f.lastExpandAt.IsZero() && now.Sub(f.lastExpandAt) >= expandWait && f.preExpandAggDeliv > 0 && !dataIdle {
		if activeUDP <= f.preExpandLanes || now.Sub(f.lastExpandAt) > max(15*time.Second, 4*expandWait) {
			// No new lane came online or stale across idle/slow gap -> discard sample and retry cleanly.
			f.preExpandAggDeliv = 0
		} else if totBytes >= f.preExpandBytes+(8<<20) {
			windowBps := float64(totBytes-f.preExpandBytes) / now.Sub(f.lastExpandAt).Seconds()
			postBps := max(effThroughput, windowBps)
			if postBps > 0 && postBps < f.preExpandAggDeliv*1.10 && !observedThrottle {
				f.expandNoGain++
				needNoGain := 1
				if anyProvenRand || rxTot > txTot*2 {
					// On stochastic high-loss or download-dominated sessions (where client TX CC
					// does not observe server-side random loss), require 2 consecutive non-gain trials.
					needNoGain = 2
				}
				if f.expandNoGain >= needNoGain {
					f.expansionExhausted = true
				}
			} else if postBps >= f.preExpandAggDeliv*1.10 {
				f.expandNoGain = 0
			}
			f.preExpandAggDeliv = 0
		}
	}
	if dec.RotateLaneID == 0 && !dataIdle && !anyDraining && activeUDP < f.maxLanes &&
		(f.lastExpandAt.IsZero() || now.Sub(f.lastExpandAt) >= expandWait) {
		if observedThrottle || (!f.expansionExhausted && totBytes >= 4<<20) {
			dec.WantExpand = true
			f.lastExpandAt = now
			f.preExpandAggDeliv = effThroughput
			f.preExpandBytes = totBytes
			f.preExpandLanes = activeUDP
		}
	}

	return dec
}

// PredictedArrival returns the estimated absolute arrival timestamp for a new packet queued on lane l.
func PredictedArrival(l *laneState, now time.Time) time.Time {
	if l == nil || l.cc == nil {
		return now.Add(time.Second)
	}
	srtt := l.cc.SRTT
	if srtt == 0 {
		srtt = 180 * time.Millisecond
	}
	owd := srtt/2 + l.cc.EffectiveQueueDelay()
	paceWait := time.Duration(0)
	if l.cc.NextSend.After(now) {
		paceWait = l.cc.NextSend.Sub(now)
	}
	return now.Add(paceWait + owd)
}

// ComputeDapsAheadOffset computes the byte skip offset ΔW for sending a single bulk stream
// on lane l across heterogeneous paths so slower paths send future offsets that land at the
// receiver IN ORDER with faster paths!
// Returns 0 when all active paths have similar RTT (<15ms spread) or when l is already fastest.
func ComputeDapsAheadOffset(l *laneState, lanes []*laneState, now time.Time) uint64 {
	if l == nil || l.cc == nil || l.isTCP {
		return 0
	}
	myArr := PredictedArrival(l, now)
	var aheadBytes float64
	for _, other := range lanes {
		if other == l || other.phase != laneActive || other.cc == nil || other.isTCP {
			continue
		}
		if other.cc.Quarantined || other.cc.TrialMode || other.ptoBlackholes > 0 {
			continue
		}
		otherArr := PredictedArrival(other, now)
		delta := myArr.Sub(otherArr)
		if delta <= 15*time.Millisecond {
			continue
		}
		// Estimate bytes faster path `other` will deliver during `delta`.
		effRate := other.cc.EffectivePacingRate() * (1.0 - min(0.50, other.cc.EffectiveLoss()))
		aheadBytes += effRate * delta.Seconds()
	}
	if aheadBytes < 16*1024 {
		return 0
	}
	// Cap ahead skip to half of streamMaxOutBuf (4 MiB) so head pull never starves!
	maxSkip := float64(streamMaxOutBuf / 2)
	if aheadBytes > maxSkip {
		aheadBytes = maxSkip
	}
	return uint64(aheadBytes)
}

// 为新数据选择同组已探测主路径都能承载的报文大小，避免新接入未完成 DPLPMTUD 的
// 1200B 冷路径或异族（如 IPv6）较窄路由拉低整个组的载荷效率；跨族重传由 rescueOversizedSymbol 拆包兜底。
func sharedStreamMTU(l *laneState, lanes []*laneState) int {
	mtu := int(l.mtu.Load())
	gid := uint32(0)
	if l.cc != nil {
		gid = l.cc.GroupID
	}
	for _, x := range lanes {
		if x == l || x.phase != laneActive || x.isTCP || x.cc == nil || x.cc.TrialMode ||
			x.cc.Quarantined || x.ptoBlackholes > 0 || x.cc.SRTT == 0 {
			continue
		}
		if gid != 0 && x.cc.GroupID != gid {
			continue
		}
		if !x.probedMid && x.cc.FastDecided < 8 {
			continue
		}
		mtu = min(mtu, int(x.mtu.Load()))
	}
	return mtu
}

// ecfSlowPathBlocked implements Earliest Completion First (Lim et al., CoNEXT '17) for finite
// tails (<= 128 KiB): returns true only when ready (CanSend) faster UDP paths with >30ms
// arrival advantage can finish remainingBytes (sharing fastRate across activeBulkCnt flows)
// strictly earlier than sending on slower lane l.
func (f *PathFabric) ecfSlowPathBlocked(l *laneState, lanes []*laneState, now time.Time, remainingBytes uint64, activeBulkCnt int, server bool) bool {
	if remainingBytes == 0 || l == nil || l.cc == nil || l.isTCP || l.cc.SRTT == 0 {
		return false
	}
	myArr := PredictedArrival(l, now)
	var fastRate float64
	var bestFastArr time.Time
	for _, other := range lanes {
		if other == l || other.phase != laneActive || other.isTCP || other.cc == nil {
			continue
		}
		if other.cc.Quarantined || other.cc.TrialMode || other.ptoBlackholes > 0 || other.cc.SRTT == 0 || !other.cc.CanSend() {
			continue
		}
		if server && other.railSend == nil && !other.remoteAddr.IsValid() {
			continue
		}
		if other.railCanSend != nil && !other.railCanSend() {
			continue
		}
		oArr := PredictedArrival(other, now)
		if myArr.Sub(oArr) <= 30*time.Millisecond {
			continue
		}
		eff := other.cc.EffectivePacingRate() * (1.0 - min(0.50, other.cc.EffectiveLoss()))
		if eff <= 0 {
			continue
		}
		fastRate += eff
		if bestFastArr.IsZero() || oArr.Before(bestFastArr) {
			bestFastArr = oArr
		}
	}
	if fastRate <= 0 || bestFastArr.IsZero() {
		return false
	}
	if activeBulkCnt > 1 {
		fastRate /= float64(activeBulkCnt)
	}
	finishFast := bestFastArr.Add(time.Duration(float64(remainingBytes) / fastRate * float64(time.Second)))
	return !finishFast.After(myArr)
}

// 仅比较当前时钟和窗口允许的路径，避免等待某一路时堵住其他流的修复。
// 按路径有效损失率 p 和 p/(1-p) 个 RTT 估计后续重试成本，
// 只在预计到达时间相同时换路，避免给原路径重复加上整个 RTT。
func (f *PathFabric) PickRepairLane(lanes []*laneState, now time.Time, excludeID uint32, minMTU int, server bool) *laneState {
	l, _ := f.pickRepairPath(lanes, now, excludeID, minMTU, server, false)
	return l
}

// groupInflightBudget returns total current inflight and combined inflight cap across
// all active non-quarantined, non-trial lanes in the same bottleneck group.
// When an interactive stream or tail-only repair borrows the group's pacing clock onto a
// single clean lane, it can safely use the group's aggregate inflight headroom without
// exceeding the group's total congestion window.
func (f *PathFabric) groupInflightBudget(lanes []*laneState, gid uint32) (inflight, cap int64) {
	for _, x := range lanes {
		if x.phase != laneActive || x.isTCP || x.cc == nil || x.cc.GroupID != gid {
			continue
		}
		inflight += x.cc.Inflight
		if !x.cc.Quarantined && !x.cc.TrialMode && x.ptoBlackholes == 0 {
			cap += x.cc.InflightCap
		}
	}
	return inflight, cap
}

// 只剩修复时，允许等到已验证路径可发送的时刻并借用组时钟与组在途额度，让尾包修复
// 集中在最佳单一路径的包号空间内，便于连续快速重传而非散落到多路等 PTO。
func (f *PathFabric) pickRepairPath(lanes []*laneState, now time.Time, excludeID uint32, minMTU int, server, tail bool) (*laneState, time.Time) {
	l, at, _, _, _ := f.pickRepairPathBudget(lanes, now, excludeID, minMTU, server, tail)
	return l, at
}

func (f *PathFabric) pickRepairPathBudget(lanes []*laneState, now time.Time, excludeID uint32, minMTU int, server, tail bool) (*laneState, time.Time, float64, int64, int64) {
	var best *laneState
	bestCost := math.Inf(1)
	var rate float64
	var bestInf, bestCap int64
	for _, l := range lanes {
		if l.phase != laneActive || l.cc == nil || l.isTCP || int(l.mtu.Load()) < minMTU ||
			l.ptoBlackholes > 0 || l.cc.Quarantined || l.cc.TrialMode ||
			(!tail && l.cc.NextSend.After(now)) || l.cc.SRTT == 0 ||
			(server && l.railSend == nil && !l.remoteAddr.IsValid()) || (l.railCanSend != nil && !l.railCanSend()) {
			continue
		}
		var candRate float64
		candInf, candCap := l.cc.Inflight, l.cc.InflightCap
		if tail {
			if g := f.GroupFor(l); g != nil && g.Rate > 0 && g.State != CCDrain {
				candRate = g.Rate
				if l.cc.groupShare > 0 && l.cc.PacingRate < l.cc.groupShare {
					candRate *= l.cc.PacingRate / l.cc.groupShare
				}
				gInf, gCap := f.groupInflightBudget(lanes, g.ID)
				if gCap > candCap {
					candInf, candCap = gInf, gCap
				}
			}
		}
		if candInf >= candCap {
			continue
		}
		p := l.cc.EffectiveLoss()
		if p >= 1 {
			continue
		}
		rtt := l.cc.SRTT.Seconds()
		cost := max(0., l.cc.NextSend.Sub(now).Seconds()) + rtt/2 + l.cc.EffectiveQueueDelay().Seconds() + rtt*p/(1-p)
		if cost < bestCost || (cost == bestCost && best != nil && best.id == excludeID) {
			best, bestCost, rate, bestInf, bestCap = l, cost, candRate, candInf, candCap
		}
	}
	if best == nil {
		return nil, time.Time{}, 0, 0, 0
	}
	if best.cc.NextSend.After(now) {
		return nil, best.cc.NextSend, 0, 0, 0
	}
	return best, time.Time{}, rate, bestInf, bestCap
}

// pickStreamPath 先比较预计到达时刻，再决定是否等待。慢路当前可发
// 并不代表它能抢在快路的下一批之前交付。独占一组时借用该组的
// 发送时钟与在途额度，不把已有在途字节再按排空时间计入延迟。
func (f *PathFabric) pickStreamPath(lanes []*laneState, now time.Time, alone, server bool) (*laneState, time.Time, float64) {
	l, at, rate, _, _ := f.pickStreamPathBudget(lanes, now, alone, server)
	return l, at, rate
}

func (f *PathFabric) pickStreamPathBudget(lanes []*laneState, now time.Time, alone, server bool) (*laneState, time.Time, float64, int64, int64) {
	var best *laneState
	var bestAt, ready time.Time
	var rate float64
	var bestInf, bestCap int64
	for _, l := range lanes {
		p := l.cc
		if l.phase != laneActive || p == nil || l.isTCP || p.TrialMode || p.Quarantined ||
			l.ptoBlackholes > 0 || p.SRTT <= 0 ||
			(server && l.railSend == nil && !l.remoteAddr.IsValid()) ||
			(l.railCanSend != nil && !l.railCanSend()) {
			continue
		}
		if p.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > max(800*time.Millisecond, 3*p.SRTT) {
			continue
		}
		at := p.NextSend
		var groupRate float64
		candInf, candCap := p.Inflight, p.InflightCap
		if g := f.GroupFor(l); alone && g != nil && g.Rate > 0 && g.State != CCDrain {
			groupRate = g.Rate
			if p.groupShare > 0 && p.PacingRate < p.groupShare {
				groupRate *= p.PacingRate / p.groupShare
			}
			gInf, gCap := f.groupInflightBudget(lanes, g.ID)
			if gCap > candCap {
				candInf, candCap = gInf, gCap
			}
		}
		if candInf >= candCap {
			continue
		}
		if at.Before(now) {
			at = now
		}
		eta := at.Add(p.SRTT/2 + p.EffectiveQueueDelay() + time.Duration(p.EffectiveLoss()*float64(p.SRTT)))
		if best == nil || eta.Before(bestAt) {
			best, bestAt, ready, rate, bestInf, bestCap = l, eta, at, groupRate, candInf, candCap
		}
	}
	if ready.After(now) {
		return nil, ready, 0, 0, 0
	}
	return best, time.Time{}, rate, bestInf, bestCap
}

// PickSendLane 优先满足交互流的路径亲和，大流在同一路径按批次发送。
func (f *PathFabric) PickSendLane(lanes []*laneState, now time.Time, bypassCap, lowLatency bool, pinnedLaneID uint32, minDgramNeed, overhead int, server bool) (*laneState, time.Time) {
	var refRTT time.Duration
	bestRTT := time.Duration(math.MaxInt64)
	bestAnyUDPRTT := time.Duration(math.MaxInt64)
	bestAnyUDPBW := 0.0
	anyHealthyUDP := false
	hasActiveTCP := false
	hasWiderForDgram := false
	for _, l := range lanes {
		if l.phase != laneActive || l.cc == nil {
			continue
		}
		if server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		if l.isTCP && !l.cc.Quarantined && l.ptoBlackholes == 0 {
			hasActiveTCP = true
		}
		if !l.isTCP && !l.cc.Quarantined && l.ptoBlackholes == 0 {
			if l.cc.SRTT > 0 && l.cc.SRTT < bestAnyUDPRTT {
				bestAnyUDPRTT = l.cc.SRTT
			}
			if l.cc.LastDelivBW > bestAnyUDPBW {
				bestAnyUDPBW = l.cc.LastDelivBW
			}
		}
		if minDgramNeed > 0 && (l.railCanSend == nil || l.railCanSend()) && int(l.mtu.Load())-overhead >= minDgramNeed {
			hasWiderForDgram = true
		}
		if l.cc.SRTT > refRTT {
			refRTT = l.cc.SRTT
		}
		if f.isUDPHealthyForTCPDemotion(l) {
			anyHealthyUDP = true
			if l.cc.SRTT > 0 && l.cc.SRTT < bestRTT {
				bestRTT = l.cc.SRTT
			}
		}
	}
	if refRTT == 0 {
		refRTT = 150 * time.Millisecond
	}
	staleCutoff := max(800*time.Millisecond, refRTT*3)

	if pinnedLaneID != 0 && !bypassCap && lowLatency && minDgramNeed == 0 {
		if lane, at, _ := f.pickStreamPath(lanes, now, false, server); lane != nil || !at.IsZero() {
			return lane, at
		}
	}

	// Flowlet lease: keep sending contiguous packets on the same bulk lane while ready (GSO boost!),
	// breaking a UDP lane's lease early ONLY when an active rescue TCP rail is available to take over.
	if !lowLatency && !bypassCap && f.lastFlowletLane != 0 && f.flowletRemain > 0 {
		for _, l := range lanes {
			if l.id == f.lastFlowletLane && l.phase == laneActive && l.cc != nil &&
				!l.cc.Quarantined && l.ptoBlackholes == 0 &&
				(l.isTCP || !hasActiveTCP || f.isUDPHealthyForTCPDemotion(l)) &&
				(l.railCanSend == nil || l.railCanSend()) &&
				l.cc.CanSend() && !l.cc.NextSend.After(now) {
				if !hasWiderForDgram || int(l.mtu.Load())-overhead >= minDgramNeed {
					f.flowletRemain--
					return l, time.Time{}
				}
			}
		}
		f.flowletRemain = 0
	}

	var bestPrimary, bestFallback *laneState
	bestPrimaryScore := math.MaxFloat64
	bestFallbackScore := math.MaxFloat64
	var earliestPrimary, earliestAny time.Time
	anyPrimaryReadySoon := false
	anyHealthy := false

	for _, l := range lanes {
		if l.phase != laneActive || l.cc == nil {
			continue
		}
		if server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		if hasWiderForDgram && int(l.mtu.Load())-overhead < minDgramNeed {
			continue
		}
		stale := l.ptoBlackholes > 0 || (l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff)
		if !stale {
			anyHealthy = true
		}
		isFallback := stale || l.cc.Quarantined
		if !isFallback && l.isTCP {
			if anyHealthyUDP {
				// Demote queued/slow TCP rail behind healthy UDP so TCP HOL never stalls UDP streams.
				if l.cc.EffectiveQueueDelay() >= 40*time.Millisecond || l.cc.Inflight >= 48<<10 ||
					(bestRTT < time.Second && l.cc.SRTT > bestRTT*3/2+40*time.Millisecond) {
					isFallback = true
				}
			} else if bestAnyUDPRTT < time.Second {
				// Even on lossy UDP (e.g., 15-20% stochastic loss), never let a CUBIC-collapsed
				// or deeply queued TCP rail poison faster UDP streams with multi-second HOL stalls.
				tcpSlowVsUDP := bestAnyUDPBW >= 512*1024 && l.cc.LastDelivBW > 0 && bestAnyUDPBW > l.cc.LastDelivBW*2.0
				tcpDeepQueue := l.cc.EffectiveQueueDelay() >= 80*time.Millisecond ||
					(l.cc.SRTT > bestAnyUDPRTT*18/10+80*time.Millisecond)
				if tcpSlowVsUDP || tcpDeepQueue {
					isFallback = true
				}
			}
		}
		if l.railCanSend != nil && !l.railCanSend() {
			soon := now.Add(500 * time.Microsecond)
			if earliestAny.IsZero() || soon.Before(earliestAny) {
				earliestAny = soon
			}
			continue
		}
		if !bypassCap && !l.cc.CanSend() {
			continue
		}
		if !bypassCap && l.cc.NextSend.After(now) {
			if !stale {
				if earliestAny.IsZero() || l.cc.NextSend.Before(earliestAny) {
					earliestAny = l.cc.NextSend
				}
				if !isFallback {
					if earliestPrimary.IsZero() || l.cc.NextSend.Before(earliestPrimary) {
						earliestPrimary = l.cc.NextSend
					}
					maxWait := 3 * time.Millisecond
					if lowLatency {
						maxWait = 8 * time.Millisecond
					}
					if l.cc.NextSend.Sub(now) <= maxWait {
						anyPrimaryReadySoon = true
					}
				}
			}
			continue
		}

		var score float64
		if lowLatency {
			rtt := l.cc.SRTT
			unmeasPen := 0.0
			if rtt == 0 {
				rtt = refRTT + 150*time.Millisecond
				unmeasPen = 1.5
			}
			skewPen := 0.0
			if bestRTT < time.Second && rtt > bestRTT+8*time.Millisecond {
				skewPen = 0.20 + (rtt-bestRTT).Seconds()*4.0
			}
			score = rtt.Seconds() + l.cc.EffectiveQueueDelay().Seconds() + l.cc.EffectiveLoss()*0.10 + unmeasPen + skewPen
		} else {
			// Earliest virtual pacing clock naturally balances load proportional to GroupCC-assigned rates.
			score = l.cc.NextSend.Sub(now).Seconds() + l.cc.EffectiveLoss()*0.05
		}
		if isFallback {
			if stale {
				score += 5.0
			}
			if score < bestFallbackScore {
				bestFallbackScore = score
				bestFallback = l
			}
		} else if score < bestPrimaryScore {
			bestPrimaryScore = score
			bestPrimary = l
		}
	}

	if bestPrimary != nil {
		if !lowLatency {
			f.lastFlowletLane = bestPrimary.id
			f.flowletRemain = flowletBurstPkts - 1
		}
		return bestPrimary, earliestPrimary
	}
	if anyPrimaryReadySoon {
		return nil, earliestPrimary
	}
	if bestFallback != nil {
		return bestFallback, earliestAny
	}
	if anyHealthy {
		if !earliestPrimary.IsZero() {
			return nil, earliestPrimary
		}
		return nil, earliestAny
	}
	return bestFallback, earliestAny
}

// PickLowestLatencyLane returns the single best healthy lane for urgent control/ACK/ping traffic
// (optionally excluding excludeID).
func (f *PathFabric) PickLowestLatencyLane(lanes []*laneState, now time.Time, excludeID uint32, server bool) *laneState {
	var refRTT time.Duration
	for _, l := range lanes {
		if l.phase == laneActive && l.cc != nil && l.cc.SRTT > refRTT {
			refRTT = l.cc.SRTT
		}
	}
	if refRTT == 0 {
		refRTT = 150 * time.Millisecond
	}
	staleCutoff := max(800*time.Millisecond, refRTT*3)

	var best *laneState
	bestScore := math.MaxFloat64
	for _, l := range lanes {
		if l.phase != laneActive || l.cc == nil || l.id == excludeID {
			continue
		}
		if server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		rtt := l.cc.SRTT
		unmeasPen := 0.0
		if rtt == 0 {
			rtt = refRTT + 150*time.Millisecond
			unmeasPen = 1.5
		}
		score := rtt.Seconds() + l.cc.EffectiveQueueDelay().Seconds() + l.cc.EffectiveLoss()*0.15 + unmeasPen
		stale := l.ptoBlackholes > 0 || (l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff)
		if stale {
			score += 5.0
		}
		if l.cc.Quarantined {
			score += 2.0
		}
		if l.railCanSend != nil && !l.railCanSend() {
			score += 2.5
		}
		if score < bestScore {
			bestScore = score
			best = l
		}
	}
	return best
}
