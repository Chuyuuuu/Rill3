package rill

import (
	"math"
	"sort"
	"sync"
	"time"
)

// CCState represents the per-lane congestion controller phase.
type CCState uint8

const (
	CCStartup CCState = iota
	CCDrain
	CCProbeBW
	CCPolicerLock
)

func (s CCState) String() string {
	switch s {
	case CCStartup:
		return "startup"
	case CCDrain:
		return "drain"
	case CCProbeBW:
		return "probe_bw"
	case CCPolicerLock:
		return "policer_lock"
	default:
		return "unknown"
	}
}

// MinRTTFilter implements a 3-bucket 10-second windowed minimum RTT filter
// (eliminates blind resets during bufferbloat).
type MinRTTFilter struct {
	buckets [3]struct {
		val time.Duration
		at  time.Time
	}
	window time.Duration
}

func NewMinRTTFilter(window time.Duration) MinRTTFilter {
	if window <= 0 {
		window = 10 * time.Second
	}
	return MinRTTFilter{window: window}
}

func (f *MinRTTFilter) Update(rtt time.Duration, now time.Time) time.Duration {
	if rtt <= 0 {
		return f.Get()
	}
	for i := range f.buckets {
		if f.buckets[i].val > 0 && now.Sub(f.buckets[i].at) > f.window {
			f.buckets[i].val = 0
		}
	}
	if f.buckets[0].val == 0 || rtt <= f.buckets[0].val {
		for i := range f.buckets {
			f.buckets[i].val = rtt
			f.buckets[i].at = now
		}
		return rtt
	}
	third := f.window / 3
	if f.buckets[1].val == 0 || rtt <= f.buckets[1].val || now.Sub(f.buckets[0].at) > third {
		if f.buckets[1].val == 0 || rtt <= f.buckets[1].val {
			f.buckets[1].val, f.buckets[1].at = rtt, now
			f.buckets[2].val, f.buckets[2].at = rtt, now
		}
	}
	if f.buckets[2].val == 0 || rtt <= f.buckets[2].val {
		f.buckets[2].val, f.buckets[2].at = rtt, now
	}
	if f.buckets[0].val == 0 {
		f.buckets[0] = f.buckets[1]
		f.buckets[1] = f.buckets[2]
		f.buckets[2].val = 0
	}
	return f.Get()
}

func (f *MinRTTFilter) Get() time.Duration {
	var best time.Duration
	for _, b := range f.buckets {
		if b.val > 0 && (best == 0 || b.val < best) {
			best = b.val
		}
	}
	return best
}

// MinSignedFilter tracks a 3-bucket windowed minimum of signed microsecond
// one-way delay observations (receiver_mono - sender_mono), which contains an
// arbitrary constant clock offset that cancels cleanly upon subtraction.
type MinSignedFilter struct {
	buckets [3]struct {
		valid bool
		val   int64
		at    time.Time
	}
	window time.Duration
}

func NewMinSignedFilter(window time.Duration) MinSignedFilter {
	if window <= 0 {
		window = 10 * time.Second
	}
	return MinSignedFilter{window: window}
}

func (f *MinSignedFilter) Update(v int64, now time.Time) (int64, bool) {
	for i := range f.buckets {
		if f.buckets[i].valid && now.Sub(f.buckets[i].at) > f.window {
			f.buckets[i].valid = false
		}
	}
	if !f.buckets[0].valid || v <= f.buckets[0].val {
		for i := range f.buckets {
			f.buckets[i].valid = true
			f.buckets[i].val = v
			f.buckets[i].at = now
		}
		return v, true
	}
	third := f.window / 3
	if !f.buckets[1].valid || v <= f.buckets[1].val || now.Sub(f.buckets[0].at) > third {
		if !f.buckets[1].valid || v <= f.buckets[1].val {
			f.buckets[1].valid, f.buckets[1].val, f.buckets[1].at = true, v, now
			f.buckets[2].valid, f.buckets[2].val, f.buckets[2].at = true, v, now
		}
	}
	if !f.buckets[2].valid || v <= f.buckets[2].val {
		f.buckets[2].valid, f.buckets[2].val, f.buckets[2].at = true, v, now
	}
	if !f.buckets[0].valid {
		f.buckets[0] = f.buckets[1]
		f.buckets[1] = f.buckets[2]
		f.buckets[2].valid = false
	}
	return f.Get()
}

func (f *MinSignedFilter) Get() (int64, bool) {
	var best int64
	ok := false
	for _, b := range f.buckets {
		if b.valid && (!ok || b.val < best) {
			best = b.val
			ok = true
		}
	}
	return best, ok
}

type owdPoint struct {
	atNS int64
	qUS  float64 // forward one-way queue delay in microseconds
}

const owdHistoryLen = 32

// BtlBwFilter keeps a 12-RTT windowed max delivery rate (1 slot per RTT round, never overwritten by burst ACKs!).
type BtlBwFilter struct {
	samples [12]struct {
		bw    float64
		round uint64
	}
	cursor   int
	hasEntry bool
}

func (f *BtlBwFilter) Update(bw float64, round uint64) float64 {
	if bw <= 0 {
		return f.Max(round)
	}
	if f.hasEntry {
		last := &f.samples[(f.cursor-1)%len(f.samples)]
		if last.round == round {
			if bw > last.bw {
				last.bw = bw
			}
			return f.Max(round)
		}
	}
	f.samples[f.cursor%len(f.samples)] = struct {
		bw    float64
		round uint64
	}{bw: bw, round: round}
	f.cursor++
	f.hasEntry = true
	return f.Max(round)
}

func (f *BtlBwFilter) Reset(bw float64, round uint64) {
	for i := range f.samples {
		f.samples[i].bw = bw
		f.samples[i].round = round
	}
	f.cursor = 1
	f.hasEntry = true
}

func (f *BtlBwFilter) Scale(factor float64) {
	for i := range f.samples {
		f.samples[i].bw *= factor
	}
}

func (f *BtlBwFilter) Max(round uint64) float64 {
	best := 0.0
	for _, s := range f.samples {
		if s.bw > best && (round <= s.round+16) {
			best = s.bw
		}
	}
	return best
}

// SentPktMeta records metadata per transmitted datagram for microsecond RTT/OWD,
// BBR delivery rate sampling, and <1ms packet-threshold loss detection.
type SentPktMeta struct {
	PktNum         uint64
	SentAt         time.Time
	Bytes          int
	DeliveredAtSnd uint64
	DeliveredTime  time.Time
	Round          uint64
	AppLimited     bool
	Acked          bool
	Lost           bool
	HasFecSource   bool
	FastFec        bool
	FecSymID       uint32
	RetransmitRef  any // frames/payloads eligible for ARQ if lost
}

// LaneCC implements Tier-1 per-lane CC v3:
// - BBRv3-inspired delivery rate model
// - Pure forward One-Way Queue Delay (OWD) immune to reverse-path congestion
// - Cross-round bursty loss variance ("mood") to separate bursty random loss from policers
// - Uncapped (up to 65%) non-congestion random loss compensation 1/(1-p)
// - Optional Brutal floor bandwidth
type LaneCC struct {
	State CCState

	// Bandwidths in bytes/sec.
	InitialRate float64
	CeilingRate float64
	TargetFloor float64 // Optional Brutal-like floor (0 = pure adaptive)
	PacingRate  float64
	BtlBw       float64
	AggCap      float64 // Set by RouteCoordinator when shared bottleneck is detected

	// RTT & queue delay (both RTT-based fallback and pure forward OWD).
	MinRTTFilter MinRTTFilter
	MinRTT       time.Duration
	SRTT         time.Duration
	LatestRTT    time.Duration
	QueueDelay   time.Duration // RTT-based queue (fallback)

	// Pure forward OWD tracking (immune to reverse-direction download/upload queues).
	owdFilter     MinSignedFilter
	hasRxMono     bool
	lastRxMonoRaw uint32
	rxMonoBase    int64
	hasOWD        bool
	OneWayQueue   time.Duration
	owdHist       [owdHistoryLen]owdPoint
	owdHistN      int

	// Delivery rate & round tracking.
	DeliveredBytes  uint64
	DeliveredTime   time.Time
	LastSentPkt     uint64
	AppLimitedUntil uint64 // BBR RFC: packets <= AppLimitedUntil belong to an app-limited flight (never lower BtlBw!)
	Round           uint64
	RoundEndPkt     uint64
	bwFilter        BtlBwFilter

	// Startup plateau detection.
	startupFullBw float64
	startupNoGrow int
	drainUntil    time.Time

	// ProbeBW, Elasticity (d(delivered)/d(sent)), and cross-round bursty mood variance.
	roundStart       time.Time
	roundAwaitingAck bool
	roundSentBytes   uint64
	roundAckBytes    uint64
	roundAckPkts     int
	roundLostPkts    int
	prevSentRate     float64
	prevDelivRate    float64
	prevLoss         float64
	probingUp       bool
	consecProbeGrow int
	probeUntil      time.Time
	nextProbeAt     time.Time
	policerStrikes    int
	policerGraceUntil time.Time // waits 1.5 RTT for pre-cut inflight & sibling shared-policer convergence before exit test

	// Set by Session's synchronized multi-lane shared cap-overflow probe (breaks 1/(1-p) feedback loop!).
	capProbing bool

	// Trial-before-trust promotion for newly joined replacement lanes on ECMP-divergent links.
	TrialMode    bool
	WarmTargetBw float64

	moodN    int
	moodMean float64
	moodVar  float64

	// Loss & FEC outputs.
	LossRate       float64 // smoothed recent total loss (per-round)
	FastLoss       float64 // fast per-packet EWMA loss (flags bad ECMP lanes in <1 RTT!)
	FastDecided    int     // total acked+lost packets observed on this lane
	HadCleanHighBw   bool    // true once lane proved sustained clean high bandwidth (distinguishes stateful QoS from bad ECMP!)
	SessionHighBw    bool    // set by RouteCoordinator when aggregate session delivery >= 40 Mbps (prevents false low-rate CCPolicerLock!)
	ProvenRandomLoss bool    // set once 1-RTT policer-cut probe proved genuine backbone random loss (never re-enters CCPolicerLock!)
	Quarantined      bool    // set by RouteCoordinator when lane is a high-loss ECMP outlier awaiting replacement
	RandomLoss     float64 // estimated non-congestion random loss
	kneeCooldown   time.Time
	BurstNextProb  float64 // P(loss_t | loss_{t-1}) for interactive fast-track FEC
	lastEventLost  bool
	consecLossObs  float64
	consecAfterLos float64
	LastDelivBW    float64 // most recent round delivery rate (bytes/sec)
	LastElastic    float64 // last computed elasticity
	FecRatio       float64 // recommended FEC ratio for this lane
	Inflight       int64
	InflightCap    int64

	// Pacing clock & idle detector.
	NextSend   time.Time
	LastSentAt time.Time
}

const (
	minLaneRateBytes = 64 * 1024 // 0.5 Mbps minimum per lane
	startupGain      = 2.0       // true BBR startup gain gated strictly by measured BtlBw
	probeUpGain      = 1.25
	drainGain        = 0.78
)

func NewLaneCC(initialMbps, ceilingMbps, targetFloorMbps float64, now time.Time) *LaneCC {
	initBps := max(float64(minLaneRateBytes), initialMbps*1e6/8)
	ceilBps := max(initBps, ceilingMbps*1e6/8)
	floorBps := 0.0
	if targetFloorMbps > 0 {
		floorBps = min(ceilBps, targetFloorMbps*1e6/8)
		initBps = max(initBps, floorBps)
	}
	cc := &LaneCC{
		State:         CCStartup,
		InitialRate:   initBps,
		CeilingRate:   ceilBps,
		TargetFloor:   floorBps,
		PacingRate:    initBps,
		BtlBw:         initBps,
		MinRTTFilter:  NewMinRTTFilter(10 * time.Second),
		owdFilter:     NewMinSignedFilter(10 * time.Second),
		DeliveredTime: now,
		roundStart:    now,
		LastElastic:   1.0,
		InflightCap:   int64(max(512*1024, min(8*1024*1024, initBps*0.60))),
		NextSend:      now,
	}
	cc.bwFilter.Reset(initBps, 0)
	return cc
}

// EffectiveLoss returns the best current loss estimate for this lane, combining
// the fast per-packet EWMA (converges within 10 packets / <1 RTT) and per-round LossRate.
func (c *LaneCC) EffectiveLoss() float64 {
	if c == nil {
		return 0
	}
	if c.FastDecided < 6 {
		return c.LossRate
	}
	if c.LossRate == 0 {
		return c.FastLoss
	}
	return max(c.LossRate, c.FastLoss*0.85)
}

// BeginTrialWarmStart configures a newly joined replacement lane to probe safely at a
// modest rate during its first ~12 packets before inheriting full sibling warm bandwidth,
// preventing bad ECMP replacement lanes from dumping huge bursts into a 60%-loss blackhole.
func (c *LaneCC) BeginTrialWarmStart(warmBps float64) {
	warmBps = min(c.CeilingRate, max(c.InitialRate, warmBps))
	c.TrialMode = true
	c.WarmTargetBw = warmBps
	trialRate := min(c.InitialRate, 3*1e6) // <= 24 Mbps safe initial probe
	if trialRate < minLaneRateBytes {
		trialRate = minLaneRateBytes
	}
	c.PacingRate = trialRate
	c.InflightCap = 96 * 1024 // ~65 packets max during 1-RTT trial
}

func (c *LaneCC) maybePromoteTrial() {
	if !c.TrialMode || c.FastDecided < 12 {
		return
	}
	if c.FastLoss < 0.05 {
		// Proven clean ECMP winner -> promote immediately to full sibling cruise speed!
		c.TrialMode = false
		c.InheritWarmRate(c.WarmTargetBw, false)
	} else if c.FastLoss >= 0.10 {
		// Proven bad ECMP path -> exit trial with low rate so RouteCoordinator replaces it cleanly.
		c.TrialMode = false
		c.PacingRate = min(c.PacingRate, 512*1024)
		c.InflightCap = 96 * 1024
	}
}

// EffectiveQueueDelay returns the pure forward one-way queue delay when OWD
// timestamps are available (completely immune to reverse-path traffic), or
// falls back to RTT-derived QueueDelay otherwise.
func (c *LaneCC) EffectiveQueueDelay() time.Duration {
	if c.hasOWD {
		return c.OneWayQueue
	}
	return c.QueueDelay
}

// InheritWarmRate seeds a newly rotated lane from active sibling bandwidth so
// Make-Before-Break lane replacement starts at full cruise speed in 0 RTT
// (or matches a shared policer cap without causing startup burst drops).
func (c *LaneCC) InheritWarmRate(warmBps float64, sharedPoliced bool) {
	if sharedPoliced {
		warmBps = min(c.CeilingRate, max(float64(minLaneRateBytes), warmBps))
		c.State = CCPolicerLock
		c.BtlBw = warmBps
		c.PacingRate = warmBps
		c.AggCap = warmBps
		c.FecRatio = 0
		c.bwFilter.Reset(warmBps, c.Round)
		c.InflightCap = int64(max(128*1024, min(2*1024*1024, warmBps*0.25)))
		return
	}
	warmBps = min(c.CeilingRate, max(c.InitialRate, warmBps))
	if warmBps > c.BtlBw {
		c.BtlBw = warmBps
		c.PacingRate = warmBps
		c.bwFilter.Reset(warmBps, c.Round)
		c.InflightCap = int64(max(512*1024, min(6*1024*1024, warmBps*0.50)))
	}
}

// OnPacketSent records transmission of a datagram and updates pacing deadline.
func (c *LaneCC) OnPacketSent(now time.Time, pktNum uint64, wireBytes int) time.Time {
	// Reset DeliveredTime whenever launching from idle (Inflight == 0 or gap > 250ms) so the
	// very first returning ACK never divides 45 KB by a multi-second idle pause and poisons BtlBw!
	if c.Inflight == 0 {
		c.DeliveredTime = now
	}
	// If lane woke up from an idle gap (>400ms), defer roundStart until first returning
	// ACK so idle/RTT time is NEVER included in delivRate = roundAckBytes / elapsed.
	// Haste: preserve learned BtlBw across short pauses (<60s) so pages/bursts launch at full speed!
	if !c.LastSentAt.IsZero() && now.Sub(c.LastSentAt) > 400*time.Millisecond {
		gap := now.Sub(c.LastSentAt)
		c.DeliveredTime = now
		c.roundAwaitingAck = true
		c.roundStart = now
		c.roundSentBytes = 0
		c.roundAckBytes = 0
		c.roundAckPkts = 0
		c.roundLostPkts = 0
		c.prevSentRate = 0
		c.prevDelivRate = 0
		if gap < 60*time.Second && c.BtlBw > c.InitialRate && c.State != CCPolicerLock {
			comp := 1.0 / (1.0 - min(c.RandomLoss, 0.55))
			c.PacingRate = min(c.CeilingRate, max(c.PacingRate, c.BtlBw*1.02*comp))
		} else if gap >= 3*time.Second && c.State == CCPolicerLock && c.HadCleanHighBw {
			// A lane that previously proved high clean bandwidth shouldn't stay stuck at a tiny
			// end-of-stream lock across a multi-second pause — re-enter ProbeBW cleanly!
			c.State = CCProbeBW
			c.policerStrikes = 0
			c.BtlBw = max(c.BtlBw, c.InitialRate*0.80)
			c.bwFilter.Reset(c.BtlBw, c.Round)
			c.PacingRate = c.BtlBw
			c.probingUp = true
			c.probeUntil = now.Add(max(80*time.Millisecond, c.MinRTT))
		}
	}
	c.LastSentAt = now
	if pktNum > c.LastSentPkt {
		c.LastSentPkt = pktNum
	}
	c.Inflight += int64(wireBytes)
	c.roundSentBytes += uint64(wireBytes)

	rate := c.EffectivePacingRate()
	pktDur := time.Duration(float64(wireBytes) / rate * float64(time.Second))
	// Allow enough burst credit to absorb 1-vCPU VM sleep/timer jitter (up to 8ms / 24 pkts)
	// without throwing away throughput, while still smoothing shallow-policer rates (<20 Mbps).
	maxBurst := min(8*time.Millisecond, max(2*time.Millisecond, 24*pktDur))
	if rate < 3*1e6 { // <= 24 Mbps (e.g. 10M hard policer): keep tight 3-pkt smoothing!
		maxBurst = min(1500*time.Microsecond, 3*pktDur)
	}
	if c.NextSend.Before(now.Add(-maxBurst)) {
		c.NextSend = now.Add(-maxBurst)
	}
	c.NextSend = c.NextSend.Add(pktDur)
	return c.NextSend
}

// EffectivePacingRate applies any coordinator aggregate cap and safety bounds.
func (c *LaneCC) EffectivePacingRate() float64 {
	r := c.PacingRate
	if c.AggCap > 0 && r > c.AggCap {
		r = c.AggCap
	}
	if r > c.CeilingRate {
		r = c.CeilingRate
	}
	if r < minLaneRateBytes {
		r = minLaneRateBytes
	}
	return r
}

// MarkAppLimited marks all packets currently in flight on this lane as application-limited
// (BBR RFC 4.3.2): returning ACKs from an interactive burst or download tail may raise BtlBw,
// never evict a warm BtlBw downward!
func (c *LaneCC) MarkAppLimited() {
	if c.LastSentPkt > c.AppLimitedUntil {
		c.AppLimitedUntil = c.LastSentPkt
	}
}

// CanSend checks whether per-lane inflight bytes are within BDP cap.
func (c *LaneCC) CanSend() bool {
	return c.Inflight < c.InflightCap
}

// OnAckPacket processes a newly acknowledged packet without OWD timestamp (legacy/test entrypoint).
func (c *LaneCC) OnAckPacket(now time.Time, meta *SentPktMeta, ackDelay time.Duration, isLargest bool) {
	c.OnAckPacketOWD(now, meta, ackDelay, isLargest, 0, time.Time{})
}

// OnAckPacketOWD processes a newly acknowledged packet with optional receiver monotonic microsecond
// arrival timestamp (rxMonoUS) to compute pure forward one-way queue delay.
func (c *LaneCC) OnAckPacketOWD(now time.Time, meta *SentPktMeta, ackDelay time.Duration, isLargest bool, rxMonoUS uint32, txEpoch time.Time) {
	if c.roundAwaitingAck {
		c.roundAwaitingAck = false
		c.roundStart = now
		c.roundSentBytes = 0
		c.roundAckBytes = 0
		c.roundAckPkts = 0
		c.roundLostPkts = 0
	}
	c.Inflight = max(0, c.Inflight-int64(meta.Bytes))
	c.DeliveredBytes += uint64(meta.Bytes)
	c.DeliveredTime = now
	c.roundAckBytes += uint64(meta.Bytes)
	c.roundAckPkts++
	c.FastDecided++
	c.FastLoss *= 0.92
	c.maybePromoteTrial()

	// Update Markov burst-transition estimator: P(lost | prev lost).
	if c.lastEventLost {
		c.consecAfterLos = c.consecAfterLos*0.95 + 1.0
		c.consecLossObs *= 0.95
		c.BurstNextProb = c.consecLossObs / max(1.0, c.consecAfterLos)
	}
	c.lastEventLost = false

	// Update microsecond-accurate RTT and pure forward OWD from largest newly acked packet.
	if isLargest {
		rawRTT := now.Sub(meta.SentAt)
		if rawRTT > 0 && rawRTT < 5*time.Second {
			sample := rawRTT
			if ackDelay > 0 && ackDelay < rawRTT {
				adj := rawRTT - ackDelay
				if c.MinRTT == 0 || adj >= c.MinRTT {
					sample = adj
				}
			}
			c.LatestRTT = sample
			c.MinRTT = c.MinRTTFilter.Update(sample, now)
			if c.SRTT == 0 {
				c.SRTT = sample
			} else {
				c.SRTT = (7*c.SRTT + sample) / 8
			}
			if c.LatestRTT > c.MinRTT {
				c.QueueDelay = c.LatestRTT - c.MinRTT
			} else {
				c.QueueDelay = 0
			}

			// Pure forward One-Way Queue Delay: owd = rxMonoUS - txMonoUS.
			// Constant clock offset cancels cleanly when subtracting windowed min(owd).
			if rxMonoUS != 0 && !txEpoch.IsZero() && !meta.SentAt.IsZero() {
				if !c.hasRxMono {
					c.hasRxMono = true
					c.lastRxMonoRaw = rxMonoUS
					c.rxMonoBase = int64(rxMonoUS)
				} else {
					delta := int32(rxMonoUS - c.lastRxMonoRaw)
					c.rxMonoBase += int64(delta)
					c.lastRxMonoRaw = rxMonoUS
				}
				txUS := meta.SentAt.Sub(txEpoch).Microseconds()
				owdUS := c.rxMonoBase - txUS
				if minOWD, ok := c.owdFilter.Update(owdUS, now); ok {
					qUS := owdUS - minOWD
					if qUS < 0 {
						qUS = 0
					}
					c.hasOWD = true
					c.OneWayQueue = time.Duration(qUS) * time.Microsecond
					c.recordOWDPoint(now, float64(qUS))
				}
			} else {
				c.recordOWDPoint(now, float64(c.QueueDelay.Microseconds()))
			}
		}
	}

	// BBR-style delivery rate sample with ACK-aggregation & idle-gap protection:
	// 1) Require ackElapsed in [max(25ms, MinRTT/4), max(600ms, 3*SRTT)] so neither 5ms coalesced
	//    ACK bursts nor multi-second idle pauses can ever distort BtlBw!
	// 2) Cap sampleBW at 1.12x EffectivePacingRate() (physically impossible to deliver faster than paced).
	// 3) Protect bwFilter from app-limited downward eviction.
	if meta.PktNum >= c.RoundEndPkt {
		c.Round++
		if c.LastSentPkt >= meta.PktNum {
			c.RoundEndPkt = c.LastSentPkt + 1
		} else {
			c.RoundEndPkt = meta.PktNum + 1
		}
	}
	if c.AppLimitedUntil > 0 && meta.PktNum > c.AppLimitedUntil {
		c.AppLimitedUntil = 0
	}
	isAppLim := meta.AppLimited || (c.AppLimitedUntil > 0 && meta.PktNum <= c.AppLimitedUntil)
	ackElapsed := now.Sub(meta.DeliveredTime)
	minAckSpan := max(25*time.Millisecond, c.MinRTT/4)
	maxAckSpan := max(600*time.Millisecond, c.SRTT*3)
	if ackElapsed >= minAckSpan && ackElapsed <= maxAckSpan && c.DeliveredBytes > meta.DeliveredAtSnd {
		deliveredDelta := c.DeliveredBytes - meta.DeliveredAtSnd
		sampleBW := float64(deliveredDelta) / ackElapsed.Seconds()
		maxPhysical := min(c.CeilingRate*1.10, c.EffectivePacingRate()*1.12)
		if sampleBW > maxPhysical {
			sampleBW = maxPhysical
		}
		if sampleBW > 0 {
			if (!isAppLim && deliveredDelta >= 32*1024) || sampleBW >= c.BtlBw {
				c.BtlBw = c.bwFilter.Update(sampleBW, c.Round)
			}
		}
	}
}

func (c *LaneCC) recordOWDPoint(now time.Time, qUS float64) {
	nowNS := now.UnixNano()
	if c.owdHistN > 0 {
		last := c.owdHist[(c.owdHistN-1)%owdHistoryLen]
		if nowNS-last.atNS < int64(15*time.Millisecond) {
			return
		}
	}
	c.owdHist[c.owdHistN%owdHistoryLen] = owdPoint{atNS: nowNS, qUS: qUS}
	c.owdHistN++
}

// OnPacketLost accounts for a lost packet detected via packet threshold or time threshold.
func (c *LaneCC) OnPacketLost(meta *SentPktMeta) {
	c.Inflight = max(0, c.Inflight-int64(meta.Bytes))
	c.roundLostPkts++
	c.FastDecided++
	c.FastLoss = c.FastLoss*0.92 + 0.08
	c.maybePromoteTrial()
	if c.lastEventLost {
		c.consecAfterLos = c.consecAfterLos*0.95 + 1.0
		c.consecLossObs = c.consecLossObs*0.95 + 1.0
		c.BurstNextProb = c.consecLossObs / max(1.0, c.consecAfterLos)
	}
	c.lastEventLost = true
}

func (c *LaneCC) updateMood(loss float64) {
	c.moodN = min(c.moodN+1, 32)
	a := 1.0 / float64(c.moodN)
	d := loss - c.moodMean
	c.moodMean += a * d
	c.moodVar = (1 - a) * (c.moodVar + a*d*d)
}

// OnRoundTick evaluates loss, forward OWD queue delay, delivery elasticity, and transitions CC state.
func (c *LaneCC) OnRoundTick(now time.Time, appLimited bool) {
	if c.roundAwaitingAck {
		return
	}
	decided := c.roundAckPkts + c.roundLostPkts
	rtt := c.MinRTT
	if rtt < 20*time.Millisecond {
		rtt = 20 * time.Millisecond
	}
	evalPeriod := max(40*time.Millisecond, min(180*time.Millisecond, rtt))
	elapsed := now.Sub(c.roundStart)
	if elapsed > max(1200*time.Millisecond, 6*evalPeriod) {
		c.roundStart = now
		c.roundSentBytes = 0
		c.roundAckBytes = 0
		c.roundAckPkts = 0
		c.roundLostPkts = 0
		return
	}
	minDecided := 24
	if elapsed >= 2*evalPeriod {
		minDecided = 10
	}
	if elapsed < evalPeriod || decided < minDecided {
		return
	}

	loss := float64(c.roundLostPkts) / float64(decided)
	sentRate := float64(c.roundSentBytes) / elapsed.Seconds()
	delivRate := float64(c.roundAckBytes) / elapsed.Seconds()
	effQ := c.EffectiveQueueDelay()
	qHigh := max(35*time.Millisecond, c.MinRTT/3)
	qLow := max(18*time.Millisecond, c.MinRTT/6)

	// True BBR app-limited detection: if sender offered < 45% of its pacing rate with low queue
	// and low loss (interactive 64 KiB burst or download tail), the application — not the network! —
	// limited throughput; never evict warm BtlBw or poison LastDelivBW with a 1 Mbps tail sample!
	if !appLimited && sentRate < c.EffectivePacingRate()*0.45 && effQ < qLow && loss < 0.05 {
		appLimited = true
	}

	c.LossRate = 0.65*c.LossRate + 0.35*loss
	if delivRate > 0 {
		if !appLimited || delivRate > c.LastDelivBW {
			c.LastDelivBW = delivRate
		}
		if delivRate >= 1500*1024 && c.LossRate < 0.08 && c.DeliveredBytes >= 256*1024 {
			c.HadCleanHighBw = true
		}
		// Feed clean full-RTT round delivery rate into BtlBw filter (100% immune to ACK aggregation!).
		if !appLimited && delivRate <= c.CeilingRate*1.10 && (delivRate >= c.BtlBw || c.State != CCPolicerLock) {
			if delivRate >= c.BtlBw*0.50 {
				c.BtlBw = c.bwFilter.Update(delivRate, c.Round)
			}
		}
	}
	if !appLimited {
		c.updateMood(loss)
	}

	// Compute delivery elasticity E = d(delivered)/d(sent) when we increased sending rate.
	elasticity := 1.0
	if c.prevSentRate > 0 && sentRate > c.prevSentRate*1.10 {
		dSent := sentRate - c.prevSentRate
		dDeliv := delivRate - c.prevDelivRate
		elasticity = dDeliv / dSent
		c.LastElastic = elasticity
	}

	// Mood-aware Hard Token-Bucket Policer & Bandwidth-Knee detection:
	// Incorporates cross-round bursty loss variance (moodVar) + binomial variance so
	// 10-40% bursty international backbone loss NEVER falsely trips CCPolicerLock,
	// while cleanly distinguishing:
	//  (A) Clean hard policer (e.g. 10M uplink, RandomLoss < 4%) -> CCPolicerLock at cap with 0% FEC.
	//  (B) Lossy backbone + hard cap knee (e.g. 10% loss + 455M cap) -> lock cruise RIGHT at knee without
	//      inflating RandomLoss from overshoot drops or wiping out learned BtlBw!
	binomVar := loss * (1.0 - loss) / float64(max(1, decided))
	sigJump := max(0.08, 1.8*math.Sqrt(c.moodVar/2.0+binomVar))

	driving := sentRate >= c.EffectivePacingRate()*0.60
	// Cap knee hit when pushing higher rate yielded flat marginal delivery (elasticity < 0.35)
	// AND jumped loss, OR when sustained saturated rate overshoots well past learned RandomLoss & moodMean
	// (e.g. 800M TX slamming into a 500M physical pipe -> 25-44% loss on a 4-10% WAN link!).
	// Guard with kneeCooldown (2*RTT) and never re-trigger while already stepping rate down!
	kneeAllowed := now.After(c.kneeCooldown) && (c.prevSentRate == 0 || sentRate >= c.prevSentRate*0.92)
	baseDeliv := max(0.30, 1.0-c.prevLoss)
	kneeHit := kneeAllowed && !appLimited && driving && effQ < qHigh &&
		c.prevSentRate > 0 && sentRate > c.prevSentRate*1.10 &&
		((elasticity < 0.35 && loss > c.prevLoss+max(0.04, sigJump*0.65) && loss >= 0.12) ||
			(elasticity < baseDeliv*0.55 && loss > c.prevLoss+max(0.08, sigJump) && loss >= 0.20))
	if !kneeHit && kneeAllowed && !appLimited && sentRate >= c.EffectivePacingRate()*0.75 && effQ < qHigh && c.moodN >= 3 &&
		loss > max(c.RandomLoss+0.09, c.moodMean+0.08) && loss >= 0.22 && delivRate > 0 &&
		sentRate > delivRate*(1.0/(1.0-min(c.RandomLoss, 0.50)))*1.18 {
		kneeHit = true
	}

	// Hard token-bucket policer guard ONLY applies to genuine low-rate policers (NOT high-BW WAN sessions
	// already delivering >= 40 Mbps aggregate across sibling lanes, and NOT links proven to have random loss!).
	// On cold-start low-rate links hitting >=35% loss with >=1.45x overshoot (e.g. starting 20 Mbps into a 10 Mbps
	// hard policer on Round 1!), probe CCPolicerLock for 1 RTT: if it's a real hard policer, loss collapses to ~0%
	// at 100% cap; if it's genuine 40% random loss, CCPolicerLock's exit test proves it in 1 RTT and sets ProvenRandomLoss!
	lowRatePolicer := !c.SessionHighBw && !c.ProvenRandomLoss && delivRate > 0 && delivRate < 3.8*1e6
	severePolicer := lowRatePolicer && !appLimited && driving && effQ < qLow &&
		((loss >= 0.50 && sentRate > delivRate*2.0 &&
			(c.RandomLoss < 0.04 || (c.Round <= 3 && c.DeliveredBytes < 1<<20 && c.prevSentRate > 0 && sentRate > c.prevSentRate*1.15 && elasticity < 0.15 && loss > c.prevLoss+0.12))) ||
			(loss >= 0.35 && sentRate > delivRate*1.45 && (c.Round <= 4 || (c.prevDelivRate > 0 && delivRate <= c.prevDelivRate*1.05))))

	var policerHit bool
	if severePolicer {
		policerHit = true
	} else if lowRatePolicer && c.RandomLoss < 0.04 {
		// Require genuine rate-increase + flat-delivery elasticity proof (or >=30% flat-delivery cap),
		// NEVER falsely locking a high-speed or lossy WAN link!
		policerHit = !appLimited && driving && effQ < qLow && loss >= 0.10 &&
			((c.prevSentRate > 0 && sentRate > c.prevSentRate*1.15 && elasticity < 0.22 && loss > c.prevLoss+0.08) ||
				(loss >= 0.30 && c.prevDelivRate > 0 && delivRate <= c.prevDelivRate*1.02 && sentRate > delivRate*1.50))
	}

	// Only update baseline RandomLoss when NOT overshooting a hard cap knee (elasticity >= 0.22 or steady rate)!
	updateBaselineLoss := func(alpha float64) {
		if effQ >= qLow || policerHit || kneeHit {
			return
		}
		if loss > 0.004 && loss <= 0.65 {
			c.RandomLoss = (1.0-alpha)*c.RandomLoss + alpha*loss
		} else if loss <= 0.003 {
			c.RandomLoss *= 0.65
			if c.RandomLoss < 0.004 {
				c.RandomLoss = 0
			}
		}
	}

	switch c.State {
	case CCStartup:
		if policerHit {
			c.enterPolicerLock(now, delivRate, rtt)
		} else if kneeHit {
			// Hit hard bandwidth ceiling on a WAN link: snap cleanly onto measured delivered ceiling
			// AND halve RandomLoss (excess loss above the pipe cap was our own overshoot, not random loss!).
			capDeliv := max(delivRate, c.prevDelivRate)
			if capDeliv < minLaneRateBytes {
				capDeliv = minLaneRateBytes
			}
			c.BtlBw = capDeliv
			c.bwFilter.Reset(capDeliv, c.Round)
			c.RandomLoss = min(c.RandomLoss*0.45, max(0.01, c.prevLoss*0.75))
			c.State = CCProbeBW
			c.probingUp = false
			c.consecProbeGrow = 0
			c.kneeCooldown = now.Add(max(360*time.Millisecond, 2*rtt))
			c.nextProbeAt = now.Add(max(800*time.Millisecond, 4*rtt))
			c.updateCruiseRate()
			c.updateFecForRandomLoss()
		} else if effQ >= qHigh && !appLimited {
			if driving && delivRate > minLaneRateBytes && delivRate < c.BtlBw {
				c.BtlBw = max(delivRate, c.BtlBw*0.75)
				c.bwFilter.Reset(c.BtlBw, c.Round)
			} else if delivRate > c.BtlBw {
				c.BtlBw = delivRate
			}
			// Bufferbloat tail-drop loss is congestion, NOT random backbone loss!
			c.RandomLoss *= 0.55
			c.State = CCDrain
			c.drainUntil = now.Add(max(140*time.Millisecond, rtt*2))
			drainBase := c.BtlBw
			if driving && delivRate > minLaneRateBytes && delivRate < drainBase {
				drainBase = delivRate
			}
			c.PacingRate = max(minLaneRateBytes, drainBase*drainGain)
			if c.RandomLoss < 0.03 {
				c.FecRatio = 0
			} else {
				c.updateFecForRandomLoss()
			}
		} else if !appLimited {
			if c.BtlBw >= c.startupFullBw*1.12 {
				c.startupFullBw = c.BtlBw
				c.startupNoGrow = 0
			} else if delivRate > 0 {
				c.startupNoGrow++
			}
			updateBaselineLoss(0.45)
			if c.startupNoGrow >= 3 {
				c.State = CCProbeBW
				c.nextProbeAt = now.Add(max(250*time.Millisecond, 2*rtt))
				c.updateCruiseRate()
				c.updateFecForRandomLoss()
			} else {
				comp := 1.0 / (1.0 - min(c.RandomLoss, 0.60))
				sGain := startupGain
				// High-speed sessions (>=100 Mbps aggregate initial) glide smoothly (+18%) onto
				// the physical capacity knee instead of doubling 540 Mbps -> 1000 Mbps!
				// Low-initial lossy WAN links ramp cleanly at 1.25x per RTT without overshoot spikes.
				if c.SessionHighBw {
					sGain = 1.18
				} else if c.RandomLoss >= 0.02 || loss >= 0.05 {
					sGain = 1.25
				}
				c.PacingRate = min(c.CeilingRate, max(minLaneRateBytes, c.BtlBw*sGain*comp))
				c.updateFecForRandomLoss()
			}
		}

	case CCDrain:
		if !appLimited && driving && delivRate > minLaneRateBytes && delivRate < c.BtlBw*0.85 && effQ >= qLow {
			c.BtlBw = max(delivRate, c.BtlBw*0.75)
			c.bwFilter.Reset(c.BtlBw, c.Round)
		}
		if effQ >= qLow {
			c.RandomLoss *= 0.70
			if c.RandomLoss < 0.01 {
				c.RandomLoss = 0
			}
		}
		if effQ <= qLow/2 || now.After(c.drainUntil) {
			c.State = CCProbeBW
			c.nextProbeAt = now.Add(max(500*time.Millisecond, 4*rtt))
			c.updateCruiseRate()
			c.updateFecForRandomLoss()
		} else {
			// Stay gently below delivered rate while bloated queue drains!
			drainBase := c.BtlBw
			if driving && delivRate > minLaneRateBytes && delivRate < drainBase {
				drainBase = delivRate
			}
			c.PacingRate = max(minLaneRateBytes, drainBase*drainGain)
			c.updateFecForRandomLoss()
		}

	case CCProbeBW:
		if c.capProbing {
			// Synchronized multi-lane shared cap probe active: hold coordinator-assigned AggCap without comp!
			if c.AggCap > 0 {
				c.PacingRate = c.AggCap
			}
			c.FecRatio = 0
			break
		}
		if policerHit {
			c.enterPolicerLock(now, delivRate, rtt)
		} else if kneeHit {
			// Overshot a hard cap knee during ProbeBW: snap cleanly onto measured RX ceiling
			// AND halve RandomLoss so comp=1/(1-p) NEVER catapults us straight back into the wall!
			capDeliv := max(delivRate, c.prevDelivRate)
			if capDeliv < minLaneRateBytes {
				capDeliv = minLaneRateBytes
			}
			c.BtlBw = capDeliv
			c.bwFilter.Reset(capDeliv, c.Round)
			c.RandomLoss = min(c.RandomLoss*0.45, max(0.01, c.prevLoss*0.75))
			c.probingUp = false
			c.consecProbeGrow = 0
			c.kneeCooldown = now.Add(max(360*time.Millisecond, 2*rtt))
			c.nextProbeAt = now.Add(max(900*time.Millisecond, 4*rtt))
			c.updateCruiseRate()
			c.updateFecForRandomLoss()
		} else if effQ >= qHigh && !appLimited {
			if driving && delivRate > minLaneRateBytes && delivRate < c.BtlBw {
				c.BtlBw = max(delivRate, c.BtlBw*0.75)
				c.bwFilter.Reset(c.BtlBw, c.Round)
			}
			c.RandomLoss *= 0.55
			c.State = CCDrain
			c.drainUntil = now.Add(max(140*time.Millisecond, rtt*2))
			c.probingUp = false
			c.consecProbeGrow = 0
			drainBase := c.BtlBw
			if driving && delivRate > minLaneRateBytes && delivRate < drainBase {
				drainBase = delivRate
			}
			c.PacingRate = max(minLaneRateBytes, drainBase*drainGain)
			if c.RandomLoss < 0.03 {
				c.FecRatio = 0
			} else {
				c.updateFecForRandomLoss()
			}
		} else {
			updateBaselineLoss(0.35)
			if c.probingUp && now.After(c.probeUntil) {
				c.probingUp = false
				if delivRate > c.BtlBw*1.06 && effQ < qLow {
					c.BtlBw = max(c.BtlBw, delivRate)
					c.probingUp = true
					if c.consecProbeGrow < 4 {
						c.consecProbeGrow++
					}
					c.probeUntil = now.Add(max(80*time.Millisecond, rtt))
				} else {
					if delivRate > c.BtlBw {
						c.BtlBw = delivRate
					}
					c.consecProbeGrow = 0
					waitMult := 4 * rtt
					if effQ < qLow/2 && c.LossRate < 0.03 {
						waitMult = rtt * 2
					}
					c.nextProbeAt = now.Add(max(240*time.Millisecond, waitMult))
				}
			} else if !c.probingUp && !appLimited && now.After(c.nextProbeAt) && effQ < qLow {
				c.probingUp = true
				c.consecProbeGrow = 0
				c.probeUntil = now.Add(max(80*time.Millisecond, rtt))
			}
			c.updateCruiseRate()
			c.updateFecForRandomLoss()
		}

	case CCPolicerLock:
		// Ironclad Policer vs Backbone-Random-Loss test:
		// Under a REAL hard token-bucket policer at C, cutting sendRate <= C makes loss collapse (~0%).
		// Under 10-45% backbone random loss, cutting sendRate significantly (>=15% while actively driving!)
		// leaves loss >= 6% while delivRate falls proportionally!
		if now.After(c.policerGraceUntil) && !appLimited && driving && effQ < qLow && loss >= 0.06 &&
			c.prevSentRate > 0 && sentRate <= c.prevSentRate*0.86 &&
			c.prevDelivRate > 0 && delivRate < c.prevDelivRate*0.88 {
			c.State = CCProbeBW
			c.ProvenRandomLoss = true
			c.policerStrikes = 0
			c.RandomLoss = min(loss, 0.55)
			c.BtlBw = max(c.InitialRate*0.75, max(c.prevDelivRate, delivRate)/(1.0-min(loss, 0.55)))
			c.bwFilter.Reset(c.BtlBw, c.Round)
			c.probingUp = true
			c.probeUntil = now.Add(max(80*time.Millisecond, rtt))
			c.nextProbeAt = now.Add(max(240*time.Millisecond, rtt*2))
			c.updateCruiseRate()
			c.updateFecForRandomLoss()
			break
		}
		c.FecRatio = 0
		c.RandomLoss = 0
		if effQ >= qHigh {
			c.BtlBw = max(minLaneRateBytes, 0.75*c.BtlBw+0.25*delivRate)
			c.PacingRate = c.BtlBw * 0.95
			c.probingUp = false
		} else if c.probingUp && now.After(c.probeUntil) {
			c.probingUp = false
			// Only raise lock cap or exit CCPolicerLock if gentle +12% probe actually delivered cleanly!
			if !appLimited && delivRate > c.BtlBw*1.04 && loss < 0.03 {
				c.BtlBw = max(c.BtlBw*1.08, delivRate)
				c.bwFilter.Reset(c.BtlBw, c.Round)
				c.policerStrikes = 0
				c.PacingRate = c.BtlBw * 1.02
				c.nextProbeAt = now.Add(max(250*time.Millisecond, 2*rtt))
				if c.BtlBw > c.InitialRate*0.90 {
					c.State = CCProbeBW
				}
			} else {
				if delivRate > c.BtlBw*0.92 && delivRate < c.BtlBw*1.06 {
					c.BtlBw = 0.6*c.BtlBw + 0.4*delivRate
				}
				c.policerStrikes = min(3, c.policerStrikes+1)
				c.PacingRate = max(minLaneRateBytes, c.BtlBw*0.98)
				c.nextProbeAt = now.Add(max(700*time.Millisecond, 4*rtt) << (c.policerStrikes - 1))
			}
		} else if loss >= 0.05 && !appLimited && driving && delivRate > 0 {
			// Gentle step-back right onto measured delivered cap (never crash below 0.92x delivRate!).
			c.BtlBw = max(minLaneRateBytes, max(delivRate, c.BtlBw*0.90))
			c.PacingRate = c.BtlBw * 0.98
			c.probingUp = false
			c.policerStrikes = min(3, c.policerStrikes+1)
			c.nextProbeAt = now.Add(max(700*time.Millisecond, 4*rtt) << (c.policerStrikes - 1))
		} else if !appLimited && !c.probingUp && (now.After(c.nextProbeAt) || (loss < 0.015 && c.policerStrikes == 0)) {
			// Clean (<1.5% loss) inside CCPolicerLock -> climb smoothly (+10%) up to exact policer cap!
			c.probingUp = true
			c.probeUntil = now.Add(max(80*time.Millisecond, rtt))
			c.PacingRate = min(c.CeilingRate, c.BtlBw*1.10)
		} else if !c.probingUp {
			if loss < 0.015 && c.policerStrikes > 0 {
				c.policerStrikes--
			}
			c.PacingRate = max(minLaneRateBytes, c.BtlBw*1.00)
		}
	}

	// Enforce optional Brutal target floor (with loss compensation) unless catastrophic collapse (>65% loss).
	if c.TargetFloor > 0 && loss < 0.65 && effQ < max(90*time.Millisecond, c.MinRTT*7/10) {
		if c.State == CCPolicerLock && loss < 0.45 {
			c.State = CCProbeBW
		}
		comp := 1.0 / (1.0 - min(max(c.RandomLoss, loss*0.85), 0.58))
		floorPacing := min(c.CeilingRate, c.TargetFloor*comp)
		if c.PacingRate < floorPacing {
			c.PacingRate = floorPacing
		}
		if effQ < qLow && loss > 0.008 {
			c.RandomLoss = max(c.RandomLoss, loss*0.85)
			c.updateFecForRandomLoss()
		}
	}

	// Update per-lane inflight BDP cap: 2.4-2.6x BDP keeps 500 Mbps x 210ms WAN pipes 100% saturated,
	// while tightening immediately to 1.25-1.5x BDP during real bufferbloat (CCDrain / effQ >= qHigh)!
	if !c.TrialMode {
		refBw := max(c.BtlBw, c.EffectivePacingRate()*0.85)
		if effQ >= qHigh && delivRate > minLaneRateBytes && delivRate < refBw {
			refBw = max(delivRate*1.15, c.BtlBw*0.65)
		}
		bdp := refBw * max(0.04, rtt.Seconds())
		gainCap := 2.4
		if c.State == CCStartup {
			gainCap = 2.6
		} else if c.State == CCDrain || c.capProbing {
			gainCap = 1.25
		} else if c.State == CCPolicerLock {
			gainCap = 1.5
		} else if effQ >= qHigh {
			gainCap = 1.5
		} else if c.State == CCProbeBW && c.LossRate < 0.04 {
			gainCap = 2.6
		}
		c.InflightCap = int64(max(128*1024, min(20*1024*1024, bdp*gainCap)))
	}

	if !appLimited {
		c.prevSentRate = sentRate
		c.prevDelivRate = delivRate
		c.prevLoss = loss
	}
	c.roundStart = now
	c.roundSentBytes = 0
	c.roundAckBytes = 0
	c.roundAckPkts = 0
	c.roundLostPkts = 0
}

func (c *LaneCC) enterPolicerLock(now time.Time, delivRate float64, rtt time.Duration) {
	c.State = CCPolicerLock
	c.probingUp = false
	// Snap directly to measured delivered rate (never retain stale pre-policer burst prevDelivRate!).
	if delivRate > minLaneRateBytes {
		c.BtlBw = delivRate
	}
	c.bwFilter.Reset(c.BtlBw, c.Round)
	c.PacingRate = max(minLaneRateBytes, c.BtlBw*0.98)
	c.FecRatio = 0
	c.RandomLoss = 0
	c.policerStrikes = min(2, c.policerStrikes+1)
	c.policerGraceUntil = now.Add(max(220*time.Millisecond, rtt*3/2))
	c.nextProbeAt = now.Add(max(1000*time.Millisecond, 5*rtt) << (c.policerStrikes - 1))
}

func (c *LaneCC) updateCruiseRate() {
	// Near-uncapped non-congestion random loss compensation (up to 65% loss -> 2.85x),
	// guarded by forward OWD queue & cap-knee checks!
	comp := 1.0 / (1.0 - min(c.RandomLoss, 0.65))
	gain := 1.03
	if c.probingUp {
		if c.RandomLoss >= 0.03 || c.BtlBw >= 4*1e6 {
			// On lossy or already high-speed (>=32 Mbps/lane) links, probe in clean +12..22% steps
			// so we hug the exact physical capacity knee without slamming +80% into overshoot drops!
			switch c.consecProbeGrow {
			case 0:
				gain = 1.12
			case 1:
				gain = 1.18
			default:
				gain = 1.24
			}
		} else {
			switch c.consecProbeGrow {
			case 0:
				gain = 1.18
			case 1:
				gain = 1.35
			case 2:
				gain = 1.55
			default:
				gain = 1.80
			}
		}
	}
	c.PacingRate = min(c.CeilingRate, max(minLaneRateBytes, c.BtlBw*gain*comp))
}

func (c *LaneCC) updateFecForRandomLoss() {
	eff := c.RandomLoss
	if c.State != CCPolicerLock && c.LossRate > eff {
		qHigh := max(35*time.Millisecond, c.MinRTT/3)
		if c.EffectiveQueueDelay() < qHigh {
			// Cap FecRatio basis to smooth baseline loss rather than transient overshoot spikes.
			eff = min(c.LossRate, max(c.RandomLoss*1.35, 0.08))
		}
	}
	if eff < 0.005 {
		c.FecRatio = 0
		return
	}
	p := min(eff, 0.42)
	// Compact disjoint-stripe RLNC needs only ~1.25*p/(1-p) + 0.03 (e.g. ~18% at 11% loss)
	// because HARQ heals any residual 3% stripe tails cleanly in 1 RTT!
	r := 1.25*(p/(1.0-p)) + 0.03
	c.FecRatio = min(0.45, max(0.0, r))
}

// --- Online Dynamic ISP QoS Threshold Learner (QoSProfiler) ---

const (
	minDynamicByteQuota = 512 << 10 // 512 KiB minimum proactive rotation floor
	maxDynamicByteQuota = 32 << 20  // 32 MiB default/max proactive quota
	minDynamicTimeQuota = 3 * time.Second
	maxDynamicTimeQuota = 24 * time.Second
)

// QoSProfiler observes stateful per-5-tuple ISP throttling events (e.g., throttle after 600 KiB,
// 5 MiB, or 10 seconds) and dynamically tightens the proactive Make-Before-Break rotation point
// to 0.80x the learned trigger threshold so flows rotate cleanly BEFORE the ISP limiter engages!
type QoSProfiler struct {
	mu           sync.Mutex
	byteSamples  []uint64
	timeSamples  []time.Duration
	byteQuota    uint64
	timeQuota    time.Duration
	cleanRotates int
}

func NewQoSProfiler(defaultBytes uint64, defaultInterval time.Duration) *QoSProfiler {
	if defaultBytes == 0 {
		defaultBytes = maxDynamicByteQuota
	}
	if defaultInterval == 0 {
		defaultInterval = maxDynamicTimeQuota
	}
	return &QoSProfiler{
		byteQuota: defaultBytes,
		timeQuota: defaultInterval,
	}
}

// RecordThrottle records the cumulative bytes and age of a lane when stateful per-flow QoS engaged.
func (q *QoSProfiler) RecordThrottle(totalBytes uint64, age time.Duration) {
	if q == nil || totalBytes < 64<<10 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.cleanRotates = 0
	q.byteSamples = append(q.byteSamples, totalBytes)
	if len(q.byteSamples) > 8 {
		q.byteSamples = q.byteSamples[len(q.byteSamples)-8:]
	}
	if age >= 500*time.Millisecond {
		q.timeSamples = append(q.timeSamples, age)
		if len(q.timeSamples) > 8 {
			q.timeSamples = q.timeSamples[len(q.timeSamples)-8:]
		}
	}
	if len(q.byteSamples) >= 2 {
		cp := append([]uint64(nil), q.byteSamples...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		med := cp[len(cp)/2]
		target := uint64(float64(med) * 0.80)
		q.byteQuota = min(maxDynamicByteQuota, max(minDynamicByteQuota, target))
	}
	if len(q.timeSamples) >= 2 {
		cp := append([]time.Duration(nil), q.timeSamples...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		med := cp[len(cp)/2]
		target := time.Duration(float64(med) * 0.80)
		q.timeQuota = min(maxDynamicTimeQuota, max(minDynamicTimeQuota, target))
	}
}

// RecordCleanRotation relaxes learned quotas slightly if multiple lanes rotate without ever hitting QoS.
func (q *QoSProfiler) RecordCleanRotation() {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.cleanRotates++
	if q.cleanRotates >= 4 {
		q.cleanRotates = 0
		q.byteQuota = min(maxDynamicByteQuota, uint64(float64(q.byteQuota)*1.15))
		q.timeQuota = min(maxDynamicTimeQuota, time.Duration(float64(q.timeQuota)*1.15))
	}
}

// Quotas returns the currently active dynamic (byteQuota, timeQuota).
func (q *QoSProfiler) Quotas() (uint64, time.Duration) {
	if q == nil {
		return maxDynamicByteQuota, maxDynamicTimeQuota
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.byteQuota, q.timeQuota
}

// HasObservedThrottle reports whether genuine stateful per-flow ISP throttling
// has been observed on this session (gating proactive Make-Before-Break rotation
// so clean ECMP winner paths are never needlessly rotated on non-QoS links).
func (q *QoSProfiler) HasObservedThrottle() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.byteSamples) > 0
}

// --- Cross-Lane OWD Covariance Shared-Bottleneck Detector ---

// owdCorrelated checks whether two active lanes exhibit positively correlated
// forward one-way queue variations (indicating they wait in the same bottleneck queue).
func owdCorrelated(a, b *LaneCC) bool {
	if a == nil || b == nil || a.owdHistN < 6 || b.owdHistN < 6 {
		return false
	}
	var n, sx, sy, sxx, syy, sxy float64
	na := min(a.owdHistN, owdHistoryLen)
	nb := min(b.owdHistN, owdHistoryLen)
	startA := a.owdHistN - na
	startB := b.owdHistN - nb

	j := b.owdHistN - 1
	for i := a.owdHistN - 1; i >= startA; i-- {
		pa := a.owdHist[i%owdHistoryLen]
		// Align nearest b sample within 45ms.
		for j > startB && b.owdHist[(j-1)%owdHistoryLen].atNS >= pa.atNS {
			j--
		}
		pb := b.owdHist[j%owdHistoryLen]
		diff := pa.atNS - pb.atNS
		if diff < 0 {
			diff = -diff
		}
		if diff > int64(45*time.Millisecond) {
			continue
		}
		x, y := pa.qUS, pb.qUS
		n++
		sx += x
		sy += y
		sxx += x * x
		syy += y * y
		sxy += x * y
	}
	if n < 5 {
		return false
	}
	vx := sxx/n - (sx/n)*(sx/n)
	vy := syy/n - (sy/n)*(sy/n)
	cov := sxy/n - (sx/n)*(sy/n)
	// Require meaningful queue variation (>= 4ms std dev) and >50% shared variance.
	if vx < 4000*4000 || vy < 4000*4000 {
		return false
	}
	return 4*cov > vx+vy
}

// --- Tier-2 RouteCoordinator: Cross-Lane Correlation & QoS Rotation Trigger ---

// LaneSnapshot is passed into RouteCoordinator to compare sibling lanes.
type LaneSnapshot struct {
	LaneID        uint32
	Age           time.Duration
	LastAckAge    time.Duration
	OldestUnackAge time.Duration // age of oldest currently unacked packet (0 if none) -> prevents idle-wakeup false dead-lane kills!
	Active        bool
	Idle          bool // true when lane has sent nothing recently (prevents idle rotation churn!)
	IsV6          bool
	IsTCP         bool // true for REALITY / Fake-TCP heterogeneous rails
	DeadPTO       bool // true when lane hit >= 3xPTO blackhole without any returning ACK
	RetirePending bool // true while server is awaiting client replacement for this lane
	Bytes         uint64
	CC            *LaneCC
}

// RouteDecision describes cross-lane coordination outputs.
type RouteDecision struct {
	SharedBottleneck bool
	SharedQueue      bool // buffered shared queue detected via OWD covariance
	RecommendedFec   float64
	RotateLaneID     uint32 // non-zero if a degraded/QoS-throttled/bad-ECMP lane should rotate
	RotateDead       bool   // true if RotateLaneID is unresponsive/blackholed
	RotateQoS        bool   // true if RotateLaneID was rotated specifically due to stateful per-flow QoS throttle
	RotateECMP       bool   // true if RotateLaneID was rotated due to high-loss ECMP path hunting
	RotateAllLossy   bool   // true if all lanes are currently lossy and we are gently probing 1 worst lane
}

// Coordinate analyzes sibling rails together:
// 1) Correlated hard policer across >=50% lanes -> coordinate shared bottleneck cap.
// 2) Correlated buffered queue via OWD covariance -> smooth shared queue without stalling independent paths.
// 3) Per-direction ECMP divergence -> quarantine high-loss ECMP outliers, pin clean ~0%-loss winners,
//    and hunt bad ECMP lanes until all rails converge to clean paths!
// 4) Uncorrelated stateful per-flow QoS throttling -> leave healthy lanes at 100%, rotate throttled lane!
func Coordinate(lanes []LaneSnapshot, ceilingBps float64) RouteDecision {
	var dec RouteDecision
	active := make([]LaneSnapshot, 0, len(lanes))
	for _, l := range lanes {
		if l.Active && l.CC != nil {
			active = append(active, l)
		}
	}
	if len(active) == 0 {
		return dec
	}

	if len(active) == 1 {
		active[0].CC.AggCap = 0
		active[0].CC.Quarantined = false
		dec.RecommendedFec = active[0].CC.FecRatio
		return dec
	}

	losses := make([]float64, 0, len(active))
	policedCnt := 0
	queuedCnt := 0
	sumDeliv := 0.0
	bestBw := 0.0
	bestRTT4 := time.Duration(math.MaxInt64)
	bestRTT6 := time.Duration(math.MaxInt64)
	minLoss := 1.0
	hasProvenLoss := false
	cleanCount := 0

	for _, l := range active {
		c := l.CC
		q := c.EffectiveQueueDelay()
		el := c.EffectiveLoss()
		losses = append(losses, el)
		if !l.IsTCP && (c.FastDecided >= 10 || c.DeliveredBytes >= 16*1024) {
			hasProvenLoss = true
			if el < minLoss {
				minLoss = el
			}
		}
		if c.State == CCPolicerLock {
			policedCnt++
		}
		qThresh := max(25*time.Millisecond, c.MinRTT/4)
		if q >= qThresh {
			queuedCnt++
		}
		if c.LastDelivBW > 0 {
			sumDeliv += c.LastDelivBW
		} else {
			sumDeliv += c.BtlBw
		}
		if c.BtlBw > bestBw {
			bestBw = c.BtlBw
		}
		if c.SRTT > 0 {
			if l.IsV6 {
				if c.SRTT < bestRTT6 {
					bestRTT6 = c.SRTT
				}
			} else if c.SRTT < bestRTT4 {
				bestRTT4 = c.SRTT
			}
		}
	}

	if hasProvenLoss {
		for _, l := range active {
			if !l.IsTCP && (l.CC.FastDecided >= 10 || l.CC.DeliveredBytes >= 16*1024) && l.CC.EffectiveLoss() <= minLoss+0.05 {
				cleanCount++
			}
		}
	}

	// Mark lanes with SessionHighBw once aggregate session delivery/capacity proves >= 40 Mbps (5 MB/s)
	// across sibling lanes -> prevents individual lanes on 8-16 lane WAN pipes from falsely tripping
	// low-rate CCPolicerLock or false RotateQoS!
	sessionHighBw := sumDeliv >= 5*1e6
	for _, l := range active {
		if l.CC.SessionHighBw {
			sessionHighBw = true
			break
		}
	}
	if sessionHighBw {
		for _, l := range active {
			l.CC.SessionHighBw = true
		}
	}

	// Case 1: Correlated shared HARD POLICER across >= 50% of active lanes (minimum 2 lanes),
	// OR >= 2 policed lanes on a low-BW (<32 Mbps) link experiencing >= 25% average loss!
	activePolicedCnt := 0
	sumLoss := 0.0
	for _, l := range active {
		if l.CC.State == CCPolicerLock && !l.Idle {
			activePolicedCnt++
		}
		sumLoss += l.CC.EffectiveLoss()
	}
	avgLoss := sumLoss / float64(len(active))
	if activePolicedCnt >= 2 && (activePolicedCnt*2 >= len(active) || (!sessionHighBw && sumDeliv < 4*1e6 && avgLoss >= 0.25)) {
		dec.SharedBottleneck = true
		// Give 10% headroom when policed lanes are running clean (<3% loss) so CCPolicerLock can
		// climb smoothly up to the exact policer cap (e.g. 9.5 -> 10.4 Mbps) instead of getting trapped!
		maxPolLoss := 0.0
		for _, l := range active {
			if l.CC.LossRate > maxPolLoss {
				maxPolLoss = l.CC.LossRate
			}
		}
		headroom := 0.98
		if maxPolLoss < 0.03 {
			headroom = 1.10
		}
		// Always anchor shared policer cap on actual measured delivery (sumDeliv), NEVER stale pre-policer BtlBw!
		aggRef := sumDeliv
		if aggRef < float64(minLaneRateBytes*len(active)) {
			aggRef = float64(minLaneRateBytes * len(active))
		}
		aggTarget := min(ceilingBps, aggRef*headroom)
		perLane := max(float64(minLaneRateBytes), aggTarget/float64(len(active)))
		for _, l := range active {
			l.CC.AggCap = perLane
			l.CC.Quarantined = false
			if l.CC.State != CCPolicerLock {
				l.CC.State = CCPolicerLock
				l.CC.BtlBw = perLane
				l.CC.PacingRate = perLane
				l.CC.FecRatio = 0
				l.CC.RandomLoss = 0
			} else if l.CC.BtlBw > perLane*1.25 {
				l.CC.BtlBw = perLane
				l.CC.PacingRate = perLane
			}
		}
		dec.RecommendedFec = 0
		return dec
	}

	// Case 1b: Correlated shared BUFFERED QUEUE via pairwise forward OWD covariance.
	// Gently drain shared queue (-4%) instead of letting 8 lanes fight over 1 shallow router buffer!
	corrPairs := 0
	if queuedCnt >= 2 {
		for i := 0; i < len(active); i++ {
			for j := i + 1; j < len(active); j++ {
				if owdCorrelated(active[i].CC, active[j].CC) {
					corrPairs++
				}
			}
		}
	}
	if corrPairs >= max(1, len(active)/2) {
		dec.SharedQueue = true
	}

	// Case 1c: Quarantine ONLY persistently broken ECMP outlier lanes (smoothed LossRate >= 28%
	// AND low throughput vs best sibling) when genuinely clean (<12% loss) sibling paths exist!
	// Never quarantine a high-throughput lane on a transient FastLoss congestion burst!
	const quarantineRate = 192 * 1024 // tiny probe trickle while awaiting replacement
	sumCleanPace := 0.0
	cleanOrUnproven := 0
	for _, l := range active {
		c := l.CC
		el := c.EffectiveLoss()
		isOutlier := !l.IsTCP && hasProvenLoss && cleanCount >= 1 && minLoss < 0.12 &&
			(c.FastDecided >= 16 || c.DeliveredBytes >= 32*1024) &&
			(l.RetirePending || (c.LossRate >= 0.28 && el > minLoss+0.25 && el >= 0.38 && (bestBw <= 0 || c.LastDelivBW < bestBw*0.60)))
		c.Quarantined = isOutlier
		if isOutlier {
			c.AggCap = max(float64(minLaneRateBytes), quarantineRate)
		} else {
			sumCleanPace += c.PacingRate
			cleanOrUnproven++
		}
	}

	// Enforce process-wide ceilingBps proportionally across active non-quarantined lanes.
	scale := 1.0
	if ceilingBps > 0 && sumCleanPace > ceilingBps {
		scale = ceilingBps / sumCleanPace
	}
	if dec.SharedQueue {
		scale = min(scale, 0.96)
	}

	fecVals := make([]float64, 0, len(active))
	for _, l := range active {
		if l.CC.Quarantined {
			continue
		}
		if scale < 1.0 {
			l.CC.AggCap = max(float64(minLaneRateBytes), l.CC.PacingRate*scale)
		} else {
			l.CC.AggCap = 0
		}
		// Collect FecRatio over lanes that have actually observed packets (don't dilute with idle 0s!).
		if l.CC.FecRatio > 0 || l.CC.FastDecided >= 12 || l.CC.DeliveredBytes >= 32*1024 {
			fecVals = append(fecVals, l.CC.FecRatio)
		}
	}
	if len(fecVals) > 0 {
		// Use the 75th-percentile active-lane FEC ratio so a 15-25% loss mix is NEVER
		// under-protected below the Shannon threshold by 1-2 temporarily lower-loss lanes!
		sort.Float64s(fecVals)
		idx := (len(fecVals) * 3) / 4
		if idx >= len(fecVals) {
			idx = len(fecVals) - 1
		}
		dec.RecommendedFec = fecVals[idx]
	}
	if queuedCnt*4 >= len(active)*3 {
		dec.RecommendedFec = 0
	}

	// Case 2: Uncorrelated single-lane blackhole / severe bad-ECMP hunting / stateful per-flow QoS throttle.
	activeTxLanes := 0
	for _, l := range active {
		if l.CC.DeliveredBytes >= 96*1024 {
			activeTxLanes++
		}
	}
	worstScore := 0.0
	worstQoS := false
	worstECMP := false
	worstAllLossy := false
	for _, l := range active {
		if l.Age < 1200*time.Millisecond || l.IsTCP || l.RetirePending {
			continue
		}
		c := l.CC
		el := c.EffectiveLoss()
		score := 0.0
		isQoS := false
		isECMP := false
		isAllLossy := false

		if l.Idle {
			// NEVER rotate idle lanes! (Preserves warm BBR state & eliminates idle rotation storms!)
			continue
		} else if l.DeadPTO || (l.OldestUnackAge > max(3000*time.Millisecond, c.SRTT*8) && l.LastAckAge > max(3000*time.Millisecond, c.SRTT*8) && c.Inflight > 16*1024) {
			score = 10.0
		} else if hasProvenLoss && cleanCount >= 1 && minLoss < 0.12 && c.FastDecided >= 40 &&
			c.LossRate >= 0.30 && el > minLoss+0.30 && el >= 0.42 &&
			(bestBw <= 0 || c.LastDelivBW < bestBw*0.60) {
			// Severe ECMP loss outlier compared to an ACTUALLY clean sibling (<12% loss), verified
			// by smoothed round LossRate AND degraded throughput (never kills a healthy 85 Mbps lane
			// on a transient congestion burst!).
			score = 6.0 + el*2.0
			isECMP = true
		} else if activeTxLanes >= 2 && minLoss < 0.04 && c.RandomLoss < 0.03 && c.DeliveredBytes >= 256*1024 && l.Age >= 2500*time.Millisecond &&
			bestBw > 500*1024 && c.BtlBw < bestBw*0.30 && c.BtlBw <= 1100*1024 &&
			((c.State == CCPolicerLock && el < 0.10) || (c.HadCleanHighBw && c.LastDelivBW > 0 && c.LastDelivBW < bestBw*0.25 && c.LastDelivBW <= 500*1024 && c.prevDelivRate > 0 && c.prevDelivRate <= 700*1024)) {
			// Genuine stateful per-flow ISP QoS throttle (explicit CCPolicerLock <= 8.8 Mbps,
			// OR 2 consecutive rounds collapsed <= 4-5.6 Mbps — immune to single end-of-download tail samples!).
			score = 5.0 + (1.0 - c.BtlBw/bestBw)
			isQoS = true
		} else if activeTxLanes >= 2 && c.DeliveredBytes >= 256*1024 {
			famBestRTT := bestRTT4
			if l.IsV6 {
				famBestRTT = bestRTT6
			}
			if famBestRTT < time.Second && c.SRTT > famBestRTT*22/10+120*time.Millisecond {
				score = 2.0 + float64(c.SRTT-famBestRTT)/float64(time.Second)
				isECMP = true
			}
		} else if !c.SessionHighBw && minLoss < 0.04 && c.RandomLoss < 0.03 && bestBw < 700*1024 && c.HadCleanHighBw && c.DeliveredBytes >= 300*1024 && c.BtlBw < 700*1024 && c.State != CCStartup && l.Age > 2500*time.Millisecond {
			score = 4.0
			isQoS = true
		}
		// Severe all-lanes-lossy discovery probe: ONLY when ALL active lanes lose >=45%!
		if score == 0 && hasProvenLoss && minLoss >= 0.45 && len(active) >= 2 &&
			l.Age >= 8*time.Second && c.FastDecided >= 40 && el >= 0.48 {
			score = 1.5 + el
			isECMP = true
			isAllLossy = true
		}

		if score > worstScore {
			worstScore = score
			worstQoS = isQoS
			worstECMP = isECMP
			worstAllLossy = isAllLossy
			dec.RotateLaneID = l.LaneID
			dec.RotateDead = score >= 10.0
			dec.RotateQoS = worstQoS
			dec.RotateECMP = worstECMP
			dec.RotateAllLossy = worstAllLossy
		}
	}
	return dec
}
