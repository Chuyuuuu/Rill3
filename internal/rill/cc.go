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
// - Sliding-window robust loss dispersion (median & MAD) to separate bursty random loss from policers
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
	DeliveredBytes   uint64
	DeliveredTime    time.Time
	flightFirstAckAt time.Time // first ACK arrival of current flight (fixes BBR first-flight 2x underestimate!)
	LastSentPkt      uint64
	AppLimitedUntil  uint64 // BBR RFC: packets <= AppLimitedUntil belong to an app-limited flight (never lower BtlBw!)
	Round            uint64
	RoundEndPkt      uint64
	bwFilter         BtlBwFilter

	// Startup plateau detection.
	startupFullBw   float64
	startupNoGrow   int
	lastPaceRaiseAt time.Time
	drainUntil      time.Time

	// ProbeBW, Elasticity (d(delivered)/d(sent)), and sliding-window robust loss dispersion.
	roundStart       time.Time
	roundAwaitingAck bool
	roundSentBytes   uint64
	roundAckBytes    uint64
	roundAckPkts     int
	roundLostPkts    int
	prevSentRate     float64
	prevDelivRate    float64
	prevLoss         float64
	probingUp        bool
	probeBaseBw      float64
	consecProbeGrow  int
	probeUntil       time.Time
	nextProbeAt      time.Time
	policerStrikes    int
	policerLossRounds int       // consecutive rounds with >=6% loss inside CCPolicerLock (escapes floor deadlock -> random loss!)
	policerGraceUntil time.Time // waits 1.5 RTT for pre-cut inflight & sibling shared-policer convergence before exit test

	// Set by Session's synchronized multi-lane shared cap-overflow probe / learned shared cap.
	capProbing bool
	capLocked  bool

	// Trial-before-trust promotion for newly joined replacement lanes on ECMP-divergent links.
	TrialMode    bool
	WarmTargetBw float64

	lossWin lossWindow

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
	minLaneRateBytes = 24 * 1024 // ~0.19 Mbps minimum per lane (allows 8 lanes to strictly obey a 10 Mbps shared cap!)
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
		MinRTTFilter:  NewMinRTTFilter(45 * time.Second),
		owdFilter:     NewMinSignedFilter(45 * time.Second),
		DeliveredTime: now,
		roundStart:    now,
		LastElastic:   1.0,
		InflightCap:   int64(max(256*1024, min(4*1024*1024, initBps*0.50))),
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

// ApplyBatchFastLoss replaces per-packet order-dependent FastLoss updates with an exact
// order-independent batch EWMA over (acked, lost) packets decided in one ACK frame.
// Prevents ack-then-loss processing from artificially spiking FastLoss to 60-80% at 20% loss!
func (c *LaneCC) ApplyBatchFastLoss(prevFast float64, acked, lost int) {
	decided := acked + lost
	if decided <= 0 {
		return
	}
	batchLoss := float64(lost) / float64(decided)
	w := 1.0 - math.Pow(0.95, float64(decided))
	c.FastLoss = prevFast*(1.0-w) + batchLoss*w
	c.maybePromoteTrial()
}

// OnPacketSent records transmission of a datagram and updates pacing deadline.
func (c *LaneCC) OnPacketSent(now time.Time, pktNum uint64, wireBytes int) time.Time {
	// Reset DeliveredTime whenever launching from idle (Inflight == 0 or gap > 250ms) so the
	// very first returning ACK never divides 45 KB by a multi-second idle pause and poisons BtlBw!
	if c.Inflight == 0 {
		c.DeliveredTime = now
		c.flightFirstAckAt = time.Time{}
	}
	// If lane woke up from an idle gap (>400ms), defer roundStart until first returning
	// ACK so idle/RTT time is NEVER included in delivRate = roundAckBytes / elapsed.
	// Idle-wakeup rate preservation: retain learned BtlBw across short pauses (<60s) so bursts launch at full speed.
	if !c.LastSentAt.IsZero() && now.Sub(c.LastSentAt) > 400*time.Millisecond {
		gap := now.Sub(c.LastSentAt)
		c.DeliveredTime = now
		c.flightFirstAckAt = time.Time{}
		c.roundAwaitingAck = true
		c.roundStart = now
		c.roundSentBytes = 0
		c.roundAckBytes = 0
		c.roundAckPkts = 0
		c.roundLostPkts = 0
		c.prevSentRate = 0
		c.prevDelivRate = 0
		if gap < 60*time.Second && c.BtlBw > c.InitialRate && c.State != CCPolicerLock && !c.capProbing && !c.capLocked {
			comp := 1.0 / (1.0 - min(c.RandomLoss, 0.48))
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
	if c.flightFirstAckAt.IsZero() {
		c.flightFirstAckAt = now
	}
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
	baseDelivTime := meta.DeliveredTime
	if !c.flightFirstAckAt.IsZero() && baseDelivTime.Before(c.flightFirstAckAt) {
		baseDelivTime = c.flightFirstAckAt
	}
	ackElapsed := now.Sub(baseDelivTime)
	minAckSpan := max(35*time.Millisecond, c.MinRTT/3)
	maxAckSpan := max(600*time.Millisecond, c.SRTT*3)
	if ackElapsed >= minAckSpan && ackElapsed <= maxAckSpan && c.DeliveredBytes > meta.DeliveredAtSnd {
		deliveredDelta := c.DeliveredBytes - meta.DeliveredAtSnd
		sampleBW := float64(deliveredDelta) / ackElapsed.Seconds()
		maxPhysical := min(c.CeilingRate*1.10, c.EffectivePacingRate()*1.12)
		if sampleBW > maxPhysical {
			sampleBW = maxPhysical
		}
		minBytes := uint64(32 * 1024)
		if c.BtlBw > 8*1e6 {
			minBytes = 64 * 1024
		}
		if sampleBW > 0 {
			if (!isAppLim && deliveredDelta >= minBytes) || sampleBW >= c.BtlBw {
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

const lossWindowSize = 16

// lossWindow keeps a fixed-size circular history of recent round loss fractions
// and computes zero-allocation robust location (sample median) and scale
// (Gaussian-consistent Median Absolute Deviation: 1.4826 * MAD).
type lossWindow struct {
	samples [lossWindowSize]float64
	cursor  int
	count   int
}

func (w *lossWindow) add(loss float64) {
	w.samples[w.cursor] = loss
	w.cursor = (w.cursor + 1) % lossWindowSize
	if w.count < lossWindowSize {
		w.count++
	}
}

func insertionSortFloat64(a []float64) {
	for i := 1; i < len(a); i++ {
		v := a[i]
		j := i - 1
		for j >= 0 && a[j] > v {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = v
	}
}

func sortedMedian(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	mid := n / 2
	if n%2 == 1 {
		return sorted[mid]
	}
	return 0.5 * (sorted[mid-1] + sorted[mid])
}

func (w *lossWindow) stats() (median, sigma float64, n int) {
	n = w.count
	if n == 0 {
		return 0, 0, 0
	}
	var vals [lossWindowSize]float64
	copy(vals[:n], w.samples[:n])
	insertionSortFloat64(vals[:n])
	median = sortedMedian(vals[:n])
	if n < 2 {
		return median, 0, n
	}
	var devs [lossWindowSize]float64
	for i := 0; i < n; i++ {
		devs[i] = math.Abs(vals[i] - median)
	}
	insertionSortFloat64(devs[:n])
	sigma = 1.4826 * sortedMedian(devs[:n])
	return median, sigma, n
}

func (c *LaneCC) recordLossRound(loss float64) {
	c.lossWin.add(loss)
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
	evalPeriod := max(45*time.Millisecond, min(260*time.Millisecond, rtt))
	elapsed := now.Sub(c.roundStart)
	if elapsed > max(1400*time.Millisecond, 6*evalPeriod) {
		c.roundStart = now
		c.roundSentBytes = 0
		c.roundAckBytes = 0
		c.roundAckPkts = 0
		c.roundLostPkts = 0
		return
	}
	minDecided := 24
	if c.State == CCStartup && c.startupFullBw == 0 {
		// Fast cold-start first startup tick: confirm 0-queue after 1/3 RTT of ACKs (~70ms)
		// instead of sitting at InitialRate for 2 full RTTs (400ms)!
		evalPeriod = max(45*time.Millisecond, rtt/3)
		minDecided = 16
	} else if elapsed >= 2*evalPeriod {
		minDecided = 10
	}
	if elapsed < evalPeriod || decided < minDecided {
		return
	}

	loss := float64(c.roundLostPkts) / float64(decided)
	sentRate := float64(c.roundSentBytes) / elapsed.Seconds()
	delivRate := float64(c.roundAckBytes) / elapsed.Seconds()
	effQ := c.EffectiveQueueDelay()
	// Physical router queue thresholds: cap qHigh at 40ms (peering buffers are 35-55ms deep even on
	// 200ms intercontinental links!) so CC catches congestion BEFORE tail-drop overflow!
	qHigh := min(40*time.Millisecond, max(22*time.Millisecond, c.MinRTT/5))
	qLow := min(18*time.Millisecond, max(10*time.Millisecond, c.MinRTT/12))

	// True BBR app-limited detection: if sender offered < 45% of its pacing rate with low queue
	// and normal WAN loss (interactive burst, webpage asset load, or download tail), the application
	// — not the network! — limited throughput; never evict warm BtlBw or exit Startup prematurely!
	if !appLimited && sentRate < c.EffectivePacingRate()*0.45 && effQ < qLow && loss < max(0.15, c.RandomLoss+0.08) {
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
		c.recordLossRound(loss)
	}

	// Compute delivery elasticity E = d(delivered)/d(sent) when we increased sending rate.
	elasticity := 1.0
	if c.prevSentRate > 0 && sentRate > c.prevSentRate*1.10 {
		dSent := sentRate - c.prevSentRate
		dDeliv := delivRate - c.prevDelivRate
		elasticity = dDeliv / dSent
		c.LastElastic = elasticity
	}

	// Dispersion-aware Hard Token-Bucket Policer & Bandwidth-Knee detection:
	// Combines robust sliding-window median/MAD dispersion with per-round binomial standard error so
	// 10-40% bursty international backbone loss NEVER falsely trips CCPolicerLock,
	// while cleanly distinguishing:
	//  (A) Clean hard policer (e.g. 10M uplink, RandomLoss < 4%) -> CCPolicerLock at cap with 0% FEC.
	//  (B) Lossy backbone + hard cap knee (e.g. 10% loss + 455M cap) -> lock cruise RIGHT at knee without
	//      inflating RandomLoss from overshoot drops or wiping out learned BtlBw!
	lossMed, lossSigma, lossN := c.lossWin.stats()
	binomSE := math.Sqrt(loss * (1.0 - loss) / float64(max(1, decided)))
	jumpMargin := max(0.08, 1.3*lossSigma+1.8*binomSE)

	driving := sentRate >= c.EffectivePacingRate()*0.60
	// Cap knee hit when pushing higher rate yielded flat marginal delivery (elasticity < 0.35)
	// AND jumped loss, OR when sustained saturated rate overshoots well past learned RandomLoss & median baseline
	// (e.g. 800M TX slamming into a 500M physical pipe -> 25-44% loss on a 4-10% WAN link!).
	// Guard with kneeCooldown (2*RTT) and never re-trigger while already stepping rate down!
	kneeAllowed := now.After(c.kneeCooldown) && (c.prevSentRate == 0 || sentRate >= c.prevSentRate*0.92)
	baseDeliv := max(0.30, 1.0-c.prevLoss)
	lossFloor := max(c.prevLoss, lossMed)
	kneeHit := kneeAllowed && !appLimited && driving && effQ < qHigh &&
		c.prevSentRate > 0 && sentRate > c.prevSentRate*1.10 &&
		((lossN >= 2 && elasticity < 0.30 && loss > lossFloor+max(0.06, jumpMargin*0.85) && loss >= 0.16) ||
			(elasticity < 0.25 && loss > lossFloor+max(0.10, jumpMargin) && loss >= 0.26) ||
			(lossN >= 2 && elasticity < baseDeliv*0.50 && loss > lossFloor+max(0.10, jumpMargin) && loss >= 0.24))
	if !kneeHit && kneeAllowed && !appLimited && sentRate >= c.EffectivePacingRate()*0.75 && effQ < qHigh && lossN >= 3 &&
		loss > max(c.RandomLoss+max(0.11, jumpMargin), lossMed+max(0.10, jumpMargin)) && loss >= 0.24 && delivRate > 0 &&
		sentRate > delivRate*(1.0/(1.0-min(c.RandomLoss, 0.55)))*1.25 {
		kneeHit = true
	}

	// Scale-invariant hard token-bucket policer detector (applies at ANY link speed, e.g. 10/50/200 Mbps).
	// Requires sustained traffic (>=96 KiB/round), zero standing queue, and flat non-growing delivery across
	// consecutive rounds (prevDelivRate > 0 && delivRate <= prevDelivRate*1.05): on random-loss links,
	// raising send rate increases delivery proportionally so CCPolicerLock never false-trips!
	policerCandidate := !c.ProvenRandomLoss && delivRate > 0 && c.roundSentBytes >= 96*1024
	flatDeliv := c.prevDelivRate > 0 && delivRate <= c.prevDelivRate*1.05
	// Require either a clean baseline (<4% RandomLoss) OR a cold-start policer cliff (<1 MiB, Round<=3)
	// across BOTH severePolicer branches so warm lanes on a 5-15% bursty international WAN trigger
	// kneeHit (which clamps pacing while preserving Stripe RLNC) instead of CCPolicerLock (0% FEC).
	cleanOrColdPolicer := c.RandomLoss < 0.04 || (c.Round <= 3 && c.DeliveredBytes < 1<<20)
	severePolicer := policerCandidate && !appLimited && driving && effQ < qLow && flatDeliv && cleanOrColdPolicer &&
		((loss >= 0.50 && sentRate > delivRate*2.0 &&
			(c.RandomLoss < 0.04 || (c.prevSentRate > 0 && sentRate > c.prevSentRate*1.15 && elasticity < 0.15 && loss > c.prevLoss+0.12))) ||
			(loss >= 0.35 && sentRate > delivRate*1.45 && c.prevSentRate > 0 && sentRate >= c.prevSentRate*1.08 && elasticity < 0.25))

	var policerHit bool
	if severePolicer {
		policerHit = true
	} else if policerCandidate && c.RandomLoss < 0.04 {
		// Require genuine rate-increase + flat-delivery elasticity proof (or >=30% flat-delivery cap).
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

	if c.capProbing {
		// Synchronized multi-lane shared cap probe active (in ANY CC state, including CCStartup!):
		// hold coordinator-assigned AggCap strictly with 0% FEC so startup gain never pollutes the probe.
		if c.AggCap > 0 {
			c.PacingRate = c.AggCap
		}
		c.FecRatio = 0
	} else if c.capLocked {
		// Session coordinator owns shared-cap rate and proven base random loss:
		// hold assigned AggCap without per-lane probingUp, RandomLoss creep, or CCPolicerLock churn.
		if c.AggCap > 0 {
			c.PacingRate = c.AggCap
		}
		c.probingUp = false
		c.consecProbeGrow = 0
		c.updateFecForRandomLoss()
	} else {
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
	// Bufferbloat tail-drop loss is congestion, NOT random backbone loss; however on a proven
	// random-loss WAN (median baseline >= 3%), never crush RandomLoss below the robust baseline floor!
	c.decayRandomLossOnQueue(0.55)
	c.State = CCDrain
			c.drainUntil = now.Add(max(140*time.Millisecond, rtt*2))
			drainBase := c.BtlBw
			if driving && delivRate > minLaneRateBytes && delivRate < drainBase {
				drainBase = delivRate
			}
			c.PacingRate = max(minLaneRateBytes, drainBase*drainGain)
			if c.RandomLoss < 0.015 {
				c.FecRatio = 0
			} else {
				c.updateFecForRandomLoss()
			}
		} else if !appLimited {
			if c.BtlBw >= c.startupFullBw*1.12 {
				c.startupFullBw = c.BtlBw
				c.startupNoGrow = 0
			} else if delivRate > 0 && c.AggCap == 0 && sentRate >= c.EffectivePacingRate()*0.68 &&
				(c.lastPaceRaiseAt.IsZero() || now.Sub(c.lastPaceRaiseAt) >= rtt) {
				// Only count a startup plateau round AFTER waiting a full RTT since our last pace raise
				// while actively saturating the lane (never exit startup prematurely at 27 Mbps!).
				c.startupNoGrow++
			}
			updateBaselineLoss(0.45)
			if c.startupNoGrow >= 3 || (effQ >= qLow && c.BtlBw >= c.InitialRate*1.5) {
				// Exit Startup cleanly into ProbeBW either on plateau OR once standing queue >= qLow (~16ms)
				// proves the physical pipe is already full (avoids 2x overshoot into tail-drop cliff!).
				c.State = CCProbeBW
				c.nextProbeAt = now.Add(max(250*time.Millisecond, 2*rtt))
				c.updateCruiseRate()
				c.updateFecForRandomLoss()
			} else {
				comp := 1.0 / (1.0 - min(c.RandomLoss, 0.48))
				sGain := 2.25 // brisk BBRv3 startup when queue is zero
				if effQ >= qLow/2 {
					sGain = 1.40
				} else if c.RandomLoss >= 0.15 {
					sGain = 2.05
				}
				newPace := min(c.CeilingRate, max(minLaneRateBytes, c.BtlBw*sGain*comp))
				if newPace >= c.PacingRate*1.12 {
					c.lastPaceRaiseAt = now
				}
				c.PacingRate = newPace
				c.updateFecForRandomLoss()
			}
		}

	case CCDrain:
		if !appLimited && driving && delivRate > minLaneRateBytes && delivRate < c.BtlBw*0.85 && effQ >= qLow {
			c.BtlBw = max(delivRate, c.BtlBw*0.75)
			c.bwFilter.Reset(c.BtlBw, c.Round)
		}
		if effQ >= qLow {
			c.decayRandomLossOnQueue(0.70)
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
			c.decayRandomLossOnQueue(0.55)
			c.State = CCDrain
			c.drainUntil = now.Add(max(140*time.Millisecond, rtt*2))
			c.probingUp = false
			c.consecProbeGrow = 0
			drainBase := c.BtlBw
			if driving && delivRate > minLaneRateBytes && delivRate < drainBase {
				drainBase = delivRate
			}
			c.PacingRate = max(minLaneRateBytes, drainBase*drainGain)
			if c.RandomLoss < 0.015 {
				c.FecRatio = 0
			} else {
				c.updateFecForRandomLoss()
			}
		} else {
			updateBaselineLoss(0.35)
			if c.probingUp && now.After(c.probeUntil) {
				c.probingUp = false
				baseBw := c.probeBaseBw
				if baseBw <= 0 {
					baseBw = c.BtlBw
				}
				observedBw := max(delivRate, c.BtlBw)
				if observedBw > baseBw*1.06 && effQ < qLow {
					c.BtlBw = max(c.BtlBw, delivRate)
					c.probeBaseBw = c.BtlBw
					c.probingUp = true
					if c.consecProbeGrow < 4 {
						c.consecProbeGrow++
					}
					c.probeUntil = now.Add(max(120*time.Millisecond, rtt*3/2))
				} else {
					if delivRate > c.BtlBw {
						c.BtlBw = delivRate
					}
					c.consecProbeGrow = 0
					waitMult := 4 * rtt
					if effQ < qLow/2 && (c.LossRate < 0.03 || (c.RandomLoss > 0.02 && loss <= c.RandomLoss+0.05)) {
						waitMult = rtt * 2
					}
					c.nextProbeAt = now.Add(max(220*time.Millisecond, waitMult))
				}
			} else if !c.probingUp && !appLimited && now.After(c.nextProbeAt) && effQ < qLow {
				c.probingUp = true
				c.probeBaseBw = c.BtlBw
				c.consecProbeGrow = 0
				// Hold probe-up for 1.75 RTT so packets sent at elevated rate actually cross the link
				// AND return as ACKs before evaluating growth!
				c.probeUntil = now.Add(max(120*time.Millisecond, rtt*7/4))
			}
			c.updateCruiseRate()
			c.updateFecForRandomLoss()
		}

	case CCPolicerLock:
		// Ironclad Policer vs Backbone-Random-Loss test:
		// Under a REAL hard token-bucket policer at C, cutting sendRate <= C makes loss collapse (~0%).
		// Under 10-45% backbone random loss, EITHER cutting sendRate leaves loss >= 6% with proportional
		// delivery drop, OR loss remains >= 6% for 2 consecutive rounds even after stepping down (escapes
		// any minLaneRateBytes floor deadlock cleanly!).
		if loss < 0.05 {
			c.policerLossRounds = 0
		} else if now.After(c.policerGraceUntil) && (!appLimited || decided >= 24) &&
			(driving || sentRate >= c.EffectivePacingRate()*0.25 || c.EffectivePacingRate() <= float64(minLaneRateBytes)*1.25) &&
			effQ < qLow && loss >= 0.06 {
			c.policerLossRounds++
			propDrop := c.prevSentRate > 0 && sentRate <= c.prevSentRate*0.86 &&
				c.prevDelivRate > 0 && delivRate < c.prevDelivRate*0.88
			if propDrop || c.policerLossRounds >= 2 {
				c.State = CCProbeBW
				c.ProvenRandomLoss = true
				c.policerStrikes = 0
				c.policerLossRounds = 0
				c.AggCap = 0
				c.RandomLoss = min(loss, 0.55)
				c.BtlBw = max(c.InitialRate, max(c.prevDelivRate, delivRate)/(1.0-min(loss, 0.55)))
				c.bwFilter.Reset(c.BtlBw, c.Round)
				c.probingUp = true
				c.probeUntil = now.Add(max(80*time.Millisecond, rtt))
				c.nextProbeAt = now.Add(max(240*time.Millisecond, rtt*2))
				c.updateCruiseRate()
				c.updateFecForRandomLoss()
				break
			}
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
	}

	// Update per-lane inflight BDP cap: anchor to true wire BDP = BtlBw/(1-RandomLoss) so
	// high-BDP WAN pipes stay 100% saturated while preventing single lanes from dumping 5+ MB
	// inflight and blowing a 110ms peering router queue!
	if !c.TrialMode {
		wireBw := c.BtlBw / (1.0 - min(c.RandomLoss, 0.48))
		effPace := c.EffectivePacingRate()
		refBw := min(effPace*1.05, max(c.BtlBw, wireBw))
		if refBw < effPace*0.75 {
			refBw = effPace * 0.75
		}
		if effQ >= qHigh && delivRate > minLaneRateBytes && delivRate < refBw {
			refBw = max(delivRate*1.15, c.BtlBw*0.65)
		}
		bdp := refBw * max(0.04, rtt.Seconds())
		gainCap := 1.85
		if c.State == CCStartup {
			gainCap = 2.10
		} else if c.State == CCDrain || c.capProbing {
			gainCap = 1.20
		} else if c.State == CCPolicerLock {
			gainCap = 1.50
		} else if effQ >= qHigh {
			gainCap = 1.35
		} else if c.State == CCProbeBW && c.LossRate < 0.04 {
			gainCap = 2.20
		}
		c.InflightCap = int64(max(128*1024, min(14*1024*1024, bdp*gainCap)))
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

func (c *LaneCC) decayRandomLossOnQueue(factor float64) {
	floor := 0.0
	if lossMed, _, lossN := c.lossWin.stats(); lossN >= 3 && lossMed >= 0.03 {
		floor = min(0.35, lossMed*0.75)
	}
	c.RandomLoss = max(floor, c.RandomLoss*factor)
	if c.RandomLoss < 0.01 {
		c.RandomLoss = 0
	}
}

func (c *LaneCC) enterPolicerLock(now time.Time, delivRate float64, rtt time.Duration) {
	c.State = CCPolicerLock
	c.probingUp = false
	c.policerLossRounds = 0
	// Snap directly to measured delivered rate (never retain stale pre-policer burst prevDelivRate!).
	if delivRate > 0 {
		c.BtlBw = max(float64(minLaneRateBytes), delivRate)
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
	// Cap random-loss pacing compensation at p<=48% (1.92x max) so zero-queue peering shapers
	// on 40%+ loss links NEVER enter a 60%->2.5x->720M->62% positive-feedback overflow spiral!
	comp := 1.0 / (1.0 - min(c.RandomLoss, 0.48))
	gain := 1.03
	if c.probingUp {
		if c.EffectiveQueueDelay() >= max(10*time.Millisecond, c.MinRTT/10) {
			// Mild queue present -> probe cautiously (+8..16%) without building bufferbloat.
			switch c.consecProbeGrow {
			case 0:
				gain = 1.08
			case 1:
				gain = 1.12
			default:
				gain = 1.16
			}
		} else if c.EffectiveQueueDelay() < 8*time.Millisecond && c.LossRate <= c.RandomLoss+0.05 {
			// Zero standing queue & steady baseline loss -> brisk ProbeBW ramp (+24..52%) for wide 600-1000M pipes
			// (guarded by session aggCeil = 1.25x whenever a shallow buffer has recently been seen!).
			switch c.consecProbeGrow {
			case 0:
				gain = 1.24
			case 1:
				gain = 1.38
			default:
				gain = 1.52
			}
		} else {
			// Light queue or mild excess loss -> probe cleanly (+16..32%) without queue blowups!
			switch c.consecProbeGrow {
			case 0:
				gain = 1.16
			case 1:
				gain = 1.24
			default:
				gain = 1.32
			}
		}
	}
	c.PacingRate = min(c.CeilingRate, max(minLaneRateBytes, c.BtlBw*gain*comp))
}

func (c *LaneCC) updateFecForRandomLoss() {
	if c.capProbing {
		c.FecRatio = 0
		return
	}
	eff := c.RandomLoss
	if !c.capLocked && c.State != CCPolicerLock && c.LossRate > eff {
		qHigh := min(40*time.Millisecond, max(22*time.Millisecond, c.MinRTT/5))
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
		c := active[0].CC
		c.Quarantined = false
		if c.capProbing || c.capLocked {
			if ceilingBps > 0 {
				c.AggCap = max(float64(minLaneRateBytes), ceilingBps)
			}
		} else if ceilingBps > 0 && c.PacingRate > ceilingBps {
			c.AggCap = max(float64(minLaneRateBytes), ceilingBps)
		} else {
			c.AggCap = 0
		}
		dec.RecommendedFec = c.FecRatio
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
		qThresh := min(24*time.Millisecond, max(14*time.Millisecond, c.MinRTT/10))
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
			// Require >= 40 decided packets (full statistical sample, never 10 lucky packets on a brand-new
			// rotated lane!) to count as a proven clean ECMP winner!
			if !l.IsTCP && (l.CC.FastDecided >= 40 || l.CC.DeliveredBytes >= 64*1024) && l.CC.EffectiveLoss() <= minLoss+0.05 {
				cleanCount++
			}
		}
	}

	// If any active lane already proved genuine backbone random loss (escaped CCPolicerLock),
	// propagate ProvenRandomLoss across siblings and release any lanes still stuck in CCPolicerLock
	// so Coordinate Case 1 never traps siblings in a low-rate 0%-FEC spiral (works at any bandwidth).
	anyProvenRandom := false
	for _, l := range active {
		if l.CC.ProvenRandomLoss {
			anyProvenRandom = true
			break
		}
	}
	if anyProvenRandom {
		for _, l := range active {
			l.CC.ProvenRandomLoss = true
			if l.CC.State == CCPolicerLock {
				l.CC.State = CCProbeBW
				l.CC.policerStrikes = 0
				l.CC.policerLossRounds = 0
				l.CC.AggCap = 0
				if l.CC.BtlBw < l.CC.InitialRate {
					l.CC.BtlBw = l.CC.InitialRate
					l.CC.bwFilter.Reset(l.CC.BtlBw, l.CC.Round)
				}
				l.CC.updateCruiseRate()
				l.CC.updateFecForRandomLoss()
			}
		}
	}

	// Case 1: Correlated shared HARD POLICER across >= 50% of active lanes (minimum 2 lanes).
	// Never engage if any lane proved genuine backbone random loss (sharedCap in Session handles
	// multi-lane shared hard caps cleanly without disabling Stripe RLNC on high-loss WANs!).
	activePolicedCnt := 0
	sumLoss := 0.0
	for _, l := range active {
		if l.CC.State == CCPolicerLock && !l.Idle {
			activePolicedCnt++
		}
		sumLoss += l.CC.EffectiveLoss()
	}
	avgLoss := sumLoss / float64(len(active))
	if !anyProvenRandom && activePolicedCnt >= 2 && activePolicedCnt*2 >= len(active) {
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

	// Also track provenMinLoss strictly across well-sampled lanes (>=40 decided pkts & smoothed LossRate)
	// both globally (for cross-family traffic quarantine) and per address family (for ECMP rotation,
	// so an entire congested IPv4 stack doesn't endlessly rotate against clean IPv6 siblings).
	provenMinLoss := 1.0
	provenCleanCount := 0
	provenMinLoss4, provenMinLoss6 := 1.0, 1.0
	provenClean4, provenClean6 := 0, 0
	for _, l := range active {
		c := l.CC
		if !l.IsTCP && c.FastDecided >= 40 && (c.LossRate > 0 || c.DeliveredBytes >= 64*1024) {
			el := c.EffectiveLoss()
			if el < provenMinLoss {
				provenMinLoss = el
			}
			if l.IsV6 {
				if el < provenMinLoss6 {
					provenMinLoss6 = el
				}
			} else if el < provenMinLoss4 {
				provenMinLoss4 = el
			}
		}
	}
	if provenMinLoss < 0.12 {
		for _, l := range active {
			c := l.CC
			if !l.IsTCP && c.FastDecided >= 40 && (c.LossRate > 0 || c.DeliveredBytes >= 64*1024) {
				el := c.EffectiveLoss()
				if el <= provenMinLoss+0.05 {
					provenCleanCount++
				}
				if l.IsV6 && provenMinLoss6 < 0.12 && el <= provenMinLoss6+0.05 {
					provenClean6++
				} else if !l.IsV6 && provenMinLoss4 < 0.12 && el <= provenMinLoss4+0.05 {
					provenClean4++
				}
			}
		}
	}

	// Case 1c: Quarantine ONLY persistently broken ECMP outlier lanes (smoothed LossRate >= 28%
	// AND low throughput vs best sibling) when genuinely proven clean (<12% loss, >=40 pkts) sibling paths exist!
	// On extreme >=30%-average-loss links, require >=2 proven clean lanes before quarantining siblings!
	const quarantineRate = 192 * 1024 // tiny probe trickle while awaiting replacement
	sumCleanPace := 0.0
	cleanOrUnproven := 0
	minCleanNeeded := 1
	if avgLoss >= 0.30 {
		minCleanNeeded = 2
	}
	for _, l := range active {
		c := l.CC
		el := c.EffectiveLoss()
		isOutlier := !l.IsTCP && provenCleanCount >= minCleanNeeded && provenMinLoss < 0.12 &&
			(c.FastDecided >= 40 || c.DeliveredBytes >= 64*1024) &&
			(l.RetirePending || (c.LossRate >= 0.28 && el > provenMinLoss+0.25 && el >= 0.38 && (bestBw <= 0 || c.LastDelivBW < bestBw*0.60)))
		c.Quarantined = isOutlier
		if isOutlier {
			c.AggCap = max(float64(minLaneRateBytes), quarantineRate)
		} else {
			sumCleanPace += c.PacingRate
			cleanOrUnproven++
		}
	}

	// Enforce process-wide ceilingBps proportionally across active non-quarantined lanes,
	// with a per-lane anti-hog cap (<=1.85x fair share when >=4 lanes share a ceiling) so no single
	// lane can spike to 215 Mbps and blow a 110ms per-flow router queue while siblings cruise smoothly!
	maxFairLane := 0.0
	if ceilingBps > 0 && cleanOrUnproven >= 4 {
		maxFairLane = (ceilingBps / float64(cleanOrUnproven)) * 1.85
		sumCleanPace = 0
		for _, l := range active {
			if !l.CC.Quarantined {
				p := l.CC.PacingRate
				if p > maxFairLane {
					p = maxFairLane
				}
				sumCleanPace += p
			}
		}
	}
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
		effP := l.CC.PacingRate
		capped := false
		if maxFairLane > 0 && effP > maxFairLane {
			effP = maxFairLane
			capped = true
		}
		if l.CC.capProbing || l.CC.capLocked {
			// Preserve coordinator-owned shared-cap AggCap strictly (never wipe to 0 when sumPace == ceilingBps!).
			if ceilingBps > 0 && cleanOrUnproven > 0 {
				fairCap := ceilingBps / float64(cleanOrUnproven)
				l.CC.AggCap = max(float64(minLaneRateBytes), min(effP*scale, fairCap))
			}
		} else if scale < 1.0 || capped {
			l.CC.AggCap = max(float64(minLaneRateBytes), effP*scale)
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
		// On clean buffered links, drop FEC to 0 while draining; on links with proven backbone
		// random loss (>=5%), keep baseline RandomLoss FEC so draining never causes HARQ storms!
		sumRL := 0.0
		for _, l := range active {
			sumRL += l.CC.RandomLoss
		}
		if sumRL/float64(len(active)) < 0.025 {
			dec.RecommendedFec = 0
		}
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

		famClean, famMinLoss := provenClean4, provenMinLoss4
		if l.IsV6 {
			famClean, famMinLoss = provenClean6, provenMinLoss6
		}
		if l.Idle {
			// NEVER rotate idle lanes! (Preserves warm BBR state & eliminates idle rotation storms!)
			continue
		} else if l.DeadPTO || (l.OldestUnackAge > max(3000*time.Millisecond, c.SRTT*8) && l.LastAckAge > max(3000*time.Millisecond, c.SRTT*8) && c.Inflight > 16*1024) {
			score = 10.0
		} else if famClean >= minCleanNeeded && famMinLoss < 0.12 && c.FastDecided >= 40 &&
			c.State != CCDrain && c.LossRate >= 0.30 && el > famMinLoss+0.30 && el >= 0.42 &&
			(bestBw <= 0 || c.LastDelivBW < bestBw*0.60) {
			// Severe same-family ECMP loss outlier compared to proven clean same-family sibling(s) (<12% loss),
			// verified by smoothed round LossRate AND degraded throughput.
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
		// Severe all-lanes-lossy discovery probe: ONLY when ALL active lanes lose >=45%
		// and loss is NOT caused by a shared bottleneck policer.
		if score == 0 && hasProvenLoss && minLoss >= 0.45 && len(active) >= 2 &&
			!dec.SharedBottleneck && activePolicedCnt == 0 &&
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
