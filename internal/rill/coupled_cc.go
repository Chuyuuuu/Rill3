package rill

import (
	"math"
	"sort"
	"sync"
	"time"
)

// 同一组路径共享发送速率。每次 ACK 累计交付，每轮根据实际发包、
// 交付增长和持续排队调整下一轮预算，保持各轮反馈连续。

// CCState represents the BottleneckGroup congestion control phase.
type CCState uint8

const (
	CCStartup CCState = iota
	CCDrain
	CCProbeBW
)

func (s CCState) String() string {
	switch s {
	case CCStartup:
		return "startup"
	case CCDrain:
		return "drain"
	case CCProbeBW:
		return "cruise"
	default:
		return "unknown"
	}
}

const (
	minGroupRateBytes = 64 * 1024 // 0.51 Mbps minimum group rate
	minPathRateBytes  = 24 * 1024 // 0.19 Mbps minimum per-path rate

	// 可控高丢包升级边界：仅在持续无排队高丢包（随机丢包 / 软 UDP 限速）下启用，
	// 严格限制线上发包倍率与边际交付门槛，防止无脑放大流量或拉高发包熵。
	highLossEnterThreshold   = 0.15 // 连续无排队丢包 >= 15% 才进入受控补偿态
	highLossMaxCompensate    = 0.50 // 基底丢包补偿上限 50%（对应 2.0x 巡航线速）
	highLossMaxProbeMult     = 2.25 // 高丢包探测硬顶：总发包不超过 peakDelivery 的 2.25x
	highLossMinMarginalYield = 0.28 // 软限速场景仅在新增发包边际交付 >= 28% 时允许继续上探
	highLossOverloadFloor    = 0.58 // 高丢包稳态下的短窗过载止损阈值（避免被 12ms 波动误斩）
)

// --- Windowed Delay Filters (Pure Forward OWD & MinRTT) ---

type MinRTTFilter struct {
	buckets [3]struct {
		val time.Duration
		at  time.Time
	}
	window time.Duration
}

func NewMinRTTFilter(window time.Duration) MinRTTFilter {
	if window <= 0 {
		window = 45 * time.Second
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

// MinSignedFilter tracks a 3-bucket windowed minimum of signed microsecond OWD samples
// (rx_mono - tx_mono); constant clock offset cancels cleanly upon subtraction.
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
		window = 45 * time.Second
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

// SentPktMeta records zero-allocation metadata per transmitted datagram on a path.
type SentPktMeta struct {
	PktNum  uint64
	SentAt  time.Time
	Bytes   int
	SymID   uint32 // 0 for non-reliable/repair/control-only packets
	Acked   bool
	Lost    bool
	train   uint16 // 同组连续发送的一段。只在相邻反馈之间比较，允许回绕。
	loss    lossEpoch
	service float64
}

// 只有仍然打开的窗口才允许把判丢改记为送达。短窗和整轮可独立结算。
type lossEpoch struct{ round, short uint32 }

// PathCC holds per-path telemetry (RTT, pure forward OWD, exact loss, inflight, pacing clock)
// while its target sending rate & inflight share are governed by its parent BottleneckGroup.
type PathCC struct {
	GroupID uint32
	State   CCState // Mirrored from parent GroupCC for telemetry / fallback checks

	// Assigned rate & inflight share (bytes/sec and bytes) from BottleneckGroup.
	PacingRate  float64
	groupShare  float64
	BtlBw       float64 // Measured path delivery rate (bytes/sec)
	Inflight    int64
	InflightCap int64
	NextSend    time.Time
	LastSentAt  time.Time

	// RTT & pure forward OWD.
	MinRTTFilter  MinRTTFilter
	MinRTT        time.Duration
	SRTT          time.Duration
	LatestRTT     time.Duration
	QueueDelay    time.Duration
	owdFilter     MinSignedFilter
	hasRxMono     bool
	lastRxMonoRaw uint32
	rxMonoBase    int64
	hasOWD        bool
	OneWayQueue   time.Duration

	// Exact per-path counters & loss estimators.
	DeliveredBytes uint64
	SentBytes      uint64
	LossRate       float64 // Smoothed per-interval loss
	FastLoss       float64 // Order-independent batch EWMA loss (converges in <1 RTT)
	FastDecided    int     // Total acked + lost packets decided on this path
	PeakCleanBW    float64 // Highest clean (<8% loss) delivery rate observed on this path (bytes/sec)
	HadCleanHighBw bool    // Distinguishes stateful per-5-tuple ISP QoS from bad ECMP draws

	// Per-path role flags managed by Elastic Path Fabric.
	TrialMode   bool // 5%-traffic ECMP trial path (never receives bulk flood before proving clean)
	Quarantined bool // High-loss ECMP outlier awaiting Make-Before-Break replacement

	// Recent interval accumulators (used for per-path health & UCB scoring).
	winStart      time.Time
	winAckBytes   uint64
	winAckPkts    int
	winLostPkts   int
	LastDelivBW   float64
	sentAccounted uint64
	queueFloor    time.Duration
	queueSampled  bool
	lossHistory   pathLossHistory
}

func NewPathCC(initialBps float64, now time.Time) *PathCC {
	if initialBps < minPathRateBytes {
		initialBps = minPathRateBytes
	}
	return &PathCC{
		State:        CCStartup,
		PacingRate:   initialBps,
		BtlBw:        initialBps,
		InflightCap:  int64(max(256*1024, min(4*1024*1024, initialBps*0.40))),
		NextSend:     now,
		MinRTTFilter: NewMinRTTFilter(45 * time.Second),
		owdFilter:    NewMinSignedFilter(45 * time.Second),
		winStart:     now,
	}
}

func (p *PathCC) EffectiveQueueDelay() time.Duration {
	if p.hasOWD {
		return p.OneWayQueue
	}
	return p.QueueDelay
}

func (p *PathCC) EffectiveLoss() float64 {
	if p == nil {
		return 0
	}
	if p.FastDecided < 6 {
		return p.LossRate
	}
	if p.LossRate == 0 {
		return p.FastLoss
	}
	return max(p.LossRate, p.FastLoss*0.85)
}

func (p *PathCC) EffectivePacingRate() float64 {
	if p.PacingRate <= 0 {
		return minPathRateBytes
	}
	return p.PacingRate
}

func (p *PathCC) CanSend() bool {
	return p.Inflight < p.InflightCap
}

// recordSent 只记账。按组借用额度时，提交后再设置共同的下次发送时刻。
func (p *PathCC) recordSent(now time.Time, wireBytes int) {
	p.LastSentAt = now
	p.Inflight += int64(wireBytes)
	p.SentBytes += uint64(wireBytes)
}

func (p *PathCC) OnPacketSent(now time.Time, wireBytes int) time.Time {
	p.recordSent(now, wireBytes)
	rate := p.EffectivePacingRate()
	pktDur := time.Duration(float64(wireBytes) / rate * float64(time.Second))
	// 只有持续供数时才补偿调度抖动。空闲后不借用等待期间的发包
	// 额度，避免各条路径同时把多个批次挤进第一次提交。
	oldest := now.Add(-min(maxAckDelay, flowletBurstPkts*pktDur))
	if p.NextSend.Before(oldest) {
		p.NextSend = now
	}
	p.NextSend = p.NextSend.Add(pktDur)
	return p.NextSend
}

// OnAckPacketOWD updates per-path RTT, pure forward OWD, and delivered byte counters.
func (p *PathCC) OnAckPacketOWD(now time.Time, meta *SentPktMeta, ackDelay time.Duration, isLargest bool, rxMonoUS uint32, txEpoch time.Time) {
	p.Inflight = max(0, p.Inflight-int64(meta.Bytes))
	p.DeliveredBytes += uint64(meta.Bytes)
	p.winAckBytes += uint64(meta.Bytes)
	p.winAckPkts++
	p.FastDecided++

	if isLargest && !meta.SentAt.IsZero() {
		rawRTT := now.Sub(meta.SentAt)
		if rawRTT > 0 && rawRTT < 5*time.Second {
			sample := rawRTT
			if ackDelay > 0 && ackDelay < rawRTT {
				adj := rawRTT - ackDelay
				if p.MinRTT == 0 || adj >= p.MinRTT {
					sample = adj
				}
			}
			p.LatestRTT = sample
			p.MinRTT = p.MinRTTFilter.Update(sample, now)
			if p.SRTT == 0 {
				p.SRTT = sample
			} else {
				p.SRTT = (7*p.SRTT + sample) / 8
			}
			if p.LatestRTT > p.MinRTT {
				p.QueueDelay = p.LatestRTT - p.MinRTT
			} else {
				p.QueueDelay = 0
			}

			if rxMonoUS != 0 && !txEpoch.IsZero() {
				if !p.hasRxMono {
					p.hasRxMono = true
					p.lastRxMonoRaw = rxMonoUS
					p.rxMonoBase = int64(rxMonoUS)
				} else {
					delta := int32(rxMonoUS - p.lastRxMonoRaw)
					p.rxMonoBase += int64(delta)
					p.lastRxMonoRaw = rxMonoUS
				}
				txUS := meta.SentAt.Sub(txEpoch).Microseconds()
				owdUS := p.rxMonoBase - txUS
				if minOWD, ok := p.owdFilter.Update(owdUS, now); ok {
					qUS := owdUS - minOWD
					if qUS < 0 {
						qUS = 0
					}
					p.hasOWD = true
					p.OneWayQueue = time.Duration(qUS) * time.Microsecond
				}
			}
			if !p.queueSampled || p.EffectiveQueueDelay() < p.queueFloor {
				p.queueFloor = p.EffectiveQueueDelay()
				p.queueSampled = true
			}
		}
	}
}

func (p *PathCC) OnPacketLost(meta *SentPktMeta) {
	p.Inflight = max(0, p.Inflight-int64(meta.Bytes))
	p.lossHistory.note(meta.PktNum, p.winLostPkts == 0, p.FastLoss)
	p.winLostPkts++
	p.FastDecided++
}

// ApplyBatchLoss updates order-independent batch EWMA loss over (acked, lost) decided in one ACK.
func (p *PathCC) ApplyBatchLoss(acked, lost int, now time.Time) {
	decided := acked + lost
	if decided <= 0 {
		return
	}
	batchLoss := float64(lost) / float64(decided)
	w := 1.0 - math.Pow(pathLossDecay, float64(decided))
	if p.winLostPkts != 0 {
		p.lossHistory.commit(decided, w)
	}
	p.FastLoss = p.FastLoss*(1.0-w) + batchLoss*w

	// Refresh per-path smoothed LossRate & LastDelivBW roughly every RTT.
	rtt := p.MinRTT
	if rtt < 30*time.Millisecond {
		rtt = 30 * time.Millisecond
	}
	elapsed := now.Sub(p.winStart)
	winDec := p.winAckPkts + p.winLostPkts
	if elapsed >= rtt && winDec >= 12 {
		if elapsed <= 2*time.Second {
			l := float64(p.winLostPkts) / float64(winDec)
			p.LossRate = 0.65*p.LossRate + 0.35*l
			deliv := float64(p.winAckBytes) / elapsed.Seconds()
			p.LastDelivBW = deliv
			if deliv > p.BtlBw*0.5 {
				p.BtlBw = 0.70*p.BtlBw + 0.30*deliv
			} else if deliv > 0 {
				p.BtlBw = 0.85*p.BtlBw + 0.15*deliv
			}
			if deliv >= 300*1024 && p.LossRate < 0.08 && p.DeliveredBytes >= 256*1024 {
				if deliv > p.PeakCleanBW {
					p.PeakCleanBW = deliv
				}
				p.HadCleanHighBw = true
			}
		}
		p.winStart = now
		p.winAckBytes = 0
		p.winAckPkts = 0
		p.winLostPkts = 0
	}
}

// GroupCC 只维护一套速率预算。常规调速保留在途反馈，检测到严重过载
// 后才隔离调整前的反馈。每条路径独立维护单调递增的发送字节数。
type GroupCC struct {
	ID                                    uint32
	IsV6, IsTCP                           bool
	State                                 CCState
	InitialRate, CeilingRate, TargetFloor float64
	Rate, CruiseRate                      float64
	LastDeliveredBps, LastSentBps         float64
	deliveryAt                            time.Time // 最近一次交付率所依据的 ACK 时间。
	submitted                             uint64    // 只累计成功提交的受控字节，不含短写后缀。
	BaseRandomLoss                        float64
	ProvenRandomLoss                      bool
	nonCongestLoss                        float64 // 无持续排队时观测到的滑动随机/软限速丢包基线
	highLossRounds                        int     // 连续无排队高丢包轮次（>=2 激活受控升级）

	// Per-group (EntryID, IfaceID, Family) QoS threshold learner & full-IP degradation state.
	QoSProf           *QoSProfiler
	PeakCleanGroupBW  float64       // Highest clean (!excess && !standing) group delivery rate observed
	Degraded          bool          // Proven group-wide / full-IP UDP degradation (RotateAllLossy/SyncProbe ineffective)
	DegradedSince     time.Time
	AllLossyNoGain    int           // Consecutive RotateAllLossy rotations with no meaningful loss improvement
	AllLossyCooldown  time.Duration // Exponential backoff for RotateAllLossy (6s -> 18s -> 36s -> ... -> 180s)
	pendingAllLossy   bool          // Waiting to score the replacement TrialMode lane after RotateAllLossy
	preAllLossyLoss   float64       // Loss baseline before RotateAllLossy
	SyncProbeCooldown time.Duration // Exponential backoff for synchronized-throttle probe rotation (10s -> 30s -> 90s -> 180s)
	SyncProbeNoGain   int           // Consecutive synchronized-throttle probe rotations with no gain
	pendingSyncProbe  bool          // Waiting to score replacement TrialMode lane after RotateSyncProbe
	preSyncProbeBW    float64       // Group/lane baseline delivery rate before RotateSyncProbe
	preSyncProbeBytes uint64        // Old lane total bytes when probe triggered
	preSyncProbeAge   time.Duration // Old lane age when probe triggered

	started, lastSent      time.Time
	train                  uint16
	feedbackValid          bool
	epoch                  lossEpoch
	reducedAt              time.Time
	horizon                time.Duration
	sample, prev           ackSample
	short                  ackSample
	gain, previousQueue    float64
	peakDelivery, peakWire float64
	recoverRate            float64 // 过载前实测交付量，只作为退峰后再次探测的上限。
	startupAdded           float64
	flatRounds             int
}

// 同一批已确认报文使用收、发两个时间跨度。ACK 压缩不能缩短发包跨度，
// 反方向的 ACK 稀疏也不能人为提高交付率。sent 是同时期真实发包量。
type ackSample struct {
	sent, delivered, dropped uint64
	train                    uint16
	interrupted              bool
	packets                  uint64
	lastDecision             time.Time
	sameSubmit               uint64
	elapsed                  time.Duration
	service                  float64
	firstSent, lastSent      time.Time
	coveredUntil             time.Time // 前一轮测量已覆盖的最晚提交时刻
	firstACK, lastACK        time.Time
}

// 分段只隔离短窗。长窗以反馈对应报文实际消耗的节奏预算判定供数，
// 保留完整的收发跨度，不把批次间的空档从带宽分母里剪掉。
func (a ackSample) usable(appLimited bool) bool {
	span := a.lastSent.Sub(a.firstSent)
	if span < maxAckDelay {
		return false
	}
	if !a.interrupted {
		return true
	}
	// 信息不足以支撑下一次最小探测时，保留上一轮容量。按服务
	// 时间计算，切段前后的速率改变不会错当成应用停发。
	return !appLimited && a.service*(1+maxProbeFraction) >= span.Seconds() &&
		a.lastACK.Sub(a.firstACK) >= maxAckDelay
}

// 同一次提交内的报文可能成批缺失。启动时，相邻判决若共享提交时刻，
// 只给一次损失证据。打散反馈仍可能高估独立样本数，不能解释成置信区间。
// 迟到确认只修正字节归属，不重复记账。排空和整轮控制仍按包更新。
func (g *GroupCC) noteStartupDecision(at time.Time) {
	if g.State != CCStartup {
		return
	}
	if g.sample.lastDecision == at && !at.IsZero() {
		g.sample.sameSubmit++
	}
	g.sample.lastDecision = at
}

func (a *ackSample) lossResolution() float64 {
	return 1 / math.Sqrt(float64(max(1, a.packets-a.sameSubmit)))
}

func (a ackSample) loss() float64 {
	return float64(a.dropped) / float64(max(1, a.delivered+a.dropped))
}

func (a ackSample) deliveryRate() float64 {
	span := max(a.lastSent.Sub(a.firstSent), a.lastACK.Sub(a.firstACK))
	if span <= 0 {
		return 0
	}
	return float64(a.delivered) / span.Seconds()
}

// 每轮至多在已交付的一个 BDP 上再探测一个 BDP。
const maxProbeFraction = 1.0

func NewGroupCC(id uint32, isV6, isTCP bool, initialMbps, ceilingMbps, targetFloorMbps float64, now time.Time) *GroupCC {
	initBps := max(float64(minGroupRateBytes), initialMbps*1e6/8)
	ceilBps := max(initBps, ceilingMbps*1e6/8)
	floorBps := min(ceilBps, max(0, targetFloorMbps*1e6/8))
	initBps = max(initBps, floorBps)
	return &GroupCC{
		ID: id, IsV6: isV6, IsTCP: isTCP, State: CCStartup,
		InitialRate: initBps, CeilingRate: ceilBps, TargetFloor: floorBps,
		Rate: initBps, CruiseRate: initBps, gain: maxProbeFraction,
		QoSProf:           NewQoSProfiler(laneByteRotateQuota, 0),
		AllLossyCooldown:  ecmpAllLossyCooldown,
		SyncProbeCooldown: syncProbeInitCooldown,
	}
}

// 记录这次发送占用的组预算，待反馈时还原发送时的服务速率。
func (g *GroupCC) serviceTime(bytes int) float64 {
	if g == nil || g.Rate <= 0 {
		return 0
	}
	return float64(bytes) / g.Rate
}

// 发送线程先预留包号，成功提交后才推进组时钟。超过整个 ACK 周期
// 没有提交数据，下一次反馈不应把等待应用或重传的空档计作持续发包。
func (g *GroupCC) nextTrain(now time.Time) uint16 {
	if g == nil {
		return 0
	}
	// 低速路径上，仅串行化一个报文便可能慢于延迟 ACK。
	gap := maxAckDelay
	if g.Rate > 0 && g.Rate*gap.Seconds() < MaxWireDatagram {
		gap += time.Duration(float64(MaxWireDatagram) / g.Rate * float64(time.Second))
	}
	if !g.lastSent.IsZero() && now.Sub(g.lastSent) > gap {
		return g.train + 1
	}
	return g.train
}

func (g *GroupCC) idle(now time.Time) bool {
	return g.horizon > 0 && now.Sub(g.lastSent) > 2*g.horizon
}

func (g *GroupCC) OnPacketSent(now time.Time) {
	g.train = g.nextTrain(now)
	// 无发送超过两个反馈周期，下一次交付重新起表。历史速率不因空闲衰减。
	if g.idle(now) {
		g.deliveryAt = time.Time{}
		g.started = time.Time{}
		g.recoverRate = 0
		if g.State == CCDrain {
			g.State = CCProbeBW
		}
		g.cancelStartupCredit()
		g.sample = ackSample{}
		g.prev = ackSample{}
		g.short = ackSample{}
		g.epoch.round++
		g.epoch.short++
		g.feedbackValid = false
		g.flatRounds = 0
		g.previousQueue = 0
	}
	g.lastSent = now
}

// 短窗仅采纳同一段发送的收、丢反馈。跨段的迟到确认仍释放在途量，
// 但不能把旧损失带入新短窗。整轮控制保留计数并标注供数间断。
func (g *GroupCC) sameTrain(meta *SentPktMeta) bool {
	if g.sample.packets == 0 {
		g.sample.train = meta.train
	} else if g.sample.train != meta.train {
		g.sample.interrupted = true
	}
	if !g.feedbackValid || int16(meta.train-g.short.train) > 0 {
		g.feedbackValid = true
		g.epoch.short++
		g.short = ackSample{train: meta.train}
	}
	return meta.train == g.short.train
}

func (g *GroupCC) OnAckPacket(now time.Time, meta *SentPktMeta) {
	if meta.SentAt.Before(g.reducedAt) {
		return
	}
	if g.started.IsZero() {
		g.started = now
	}
	if g.sameTrain(meta) {
		g.short.service += meta.service
		g.short.observe(now, meta)
	}
	g.sample.service += meta.service
	g.sample.observe(now, meta)
	g.noteStartupDecision(meta.SentAt)
}

func (a *ackSample) observe(now time.Time, meta *SentPktMeta) {
	if a.firstACK.IsZero() || now.Before(a.firstACK) {
		a.firstACK = now
	}
	if now.After(a.lastACK) {
		a.lastACK = now
	}
	if !meta.SentAt.IsZero() {
		if a.firstSent.IsZero() || meta.SentAt.Before(a.firstSent) {
			a.firstSent = meta.SentAt
		}
		if meta.SentAt.After(a.lastSent) {
			a.lastSent = meta.SentAt
		}
	}
	a.delivered += uint64(meta.Bytes)
	a.packets++
}

func (g *GroupCC) OnPacketLost(meta *SentPktMeta) {
	if meta.SentAt.Before(g.reducedAt) {
		return
	}
	if g.sameTrain(meta) {
		g.short.service += meta.service
		g.short.dropped += uint64(meta.Bytes)
		g.short.packets++
	}
	g.sample.service += meta.service
	g.sample.dropped += uint64(meta.Bytes)
	g.sample.packets++
	g.noteStartupDecision(meta.SentAt)
	meta.loss = g.epoch
}

// 迟到确认不再次释放在途字节，不用迟到样本更新 RTT。
func (g *GroupCC) onLateAck(now time.Time, meta *SentPktMeta) {
	if meta.SentAt.Before(g.reducedAt) {
		return
	}
	if meta.loss.round == g.epoch.round {
		g.sample.correctLoss(now, meta)
	}
	if meta.loss.short == g.epoch.short && meta.train == g.short.train {
		g.short.correctLoss(now, meta)
	}
}

func (a *ackSample) correctLoss(now time.Time, meta *SentPktMeta) {
	if a.dropped < uint64(meta.Bytes) || a.packets == 0 {
		return
	}
	a.dropped -= uint64(meta.Bytes)
	a.packets--
	a.observe(now, meta)
}

// highLossEscalated 仅在连续多轮无排队高丢包时返回真；真实队列拥塞会立即退出该模式。
func (g *GroupCC) highLossEscalated() bool {
	return g != nil && g.highLossRounds >= 2 && g.nonCongestLoss >= highLossEnterThreshold
}

// effectiveBaseLoss 返回当前轮用于判断超额丢包和巡航线速折算的基底丢包率。
func (g *GroupCC) effectiveBaseLoss() float64 {
	if g == nil {
		return 0
	}
	if g.highLossEscalated() {
		return max(g.BaseRandomLoss, min(g.nonCongestLoss, highLossMaxCompensate))
	}
	return g.BaseRandomLoss
}

// 当一批反馈中未送达的字节显著多于已送达字节时，旧峰值已不能
// 支持继续发送。按这批包的实际交付重设预算，丢弃调整前发出的
// 旧样本对下一轮的影响。路径确认与可靠重传仍照常逐包处理。
func (g *GroupCC) resetOnOverload(now time.Time) bool {
	a := g.short
	// 单个 RTT 内的交付可能先快后慢。按延迟 ACK 的时间尺度单独观察，
	// 让容量突降能在下一轮增加在途数据之前反映到发送预算。
	if a.lastACK.Sub(a.firstACK) < maxAckDelay {
		return false
	}
	// 当前短窗结束后仍保留最新段号，防止迟到旧反馈重开已经关闭的窗口。
	g.short = ackSample{train: a.train}
	g.epoch.short++
	// ACK 到达慢不能证明持续供数。单次短突发即使损失严重，也只做
	// 逐包恢复，不据此把后续请求的整组速率锁在排空态。
	if a.lastSent.Sub(a.firstSent) < maxAckDelay || a.dropped <= a.delivered || a.delivered == 0 {
		return false
	}
	// 样本包数过少（< 24）时 12ms 短窗二项方差极大，交由整轮 control 决策，避免窄带随机丢包触发误判崩盘。
	if a.packets < 24 {
		return false
	}
	// 在收、丢各半时，单包二项分布样本均值的标准差上限是
	// 1/(2√n)。取两倍作为探测余量。突发丢包相关，不能当作置信区间。
	resolution := 1 / math.Sqrt(float64(a.packets))
	escalated := g.highLossEscalated()
	overloadFloor := 0.5
	if escalated {
		overloadFloor = max(highLossOverloadFloor, min(g.nonCongestLoss, highLossMaxCompensate)+0.22)
	}
	if a.loss() <= overloadFloor+resolution {
		return false
	}
	measured := a.deliveryRate()
	if measured <= 0 || measured >= g.Rate {
		return false
	}
	// 短窗只负责止损，整轮才估计容量。取同一轮中已交付的证据，
	// 避免一个短窗覆盖掉更长的供数记录。若整轮也拥塞，退回短窗。
	anchor := min(g.Rate, max(g.peakDelivery, g.sample.deliveryRate()))
	if g.sample.packets > a.packets && g.horizon > 0 {
		coverage := min(1., max(a.lastSent.Sub(a.firstSent), a.lastACK.Sub(a.firstACK)).Seconds()/g.horizon.Seconds())
		recent := min(anchor, g.sample.deliveryRate())
		measured += max(0., recent-measured) * (1 - coverage)
	}
	target := measured * (1 + resolution)
	if escalated || (g.ProvenRandomLoss && g.BaseRandomLoss >= highLossEnterThreshold) {
		// 高丢包基底线路上止损时保留打折后的无排队随机丢包估计，使退速落在 C = G/(1-p_r) 而非裸 goodput。
		base := g.nonCongestLoss
		if !escalated || g.BaseRandomLoss > base {
			base = g.BaseRandomLoss
		}
		safeLoss := min(base*0.85, 0.40)
		target = measured * (1 + resolution) / (1 - safeLoss)
		g.nonCongestLoss = safeLoss
		g.BaseRandomLoss = min(g.BaseRandomLoss, safeLoss)
		g.ProvenRandomLoss = g.BaseRandomLoss > resolution || g.highLossEscalated()
	} else {
		g.BaseRandomLoss, g.ProvenRandomLoss = 0, false
	}
	g.Rate = min(g.Rate, max(g.TargetFloor, float64(minGroupRateBytes), target))
	// 若刚退速或仍在恢复窗口内再次过载，说明原 recoverRate 高于真实容量（硬限速桶/降容），
	// 不得继续保留陈旧高位作为下次瞬时弹跳目标。
	if g.State == CCDrain || (!g.reducedAt.IsZero() && g.horizon > 0 && now.Sub(g.reducedAt) < 4*g.horizon) {
		if g.recoverRate > 0 {
			g.recoverRate = min(g.recoverRate, g.Rate)
		}
	} else {
		g.recoverRate = max(g.recoverRate, anchor)
	}
	g.LastDeliveredBps = a.deliveryRate()
	g.deliveryAt = a.lastACK
	g.drain(now, measured, resolution)
	return true
}

// 降速前已发出的包仍可正常确认和补缺，但不能用于撤销这次降速。
func (g *GroupCC) drain(now time.Time, measured, resolution float64) {
	g.State, g.CruiseRate = CCDrain, g.Rate
	g.peakWire, g.peakDelivery = g.Rate, measured
	g.gain = resolution
	g.startupAdded, g.previousQueue, g.flatRounds = 0, 0, 0
	g.sample, g.prev, g.short = ackSample{}, ackSample{}, ackSample{train: g.short.train}
	g.epoch.round++
	g.epoch.short++
	g.started, g.reducedAt = time.Time{}, now
}

// 探测增量已在反馈中出现，且两轮损失率之差超过各自的采样分辨率，
// 按最近一次低负载时的交付比例折算可用线速。不能把丢失的增长
// 继续算作启动成功，也不能让降速前的反馈立即重开同一轮探测。
func (g *GroupCC) endStartup(now time.Time) bool {
	if g.State != CCStartup || g.sample.dropped == 0 || g.prev.packets == 0 {
		return false
	}
	p := g.prev.loss()
	if g.sample.loss() <= p || !g.sample.usable(false) {
		return false
	}
	prior, ok := g.prev.point(g.Rate)
	if !ok || g.sample.loss() <= p+prior.uncertainty {
		return false
	}
	x, ok := g.sample.point(g.Rate - g.startupAdded)
	if !ok || x.wire <= prior.wire*(1+x.uncertainty) ||
		g.sample.loss() <= p+g.prev.lossResolution()+g.sample.lossResolution() {
		return false
	}
	// 只在新增的线上字节中，缺失的份额多于交付的份额时结束启动。
	// 受控高丢包升级态下（无持续排队），放宽到边际交付低于 highLossMinMarginalYield 才止步。
	addedWire := x.wire - prior.wire
	delivered := x.good - prior.good
	missing := addedWire - delivered
	if g.highLossEscalated() {
		if delivered >= addedWire*highLossMinMarginalYield {
			return false
		}
	} else if delivered > missing {
		return false
	}
	measured := max(prior.good, x.good)
	compLoss := p
	if g.highLossEscalated() {
		compLoss = max(p, g.effectiveBaseLoss())
	}
	estimate := measured / (1 - min(compLoss, highLossMaxCompensate))
	if estimate >= g.Rate {
		return false
	}
	g.Rate = max(float64(minGroupRateBytes), g.TargetFloor, estimate)
	g.LastDeliveredBps = x.good
	g.deliveryAt = g.sample.lastACK
	g.drain(now, measured, x.uncertainty)
	return true
}

// 轮内按 ACK 暂借的启动额度只有整轮可测时才能保留。
// 断供、反馈压缩或进入空闲时，不能让未验证的增量逐轮累积。
func (g *GroupCC) cancelStartupCredit() {
	g.Rate -= g.startupAdded
	g.startupAdded = 0
}

func (g *GroupCC) Tick(now time.Time, paths []*PathCC, appLimited bool) {
	if len(paths) == 0 {
		return
	}
	if g.IsTCP {
		g.syncTCPPaths(now, paths, false)
		return
	}
	var minRTT, maxSRTT, feedbackRTT time.Duration
	for _, p := range paths {
		// 第一帧 ACK 是返回时钟的起点，在它之前发出的一个 BDP
		// 不属于这段发送窗口。随后只读取单调字节计数的增量。
		if !g.started.IsZero() && now.After(g.started) {
			g.sample.sent += p.SentBytes - p.sentAccounted
		}
		p.sentAccounted = p.SentBytes
		if p.Quarantined {
			continue
		}
		if p.MinRTT > 0 && (minRTT == 0 || p.MinRTT < minRTT) {
			minRTT = p.MinRTT
		}
		maxSRTT = max(maxSRTT, p.SRTT)
		// 降容时 SRTT 含有退速前的积压。只在恢复期允许新一轮
		// 反馈缩短决策周期，不改变在途预算、判丢或 PTO 的时钟。
		if !p.TrialMode && (g.State == CCDrain || g.recoverRate > g.Rate) {
			interval := p.SRTT
			if p.LatestRTT > 0 {
				interval = min(interval, max(p.MinRTT, p.LatestRTT))
			}
			feedbackRTT = max(feedbackRTT, interval)
		}
	}
	if maxSRTT == 0 {
		// 首个带 RTT 的 ACK 到来前保留接入时的预算。
		return
	}
	if minRTT == 0 {
		minRTT = maxSRTT
	}
	// 每个反馈周期至少覆盖一次延迟 ACK 的发出和下一次到达。
	if feedbackRTT == 0 {
		feedbackRTT = maxSRTT
	}
	g.horizon = max(feedbackRTT, 2*maxAckDelay)
	// 应用已断供且短窗发送量远低于当前节奏预算时，测到的是稀疏控制/尾包速率，
	// 不能据此触发过载重置覆盖整条链路的容量峰值。
	shortSpan := g.short.lastSent.Sub(g.short.firstSent)
	shortUnderfed := appLimited && g.short.service > 0 && shortSpan >= maxAckDelay &&
		g.short.service*(1+maxProbeFraction) < shortSpan.Seconds()
	if shortUnderfed && g.short.lastACK.Sub(g.short.firstACK) >= maxAckDelay {
		g.short = ackSample{train: g.short.train}
		g.epoch.short++
	}
	if (!shortUnderfed && g.resetOnOverload(now)) || (!appLimited && g.endStartup(now)) {
		g.distributeToPaths(paths, minRTT, maxSRTT)
		return
	}
	// 初始探测由 ACK 时钟推进。每交付一个包才可新增一个包的在途预算，
	// 一轮最多增加一个 BDP；小流收尾和空闲期不放大下一次突发。
	// 恢复复用启动的交付额度，不在排队时叠加第二份增量。
	recovering := g.recoverRate > g.Rate && g.State == CCProbeBW
	if (g.State == CCStartup || recovering) && !appLimited && g.previousQueue <= maxAckDelay.Seconds() {
		// 缺口只扣除对应的增长额度。单个丢包不应冻结整轮启动，
		// 但未交付的字节多于已交付字节时不得继续增长；
		// 无排队高丢包链路上（首轮无排队高丢包后即可按折算基底扣除），防止 15-45% 随机丢包拖慢启动爬坡。
		droppedEff := float64(g.sample.dropped)
		if g.highLossEscalated() {
			expected := float64(g.sample.delivered+g.sample.dropped) * min(g.nonCongestLoss, 0.40)
			droppedEff = max(0., droppedEff-expected)
		} else if g.highLossRounds >= 1 && g.nonCongestLoss >= highLossEnterThreshold {
			expected := float64(g.sample.delivered+g.sample.dropped) * min(g.nonCongestLoss*0.75, 0.35)
			droppedEff = max(0., droppedEff-expected)
		}
		positive := max(0., float64(g.sample.delivered)-droppedEff)
		credit := min(g.Rate-g.startupAdded, positive/g.horizon.Seconds())
		if credit > g.startupAdded {
			// 轮内的 ACK 增量和整轮增益共用一个上限，不能在上一轮
			// 尚未证实的探测速率上继续翻倍。
			ceiling := g.probeCeiling()
			if recovering {
				ceiling = min(ceiling, g.recoverRate)
			}
			add := min(max(0., ceiling-g.Rate), credit-g.startupAdded)
			g.Rate += add
			g.startupAdded += add
		}
	}
	if !g.started.IsZero() && now.Sub(g.started) >= g.horizon {
		// 只取本轮各路径持续存在的排队部分，避免单个抖动样本触发全组退速。
		var weightedQueue, weight float64
		for _, p := range paths {
			if p.queueSampled && !p.Quarantined && !p.TrialMode {
				weightedQueue += p.PacingRate * p.queueFloor.Seconds()
				weight += p.PacingRate
			}
			p.queueSampled = false
		}
		g.sample.elapsed = now.Sub(g.started)
		queue := weightedQueue / max(1, weight)
		var covered time.Time
		if g.sample.usable(appLimited) || (queue > maxAckDelay.Seconds() && g.sample.lastSent.Sub(g.sample.firstSent) >= maxAckDelay) {
			if !appLimited && !g.sample.interrupted && g.sample.lastACK.Sub(g.sample.firstACK) >= maxAckDelay {
				covered = g.sample.lastSent
			}
			g.control(g.sample, queue, minRTT.Seconds(), appLimited)
		} else {
			g.cancelStartupCredit()
		}
		g.startupAdded = 0
		g.sample = ackSample{coveredUntil: covered}
		g.epoch.round++
		g.started = now
	}
	g.distributeToPaths(paths, minRTT, maxSRTT)
}

func (g *GroupCC) probeCeiling() float64 {
	if g.peakDelivery == 0 {
		return g.CeilingRate
	}
	mult := 1 + maxProbeFraction
	if g.highLossEscalated() {
		mult = highLossMaxProbeMult
	}
	return min(g.CeilingRate, mult*g.peakDelivery)
}

// 一轮只形成一个同时包含线上负载和有效交付的观测点。不能用当前
// 目标替代历史发包速率，路径确认可能落后几个节奏调整周期。
type deliveryPoint struct {
	wire, good, budget, uncertainty float64
}

func (a ackSample) point(budget float64) (deliveryPoint, bool) {
	// 一轮 ACK 可能同时覆盖慢路的旧包和快路的新包。只扣除与上一轮
	// 重合的发送区间，计时至少覆盖整个反馈周期；断供或反馈压缩时
	// 仍使用原始跨度和实际消耗的服务时间，不向下一轮借增长额度。
	sent := a.lastSent.Sub(a.firstSent)
	if !a.interrupted && a.elapsed > 0 && a.service > 0 && a.coveredUntil.After(a.firstSent) && sent > a.elapsed {
		sent = max(a.elapsed, a.lastSent.Sub(a.coveredUntil))
	}
	span := max(sent, a.lastACK.Sub(a.firstACK))
	if a.delivered == 0 || a.packets == 0 || span < maxAckDelay || a.lastACK.Sub(a.firstACK) < maxAckDelay {
		return deliveryPoint{}, false
	}
	total := float64(a.delivered + a.dropped)
	if a.service > 0 {
		budget = total / a.service
	}
	// 批量发送、ACK 压缩或延迟判丢均不应让已交付速率超过该批服务预算。
	period := max(span.Seconds(), a.service)
	return deliveryPoint{
		wire: total / period, good: float64(a.delivered) / period,
		budget: budget, uncertainty: 1 / math.Sqrt(float64(a.packets)),
	}, true
}

func (g *GroupCC) control(a ackSample, queue, baseRTT float64, appLimited bool) {
	x, ok := a.point(g.Rate - g.startupAdded)
	if !ok || a.elapsed <= 0 {
		g.cancelStartupCredit()
		return
	}
	g.LastSentBps, g.LastDeliveredBps = float64(a.sent)/a.elapsed.Seconds(), x.good
	g.deliveryAt = a.lastACK
	// 窗口受限时，排队本身会拉长 ACK 跨度。低供给不能支撑加速，
	// 但两轮内均有持续排队时，仍须撤回探测。
	underfed := x.wire*(1+maxProbeFraction) < x.budget
	if underfed || appLimited {
		g.cancelStartupCredit()
		// 应用已断供且发送量明显不足时，测到的是供数速率。
		// 即使存在背景排队，也不能用它覆盖链路的容量估计。
		if underfed && appLimited {
			g.deliveryAt = time.Time{}
			return
		}
		if min(queue, g.previousQueue) > maxAckDelay.Seconds() {
			g.State = CCDrain
			g.Rate = max(float64(minGroupRateBytes), g.TargetFloor, min(g.Rate, x.wire))
		}
		g.previousQueue = queue
		return
	}
	prev, had := g.prev.point(x.budget)
	p, e := a.loss(), x.uncertainty
	rising := queue > g.previousQueue+maxAckDelay.Seconds()
	standing := min(queue, g.previousQueue) > maxAckDelay.Seconds()

	uncertainty := e + prev.uncertainty
	growing := !had || x.good > prev.good*(1+e)
	best := x.good > g.peakDelivery*(1+e)
	stalled := had && x.wire > prev.wire*(1+e) && !growing
	worse := had && p > g.prev.loss()+uncertainty
	// 只有增加负载仍得到同比交付，才把两轮共有的损失纳入线速折算。
	// 无排队时用平滑下行追踪替代单向 min 棘轮，防止偶然一轮低丢包永久锁低随机丢包基线。
	proportional := had && growing && !rising && !standing && x.wire > prev.wire*(1+e) && math.Abs(p-g.prev.loss()) <= uncertainty
	if proportional {
		g.BaseRandomLoss = max(g.BaseRandomLoss, min(p, g.prev.loss()))
	}
	if standing || rising {
		g.BaseRandomLoss = min(p, g.BaseRandomLoss)
	} else if p < g.BaseRandomLoss {
		g.BaseRandomLoss = 0.70*g.BaseRandomLoss + 0.30*p
	}

	// 可控高丢包基线追踪：持续排队（standing）立即清零退出高丢包态；单轮抖动（rising && !standing）
	// 仅温和回退 1 轮避免跨洋抖动瞬时打掉已证实的随机丢包底色。低速窄带（>= 12 包/RTT）连续两轮
	// 无排队高丢包同样可恢复升阶，且仅当发送低于历史峰值或交付维持峰值附近时允许 steadyOK，
	// 确保硬限速桶悬崖（x.wire >= peakDelivery 且 x.good << peakDelivery）绝不误升阶。
	if standing {
		g.highLossRounds = 0
		g.nonCongestLoss *= 0.5
	} else if rising {
		if g.highLossRounds > 0 {
			g.highLossRounds--
		}
		g.nonCongestLoss *= 0.85
	} else if p >= highLossEnterThreshold && a.packets >= 12 {
		steadyOK := (g.highLossEscalated() || x.good >= g.peakDelivery*(1-e) || x.wire < g.peakDelivery*(1-e)) &&
			x.wire <= prev.wire*(1+e) && !worse && x.good >= prev.good*(1-e)
		marginalOK := !had || steadyOK || proportional ||
			(growing && x.wire > prev.wire*(1+e) && (x.good-prev.good) >= highLossMinMarginalYield*(x.wire-prev.wire))
		if marginalOK {
			if g.highLossRounds < 8 {
				g.highLossRounds++
			}
			capped := min(p, highLossMaxCompensate)
			if g.nonCongestLoss == 0 {
				g.nonCongestLoss = capped
			} else {
				g.nonCongestLoss = 0.65*g.nonCongestLoss + 0.35*capped
			}
		} else if stalled || worse {
			floorRounds := 0
			if g.BaseRandomLoss >= highLossEnterThreshold {
				floorRounds = 2
			}
			if g.highLossRounds > floorRounds {
				g.highLossRounds--
			}
			if floorRounds == 0 {
				g.nonCongestLoss *= 0.85
			}
		}
	} else if p < highLossEnterThreshold*0.6 {
		if g.highLossRounds > 0 {
			g.highLossRounds--
		}
		g.nonCongestLoss = 0.5*g.nonCongestLoss + 0.5*p
	}

	effBase := g.effectiveBaseLoss()
	g.ProvenRandomLoss = g.BaseRandomLoss > e || g.highLossEscalated()
	// BBRv3 对齐：无排队时保留 2% 突发噪声容差，防止高速高包数下 1/sqrt(N) 趋近 1.5% 导致自然抖动误触发 CCDrain。
	lossMargin := e
	if !standing && !rising {
		lossMargin = max(e, 0.02)
	}
	excess := p > effBase+lossMargin

	if !excess && !standing && x.good > g.PeakCleanGroupBW {
		g.PeakCleanGroupBW = x.good
	}
	if best || g.peakDelivery == 0 {
		g.peakDelivery, g.peakWire = x.good, x.wire
		g.flatRounds = 0
	} else {
		if x.good >= g.peakDelivery*(1-e) && x.wire < g.peakWire {
			g.peakWire = x.wire
		}
		g.flatRounds++
	}
	// 连续降容才下移长时峰值。短时急降由独立的过载窗口立即处置。
	if had && excess && !growing && g.prev.loss() > effBase+prev.uncertainty &&
		max(x.good, prev.good) < g.peakDelivery*(1-e) {
		g.recoverRate = max(g.recoverRate, g.peakDelivery)
		g.peakDelivery, g.peakWire = max(x.good, prev.good), max(x.wire, prev.wire)
	}
	g.prev, g.previousQueue = a, queue
	g.CruiseRate = min(g.peakWire, g.peakDelivery/(1-effBase))
	if g.highLossEscalated() && !standing && !rising {
		g.CruiseRate = max(g.CruiseRate, g.peakDelivery/(1-effBase))
	}
	before := g.Rate
	// 不依赖地址、包数或业务长度。探测使用真实业务数据，
	// 常规模式下不超过 2x 交付，受控高丢包态下硬顶为 highLossMaxProbeMult (2.25x)。
	probeMult := 1 + maxProbeFraction
	if g.highLossEscalated() && !standing && !rising {
		probeMult = highLossMaxProbeMult
	}
	limit := min(g.probeCeiling(), x.good*probeMult)
	switch {
	case standing && best:
		// 排队仍未消退时可以记录新峰值，但不继续扩大发送预算。
		g.Rate = min(before-g.startupAdded, x.wire)
	case standing:
		g.State = CCDrain
		g.gain = e
		g.Rate = min(before, g.CruiseRate, x.wire)
		if rising && baseRTT > 0 {
			g.Rate *= baseRTT / (baseRTT + queue)
		}
	case (stalled || worse || rising) && excess && !best:
		// 只撤回无效增量，不能因相对历史峰值超额而追加探测。
		g.State = CCDrain
		g.gain = max(e, g.gain/2)
		g.Rate = min(before, g.CruiseRate*(1+e), x.good*(1+e)/(1-effBase))
	case rising || (g.State == CCDrain && x.budget > before*(1+uncertainty)):
		// 退速前的高负载反馈不允许用来撤销刚执行的退速。
	case g.recoverRate > before && !excess && limit > before:
		g.State = CCProbeBW
		g.Rate = min(g.recoverRate, limit)
		g.flatRounds = 0
	case g.State != CCStartup && proportional && !excess && (best || x.wire < g.CruiseRate):
		// 把新增负载中得到确认的部分作为下一轮可探索的比例。
		// 临近已知上限（已触发过退速且线速 >= 0.75*CruiseRate）时对齐 BBRv3 ProbeBW_UP (1.25x)，
		// 避免在硬限速桶边缘一步跃升 +70% 撞墙；低于已证实巡航速率时保持快速恢复。
		marginal := (x.good - prev.good*(1+e)) / (x.wire - prev.wire)
		if !g.reducedAt.IsZero() && x.wire >= g.CruiseRate*0.75 {
			g.gain = min(0.25, max(e, marginal))
		} else {
			g.gain = min(maxProbeFraction, max(e, 0.25, marginal))
		}
		g.Rate = min(limit, max(before, x.wire*(1+g.gain)))
		g.State = CCProbeBW
	case best && growing:
		// 以交付的增长率限制下一次探测。丢失增多时不外推旧的增益。
		if g.State == CCStartup && (!had || (!worse && x.wire > prev.wire*(1+e))) {
			g.gain = maxProbeFraction
		} else if !had {
			// 非启动态（过载重置或空闲重启后）：已触发过过载退速时用 BBRv3 风格 +25% 温和探测防撞限速桶，
			// 未过载过且尚在探索容量时用 +50% 加速爬坡。
			if !g.reducedAt.IsZero() {
				g.gain = min(maxProbeFraction, max(e, 0.25))
			} else {
				g.gain = min(maxProbeFraction, max(e, 0.50))
			}
		} else {
			g.gain = min(maxProbeFraction, max(e, x.good/prev.good-1))
		}
		g.Rate = min(limit, max(before, x.wire*(1+g.gain)))
	case excess && !growing && x.wire > g.CruiseRate*(1+uncertainty):
		g.State = CCProbeBW
		g.gain = max(e, g.gain/2)
		g.Rate = min(before, g.CruiseRate*(1+g.gain))
	case g.flatRounds >= 2 || (!excess && g.Rate < g.CruiseRate) ||
		(g.State == CCDrain && g.flatRounds >= 1 && !standing && !rising && !stalled && !worse):
		// 未形成明显斜率时，至少跨过测量分辨率；排空态后首轮无排队且不恶化时立即温和试探，
		// 避免初发过载压低后在纯随机丢包链路上多等额外 RTT 才能重新探测出随机丢包比例。
		g.State = CCProbeBW
		g.gain = min(maxProbeFraction, uncertainty)
		if !standing && !rising && !excess {
			if g.highLossEscalated() {
				g.gain = min(0.25, max(g.gain, 0.14))
			} else if g.Rate < g.CruiseRate {
				g.gain = min(maxProbeFraction, max(g.gain, 0.12))
			}
		}
		// 退速后只从本轮实际线速重新探索。旧巡航值可能已高于
		// 新容量，直接套用会在两者之间永久振荡。
		next := x.wire * (1 + g.gain)
		// 反馈异步时一轮可能只含上次增速前的一部分包。若没有
		// 排队和超额损失，不因这个旧批次撤回已获支持的预算。
		if !excess && !standing {
			next = max(next, min(before, g.CruiseRate))
		}
		g.Rate = min(limit, next)
		g.flatRounds = 0
	}
	g.Rate = max(float64(minGroupRateBytes), g.TargetFloor, min(g.probeCeiling(), g.Rate))
	if g.Rate >= g.recoverRate {
		g.recoverRate = 0
	}
}

// 只在组内分配一次线速。试用路径最多占一份均分预算，每 RTT
// 可获得一个 flowlet 的样本。隔离路径只保留一个探测报文。
func (g *GroupCC) distributeToPaths(paths []*PathCC, minRTT, maxSRTT time.Duration) {
	if len(paths) == 0 {
		return
	}
	budget := min(g.CeilingRate, g.Rate)
	rtt := max(maxSRTT, minRTT, maxAckDelay).Seconds()
	share := budget / float64(len(paths))
	available := budget
	var weights [maxActiveLanes * 2]float64
	var sum float64
	var confirmed uint64
	for _, p := range paths {
		if !p.Quarantined && !p.TrialMode {
			confirmed += p.DeliveredBytes
		}
	}
	// 用已确认流量逐步解锁一个初始带宽时延积，参考量是一个 ACK
	// 反馈周期可发送的字节数。没有交付记录时仍只有一个批次。
	progress := min(1., float64(confirmed)/(g.InitialRate*maxAckDelay.Seconds()))
	for i, p := range paths {
		if i >= len(weights) {
			break
		}
		p.State = g.State
		switch {
		case p.Quarantined:
			p.PacingRate = min(share, MinSafeDatagram/rtt)
		case p.TrialMode:
			p.PacingRate = min(share, flowletBurstPkts*MaxWireDatagram/rtt)
		default:
			// 按每单位线速能交付的比例分配预算，再折算持续排队的代价。
			weight := (1 - p.EffectiveLoss()) * rtt / (rtt + p.EffectiveQueueDelay().Seconds())
			weights[i] = max(weight, 1/float64(flowletBurstPkts))
			sum += weights[i]
			continue
		}
		available -= p.PacingRate
	}
	for i, p := range paths {
		if i >= len(weights) {
			break
		}
		if weights[i] > 0 {
			p.PacingRate = available * weights[i] / sum
		}
		// 排队会放大平滑 RTT，不能据此继续扩大在途上限。
		// 已测路径只留最小往返时延和对端延迟确认所需的空间。
		p.groupShare = p.PacingRate
		window := rtt
		if p.MinRTT > 0 {
			window = (p.MinRTT + maxAckDelay).Seconds()
			if el := p.EffectiveLoss(); el >= 0.10 && p.EffectiveQueueDelay() <= 2*maxAckDelay {
				// 高丢包且无排队时，丢包在等待 SACK/9/8*SRTT 判丢前仍计入在途字节；
				// 适度提供最多 0.85x MinRTT 的在途余量，防止 Pacer 假饿死（干净/排队链路零改动）。
				window += p.MinRTT.Seconds() * min(0.85, el*2.0)
			}
		}
		batch := int64(BatchMax * MaxWireDatagram)
		// 组内已证实交付高于初始速率时，为弹性扩容或轮换后的新路径继承已证实组 BDP，
		// 消除高速链路扩容后新路径 3-4 个 RTT 的在途饿死与 underfed 冻结。
		warmRate := max(g.InitialRate, g.peakDelivery)
		warm := int64(progress * min(1., warmRate/budget) * p.PacingRate * rtt)
		// 初始在途量与已返回的 ACK 是两类额度。若二者仅取较大值，
		// 第一轮确认只能替换旧包，无法支撑已获准的速率增长。
		credit := max(warm, batch) + int64(p.DeliveredBytes)
		p.InflightCap = min(credit, max(batch, int64(p.PacingRate*window)))
	}
}

func (g *GroupCC) syncTCPPaths(now time.Time, paths []*PathCC, coexistUDP bool) {
	for _, p := range paths {
		p.State = CCProbeBW
		rtt := p.MinRTT
		if rtt <= 0 {
			rtt = p.SRTT
		}
		if rtt < 30*time.Millisecond {
			rtt = 30 * time.Millisecond
		}
		elapsed := now.Sub(p.winStart)
		if elapsed >= max(rtt, 100*time.Millisecond) && p.winAckPkts >= 4 {
			if elapsed <= 3*time.Second {
				deliv := float64(p.winAckBytes) / elapsed.Seconds()
				firstSample := p.LastDelivBW == 0
				p.LastDelivBW = deliv
				if firstSample || p.BtlBw <= 0 {
					p.BtlBw = deliv
				} else if deliv > p.BtlBw*0.5 {
					p.BtlBw = 0.65*p.BtlBw + 0.35*deliv
				} else {
					p.BtlBw = 0.50*p.BtlBw + 0.50*deliv
				}
			}
			p.winStart = now
			p.winAckBytes = 0
			p.winAckPkts = 0
			p.winLostPkts = 0
		} else if elapsed >= 1500*time.Millisecond && p.Inflight > 0 && p.winAckPkts == 0 {
			// Stalled TCP rail with unacked bytes in Send-Q: decay estimate immediately so
			// scheduler stops pouring stream head packets into a congested/CUBIC-collapsed pipe.
			if p.LastDelivBW > float64(minPathRateBytes) {
				p.LastDelivBW *= 0.5
			} else {
				p.LastDelivBW = float64(minPathRateBytes)
			}
			if p.BtlBw > p.LastDelivBW {
				p.BtlBw = 0.5*p.BtlBw + 0.5*p.LastDelivBW
			}
			p.winStart = now
		}

		// Pace TCP proportional to measured delivery rather than blasting at full g.CeilingRate
		// (which otherwise steals flowlets ahead of fast UDP lanes and fills kernel TCP Send-Q).
		var pace float64
		if p.LastDelivBW > 0 {
			effBW := p.LastDelivBW
			if p.BtlBw > effBW {
				effBW = min(p.BtlBw, p.LastDelivBW*1.5)
			}
			pace = effBW * 1.35
		} else if coexistUDP {
			pace = min(g.InitialRate, 2*1e6)
		} else {
			pace = g.CeilingRate
		}
		p.PacingRate = max(float64(minPathRateBytes), min(g.CeilingRate, pace))

		rttSec := 0.15
		if p.SRTT > 0 {
			rttSec = max(0.03, p.SRTT.Seconds())
		}
		bw := p.LastDelivBW
		if bw <= 0 {
			bw = min(g.InitialRate, 2*1e6)
		}
		maxCap := 2.0 * 1024 * 1024
		minCap := 64.0 * 1024
		if coexistUDP {
			maxCap = 256 * 1024
			minCap = 32 * 1024
			if p.EffectiveQueueDelay() >= 80*time.Millisecond {
				maxCap = 64 * 1024
			}
		}
		p.InflightCap = int64(max(minCap, min(maxCap, bw*rttSec*1.25)))
	}
}

// --- Online Dynamic ISP QoS Threshold Learner (QoSProfiler) ---

const (
	minDynamicByteQuota = 512 << 10
	maxDynamicByteQuota = 32 << 20
	minDynamicTimeQuota = 3 * time.Second
	maxDynamicTimeQuota = 24 * time.Second
)

// QoSProfiler learns per-5-tuple stateful ISP throttling thresholds (bytes/age) and sets
// proactive Make-Before-Break rotation at 0.80x the median observed trigger point.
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
		q.byteQuota = min(maxDynamicByteQuota, max(minDynamicByteQuota, uint64(float64(med)*0.80)))
	}
	if len(q.timeSamples) >= 2 {
		cp := append([]time.Duration(nil), q.timeSamples...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		med := cp[len(cp)/2]
		q.timeQuota = min(maxDynamicTimeQuota, max(minDynamicTimeQuota, time.Duration(float64(med)*0.80)))
	}
}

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

func (q *QoSProfiler) Quotas() (uint64, time.Duration) {
	if q == nil {
		return maxDynamicByteQuota, maxDynamicTimeQuota
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.byteQuota, q.timeQuota
}

// QuotasWithJitter scales the learned byte and time quotas by factor (typically in [0.875, 1.0625]
// per lane, yielding ~0.70x..0.85x of median throttle trigger) and clamps to safe bounds so
// proactive rotations never emit a rigid fixed-byte/fixed-interval fingerprint.
func (q *QoSProfiler) QuotasWithJitter(factor float64) (uint64, time.Duration) {
	b, d := q.Quotas()
	if factor <= 0 {
		factor = 1.0
	}
	jb := uint64(float64(b) * factor)
	jb = min(maxDynamicByteQuota, max(minDynamicByteQuota, jb))
	jd := time.Duration(float64(d) * factor)
	jd = min(maxDynamicTimeQuota, max(minDynamicTimeQuota, jd))
	return jb, jd
}

func (q *QoSProfiler) HasObservedThrottle() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.byteSamples) > 0
}
