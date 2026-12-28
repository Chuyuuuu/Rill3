package rill

import (
	"math"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

const (
	StripeMaxK            = 64 // 64-pkt L2-cache-resident (93 KiB) disjoint stripes + 4-way SIMD
	StripeFastMaxK        = 48
	StripeTxRingSize      = 512 // ring index capacity (pooled blocks -> 0 RAM when idle)
	StripeRxRingSize      = 512
	StripeMaxBulkInflight = 320 // ~28 MiB max unacked bulk stripes (strictly < 32 MiB streamMaxInOO -> zero OOO deadlock)
	StripeMaxFastInflight = 64
	StripeMaxNacks        = 16
	StripeMaxRepairs      = 80 // unified repair cap across fast and bulk tracks (prevents extreme-loss wire amplification)
	StripeFlagFast        = 1 << 0
	StripeFlagSkip        = 1 << 1 // signals stripe retired/rescued via ARQ so receiver advances cumDone immediately
	StripeFlagLast        = 1 << 7
	StripeMissUnknown     = 255
)

// StripeNack reports an incomplete stripe and exact number of additional linearly independent
// RLNC repair symbols needed to decode it (255 means stripe count K is not yet known).
type StripeNack struct {
	StripeID uint32
	Missing  uint8
}

type stripeBlock struct {
	lens  [StripeMaxK]uint16
	slots [StripeMaxK][fecSlotSize]byte // [origLen:2 || body]
}

var stripeBlockPool = sync.Pool{New: func() any { return new(stripeBlock) }}

func getStripeBlock() *stripeBlock {
	b := stripeBlockPool.Get().(*stripeBlock)
	clear(b.lens[:])
	return b
}

func putStripeBlock(b *stripeBlock) {
	if b != nil {
		stripeBlockPool.Put(b)
	}
}

// CalcStripeRepairs computes tail-sized first-shot RLNC repair count for a disjoint stripe
// of K source symbols over packet loss probability p (tail-safe default).
func CalcStripeRepairs(k int, loss float64, fast bool) int {
	return CalcStripeRepairsZone(k, loss, fast, true)
}

// CalcStripeRepairsZone implements Shannon-optimal rateless two-zone repair sizing using
// clean standard-normal quantiles:
//   - Body stripes (!tailZone): z=0.50 (Φ(0.50) ≈ 69.1% 0-RTT solve on K=64; adds only ~1
//     symbol over Shannon expectation while avoiding the 50% HARQ stall cliff of z=0).
//   - Tail stripes (tailZone / k<=16 / stream FIN): z=2.00 (2σ ≈ 97.7% 0-RTT solve across the
//     dynamic 1-BDP tail zone so end-of-stream HARQ stalls stay rare at <1% bulk wire).
//   - Interactive fast track (fast): z=2.33 (≈99.0% 1-RTT completion on tiny interactive bursts).
func CalcStripeRepairsZone(k int, loss float64, fast bool, tailZone bool) int {
	if k <= 0 || loss < 0.004 {
		return 0
	}
	p := min(loss, 0.48)
	q := 1.0 - p
	z := 0.50 // Φ(0.50) ≈ 69.1% 0-RTT solve on K=64 bulk body: minimal wire without 50% HARQ stall cliff
	if fast {
		z = 2.33 // ~99.0% 1-RTT interactive completion
		if p >= 0.40 {
			z = 2.00
		}
	} else if k <= 16 || tailZone {
		z = 2.00 // 2σ (~97.7% 0-RTT completion across dynamic 1-BDP tail zone & partial tail stripes)
	}
	meanN := float64(k) / q
	sigma := math.Sqrt(meanN * p * q)
	need := (meanN - float64(k)) + z*sigma/q
	r := int(math.Ceil(need))
	if r < 1 {
		r = 1
	}
	maxR := min(StripeMaxRepairs, max(k+k/4, 8))
	if !fast && p < 0.30 {
		// Guard low/moderate-loss bulk transfers from overshoot spikes.
		capBulk := max(2, (k*75+99)/100)
		if maxR > capBulk {
			maxR = capBulk
		}
	}
	if r > maxR {
		r = maxR
	}
	return r
}

// CalcHarqTopUp computes how many fresh linearly independent repair symbols to emit
// when receiver reports missing symbols on a stripe over loss probability p.
// Uses continuous binomial sizing anchored to missing/(1-p) so clean/low-loss links
// send exact missing symbols while lossy links heal in 1 HARQ RTT without wire bloat.
func CalcHarqTopUp(missing int, stripeCount int, loss float64, fast bool) int {
	if missing == StripeMissUnknown {
		missing = stripeCount
	}
	if missing <= 0 {
		return 0
	}
	p := min(max(loss, 0.005), 0.52)
	q := 1.0 - p
	mean := float64(missing) / q
	sigma := math.Sqrt(mean * p * q)
	z := 1.64 // Φ(1.64) ≈ 95% 1-HARQ-RTT completion (exact 1-for-1 on clean links, avoids 2-RTT stalls)
	n := int(math.Floor(mean + z*sigma/q + 0.5))
	if n < missing {
		n = missing
	}
	if n > StripeMaxRepairs {
		n = StripeMaxRepairs
	}
	return n
}

// --- Disjoint-Generation Stripe RLNC Encoder ---

type txStripe struct {
	stripeID     uint32
	count        uint8
	closed       bool
	acked        bool
	maxLen       int
	seed         uint16
	lastSentAt   time.Time
	lastHarqAt   time.Time
	repairsSent  int
	ptoCount     int
	block        *stripeBlock
}

// StripeEncoder groups outgoing frames into disjoint fixed-generation stripes (up to maxK)
// with zero cross-stripe equation growth, pooled block memory, 4-way AVX2 multi-repair encoding,
// and sender-side stripe PTO safety fallback.
type StripeEncoder struct {
	maxK          int
	fast          bool
	nextStripeID  uint32
	oldestUnacked uint32
	cur           *txStripe
	ring          [StripeTxRingSize]txStripe
	skippedRing   [64]uint32
	skippedIdx    int
	inflight      atomic.Int32
	repairBuf     [4][fecSlotSize]byte
}

func NewStripeEncoder(maxK int, fast bool) *StripeEncoder {
	if maxK <= 0 || maxK > StripeMaxK {
		maxK = StripeMaxK
	}
	return &StripeEncoder{
		maxK:          maxK,
		fast:          fast,
		nextStripeID:  1,
		oldestUnacked: 1,
	}
}

// CanAccept reports whether the encoder has free inflight budget (bounds RAM and prevents
// stream out-of-order buffer overflow while keeping 500 Mbps x 200ms pipes 100% saturated).
func (e *StripeEncoder) CanAccept() bool {
	limit := uint32(StripeMaxBulkInflight)
	if e.fast {
		limit = StripeMaxFastInflight
	}
	return e.nextStripeID-e.oldestUnacked < limit
}

// InflightStripes returns the number of unacknowledged stripes currently retained for HARQ (race-safe).
func (e *StripeEncoder) InflightStripes() int {
	return int(e.inflight.Load())
}

func (e *StripeEncoder) syncInflight() {
	if e.nextStripeID <= e.oldestUnacked {
		e.inflight.Store(0)
	} else {
		e.inflight.Store(int32(e.nextStripeID - e.oldestUnacked))
	}
}

// AddSource appends an inner frame payload into the current disjoint stripe.
// Returns (stripeID, idx, isLast, closedStripeID). When isLast is true, closedStripeID == stripeID
// is sealed and ready for immediate batch RLNC repair emission!
func (e *StripeEncoder) AddSource(body []byte, forceClose bool, now time.Time) (stripeID uint32, idx uint8, isLast bool, closedStripe uint32) {
	if e.cur == nil {
		sid := e.nextStripeID
		e.nextStripeID++
		st := &e.ring[sid%StripeTxRingSize]
		if st.block != nil {
			putStripeBlock(st.block)
		}
		*st = txStripe{
			stripeID:   sid,
			seed:       uint16((sid*37)%65000) + 1,
			lastSentAt: now,
			block:      getStripeBlock(),
		}
		e.cur = st
		e.syncInflight()
	}
	st := e.cur
	idx = st.count
	encLen := 2 + len(body)
	be.PutUint16(st.block.slots[idx][:2], uint16(len(body)))
	copy(st.block.slots[idx][2:], body)
	st.block.lens[idx] = uint16(encLen)
	if encLen > st.maxLen {
		st.maxLen = encLen
	}
	st.count++
	st.lastSentAt = now
	stripeID = st.stripeID
	if int(st.count) >= e.maxK || forceClose {
		st.closed = true
		isLast = true
		closedStripe = st.stripeID
		e.cur = nil
	}
	return stripeID, idx, isLast, closedStripe
}

// HasOpenPartial reports whether an unclosed stripe has pending sources waiting for tail flush.
func (e *StripeEncoder) HasOpenPartial() (uint32, time.Time, bool) {
	if e.cur == nil || e.cur.count == 0 {
		return 0, time.Time{}, false
	}
	return e.cur.stripeID, e.cur.lastSentAt, true
}

// CloseOpen seals the currently open partial stripe so its tail repairs can be emitted immediately.
func (e *StripeEncoder) CloseOpen(now time.Time) (stripeID uint32, count uint8, ok bool) {
	if e.cur == nil || e.cur.count == 0 {
		return 0, 0, false
	}
	st := e.cur
	st.closed = true
	st.lastSentAt = now
	e.cur = nil
	return st.stripeID, st.count, true
}

// StripeCount returns the source count K of a live closed stripe in the ring.
func (e *StripeEncoder) StripeCount(stripeID uint32) (int, bool) {
	if stripeID == 0 || stripeID < e.oldestUnacked || stripeID >= e.nextStripeID {
		return 0, false
	}
	st := &e.ring[stripeID%StripeTxRingSize]
	if st.stripeID != stripeID || !st.closed || st.acked || st.block == nil {
		return 0, false
	}
	return int(st.count), true
}

// StripeMaxLen returns the maximum encoded symbol length (2 + innerLen) of stripeID.
func (e *StripeEncoder) StripeMaxLen(stripeID uint32) int {
	if stripeID == 0 || stripeID < e.oldestUnacked || stripeID >= e.nextStripeID {
		return 0
	}
	st := &e.ring[stripeID%StripeTxRingSize]
	if st.stripeID != stripeID || !st.closed || st.acked || st.block == nil {
		return 0
	}
	return st.maxLen
}

// AckCum marks every stripe <= cumDone as completed by the peer and returns their buffers to the pool!
func (e *StripeEncoder) AckCum(cumDone uint32) {
	if cumDone == 0 {
		return
	}
	for e.oldestUnacked <= cumDone && e.oldestUnacked < e.nextStripeID {
		st := &e.ring[e.oldestUnacked%StripeTxRingSize]
		if st.stripeID == e.oldestUnacked {
			st.acked = true
			if st.block != nil && e.cur != st {
				putStripeBlock(st.block)
				st.block = nil
			}
		}
		e.oldestUnacked++
	}
	e.syncInflight()
}

// IsHarqReady reports whether stripeID is closed, unacked, and past cooldown without consuming it.
func (e *StripeEncoder) IsHarqReady(stripeID uint32, now time.Time, cooldown time.Duration) bool {
	if stripeID == 0 || stripeID < e.oldestUnacked || stripeID >= e.nextStripeID {
		return false
	}
	st := &e.ring[stripeID%StripeTxRingSize]
	if st.stripeID != stripeID || !st.closed || st.acked || st.block == nil {
		return false
	}
	return st.lastHarqAt.IsZero() || now.Sub(st.lastHarqAt) >= cooldown
}

// MarkHarqSent records that the full HARQ response for stripeID has been emitted.
func (e *StripeEncoder) MarkHarqSent(stripeID uint32, now time.Time) {
	if stripeID == 0 || stripeID < e.oldestUnacked || stripeID >= e.nextStripeID {
		return
	}
	st := &e.ring[stripeID%StripeTxRingSize]
	if st.stripeID == stripeID {
		st.lastHarqAt = now
	}
}

// CanHarqNow rate-limits duplicate HARQ NACK bursts for the same stripe (preventing double-sending
// when receiver transmits each NACK twice spaced 10ms apart for return-path loss resilience).
func (e *StripeEncoder) CanHarqNow(stripeID uint32, now time.Time, cooldown time.Duration) bool {
	if !e.IsHarqReady(stripeID, now, cooldown) {
		return false
	}
	e.MarkHarqSent(stripeID, now)
	return true
}

// BuildRepairs generates n fresh linearly independent RLNC repair symbols for stripeID using
// 2-way simultaneous AVX2 multiply-accumulate (reads each source symbol once per pair of repairs!).
// Returns (emitted, oversized): oversized=true iff path MTU shrank below this stripe's maxLen.
func (e *StripeEncoder) BuildRepairs(stripeID uint32, n int, maxRepairBytes int, now time.Time, emit func(count uint8, seed uint16, repair []byte)) int {
	em, _ := e.BuildRepairsChecked(stripeID, n, maxRepairBytes, now, emit)
	return em
}

func (e *StripeEncoder) BuildRepairsChecked(stripeID uint32, n int, maxRepairBytes int, now time.Time, emit func(count uint8, seed uint16, repair []byte)) (int, bool) {
	if n <= 0 || stripeID == 0 || stripeID < e.oldestUnacked || stripeID >= e.nextStripeID {
		return 0, false
	}
	st := &e.ring[stripeID%StripeTxRingSize]
	if st.stripeID != stripeID || !st.closed || st.acked || st.block == nil || st.count == 0 {
		return 0, false
	}
	maxLen := st.maxLen
	if maxLen == 0 {
		return 0, false
	}
	if maxLen > maxRepairBytes {
		return 0, true
	}
	k := int(st.count)
	blk := st.block
	emitted := 0

	// Process 4 repairs simultaneously so each source slot is loaded from L1/L2 cache only ONCE per quad!
	for emitted+4 <= n {
		s0 := e.nextSeed(st)
		s1 := e.nextSeed(st)
		s2 := e.nextSeed(st)
		s3 := e.nextSeed(st)
		out0 := e.repairBuf[0][:maxLen]
		out1 := e.repairBuf[1][:maxLen]
		out2 := e.repairBuf[2][:maxLen]
		out3 := e.repairBuf[3][:maxLen]
		clear(out0)
		clear(out1)
		clear(out2)
		clear(out3)
		for i := range k {
			slen := int(blk.lens[i])
			if slen == 0 {
				continue
			}
			gfMulAdd4Kernel(out0[:slen], out1[:slen], out2[:slen], out3[:slen], blk.slots[i][:slen],
				rlncCoeff(s0, i), rlncCoeff(s1, i), rlncCoeff(s2, i), rlncCoeff(s3, i))
		}
		emit(st.count, s0, out0)
		emit(st.count, s1, out1)
		emit(st.count, s2, out2)
		emit(st.count, s3, out3)
		emitted += 4
	}
	for emitted+2 <= n {
		s0 := e.nextSeed(st)
		s1 := e.nextSeed(st)
		out0 := e.repairBuf[0][:maxLen]
		out1 := e.repairBuf[1][:maxLen]
		clear(out0)
		clear(out1)
		for i := range k {
			slen := int(blk.lens[i])
			if slen == 0 {
				continue
			}
			c0 := rlncCoeff(s0, i)
			c1 := rlncCoeff(s1, i)
			gfMulAdd2Kernel(out0[:slen], out1[:slen], blk.slots[i][:slen], c0, c1)
		}
		emit(st.count, s0, out0)
		emit(st.count, s1, out1)
		emitted += 2
	}
	if emitted < n {
		s0 := e.nextSeed(st)
		out0 := e.repairBuf[0][:maxLen]
		clear(out0)
		for i := range k {
			slen := int(blk.lens[i])
			if slen == 0 {
				continue
			}
			gfMulAdd(out0[:slen], blk.slots[i][:slen], rlncCoeff(s0, i))
		}
		emit(st.count, s0, out0)
		emitted++
	}
	st.lastSentAt = now
	st.repairsSent += emitted
	return emitted, false
}

// ExtractAndRetire extracts every original inner frame from an oversized unacked stripe (when path MTU
// unexpectedly shrinks mid-session) so caller can re-queue them split to the new MTU without ever deadlocking!
func (e *StripeEncoder) ExtractAndRetire(stripeID uint32) [][]byte {
	if stripeID == 0 || stripeID < e.oldestUnacked || stripeID >= e.nextStripeID {
		return nil
	}
	st := &e.ring[stripeID%StripeTxRingSize]
	if st.stripeID != stripeID || st.acked || st.block == nil {
		return nil
	}
	var bodies [][]byte
	for i := range int(st.count) {
		slen := int(st.block.lens[i])
		if slen >= 2 {
			origLen := int(be.Uint16(st.block.slots[i][:2]))
			if origLen > 0 && 2+origLen <= slen {
				cp := make([]byte, origLen)
				copy(cp, st.block.slots[i][2:2+origLen])
				bodies = append(bodies, cp)
			}
		}
	}
	st.acked = true
	e.skippedRing[e.skippedIdx%len(e.skippedRing)] = stripeID
	e.skippedIdx++
	if e.cur != st {
		putStripeBlock(st.block)
		st.block = nil
	}
	for e.oldestUnacked < e.nextStripeID {
		cur := &e.ring[e.oldestUnacked%StripeTxRingSize]
		if cur.stripeID == e.oldestUnacked && !cur.acked {
			break
		}
		e.oldestUnacked++
	}
	e.syncInflight()
	return bodies
}

// IsSkipped reports whether stripeID was recently rescued via ExtractAndRetire (so a delayed HARQ NACK
// can be answered immediately with StripeFlagSkip if the initial skip notification was lost!).
func (e *StripeEncoder) IsSkipped(stripeID uint32) bool {
	if stripeID == 0 {
		return false
	}
	for _, sid := range e.skippedRing {
		if sid == stripeID {
			return true
		}
	}
	return false
}

func (e *StripeEncoder) nextSeed(st *txStripe) uint16 {
	st.seed++
	if st.seed == 0 {
		st.seed = 1
	}
	return st.seed
}

// CollectPTOStripes returns up to maxCount oldest unacked closed stripes whose last transmission
// exceeded pto, plus any stripes that exceeded 12 PTO attempts (so caller can rescue & skip cleanly
// rather than ever looping infinitely!).
func (e *StripeEncoder) CollectPTOStripes(now time.Time, pto time.Duration, maxCount int) (retryIDs, expiredIDs []uint32) {
	if e.oldestUnacked >= e.nextStripeID || maxCount <= 0 {
		return nil, nil
	}
	for sid := e.oldestUnacked; sid < e.nextStripeID && len(retryIDs)+len(expiredIDs) < maxCount; sid++ {
		st := &e.ring[sid%StripeTxRingSize]
		if st.stripeID != sid || !st.closed || st.acked || st.block == nil {
			continue
		}
		if now.Sub(st.lastSentAt) >= pto {
			st.lastSentAt = now
			st.ptoCount++
			if st.ptoCount > 12 {
				expiredIDs = append(expiredIDs, sid)
			} else {
				retryIDs = append(retryIDs, sid)
			}
		}
	}
	return retryIDs, expiredIDs
}

// Close releases all pooled stripe blocks held by the encoder.
func (e *StripeEncoder) Close() {
	for i := range e.ring {
		if e.ring[i].block != nil {
			putStripeBlock(e.ring[i].block)
			e.ring[i].block = nil
		}
	}
	e.cur = nil
}

// --- Compact Systematic Disjoint-Stripe RLNC Decoder ---

type rxRepair struct {
	seed uint16
	len  uint16
	data [fecSlotSize]byte
}

var rxRepairPool = sync.Pool{New: func() any { return new(rxRepair) }}

type rxStripe struct {
	stripeID    uint32
	count       uint8
	complete    bool
	srcMask     [2]uint64 // supports up to StripeMaxK = 128 source packets per stripe
	srcCount    uint8
	rank        uint8
	firstSeenAt time.Time
	lastNackAt  time.Time
	nackBurst   uint8 // sends each NACK twice (spaced 15ms) per RTT for return-path loss immunity
	block       *stripeBlock
	repairs     []*rxRepair
}

func (st *rxStripe) hasSrc(idx uint8) bool {
	return st.srcMask[idx>>6]&(uint64(1)<<(idx&63)) != 0
}

func (st *rxStripe) setSrc(idx uint8) {
	st.srcMask[idx>>6] |= uint64(1) << (idx & 63)
	st.srcCount = uint8(bits.OnesCount64(st.srcMask[0]) + bits.OnesCount64(st.srcMask[1]))
}

func (st *rxStripe) releaseBuffers() {
	if st.block != nil {
		putStripeBlock(st.block)
		st.block = nil
	}
	for i, r := range st.repairs {
		rxRepairPool.Put(r)
		st.repairs[i] = nil
	}
	st.repairs = st.repairs[:0]
}

// stripeSolveBuf holds temporary Gauss-Jordan elimination scratch memory borrowed
// from sync.Pool ONLY when packet loss triggers RLNC decoding (0 RAM when idle!).
type stripeSolveBuf struct {
	pivUsed   [StripeMaxK]bool
	pivCoeffs [StripeMaxK][StripeMaxK]byte
	pivLen    [StripeMaxK]int
	pivData   [StripeMaxK][fecSlotSize]byte
	rowCoeffs [StripeMaxK]byte
	rowData   [fecSlotSize]byte
}

var stripeSolveBufPool = sync.Pool{New: func() any { return new(stripeSolveBuf) }}

// StripeDecoder performs zero-cost systematic source pass-through when packets arrive intact,
// and compact O(m^2) Gauss-Jordan solving ONLY over the m missing indices when losses occur.
type StripeDecoder struct {
	fast          bool
	cumDone       uint32
	highestSeen   uint32
	dirty         bool
	lastCumAckAt  time.Time
	lastCumAckVal uint32
	ring          [StripeRxRingSize]rxStripe
}

func NewStripeDecoder(fast bool) *StripeDecoder {
	return &StripeDecoder{fast: fast}
}

func (d *StripeDecoder) ensureSlot(stripeID uint32, now time.Time) *rxStripe {
	if stripeID > d.highestSeen {
		d.highestSeen = stripeID
	}
	// If receiver fell behind by >= StripeRxRingSize, advance cumDone cleanly to avoid ring aliasing.
	if d.highestSeen >= d.cumDone+StripeRxRingSize-2 {
		target := d.highestSeen - (StripeRxRingSize - 4)
		for d.cumDone < target {
			d.cumDone++
			old := &d.ring[d.cumDone%StripeRxRingSize]
			if old.stripeID == d.cumDone {
				old.releaseBuffers()
				old.complete = true
			}
		}
		d.dirty = true
	}
	st := &d.ring[stripeID%StripeRxRingSize]
	if st.stripeID != stripeID {
		st.releaseBuffers()
		st.stripeID = stripeID
		st.count = 0
		st.complete = false
		st.srcMask = [2]uint64{}
		st.srcCount = 0
		st.rank = 0
		st.firstSeenAt = now
		st.lastNackAt = time.Time{}
		st.nackBurst = 0
	}
	return st
}

func (d *StripeDecoder) advanceCumDone() {
	for d.cumDone < d.highestSeen {
		next := d.cumDone + 1
		st := &d.ring[next%StripeRxRingSize]
		if st.stripeID != next || !st.complete {
			break
		}
		st.releaseBuffers()
		d.cumDone = next
		d.dirty = true
	}
}

// OnSource records a directly received systematic source symbol.
// Returns fresh=true iff this source symbol was not already received or recovered.
// If a duplicate/PTO packet arrives for an already-completed stripe, marks dirty (rate-limited)
// so the sender immediately learns cumDone and never spins in a Stripe PTO loop!
func (d *StripeDecoder) OnSource(stripeID uint32, idx uint8, isLast bool, body []byte, now time.Time, onRecovered func(body []byte)) bool {
	if stripeID == 0 || idx >= StripeMaxK || 2+len(body) > fecSlotSize {
		return false
	}
	if stripeID <= d.cumDone {
		if d.lastCumAckAt.IsZero() || now.Sub(d.lastCumAckAt) >= 40*time.Millisecond {
			d.dirty = true
		}
		return false
	}
	st := d.ensureSlot(stripeID, now)
	if st.complete {
		if d.lastCumAckAt.IsZero() || now.Sub(d.lastCumAckAt) >= 40*time.Millisecond {
			d.dirty = true
		}
		return false
	}
	if st.hasSrc(idx) {
		if isLast && st.count == 0 {
			st.count = idx + 1
			d.checkCompleteOrSolve(st, onRecovered)
		}
		return false
	}
	if st.block == nil {
		st.block = getStripeBlock()
	}
	encLen := 2 + len(body)
	be.PutUint16(st.block.slots[idx][:2], uint16(len(body)))
	copy(st.block.slots[idx][2:], body)
	st.block.lens[idx] = uint16(encLen)
	st.setSrc(idx)
	if isLast {
		st.count = idx + 1
	}
	d.checkCompleteOrSolve(st, onRecovered)
	return true
}

// OnSkip marks a retired/ARQ-rescued stripe complete immediately so cumDone NEVER freezes!
func (d *StripeDecoder) OnSkip(stripeID uint32, now time.Time) bool {
	if stripeID == 0 || stripeID <= d.cumDone {
		if d.lastCumAckAt.IsZero() || now.Sub(d.lastCumAckAt) >= 40*time.Millisecond {
			d.dirty = true
			return true
		}
		return false
	}
	st := d.ensureSlot(stripeID, now)
	if !st.complete {
		st.complete = true
		st.releaseBuffers()
		d.advanceCumDone()
	}
	d.dirty = true
	return true
}

// OnRepair ingests an RLNC repair symbol for stripeID and triggers compact solving once enough
// symbols have arrived to recover all missing source packets of that stripe in one shot.
// Returns needAck=true when a stale/duplicate repair arrived for an already-completed stripe
// (re-triggering FrameStripeAck(cumDone) if a previous ACK was dropped!).
func (d *StripeDecoder) OnRepair(stripeID uint32, count uint8, seed uint16, repair []byte, now time.Time, onRecovered func(body []byte)) bool {
	if stripeID == 0 || count == 0 || count > StripeMaxK || len(repair) < 2 || len(repair) > fecSlotSize {
		return false
	}
	if stripeID <= d.cumDone {
		if d.lastCumAckAt.IsZero() || now.Sub(d.lastCumAckAt) >= 40*time.Millisecond {
			d.dirty = true
			return true
		}
		return false
	}
	st := d.ensureSlot(stripeID, now)
	if st.complete {
		if d.lastCumAckAt.IsZero() || now.Sub(d.lastCumAckAt) >= 40*time.Millisecond {
			d.dirty = true
			return true
		}
		return false
	}
	if st.count == 0 {
		st.count = count
	}
	// Deduplicate identical repair seed.
	for _, r := range st.repairs {
		if r.seed == seed {
			return false
		}
	}
	if len(st.repairs) < StripeMaxRepairs+16 {
		rep := rxRepairPool.Get().(*rxRepair)
		rep.seed = seed
		rep.len = uint16(len(repair))
		copy(rep.data[:len(repair)], repair)
		st.repairs = append(st.repairs, rep)
	}
	d.checkCompleteOrSolve(st, onRecovered)
	return st.complete
}

func (d *StripeDecoder) checkCompleteOrSolve(st *rxStripe, onRecovered func(body []byte)) {
	if st.complete || st.count == 0 {
		return
	}
	if st.srcCount >= st.count {
		st.complete = true
		st.releaseBuffers()
		d.advanceCumDone()
		return
	}
	missing := int(st.count) - int(st.srcCount)
	if len(st.repairs) >= missing {
		d.trySolve(st, missing, onRecovered)
	}
}

// trySolve runs compact Gauss-Jordan elimination ONLY over the m missing indices (typical m = 1..18!).
func (d *StripeDecoder) trySolve(st *rxStripe, m int, onRecovered func(body []byte)) {
	k := int(st.count)
	var miss [StripeMaxK]int
	mi := 0
	for i := range k {
		if !st.hasSrc(uint8(i)) {
			miss[mi] = i
			mi++
		}
	}
	if mi != m || m <= 0 {
		return
	}
	sb := stripeSolveBufPool.Get().(*stripeSolveBuf)
	defer stripeSolveBufPool.Put(sb)
	for i := range m {
		sb.pivUsed[i] = false
	}
	rank := 0
	blk := st.block

	for _, rep := range st.repairs {
		rowLen := int(rep.len)
		copy(sb.rowData[:rowLen], rep.data[:rowLen])
		// Subtract all already-received source packets from this repair equation (2x 64-bit bitset)!
		if blk != nil {
			for w := 0; w < 2; w++ {
				mask := st.srcMask[w]
				base := w * 64
				for mask != 0 {
					i := base + bits.TrailingZeros64(mask)
					mask &= mask - 1
					if i >= k {
						break
					}
					slen := int(blk.lens[i])
					if slen == 0 {
						continue
					}
					if slen > rowLen {
						clear(sb.rowData[rowLen:slen])
						rowLen = slen
					}
					gfMulAdd(sb.rowData[:slen], blk.slots[i][:slen], rlncCoeff(rep.seed, i))
				}
			}
		}
		for j := range m {
			sb.rowCoeffs[j] = rlncCoeff(rep.seed, miss[j])
		}

		// Forward eliminate against existing pivots.
		pivCol := -1
		for col := range m {
			c := sb.rowCoeffs[col]
			if c == 0 {
				continue
			}
			if sb.pivUsed[col] {
				pLen := sb.pivLen[col]
				if pLen > rowLen {
					clear(sb.rowData[rowLen:pLen])
					rowLen = pLen
				}
				gfMulAdd(sb.rowData[:pLen], sb.pivData[col][:pLen], c)
				for j := col; j < m; j++ {
					if pc := sb.pivCoeffs[col][j]; pc != 0 {
						sb.rowCoeffs[j] ^= gfMulTable[c][pc]
					}
				}
				continue
			}
			pivCol = col
			break
		}
		if pivCol < 0 {
			continue // linearly dependent repair
		}

		// Normalize pivot row so pivCoeffs[pivCol][pivCol] == 1.
		c := sb.rowCoeffs[pivCol]
		if c != 1 {
			inv := gfInv[c]
			for j := pivCol; j < m; j++ {
				sb.rowCoeffs[j] = gfMulTable[sb.rowCoeffs[j]][inv]
			}
			gfScale(sb.rowData[:rowLen], inv)
		}
		sb.pivUsed[pivCol] = true
		copy(sb.pivCoeffs[pivCol][:m], sb.rowCoeffs[:m])
		sb.pivLen[pivCol] = rowLen
		copy(sb.pivData[pivCol][:rowLen], sb.rowData[:rowLen])
		rank++
		if rank == m {
			break
		}
	}

	st.rank = uint8(rank)
	if rank < m {
		return
	}

	// Full rank! Back-substitute upper triangle to solve every missing symbol cleanly.
	for col := m - 1; col >= 0; col-- {
		cLen := sb.pivLen[col]
		for row := 0; row < col; row++ {
			factor := sb.pivCoeffs[row][col]
			if factor == 0 {
				continue
			}
			if cLen > sb.pivLen[row] {
				clear(sb.pivData[row][sb.pivLen[row]:cLen])
				sb.pivLen[row] = cLen
			}
			gfMulAdd(sb.pivData[row][:cLen], sb.pivData[col][:cLen], factor)
			sb.pivCoeffs[row][col] = 0
		}
	}

	// Copy solved symbols out before releasing buffers and invoking callbacks.
	var solvedLens [StripeMaxK]int
	for j := range m {
		rlen := sb.pivLen[j]
		if rlen >= 2 {
			origLen := int(be.Uint16(sb.pivData[j][:2]))
			if origLen > 0 && 2+origLen <= rlen && origLen <= MaxPlaintext {
				solvedLens[j] = origLen
			}
		}
	}
	st.complete = true
	st.releaseBuffers()
	d.advanceCumDone()

	if onRecovered != nil {
		for j := range m {
			if ol := solvedLens[j]; ol > 0 {
				onRecovered(sb.pivData[j][2 : 2+ol])
			}
		}
	}
}

// SnapshotStatus builds a compact FrameStripeAck payload (cumDone + highestSeen + up to 16 HARQ NACKs).
func (d *StripeDecoder) SnapshotStatus(now time.Time, rtt time.Duration) (cumDone, highest uint32, nacks []StripeNack, ok bool) {
	return d.SnapshotStatusBudgetSpread(now, rtt, 0, 11+StripeMaxNacks*5, false)
}

// SnapshotStatusBudget builds a FrameStripeAck guaranteed to fit within maxBytes, NEVER clearing
// dirty unless the frame actually fits! When allowPeriodic is true (e.g. piggybacked onto an
// outgoing FrameAck), also refreshes cumDone every 120ms (11 bytes) so dropped StripeAcks self-heal!
func (d *StripeDecoder) SnapshotStatusBudget(now time.Time, rtt time.Duration, maxBytes int, allowPeriodic bool) (cumDone, highest uint32, nacks []StripeNack, ok bool) {
	return d.SnapshotStatusBudgetSpread(now, rtt, 0, maxBytes, allowPeriodic)
}

// effectiveGraceTimers computes unified HARQ timing shared identically by SnapshotStatusBudgetSpread
// and HasPendingHarqSpread so txLoop can NEVER diverge or busy-spin.
// Bulk stripes automatically wait past measured cross-lane SRTT spread (e.g. asymmetric dual-stack
// v4 vs v6!) before firing HARQ NACKs, while symmetric links retain crisp 38ms post-repair grace.
func (d *StripeDecoder) effectiveGraceTimers(rtt, rttSpread time.Duration) (grace, tailGrace, postRepGrace, retryWait time.Duration) {
	grace, tailGrace, retryWait = d.harqTimers(rtt)
	if d.fast {
		postRepGrace = 30 * time.Millisecond
		return
	}
	postRepGrace = max(38*time.Millisecond, min(450*time.Millisecond, rttSpread+20*time.Millisecond))
	if rttSpread > 0 {
		minSkewGrace := min(450*time.Millisecond, rttSpread+20*time.Millisecond)
		if grace < minSkewGrace {
			grace = minSkewGrace
		}
		if tailGrace < minSkewGrace+12*time.Millisecond {
			tailGrace = minSkewGrace + 12*time.Millisecond
		}
		if minRetry := rtt + min(rttSpread, 350*time.Millisecond) + 30*time.Millisecond; retryWait < minRetry {
			retryWait = minRetry
		}
	}
	return
}

// SnapshotStatusBudgetSpread is like SnapshotStatusBudget, also factoring measured cross-lane
// RTT spread so fast-lane repairs NEVER trigger premature HARQ before slower-lane sources arrive!
func (d *StripeDecoder) SnapshotStatusBudgetSpread(now time.Time, rtt, rttSpread time.Duration, maxBytes int, allowPeriodic bool) (cumDone, highest uint32, nacks []StripeNack, ok bool) {
	if d.highestSeen == 0 || maxBytes < 11 {
		return 0, 0, nil, false
	}
	maxN := min(StripeMaxNacks, (maxBytes-11)/5)
	grace, tailGrace, postRepGrace, retryWait := d.effectiveGraceTimers(rtt, rttSpread)

	var out [StripeMaxNacks]StripeNack
	nc := 0
	for sid := d.cumDone + 1; sid <= d.highestSeen && nc < maxN; sid++ {
		st := &d.ring[sid%StripeRxRingSize]
		if st.stripeID != sid {
			// Entire stripe lost in flight! Create placeholder so we request it after grace.
			if d.highestSeen >= sid+3 {
				st = d.ensureSlot(sid, now)
			} else {
				continue
			}
		}
		if st.complete {
			continue
		}
		age := now.Sub(st.firstSeenAt)
		effGrace := grace
		effTailGrace := tailGrace
		if st.count > 0 && (len(st.repairs) >= 4 || (len(st.repairs) > 0 && st.hasSrc(st.count-1))) {
			// Wait strictly longer than measured cross-lane skew + jitter so slower
			// sibling lanes always deliver their sources before HARQ fires!
			have := int(st.srcCount) + len(st.repairs)
			if int(st.count)-have <= 10 {
				effGrace = min(effGrace, postRepGrace)
				effTailGrace = min(effTailGrace, postRepGrace+6*time.Millisecond)
			}
		}
		due := (d.highestSeen >= sid+3 && age >= effGrace) || age >= effTailGrace
		if !due {
			continue
		}
		// Send each HARQ NACK twice (spaced 15ms apart for return-path loss resilience; sender
		// deduplicates via IsHarqReady cooldown so duplicate repairs are NEVER emitted), then wait retryWait!
		if !st.lastNackAt.IsZero() {
			if st.nackBurst == 1 {
				if now.Sub(st.lastNackAt) < 15*time.Millisecond {
					continue
				}
			} else if now.Sub(st.lastNackAt) < retryWait {
				continue
			}
		}
		var miss uint8
		if st.count == 0 {
			miss = StripeMissUnknown
		} else {
			have := int(st.srcCount) + int(st.rank)
			if have < int(st.srcCount)+len(st.repairs) {
				have = int(st.srcCount) + len(st.repairs)
			}
			rem := int(st.count) - have
			if rem < 1 {
				rem = 1
			}
			miss = uint8(min(rem, StripeMaxK))
		}
		out[nc] = StripeNack{StripeID: sid, Missing: miss}
		nc++
		st.lastNackAt = now
		if st.nackBurst == 0 {
			st.nackBurst = 1
		} else if st.nackBurst == 1 {
			st.nackBurst = 2
		} else {
			st.nackBurst = 1
		}
	}

	periodicDue := allowPeriodic && d.cumDone > 0 && (d.lastCumAckAt.IsZero() || now.Sub(d.lastCumAckAt) >= 120*time.Millisecond)
	if !d.dirty && d.cumDone == d.lastCumAckVal && nc == 0 && !periodicDue {
		return 0, 0, nil, false
	}
	d.dirty = false
	d.lastCumAckAt = now
	d.lastCumAckVal = d.cumDone
	if nc > 0 {
		nacks = append([]StripeNack(nil), out[:nc]...)
	}
	return d.cumDone, d.highestSeen, nacks, true
}

func (d *StripeDecoder) harqTimers(rtt time.Duration) (grace, tailGrace, retryWait time.Duration) {
	if d.fast {
		grace = 30 * time.Millisecond
		tailGrace = 40 * time.Millisecond
		retryWait = max(140*time.Millisecond, rtt)
		return
	}
	// Bulk grace MUST exceed cross-lane RTT skew (~35-55ms on multi-path WAN) so sibling-lane
	// first-shot repairs ALWAYS arrive before HARQ triggers!
	grace = max(55*time.Millisecond, min(90*time.Millisecond, rtt/3))
	tailGrace = max(70*time.Millisecond, min(110*time.Millisecond, rtt*2/5))
	retryWait = max(180*time.Millisecond, rtt*11/10)
	return
}

// HasPendingHarq reports whether SnapshotStatus would actually emit a status/NACK frame right now.
// Strictly matches SnapshotStatus conditions so txLoop can NEVER busy-spin!
func (d *StripeDecoder) HasPendingHarq(now time.Time, rtt time.Duration) bool {
	return d.HasPendingHarqSpread(now, rtt, 0)
}

func (d *StripeDecoder) HasPendingHarqSpread(now time.Time, rtt, rttSpread time.Duration) bool {
	if d.highestSeen == 0 {
		return false
	}
	if d.dirty || d.cumDone != d.lastCumAckVal {
		return true
	}
	if d.cumDone >= d.highestSeen {
		return false
	}
	grace, tailGrace, postRepGrace, retryWait := d.effectiveGraceTimers(rtt, rttSpread)
	for sid := d.cumDone + 1; sid <= d.highestSeen; sid++ {
		st := &d.ring[sid%StripeRxRingSize]
		if st.stripeID != sid {
			// Lazily stamp missing-stripe placeholder so grace starts counting cleanly without spinning!
			if d.highestSeen >= sid+3 {
				d.ensureSlot(sid, now)
			}
			continue
		}
		if st.complete {
			continue
		}
		age := now.Sub(st.firstSeenAt)
		effGrace := grace
		effTailGrace := tailGrace
		if st.count > 0 && (len(st.repairs) >= 4 || (len(st.repairs) > 0 && st.hasSrc(st.count-1))) {
			have := int(st.srcCount) + len(st.repairs)
			if int(st.count)-have <= 10 {
				effGrace = min(effGrace, postRepGrace)
				effTailGrace = min(effTailGrace, postRepGrace+6*time.Millisecond)
			}
		}
		if (d.highestSeen >= sid+3 && age >= effGrace) || age >= effTailGrace {
			if st.lastNackAt.IsZero() ||
				(st.nackBurst == 1 && now.Sub(st.lastNackAt) >= 15*time.Millisecond) ||
				now.Sub(st.lastNackAt) >= retryWait {
				return true
			}
		}
	}
	return false
}

// Close releases all pooled buffers held by incomplete stripes.
func (d *StripeDecoder) Close() {
	for i := range d.ring {
		d.ring[i].releaseBuffers()
	}
}
