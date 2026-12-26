package rill

import (
	"math"
	"sync"
)

const (
	dwBucketSize = 32
	dwNumBuckets = 48 // covers 0..1535 wire bytes
)

type dwBucket struct {
	acked      float64
	lost       float64
	consecLost int
	consecAck  int
	minLostLen int
	maxLostLen int
}

// DropWindowDetector passively detects ISP/middlebox packet-length drop windows
// (e.g., anti-reflection rules dropping IP/UDP packets in [340, 560] bytes) using
// exact per-packet SACK ack/loss outcomes rather than aggregate byte inference.
// Detection converges in <1s under active traffic and automatically clears if the
// path recovers.
type DropWindowDetector struct {
	mu      sync.RWMutex
	buckets [dwNumBuckets]dwBucket
	low     uint16
	high    uint16
	peerLow uint16
	peerHi  uint16
	dirty   bool
}

func NewDropWindowDetector() *DropWindowDetector {
	return &DropWindowDetector{}
}

func dwIndex(wireBytes int) int {
	if wireBytes <= 0 {
		return 0
	}
	idx := wireBytes / dwBucketSize
	if idx >= dwNumBuckets {
		idx = dwNumBuckets - 1
	}
	return idx
}

func (d *DropWindowDetector) decayLocked(b *dwBucket) {
	if b.acked+b.lost > 256 {
		b.acked *= 0.5
		b.lost *= 0.5
	}
}

// ObserveAck records that a datagram of wireBytes was acknowledged on the wire.
func (d *DropWindowDetector) ObserveAck(wireBytes int) {
	if wireBytes <= 0 {
		return
	}
	idx := dwIndex(wireBytes)
	d.mu.Lock()
	b := &d.buckets[idx]
	b.acked += 1.0
	b.consecLost = 0
	b.consecAck++
	d.decayLocked(b)

	// If packets inside our detected window begin arriving consistently, clear/shrink it.
	if d.low > 0 && uint16(wireBytes) >= d.low && uint16(wireBytes) <= d.high && b.consecAck >= 3 {
		d.recomputeLocked()
	}
	d.mu.Unlock()
}

// ObserveLoss records that a datagram of wireBytes was declared lost via SACK/time threshold.
func (d *DropWindowDetector) ObserveLoss(wireBytes int) (changed bool, low, high uint16) {
	if wireBytes <= 0 {
		return false, 0, 0
	}
	idx := dwIndex(wireBytes)
	d.mu.Lock()
	b := &d.buckets[idx]
	b.lost += 1.0
	b.consecLost++
	b.consecAck = 0
	if b.minLostLen == 0 || wireBytes < b.minLostLen {
		b.minLostLen = wireBytes
	}
	if wireBytes > b.maxLostLen {
		b.maxLostLen = wireBytes
	}
	d.decayLocked(b)

	if b.consecLost >= 6 {
		changed = d.recomputeLocked()
	}
	low, high = d.low, d.high
	d.mu.Unlock()
	return changed, low, high
}

// SetPeerWindow installs a drop window reported by the peer via FrameDropWindow.
func (d *DropWindowDetector) SetPeerWindow(low, high uint16) {
	if high < low {
		low, high = 0, 0
	}
	d.mu.Lock()
	d.peerLow, d.peerHi = low, high
	d.mu.Unlock()
}

// ActiveWindow returns the effective [low, high] wire-byte drop window to avoid
// (merging locally detected and peer-reported ranges).
func (d *DropWindowDetector) ActiveWindow() (low, high uint16) {
	d.mu.RLock()
	l1, h1 := d.low, d.high
	l2, h2 := d.peerLow, d.peerHi
	d.mu.RUnlock()
	switch {
	case l1 == 0 && l2 == 0:
		return 0, 0
	case l1 == 0:
		return l2, h2
	case l2 == 0:
		return l1, h1
	default:
		return min(l1, l2), max(h1, h2)
	}
}

// LocalWindow returns the window detected by this end alone.
func (d *DropWindowDetector) LocalWindow() (low, high uint16) {
	d.mu.RLock()
	low, high = d.low, d.high
	d.mu.RUnlock()
	return low, high
}

// PopDirty returns (low, high, true) once when the locally detected window changed
// so the session can synchronize it to the peer via FrameDropWindow.
func (d *DropWindowDetector) PopDirty() (low, high uint16, ok bool) {
	d.mu.Lock()
	if !d.dirty {
		d.mu.Unlock()
		return 0, 0, false
	}
	d.dirty = false
	low, high = d.low, d.high
	d.mu.Unlock()
	return low, high, true
}

// recomputeLocked evaluates all buckets via one-sided binomial/KL-divergence likelihood
// ratio test against healthy sibling buckets (p < 1e-6 threshold => KL*n > 13.8).
func (d *DropWindowDetector) recomputeLocked() bool {
	var bad [dwNumBuckets]bool
	var cand [dwNumBuckets]bool
	var healthyAck, healthyLost float64
	for i := range d.buckets {
		b := &d.buckets[i]
		n := b.acked + b.lost
		if n >= 5 && b.consecLost >= 5 && b.lost/n >= 0.85 {
			cand[i] = true
			continue
		}
		healthyAck += b.acked
		healthyLost += b.lost
	}
	// Require enough healthy packets in non-anomalous buckets so total outage is never misread as a drop window.
	if healthyAck < 12 {
		return d.updateRangeLocked(0, 0)
	}
	// Baseline loss rate across all healthy buckets (Laplace smoothed), unpolluted by wide drop windows!
	pBase := (healthyLost + 1.0) / (healthyAck + healthyLost + 2.0)

	for i := range d.buckets {
		if !cand[i] {
			continue
		}
		b := &d.buckets[i]
		n := b.acked + b.lost
		pBucket := b.lost / n
		if pBucket <= pBase+0.35 {
			continue
		}
		// One-sided KL divergence statistic: n * D_KL(pBucket || pBase) >= 13.8 (~p < 1e-6).
		kl := klBernoulli(pBucket, pBase)
		if n*kl >= 13.8 {
			bad[i] = true
		}
	}

	// Find widest contiguous anomalous range (bridging a 1-bucket gap if both neighbors are bad).
	for i := 1; i < dwNumBuckets-1; i++ {
		if !bad[i] && bad[i-1] && bad[i+1] && d.buckets[i].acked < 2 {
			bad[i] = true
		}
	}

	bestLo, bestHi, bestSpan := 0, 0, 0
	for i := 0; i < dwNumBuckets; {
		if !bad[i] {
			i++
			continue
		}
		j := i
		for j+1 < dwNumBuckets && bad[j+1] {
			j++
		}
		lo := i * dwBucketSize
		if d.buckets[i].minLostLen > lo {
			lo = max(lo, d.buckets[i].minLostLen-8)
		}
		hi := (j+1)*dwBucketSize - 1
		if d.buckets[j].maxLostLen > 0 {
			hi = min(hi, d.buckets[j].maxLostLen+8)
		}
		if hi-lo+1 > bestSpan {
			bestLo, bestHi, bestSpan = lo, hi, hi-lo+1
		}
		i = j + 1
	}
	if bestSpan == 0 {
		return d.updateRangeLocked(0, 0)
	}
	return d.updateRangeLocked(uint16(max(1, bestLo)), uint16(min(MaxWireDatagram, bestHi)))
}

func (d *DropWindowDetector) updateRangeLocked(lo, hi uint16) bool {
	if lo == d.low && hi == d.high {
		return false
	}
	d.low, d.high = lo, hi
	d.dirty = true
	return true
}

func klBernoulli(p, q float64) float64 {
	if q <= 1e-9 {
		q = 1e-9
	}
	if q >= 1-1e-9 {
		q = 1 - 1e-9
	}
	var res float64
	if p > 0 {
		res += p * math.Log(p/q)
	}
	if p < 1 {
		res += (1 - p) * math.Log((1-p)/(1-q))
	}
	return res
}

// PlanAvoidance checks whether a datagram of wireLen falls into the active drop window.
// Returns:
//   - extraPad > 0: pad plaintext by extraPad bytes to jump cleanly ABOVE high.
//   - maxWireCap > 0: drop window reaches MTU, so caller must cap datagram size <= maxWireCap (split down).
func (d *DropWindowDetector) PlanAvoidance(wireLen, maxWireMTU int) (extraPad int, maxWireCap int) {
	lo, hi := d.ActiveWindow()
	if lo == 0 || hi < lo {
		return 0, 0
	}
	// If drop window reaches near MTU, we cannot pad up; signal caller to cap below lo.
	if int(hi)+12 > maxWireMTU {
		if int(lo) > 128 {
			return 0, int(lo) - 4
		}
		return 0, 0
	}
	if wireLen >= int(lo) && wireLen <= int(hi) {
		target := int(hi) + 8
		if target > maxWireMTU {
			target = maxWireMTU
		}
		if target > wireLen {
			return target - wireLen, 0
		}
	}
	return 0, 0
}
