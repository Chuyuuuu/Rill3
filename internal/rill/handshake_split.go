package rill

import (
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"time"
)

// HandshakeSplitMode controls Phase-1 stream anti-affinity traffic splitting
// (TrafficSliver CCS '20 Batched Weighted Random + By-Direction decoupling).
type HandshakeSplitMode uint8

const (
	// HandshakeSplitAuto follows StealthLevel: disabled on StealthOff, enabled on StealthStandard/High.
	HandshakeSplitAuto HandshakeSplitMode = iota
	// HandshakeSplitOff explicitly disables Phase-1 splitting regardless of StealthLevel.
	HandshakeSplitOff
	// HandshakeSplitBWR explicitly enables Dirichlet BWR + directional decoupling even on StealthOff.
	HandshakeSplitBWR
)

func (m HandshakeSplitMode) String() string {
	switch m {
	case HandshakeSplitOff:
		return "off"
	case HandshakeSplitBWR:
		return "bwr"
	default:
		return "auto"
	}
}

func ParseHandshakeSplitMode(s string) (HandshakeSplitMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto", "default":
		return HandshakeSplitAuto, nil
	case "off", "none", "0", "false", "disable", "disabled":
		return HandshakeSplitOff, nil
	case "bwr", "on", "1", "true", "enable", "enabled", "split":
		return HandshakeSplitBWR, nil
	default:
		return HandshakeSplitAuto, fmt.Errorf("unknown handshake-split mode %q (use auto, off, or bwr)", s)
	}
}

// effectiveHandshakeSplit resolves whether Phase-1 splitting is active and whether aggressive
// slicing (StealthHigh) should be applied.
func effectiveHandshakeSplit(mode HandshakeSplitMode, stealth StealthLevel) (enabled, aggressive bool) {
	switch mode {
	case HandshakeSplitOff:
		return false, false
	case HandshakeSplitBWR:
		return true, stealth == StealthHigh
	default:
		if stealth == StealthOff {
			return false, false
		}
		return true, stealth == StealthHigh
	}
}

// Security model & scope (aligned with TrafficSliver CCS '20 Section 6, Table 1, Figure 4, §8.5):
//
//   1. Per-stream Dirichlet(1,...,1) weights with water-filling share cap (w_i <= 0.55 for m>=3,
//      w_i in [0.38, 0.62] for m=2) plus runtime byte-share enforcement prevent both uniform 1/m
//      Round-Robin downsampling leakage (Table 1) and single-path dominance R > 0.60 (Figure 4).
//   2. Batched Weighted Random (BWR) variable micro-bursts (1-2 slices per draw) destroy
//      consecutive packet-sequence correlations while avoiding rigid per-packet ping-pong.
//   3. Continuous byte-weighted directional anti-affinity (Inbound-Lane Decay) tracks per-lane and
//      per-group inbound payload bytes (ignoring empty control frames and avoiding laneID&63 bit
//      aliasing) and smoothly down-weights heavy inbound paths/groups even when all m lanes carry
//      some inbound traffic (preserving Table 1 By-Direction decoupling at m=2 and m>=3).
//   4. Two-stage Phase-1 shaping: Stage 1a (4-6 KiB std / 5-7 KiB high) actively breaks 5-byte TLS
//      record boundaries with irregular sub-MTU slices; Stage 1b (up to 10-18 / 14-24 KiB) lifts
//      the sub-MTU cap to full MTU packets while keeping Dirichlet BWR path switching, avoiding
//      artificial small-packet storms on HTTP/3 responses while preserving WF protection.
//   5. Tight latency guardrail with bulk-coexistence non-blocking guarantee ensures Phase-1 streams
//      never stall concurrent Phase-2 bulk streams in Session.txLoop.
//   6. Deployment boundary (§8.5 / Table 2b): single-IP multi-lane deployment defends against
//      per-flow and single-protocol classifiers (e.g. USENIX '24 TLS-in-TLS on individual TCP/QUIC
//      5-tuples); defending against an adversary that observes and merges all n=m paths to one host
//      additionally requires distinct entry IPs / ASNs or multihomed client access links.

const (
	// Stage 1a: true TLS handshake sub-MTU slicing window (covers TLS 1.3 + PQ + cert chain).
	handshakeSplitSubMTUMinStd  uint64 = 4 << 10 // 4 KiB
	handshakeSplitSubMTUMaxStd  uint64 = 6 << 10 // 6 KiB
	handshakeSplitSubMTUMinHigh uint64 = 5 << 10 // 5 KiB
	handshakeSplitSubMTUMaxHigh uint64 = 7 << 10 // 7 KiB

	// Total Phase-1 BWR path-dispersal budget (Stage 1a sub-MTU + Stage 1b full-MTU BWR).
	handshakeSplitMinStd  uint64 = 10 << 10 // 10 KiB
	handshakeSplitMaxStd  uint64 = 18 << 10 // 18 KiB
	handshakeSplitMinHigh uint64 = 14 << 10 // 14 KiB
	handshakeSplitMaxHigh uint64 = 24 << 10 // 24 KiB

	handshakeSplitFirstMinInput = 128 // Split even a small initial flight (e.g. 517B TLS ClientHello)
	handshakeSplitContMinInput  = 224 // Avoid recursively shredding tiny tails into micro-packets
	handshakeSplitFloor         = 64
	handshakeSplitMinTail       = 48
	handshakeSplitStdMax        = 896
	handshakeSplitHighMax       = 576

	// TrafficSliver Figure 4 share caps & Table 1 continuous directional decay exponents.
	handshakeSplitDirichletCap3Plus = 0.55 // m >= 3: keeps actual subtrace share safely <= 0.60
	handshakeSplitDirichletCap2     = 0.62 // m == 2: uniform [0.38, 0.62]
	handshakeSplitHardShare3Plus    = 0.54 // Runtime byte-share guardrail for m >= 3
	handshakeSplitHardShare2        = 0.64 // Runtime byte-share guardrail for m == 2
	handshakeSplitInboundLaneDecay  = 3.2  // exp(-3.2 * inLaneShare): 0.5 -> 0.20x, 1.0 -> 0.04x
	handshakeSplitInboundGroupDecay = 1.2  // exp(-1.2 * inGroupShare): 1.0 -> 0.30x
	handshakeSplitMaxPaceWait       = 4 * time.Millisecond

	splitInboundSlots = 8 // Exact laneID slots (no laneID&63 bit folding across lane rotations)
)

type splitLaneEntry struct {
	laneID    uint32
	groupID   uint32
	weight    float64
	sentBytes uint64
}

type splitInboundLaneSlot struct {
	laneID atomic.Uint32
	bytes  atomic.Uint64
}

// streamSplitState is embedded directly in Stream (zero heap allocation).
// rx* fields are updated lock-free from the RX path; all remaining mutable fields
// are owned exclusively by Session.txLoop.
type streamSplitState struct {
	subMTUBudget uint64 // Immutable after newStream; Stage 1a sub-MTU TLS handshake cutoff
	budget       uint64 // Immutable after newStream; total Phase-1 BWR cutoff (0 disables splitting)
	aggressive   bool   // Immutable after newStream

	// Lock-free inbound payload-byte tracking for continuous directional anti-affinity (Table 1).
	// Both per-lane and per-group use dynamic slot tables so multi-entry / multi-interface
	// bottleneck groups (not just v4/v6/tcp) get full directional decoupling with zero aliasing.
	rxLanes          [splitInboundSlots]splitInboundLaneSlot
	rxGroups         [splitInboundSlots]splitInboundLaneSlot
	rxTotalBytes     atomic.Uint64
	rxInboundSamples atomic.Uint32

	// txLoop-exclusive Dirichlet BWR state.
	entries       [maxActiveLanes * 2]splitLaneEntry
	nEntries      int
	totalBytes    uint64
	frags         uint32
	lastLaneID    uint32
	lastGroupID   uint32
	bwrLaneID     uint32
	bwrBurstLeft  int
	pendingLaneID uint32
}

func initStreamSplitState(mode HandshakeSplitMode, stealth StealthLevel) (subMTUBudget, budget uint64, aggressive bool) {
	enabled, agg := effectiveHandshakeSplit(mode, stealth)
	if !enabled {
		return 0, 0, false
	}
	r := fastRandomUint32()
	if agg {
		sub := handshakeSplitSubMTUMinHigh + uint64(r)%(handshakeSplitSubMTUMaxHigh-handshakeSplitSubMTUMinHigh+1)
		tot := handshakeSplitMinHigh + uint64(fastRandomUint32())%(handshakeSplitMaxHigh-handshakeSplitMinHigh+1)
		return sub, tot, true
	}
	sub := handshakeSplitSubMTUMinStd + uint64(r)%(handshakeSplitSubMTUMaxStd-handshakeSplitSubMTUMinStd+1)
	tot := handshakeSplitMinStd + uint64(fastRandomUint32())%(handshakeSplitMaxStd-handshakeSplitMinStd+1)
	return sub, tot, false
}

// noteInboundLane records inbound payload bytes per outer lane/group for st.
// Called lock-free on the RX path only for payload-bearing frames (ignoring empty control frames)
// during the first 32 inbound data frames of a stream.
func (st *Stream) noteInboundLane(l *laneState, payloadBytes int) {
	if st == nil || l == nil || st.split.budget == 0 || payloadBytes <= 0 {
		return
	}
	sp := &st.split
	if sp.rxInboundSamples.Load() >= 32 {
		return
	}
	sp.rxInboundSamples.Add(1)
	n := uint64(payloadBytes)
	sp.rxTotalBytes.Add(n)
	if l.id != 0 {
		addInboundSlot(&sp.rxLanes, l.id, n)
	}
	gid := l.groupID.Load()
	if gid == 0 {
		gid = groupIDV4
		switch {
		case l.isTCP:
			gid = groupIDTCP
		case l.isV6:
			gid = groupIDV6
		}
	}
	addInboundSlot(&sp.rxGroups, gid, n)
}

func addInboundSlot(slots *[splitInboundSlots]splitInboundLaneSlot, key uint32, delta uint64) {
	if key == 0 || delta == 0 {
		return
	}
	for i := range splitInboundSlots {
		id := slots[i].laneID.Load()
		if id == key {
			slots[i].bytes.Add(delta)
			return
		}
		if id == 0 {
			if slots[i].laneID.CompareAndSwap(0, key) || slots[i].laneID.Load() == key {
				slots[i].bytes.Add(delta)
				return
			}
		}
	}
}

func lookupInboundSlot(slots *[splitInboundSlots]splitInboundLaneSlot, key uint32) uint64 {
	if key == 0 {
		return 0
	}
	for i := range splitInboundSlots {
		id := slots[i].laneID.Load()
		if id == 0 {
			break
		}
		if id == key {
			return slots[i].bytes.Load()
		}
	}
	return 0
}

func (sp *streamSplitState) inboundLaneBytes(laneID uint32) uint64 {
	return lookupInboundSlot(&sp.rxLanes, laneID)
}

func (sp *streamSplitState) inboundGroupBytes(groupID uint32) uint64 {
	return lookupInboundSlot(&sp.rxGroups, groupID)
}

func (st *Stream) inHandshakeSplit(mode HandshakeSplitMode, stealth StealthLevel) bool {
	if st == nil || st.split.budget == 0 {
		return false
	}
	enabled, _ := effectiveHandshakeSplit(mode, stealth)
	if !enabled {
		return false
	}
	st.mu.Lock()
	active := !st.closed && !st.finQueued && st.totalSent < st.split.budget
	st.mu.Unlock()
	return active
}

// recordSplitSend commits a sent Phase-1 control or data fragment into the stream's BWR ledger (txLoop only).
func (st *Stream) recordSplitSend(laneID, groupID uint32, payloadBytes int, isData bool) (switched, dirAvoided bool) {
	if st == nil || laneID == 0 {
		return false, false
	}
	sp := &st.split
	if sp.lastLaneID != 0 && sp.lastLaneID != laneID {
		switched = true
	}
	if rxTotal := sp.rxTotalBytes.Load(); rxTotal > 0 {
		inB := sp.inboundLaneBytes(laneID)
		lanesN := max(2, sp.nEntries)
		if inB == 0 || float64(inB)/float64(rxTotal) < 1.0/float64(lanesN) {
			dirAvoided = true
		}
	}
	sp.lastLaneID = laneID
	sp.lastGroupID = groupID
	if !isData {
		return switched, dirAvoided
	}
	sp.frags++
	if payloadBytes > 0 {
		n := uint64(payloadBytes)
		sp.totalBytes += n
		found := false
		for i := range sp.nEntries {
			if sp.entries[i].laneID == laneID {
				sp.entries[i].sentBytes += n
				found = true
				break
			}
		}
		// Seed entry when FastOpen StreamOpen sends data before the first syncEntries(healthy) call;
		// weight==0 forces syncEntries to sample Dirichlet weights while preserving sentBytes.
		if !found && sp.nEntries < len(sp.entries) {
			sp.entries[sp.nEntries] = splitLaneEntry{
				laneID:    laneID,
				groupID:   groupID,
				sentBytes: n,
			}
			sp.nEntries++
		}
	}
	if sp.bwrLaneID == laneID && sp.bwrBurstLeft > 0 {
		sp.bwrBurstLeft--
	} else {
		sp.bwrBurstLeft = 0
	}
	return switched, dirAvoided
}

// sampleDirichletCapped fills out[:n] with a random probability vector summing to 1.0 whose
// coordinates are strictly bounded by maxShare (TrafficSliver §6 + Figure 4 water-filling cap).
func sampleDirichletCapped(out []float64) {
	n := len(out)
	if n == 0 {
		return
	}
	if n == 1 {
		out[0] = 1.0
		return
	}
	if n == 2 {
		// Smooth uniform split in [1-cap, cap] = [0.38, 0.62]: avoids boundary pile-up while
		// staying strictly below Figure 4's high-leakage region (>0.80) and off fixed 50/50.
		u := (float64(fastRandomUint32()) + 0.5) / 4294967296.0
		lo := 1.0 - handshakeSplitDirichletCap2
		w0 := lo + u*(2*handshakeSplitDirichletCap2-1.0)
		out[0] = w0
		out[1] = 1.0 - w0
		return
	}

	maxShare := handshakeSplitDirichletCap3Plus
	if minFeasible := 1.0 / float64(n); maxShare < minFeasible {
		maxShare = minFeasible
	}

	// Sample Dirichlet(1,...,1) via independent standard Exponential(1) variates: -ln(U).
	var fixed [maxActiveLanes * 2]bool
	for i := range n {
		u := (float64(fastRandomUint32()) + 0.5) / 4294967296.0
		out[i] = -math.Log(u)
	}

	// Iterative water-filling projection onto {w >= 0, sum(w) == 1, max(w) <= maxShare}.
	remMass := 1.0
	for range n {
		var freeSum float64
		for i := range n {
			if !fixed[i] {
				freeSum += out[i]
			}
		}
		if freeSum <= 0 {
			remCnt := 0
			for i := range n {
				if !fixed[i] {
					remCnt++
				}
			}
			if remCnt > 0 {
				eq := remMass / float64(remCnt)
				for i := range n {
					if !fixed[i] {
						out[i] = eq
					}
				}
			}
			return
		}
		scale := remMass / freeSum
		cappedAny := false
		for i := range n {
			if !fixed[i] {
				w := out[i] * scale
				if w > maxShare {
					out[i] = maxShare
					fixed[i] = true
					remMass -= maxShare
					cappedAny = true
				}
			}
		}
		if !cappedAny {
			for i := range n {
				if !fixed[i] {
					out[i] *= scale
				}
			}
			return
		}
	}
}

// syncEntries reconciles the stream's Dirichlet weight vector with the currently healthy lane pool,
// preserving weights and sentBytes for unchanged lanes while smoothly resampling if membership changes.
func (sp *streamSplitState) syncEntries(healthy []*laneState) {
	n := len(healthy)
	if n > len(sp.entries) {
		n = len(sp.entries)
	}
	if sp.nEntries == n {
		same := true
		for i := range n {
			if sp.entries[i].laneID != healthy[i].id || sp.entries[i].weight <= 0 {
				same = false
				break
			}
		}
		if same {
			return
		}
	}

	var prev [maxActiveLanes * 2]splitLaneEntry
	prevN := sp.nEntries
	copy(prev[:prevN], sp.entries[:prevN])

	var weights [maxActiveLanes * 2]float64
	sampleDirichletCapped(weights[:n])

	for i := range n {
		l := healthy[i]
		gid := groupIDV4
		if l.cc != nil && l.cc.GroupID != 0 {
			gid = l.cc.GroupID
		}
		var sent uint64
		for j := range prevN {
			if prev[j].laneID == l.id {
				sent = prev[j].sentBytes
				break
			}
		}
		sp.entries[i] = splitLaneEntry{
			laneID:    l.id,
			groupID:   gid,
			weight:    weights[i],
			sentBytes: sent,
		}
	}
	sp.nEntries = n
}

func (sp *streamSplitState) entryFor(laneID uint32) *splitLaneEntry {
	for i := range sp.nEntries {
		if sp.entries[i].laneID == laneID {
			return &sp.entries[i]
		}
	}
	return nil
}

// peekHead5Locked copies up to 5 leading unsent bytes at st.headOff without mutating outChunks.
func (st *Stream) peekHead5Locked() (hdr [5]byte, n int) {
	for _, c := range st.outChunks {
		avail := c.end - c.start
		if avail <= 0 {
			continue
		}
		copied := copy(hdr[n:], c.buf[c.start:c.end])
		n += copied
		if n == 5 {
			break
		}
	}
	return hdr, n
}

// detectTLSRecordLen checks whether hdr starts with a standard TLS record header
// (ContentType 0x14..0x17, LegacyVersion 0x0300..0x0304) and returns (5+recordLength, contentType, true).
func detectTLSRecordLen(hdr [5]byte, n int) (int, byte, bool) {
	if n < 5 {
		return 0, 0, false
	}
	ct := hdr[0]
	if ct < 0x14 || ct > 0x17 {
		return 0, 0, false
	}
	if hdr[1] != 0x03 || hdr[2] > 0x04 {
		return 0, 0, false
	}
	recLen := int(be.Uint16(hdr[3:5]))
	if recLen == 0 || recLen > 16640 {
		return 0, 0, false
	}
	return 5 + recLen, ct, true
}

// handshakeSplitCap computes the byte budget passed to popStreamFrameInto during Phase 1:
//   - Stage 1a (sent < subMTUBudget, 4-6 KiB std / 5-7 KiB high): irregular sub-MTU slices plus
//     active TLS record boundary breaking across distinct outer paths.
//   - Stage 1b (subMTUBudget <= sent < budget, up to 10-18 / 14-24 KiB): lifts the sub-MTU cap to
//     full-MTU packets (preventing artificial small-packet storms on HTTP/3 responses) while still
//     breaking any late TLS Handshake (0x16) records (e.g. oversized cert chains) and keeping BWR
//     multi-path switching active.
func (st *Stream) handshakeSplitCap(avail int, mode HandshakeSplitMode, stealth StealthLevel) int {
	if st == nil || st.split.budget == 0 || avail <= 0 {
		return avail
	}
	enabled, aggressive := effectiveHandshakeSplit(mode, stealth)
	if !enabled {
		return avail
	}

	st.mu.Lock()
	sent := st.totalSent
	unsent := st.unsentBytesLocked()
	headOff := st.headOff
	head5, headN := st.peekHead5Locked()
	st.mu.Unlock()

	if sent >= st.split.budget || unsent <= 0 {
		return avail
	}

	hdrLen := StreamDataHeaderLen(st.id, headOff, unsent, true)
	maxData := avail - hdrLen
	if maxData <= handshakeSplitFloor {
		return avail
	}

	tlsRecEnd, tlsCT, isTLS := detectTLSRecordLen(head5, headN)

	// Stage 1b: normal full-MTU BWR window (no small-packet cap unless a late TLS Handshake record 0x16 starts here).
	if st.split.subMTUBudget > 0 && sent >= st.split.subMTUBudget {
		if isTLS && tlsCT == 0x16 && tlsRecEnd >= handshakeSplitFirstMinInput && tlsRecEnd <= maxData+16 {
			innerMax := min(maxData, tlsRecEnd-handshakeSplitMinTail)
			if innerMax >= handshakeSplitFloor {
				pct := 30 + int(fastRandomUint32()%36)
				chunk := tlsRecEnd * pct / 100
				if chunk < handshakeSplitFloor {
					chunk = handshakeSplitFloor
				}
				if chunk > innerMax {
					chunk = innerMax
				}
				capAvail := StreamDataHeaderLen(st.id, headOff, chunk, true) + chunk
				if capAvail < avail {
					return capAvail
				}
			}
		}
		return avail
	}

	minInput := handshakeSplitContMinInput
	if st.split.frags == 0 {
		minInput = handshakeSplitFirstMinInput
	}
	if unsent < minInput {
		return avail
	}

	upper := handshakeSplitStdMax
	loPct, spanPct := 28, 35 // 28%..62%
	if aggressive {
		upper = handshakeSplitHighMax
		loPct, spanPct = 24, 33 // 24%..56%
	}

	r := fastRandomUint32()
	var chunk int
	if unsent <= maxData {
		pct := loPct + int(r%uint32(spanPct))
		chunk = unsent * pct / 100
		maxFirst := unsent - handshakeSplitMinTail
		if maxFirst < handshakeSplitFloor {
			return avail
		}
		if chunk < handshakeSplitFloor {
			chunk = handshakeSplitFloor
		}
		if chunk > maxFirst {
			chunk = maxFirst
		}
		if chunk > upper {
			jitter := int((r >> 8) % 97)
			chunk = max(handshakeSplitFloor, upper-jitter)
		}
	} else {
		ceil := min(maxData*3/4, upper)
		floor := min(ceil, 224)
		if aggressive {
			ceil = min(maxData/2, upper)
			floor = min(ceil, 144)
		}
		if ceil <= floor {
			chunk = floor
		} else {
			chunk = floor + int(r%uint32(ceil-floor+1))
		}
	}

	// Actively break inner TLS record boundaries: if the slice lands near or past the end of a
	// TLS record starting at headOff, shift the cut point inside the record so no single outer
	// path observes an intact encapsulated TLS handshake record.
	if isTLS && tlsRecEnd >= handshakeSplitFirstMinInput {
		nearBoundary := chunk >= tlsRecEnd-16 && chunk <= tlsRecEnd+16
		swallowsRecord := st.split.frags == 0 && chunk >= tlsRecEnd && tlsRecEnd <= unsent
		if nearBoundary || swallowsRecord {
			innerMax := min(maxData, tlsRecEnd-handshakeSplitMinTail)
			if innerMax >= handshakeSplitFloor {
				pct := 30 + int((r>>16)%36) // 30%..65% inside the TLS record
				chunk = tlsRecEnd * pct / 100
				if chunk < handshakeSplitFloor {
					chunk = handshakeSplitFloor
				}
				if chunk > innerMax {
					chunk = innerMax
				}
			}
		}
	}

	if chunk < handshakeSplitFloor {
		chunk = handshakeSplitFloor
	}
	if chunk >= maxData {
		return avail
	}
	capAvail := StreamDataHeaderLen(st.id, headOff, chunk, true) + chunk
	if capAvail > avail {
		capAvail = avail
	}
	return capAvail
}

// splitInitialOpenData splits a FastOpen initial payload (e.g. TLS ClientHello) so the prefix
// rides in FrameStreamOpen on one lane while the remainder is scheduled via FrameStreamData on a
// distinct path.
func splitInitialOpenData(initial []byte, mode HandshakeSplitMode, stealth StealthLevel) (prefix, rest []byte) {
	enabled, aggressive := effectiveHandshakeSplit(mode, stealth)
	if !enabled || len(initial) < handshakeSplitFirstMinInput {
		return initial, nil
	}
	loPct, spanPct := 28, 30 // 28%..57%
	if aggressive {
		loPct, spanPct = 22, 29 // 22%..50%
	}
	cut := len(initial) * (loPct + int(fastRandomUint32()%uint32(spanPct))) / 100
	if cut < handshakeSplitFloor {
		cut = handshakeSplitFloor
	}
	if maxCut := len(initial) - handshakeSplitMinTail; cut > maxCut {
		cut = maxCut
	}
	if cut <= 0 || cut >= len(initial) {
		return initial, nil
	}
	return initial[:cut], initial[cut:]
}

func laneSplitEligible(l *laneState, now time.Time, staleCutoff time.Duration, server bool) bool {
	if l == nil || l.phase != laneActive || l.cc == nil {
		return false
	}
	if l.cc.Quarantined || l.cc.TrialMode || l.ptoBlackholes > 0 {
		return false
	}
	if server && l.railSend == nil && !l.remoteAddr.IsValid() {
		return false
	}
	if l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff {
		return false
	}
	return true
}

func laneSplitETA(l *laneState, now time.Time, refRTT time.Duration) time.Duration {
	rtt := l.cc.SRTT
	if rtt <= 0 {
		rtt = refRTT
	}
	wait := time.Duration(0)
	if l.cc.NextSend.After(now) {
		wait = l.cc.NextSend.Sub(now)
	}
	return wait + rtt/2 + l.cc.EffectiveQueueDelay() + time.Duration(l.cc.EffectiveLoss()*float64(rtt))
}

// collectHealthySplitLanes filters active lanes under the tight latency guardrail into dst
// (zero heap allocation). Shared by both OpenStream and txLoop so their criteria never diverge.
func (f *PathFabric) collectHealthySplitLanes(lanes, dst []*laneState, now time.Time, server bool) []*laneState {
	if len(lanes) < 2 {
		return dst[:0]
	}
	var refRTT time.Duration
	bestRTT := time.Duration(math.MaxInt64)
	anyHealthyUDP := false
	for _, l := range lanes {
		if l.phase != laneActive || l.cc == nil {
			continue
		}
		if l.cc.SRTT > refRTT {
			refRTT = l.cc.SRTT
		}
		if !l.isTCP && !l.cc.Quarantined && !l.cc.TrialMode && l.ptoBlackholes == 0 {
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

	bestBaseETA := time.Duration(math.MaxInt64)
	for _, l := range lanes {
		if !laneSplitEligible(l, now, staleCutoff, server) {
			continue
		}
		if l.isTCP && anyHealthyUDP && (l.cc.EffectiveQueueDelay() >= 40*time.Millisecond || l.cc.Inflight >= 48<<10) {
			continue
		}
		eta := laneSplitETA(l, now, refRTT)
		if eta < bestBaseETA {
			bestBaseETA = eta
		}
	}
	if bestBaseETA == time.Duration(math.MaxInt64) {
		return dst[:0]
	}

	// Tight latency guardrail: min(35ms, max(15ms, bestRTT/2)) so splitting never drags a 20ms
	// TLS handshake onto an 80ms slow backup path.
	guardBase := bestRTT
	if guardBase == time.Duration(math.MaxInt64) {
		guardBase = refRTT
	}
	maxSkew := min(35*time.Millisecond, max(15*time.Millisecond, guardBase/2))

	out := dst[:0]
	for _, l := range lanes {
		if !laneSplitEligible(l, now, staleCutoff, server) {
			continue
		}
		if l.isTCP && anyHealthyUDP && (l.cc.EffectiveQueueDelay() >= 40*time.Millisecond || l.cc.Inflight >= 48<<10) {
			continue
		}
		if laneSplitETA(l, now, refRTT)-bestBaseETA > maxSkew {
			continue
		}
		if len(out) < cap(out) {
			out = append(out, l)
		}
	}
	return out
}

func (f *PathFabric) hasHealthySplitLanes(lanes []*laneState, now time.Time, server bool) bool {
	var buf [maxActiveLanes * 2]*laneState
	return len(f.collectHealthySplitLanes(lanes, buf[:0], now, server)) >= 2
}

// selectSplitControlLane picks a random ready lane from the tight-latency healthy split pool for
// FrameStreamOpen / FrameStreamAccept control frames so FastOpen TLS ClientHello prefixes do not
// concentrate onto the single lowest-RTT outer 5-tuple across every new stream.
// Strictly non-blocking; returns nil to fall back to PickSendLane if <2 healthy lanes are available.
func (f *PathFabric) selectSplitControlLane(lanes []*laneState, now time.Time, server bool) *laneState {
	var healthyBuf [maxActiveLanes * 2]*laneState
	healthy := f.collectHealthySplitLanes(lanes, healthyBuf[:0], now, server)
	if len(healthy) < 2 {
		return nil
	}
	var readyBuf [maxActiveLanes * 2]*laneState
	ready := readyBuf[:0]
	for _, l := range healthy {
		if l.railCanSend != nil && !l.railCanSend() {
			continue
		}
		if !l.cc.CanSend() {
			continue
		}
		if !l.cc.NextSend.After(now) {
			ready = append(ready, l)
		}
	}
	if len(ready) == 0 {
		for _, l := range healthy {
			if (l.railCanSend == nil || l.railCanSend()) && l.cc.CanSend() {
				ready = append(ready, l)
			}
		}
	}
	if len(ready) == 0 {
		return nil
	}
	return ready[int(fastRandomUint32()%uint32(len(ready)))]
}

// selectSplitLane performs TrafficSliver BWR + directional anti-affinity path selection for st.
// Returns (picked, earliestNext, splitActive).
//
// Pacing & bulk coexistence invariants:
//   - When hasConcurrentBulk is true, NEVER sleeps Session.txLoop if any healthy lane is ready now,
//     so a Phase-1 handshake stream can never stall concurrent Phase-2 bulk throughput.
//   - When hasConcurrentBulk is false, considers all healthy lanes whose pacing cooldown is within
//     handshakeSplitMaxPaceWait (4ms) so Dirichlet weights, BWR micro-bursts, directional avoidance,
//     and Figure 4's R<=0.60 share ceiling remain exact even under tight per-lane pacing (preventing
//     single-lane pacing-wakeup snowballing).
func (f *PathFabric) selectSplitLane(
	lanes []*laneState,
	now time.Time,
	st *Stream,
	hasConcurrentBulk bool,
	server bool,
) (picked *laneState, earliestNext time.Time, splitActive bool) {
	if st == nil || st.split.budget == 0 {
		return nil, time.Time{}, false
	}
	var healthyBuf [maxActiveLanes * 2]*laneState
	healthy := f.collectHealthySplitLanes(lanes, healthyBuf[:0], now, server)
	if len(healthy) < 2 {
		return nil, time.Time{}, false
	}

	sp := &st.split
	sp.syncEntries(healthy)

	var readyBuf [maxActiveLanes * 2]*laneState
	var paceBuf [maxActiveLanes * 2]*laneState
	ready := readyBuf[:0]
	paceable := paceBuf[:0]
	for _, l := range healthy {
		if l.railCanSend != nil && !l.railCanSend() {
			soon := now.Add(500 * time.Microsecond)
			if earliestNext.IsZero() || soon.Before(earliestNext) {
				earliestNext = soon
			}
			continue
		}
		if !l.cc.CanSend() {
			continue
		}
		if l.cc.NextSend.After(now) {
			if earliestNext.IsZero() || l.cc.NextSend.Before(earliestNext) {
				earliestNext = l.cc.NextSend
			}
			if l.cc.NextSend.Sub(now) <= handshakeSplitMaxPaceWait {
				paceable = append(paceable, l)
			}
			continue
		}
		ready = append(ready, l)
		paceable = append(paceable, l)
	}
	if len(paceable) == 0 {
		sp.pendingLaneID = 0
		return nil, earliestNext, true
	}

	var pool []*laneState
	if hasConcurrentBulk {
		// Strict non-blocking mode when bulk flows coexist in Session.txLoop.
		sp.pendingLaneID = 0
		if len(ready) == 0 {
			return nil, earliestNext, true
		}
		if len(ready) == 1 {
			return ready[0], time.Time{}, true
		}
		pool = ready
	} else {
		if len(paceable) == 1 {
			sp.pendingLaneID = 0
			if !paceable[0].cc.NextSend.After(now) {
				return paceable[0], time.Time{}, true
			}
			return nil, paceable[0].cc.NextSend, true
		}
		// Honor a previously drawn lane pinned across its sub-millisecond pacing cooldown so
		// wakeup jitter cannot bias Dirichlet/BWR probabilities.
		if sp.pendingLaneID != 0 {
			for _, l := range paceable {
				if l.id == sp.pendingLaneID {
					if !l.cc.NextSend.After(now) {
						sp.pendingLaneID = 0
						return l, time.Time{}, true
					}
					return nil, l.cc.NextSend, true
				}
			}
			sp.pendingLaneID = 0
		}
		pool = paceable
	}

	var inLaneShare [maxActiveLanes * 2]float64
	var inGroupShare [maxActiveLanes * 2]float64
	rxTotal := sp.rxTotalBytes.Load()
	minPoolInShare := 1.0
	if rxTotal > 0 {
		var poolInSum uint64
		var poolInBytes [maxActiveLanes * 2]uint64
		for i, l := range pool {
			b := sp.inboundLaneBytes(l.id)
			poolInBytes[i] = b
			poolInSum += b
		}
		denom := float64(max(rxTotal, poolInSum))
		for i, l := range pool {
			sh := float64(poolInBytes[i]) / denom
			inLaneShare[i] = sh
			if sh < minPoolInShare {
				minPoolInShare = sh
			}
			gid := groupIDV4
			if l.cc != nil && l.cc.GroupID != 0 {
				gid = l.cc.GroupID
			}
			inGroupShare[i] = min(1.0, float64(sp.inboundGroupBytes(gid))/denom)
		}
	}

	hardShare := handshakeSplitHardShare3Plus
	if len(healthy) == 2 {
		hardShare = handshakeSplitHardShare2
	}
	enforceShare := sp.frags >= 2 && sp.totalBytes >= 768

	// Check whether at least one candidate lane is still below the runtime byte-share ceiling.
	hasUnderShare := false
	if enforceShare {
		for _, l := range pool {
			if e := sp.entryFor(l.id); e == nil || float64(e.sentBytes)/float64(sp.totalBytes) < hardShare {
				hasUnderShare = true
				break
			}
		}
	}

	// 1. Batched Weighted Random (BWR) micro-burst continuation:
	// After the mandatory first-fragment split (frags >= 1), continue an active micro-burst on
	// bwrLaneID as long as it remains in pool, under its share cap, and not heavily inbound-loaded.
	if sp.frags >= 1 && sp.bwrBurstLeft > 0 && sp.bwrLaneID != 0 {
		for i, l := range pool {
			if l.id != sp.bwrLaneID {
				continue
			}
			overShare := false
			if enforceShare && hasUnderShare {
				if e := sp.entryFor(l.id); e != nil && float64(e.sentBytes)/float64(sp.totalBytes) >= hardShare {
					overShare = true
				}
			}
			overlapBad := rxTotal > 0 && inLaneShare[i] > minPoolInShare+0.15
			if !overShare && !overlapBad {
				picked = l
			}
			break
		}
		if picked == nil {
			sp.bwrBurstLeft = 0
		}
	}

	// 2. Dirichlet weighted random draw with continuous directional decay and runtime R<=0.60 ceiling.
	if picked == nil {
		var effW [maxActiveLanes * 2]float64
		var totalW float64
		for i, l := range pool {
			// Hard runtime single-path share ceiling (TrafficSliver Figure 4: R <= 0.60).
			if enforceShare && hasUnderShare {
				if e := sp.entryFor(l.id); e != nil && float64(e.sentBytes)/float64(sp.totalBytes) >= hardShare {
					effW[i] = 0
					continue
				}
			}
			// Guarantee the first data slice leaves the FrameStreamOpen/Accept lane, and the
			// second slice of a split initial flight leaves the first slice's lane.
			if sp.frags <= 1 && sp.lastLaneID != 0 && l.id == sp.lastLaneID {
				effW[i] = 0
				continue
			}
			w := 1.0 / float64(len(pool))
			if e := sp.entryFor(l.id); e != nil && e.weight > 0 {
				w = e.weight
			}
			// Continuous byte-weighted directional anti-affinity (TrafficSliver Table 1 By-Direction).
			if rxTotal > 0 {
				w *= math.Exp(-handshakeSplitInboundLaneDecay*inLaneShare[i] - handshakeSplitInboundGroupDecay*inGroupShare[i])
			}
			effW[i] = w
			totalW += w
		}

		if totalW > 0 {
			u := ((float64(fastRandomUint32()) + 0.5) / 4294967296.0) * totalW
			var acc float64
			for i, l := range pool {
				if effW[i] <= 0 {
					continue
				}
				acc += effW[i]
				if u <= acc {
					picked = l
					break
				}
			}
		}
		if picked == nil {
			for _, l := range pool {
				if !enforceShare || !hasUnderShare {
					picked = l
					break
				}
				if e := sp.entryFor(l.id); e == nil || float64(e.sentBytes)/float64(sp.totalBytes) < hardShare {
					picked = l
					break
				}
			}
			if picked == nil {
				picked = pool[0]
			}
		}

		// Assign next BWR total micro-burst length (recordSplitSend decrements by 1 per sent slice):
		// - frags == 0 (first flight): burst=1 so the remainder immediately draws a distinct lane.
		// - Near hardShare ceiling: burst=1 so a 2-slice burst cannot overshoot Figure 4's bound.
		// - Otherwise: variable 1..2 consecutive slices per BWR draw.
		sp.bwrLaneID = picked.id
		nearCap := false
		if sp.totalBytes >= 768 {
			if e := sp.entryFor(picked.id); e != nil && float64(e.sentBytes)/float64(sp.totalBytes) >= hardShare-0.12 {
				nearCap = true
			}
		}
		if sp.frags == 0 || nearCap {
			sp.bwrBurstLeft = 1
		} else if sp.aggressive {
			if fastRandomUint32()&3 == 0 {
				sp.bwrBurstLeft = 2
			} else {
				sp.bwrBurstLeft = 1
			}
		} else {
			sp.bwrBurstLeft = 1 + int(fastRandomUint32()&1)
		}
	}

	if !picked.cc.NextSend.After(now) {
		sp.pendingLaneID = 0
		return picked, time.Time{}, true
	}
	sp.pendingLaneID = picked.id
	return nil, picked.cc.NextSend, true
}
