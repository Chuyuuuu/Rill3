package rill

// GF(2^8) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp      [512]byte
	gfLog      [256]byte
	gfInv      [256]byte
	gfMulTable [256][256]byte
	gfLoTable  [256][16]byte // 4-bit low nibble SIMD lookup tables (NEON VTBL / AVX2 VPSHUFB)
	gfHiTable  [256][16]byte // 4-bit high nibble SIMD lookup tables
)

func init() {
	x := 1
	for i := range 255 {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	for a := 1; a < 256; a++ {
		gfInv[a] = gfExp[255-int(gfLog[a])]
		la := int(gfLog[a])
		for b := 1; b < 256; b++ {
			gfMulTable[a][b] = gfExp[la+int(gfLog[b])]
		}
		for nib := 0; nib < 16; nib++ {
			gfLoTable[a][nib] = gfMulTable[a][nib]
			gfHiTable[a][nib] = gfMulTable[a][nib<<4]
		}
	}
}

func gfMul(a, b byte) byte { return gfMulTable[a][b] }

// gfMulAdd computes dst[i] ^= coeff * src[i] in GF(2^8) using SIMD (NEON / AVX2 / SSSE3).
func gfMulAdd(dst, src []byte, coeff byte) {
	gfMulAddKernel(dst, src, coeff)
}

func gfScale(dst []byte, coeff byte) {
	gfScaleKernel(dst, coeff)
}

// rlncCoeff produces deterministic non-zero GF(2^8) coefficients from (seed, offset).
func rlncCoeff(seed uint16, idx int) byte {
	h := uint32(seed)*2654435761 ^ uint32(idx+1)*2246822519
	h ^= h >> 16
	h *= 0x45d9f3b
	h ^= h >> 16
	return byte(1 + h%255)
}

const (
	MaxFecWindow    = 32
	fecTxRingSize   = 512
	fecRxRingSize   = 1024
	fecMaxEquations = 96
	fecSlotSize     = 2 + MaxPlaintext
)

type fecTxSlot struct {
	symID uint32
	acked bool
	len   int
	data  [fecSlotSize]byte // [origLen:2 || body]
}

// FecEncoder implements a zero-allocation tunnel-level sliding-window RLNC encoder
// supporting configurable window spans (e.g., 12 for interactive fast track, 16 for bulk fountain track)
// and Coded-ARQ fresh linear repair generation across a full high-BDP RTT ring.
type FecEncoder struct {
	nextSym   uint32
	oldest    uint32
	maxWin    uint32
	ringSize  uint32
	seed      uint16
	credit    float64
	ratio     float64
	minRatio  float64
	tailSent  uint32
	tailCount int
	slots     []fecTxSlot
	repairBuf [fecSlotSize]byte
}

func NewFecEncoder(minRatio float64) *FecEncoder {
	return NewFecEncoderWithConfig(minRatio, MaxFecWindow, fecTxRingSize)
}

func NewFecEncoderWithWindow(minRatio float64, maxWin int) *FecEncoder {
	return NewFecEncoderWithConfig(minRatio, maxWin, fecTxRingSize)
}

func NewFecEncoderWithConfig(minRatio float64, maxWin, ringSize int) *FecEncoder {
	if maxWin <= 0 || maxWin > MaxFecWindow {
		maxWin = MaxFecWindow
	}
	if ringSize < 64 {
		ringSize = fecTxRingSize
	}
	return &FecEncoder{
		nextSym:  1,
		oldest:   1,
		maxWin:   uint32(maxWin),
		ringSize: uint32(ringSize),
		seed:     1,
		minRatio: minRatio,
		ratio:    minRatio,
		slots:    make([]fecTxSlot, ringSize),
	}
}

// SetRatio updates the adaptive repair ratio (0 disables FEC during policer/congestion).
func (e *FecEncoder) SetRatio(r float64) {
	if r < e.minRatio {
		r = e.minRatio
	}
	if r > 0.65 {
		r = 0.65
	}
	e.ratio = r
	if r == 0 {
		e.credit = 0
	}
}

func (e *FecEncoder) Ratio() float64 { return e.ratio }

// AddSource records an encoded inner frame payload into the sliding window.
// Returns the assigned symID and whether a repair packet is due now.
func (e *FecEncoder) AddSource(body []byte) (symID uint32, emitRepair bool) {
	symID = e.nextSym
	e.nextSym++
	s := &e.slots[symID%e.ringSize]
	s.symID = symID
	s.acked = false
	s.len = 2 + len(body)
	be.PutUint16(s.data[:2], uint16(len(body)))
	copy(s.data[2:], body)

	win := e.maxWin
	if win == 0 || win > MaxFecWindow {
		win = MaxFecWindow
	}
	if e.nextSym > e.oldest+win {
		e.oldest = e.nextSym - win
	}
	if e.ratio > 0 {
		e.credit += e.ratio
		if e.credit >= 1.0 {
			e.credit -= 1.0
			emitRepair = true
		}
	}
	return symID, emitRepair
}

// Contains reports whether symID is still live and unacked inside the encoder ring
// and eligible for Coded-ARQ fountain repair.
func (e *FecEncoder) Contains(symID uint32) bool {
	if symID == 0 || symID >= e.nextSym || e.nextSym-symID >= e.ringSize-4 {
		return false
	}
	s := &e.slots[symID%e.ringSize]
	return s.symID == symID && !s.acked
}

// BuildCodedRetx produces a fresh linearly independent RLNC fountain repair packet
// covering a sliding window anchored at targetSymID (Coded-ARQ: 1 repair heals ANY missing
// symbol in the window instead of retransmitting a single packet that may drop again!).
func (e *FecEncoder) BuildCodedRetx(targetSymID uint32, maxRepairBytes int) (base uint32, winLen uint8, seed uint16, repair []byte, ok bool) {
	if !e.Contains(targetSymID) {
		return 0, 0, 0, nil, false
	}
	win := e.maxWin
	if win == 0 || win > MaxFecWindow {
		win = MaxFecWindow
	}
	base = targetSymID
	span := e.nextSym - base
	if span > win {
		span = win
	}
	return e.buildWindowRepair(base, span, maxRepairBytes)
}

// AckCum marks all source symbols <= cumSym as cumulatively acknowledged in O(1).
func (e *FecEncoder) AckCum(cumSym uint32) {
	if cumSym == 0 {
		return
	}
	if cumSym+1 > e.oldest {
		e.oldest = min(cumSym+1, e.nextSym)
	}
}

// AckSymbol marks a source symbol as acknowledged so the sliding window shrinks immediately.
func (e *FecEncoder) AckSymbol(symID uint32) {
	if symID == 0 || symID < e.oldest || symID >= e.nextSym {
		return
	}
	s := &e.slots[symID%e.ringSize]
	if s.symID == symID {
		s.acked = true
	}
	for e.oldest < e.nextSym {
		cur := &e.slots[e.oldest%e.ringSize]
		if cur.symID != e.oldest || !cur.acked {
			break
		}
		e.oldest++
	}
}

// HasTailPending reports whether unacked tail symbols exist that haven't had a tail repair yet.
func (e *FecEncoder) HasTailPending() bool {
	return e.ratio > 0 && e.oldest < e.nextSym && e.tailSent < e.nextSym-1
}

// UnackedSpan returns the number of currently unacked source symbols in the sliding window.
func (e *FecEncoder) UnackedSpan() int {
	if e.oldest >= e.nextSym {
		return 0
	}
	span := e.nextSym - e.oldest
	win := e.maxWin
	if win == 0 || win > MaxFecWindow {
		win = MaxFecWindow
	}
	if span > win {
		span = win
	}
	return int(span)
}

// TailRepairsNeeded reports whether the current burst tail still needs proactive RLNC repair(s)
// up to targetCount (capped by the unacked symbol span), independent of steady-state e.ratio.
func (e *FecEncoder) TailRepairsNeeded(targetCount int) bool {
	if targetCount <= 0 || e.oldest >= e.nextSym {
		return false
	}
	span := e.UnackedSpan()
	if span <= 0 {
		return false
	}
	if targetCount > span {
		targetCount = span
	}
	if e.tailSent < e.nextSym-1 {
		return true
	}
	return e.tailCount < targetCount
}

// BuildRepair encodes a linear combination over the active unacked sliding window.
// Returned slice aliases e.repairBuf until the next BuildRepair call.
func (e *FecEncoder) BuildRepair(maxRepairBytes int) (base uint32, winLen uint8, seed uint16, repair []byte, ok bool) {
	if e.oldest >= e.nextSym {
		return 0, 0, 0, nil, false
	}
	win := e.maxWin
	if win == 0 || win > MaxFecWindow {
		win = MaxFecWindow
	}
	base = e.oldest
	span := e.nextSym - base
	if span > win {
		base = e.nextSym - win
		span = win
	}
	return e.buildWindowRepair(base, span, maxRepairBytes)
}

func (e *FecEncoder) buildWindowRepair(base, span uint32, maxRepairBytes int) (outBase uint32, winLen uint8, seed uint16, repair []byte, ok bool) {
	if span == 0 || base+span > e.nextSym {
		return 0, 0, 0, nil, false
	}
	maxLen := 0
	for i := range span {
		s := &e.slots[(base+i)%e.ringSize]
		if s.symID == base+i && s.len > maxLen {
			maxLen = s.len
		}
	}
	if maxLen == 0 || maxLen > maxRepairBytes {
		for span > 0 {
			maxLen = 0
			for i := range span {
				s := &e.slots[(base+i)%e.ringSize]
				if s.symID == base+i && s.len > maxLen {
					maxLen = s.len
				}
			}
			if maxLen <= maxRepairBytes {
				break
			}
			base++
			span--
		}
		if span == 0 || maxLen == 0 || maxLen > maxRepairBytes {
			return 0, 0, 0, nil, false
		}
	}
	e.seed++
	if e.seed == 0 {
		e.seed = 1
	}
	seed = e.seed
	out := e.repairBuf[:maxLen]
	clear(out)
	for i := range span {
		s := &e.slots[(base+i)%e.ringSize]
		if s.symID != base+i {
			continue
		}
		c := rlncCoeff(seed, int(i))
		gfMulAdd(out[:s.len], s.data[:s.len], c)
	}
	if e.tailSent == e.nextSym-1 {
		e.tailCount++
	} else {
		e.tailSent = e.nextSym - 1
		e.tailCount = 1
	}
	return base, uint8(span), seed, out, true
}

// --- Incremental Gauss-Jordan RREF RLNC Decoder ---

type eqTerm struct {
	symID uint32
	coeff byte
}

type fecEq struct {
	inUse  bool
	terms  [MaxFecWindow]eqTerm
	nterms int
	length int
	data   [fecSlotSize]byte
}

type fecRxSlot struct {
	valid bool
	symID uint32
	len   int
	data  [fecSlotSize]byte
}

// RecoveredSymbol carries a source symbol recovered locally in 0 RTT via RLNC.
type RecoveredSymbol struct {
	SymID uint32
	Body  []byte // slice valid immediately during callback/consumption
}

// FecDecoder maintains a ring of received source symbols and solves burst losses
// via incremental Gauss-Jordan elimination over GF(2^8).
type FecDecoder struct {
	newest    uint32
	ringSize  uint32
	ring      []fecRxSlot
	eqs       [fecMaxEquations]fecEq
	scratchEq fecEq
}

func NewFecDecoder() *FecDecoder {
	return NewFecDecoderWithRing(fecRxRingSize)
}

func NewFecDecoderWithRing(ringSize int) *FecDecoder {
	if ringSize < 256 {
		ringSize = fecRxRingSize
	}
	return &FecDecoder{
		ringSize: uint32(ringSize),
		ring:     make([]fecRxSlot, ringSize),
	}
}

func (d *FecDecoder) hasSymbol(symID uint32) (*fecRxSlot, bool) {
	s := &d.ring[symID%d.ringSize]
	if s.valid && s.symID == symID {
		return s, true
	}
	return nil, false
}

func (d *FecDecoder) storeSymbol(symID uint32, encoded []byte) {
	if symID > d.newest {
		d.newest = symID
	}
	s := &d.ring[symID%d.ringSize]
	s.valid = true
	s.symID = symID
	s.len = len(encoded)
	copy(s.data[:len(encoded)], encoded)
}

// OnSource registers a directly received source symbol and triggers any pending recoveries.
func (d *FecDecoder) OnSource(symID uint32, body []byte, onRecovered func(symID uint32, body []byte)) {
	if symID == 0 || 2+len(body) > fecSlotSize {
		return
	}
	if _, ok := d.hasSymbol(symID); ok {
		return
	}
	var encoded [fecSlotSize]byte
	be.PutUint16(encoded[:2], uint16(len(body)))
	copy(encoded[2:], body)
	encSlice := encoded[:2+len(body)]
	d.storeSymbol(symID, encSlice)
	d.substituteAll(symID, encSlice, onRecovered)
	d.pruneOld()
}

// OnRepair processes an incoming RLNC repair frame and invokes onRecovered for every
// missing source symbol solved (handles single and multi-packet burst losses).
func (d *FecDecoder) OnRepair(base uint32, winLen uint8, seed uint16, repair []byte, onRecovered func(symID uint32, body []byte)) {
	if winLen == 0 || winLen > MaxFecWindow || len(repair) < 2 || len(repair) > fecSlotSize {
		return
	}
	top := base + uint32(winLen) - 1
	if top > d.newest {
		d.newest = top
	}
	if d.newest > d.ringSize && top+d.ringSize/2 < d.newest {
		return
	}
	eq := &d.scratchEq
	eq.nterms = 0
	eq.length = len(repair)
	copy(eq.data[:len(repair)], repair)

	for i := range int(winLen) {
		sid := base + uint32(i)
		c := rlncCoeff(seed, i)
		if known, ok := d.hasSymbol(sid); ok {
			if known.len > eq.length {
				clear(eq.data[eq.length:known.len])
				eq.length = known.len
			}
			gfMulAdd(eq.data[:known.len], known.data[:known.len], c)
		} else {
			eq.terms[eq.nterms] = eqTerm{symID: sid, coeff: c}
			eq.nterms++
		}
	}
	if eq.nterms == 0 {
		return
	}
	d.insertAndSolve(eq, onRecovered)
	d.pruneOld()
}

func (d *FecDecoder) findPivot(symID uint32) *fecEq {
	for i := range d.eqs {
		if d.eqs[i].inUse && d.eqs[i].nterms > 0 && d.eqs[i].terms[0].symID == symID {
			return &d.eqs[i]
		}
	}
	return nil
}

func (d *FecDecoder) allocEq() *fecEq {
	var oldest *fecEq
	for i := range d.eqs {
		if !d.eqs[i].inUse {
			d.eqs[i].inUse = true
			return &d.eqs[i]
		}
		if oldest == nil || d.eqs[i].terms[0].symID < oldest.terms[0].symID {
			oldest = &d.eqs[i]
		}
	}
	// Evict oldest equation when full.
	oldest.inUse = true
	return oldest
}

// eliminate subtracts factor * pivot from target (target ^= factor * pivot).
func eliminate(target, pivot *fecEq, factor byte) {
	if factor == 0 {
		return
	}
	if pivot.length > target.length {
		clear(target.data[target.length:pivot.length])
		target.length = pivot.length
	}
	gfMulAdd(target.data[:pivot.length], pivot.data[:pivot.length], factor)

	// Merge sorted term lists target.terms and factor*pivot.terms.
	var merged [MaxFecWindow * 2]eqTerm
	i, j, k := 0, 0, 0
	for i < target.nterms && j < pivot.nterms {
		a, b := target.terms[i], pivot.terms[j]
		switch {
		case a.symID < b.symID:
			merged[k] = a
			k++
			i++
		case b.symID < a.symID:
			merged[k] = eqTerm{symID: b.symID, coeff: gfMul(b.coeff, factor)}
			k++
			j++
		default:
			c := a.coeff ^ gfMul(b.coeff, factor)
			if c != 0 {
				merged[k] = eqTerm{symID: a.symID, coeff: c}
				k++
			}
			i++
			j++
		}
	}
	for ; i < target.nterms; i++ {
		merged[k] = target.terms[i]
		k++
	}
	for ; j < pivot.nterms; j++ {
		b := pivot.terms[j]
		merged[k] = eqTerm{symID: b.symID, coeff: gfMul(b.coeff, factor)}
		k++
	}
	if k > MaxFecWindow {
		// Drop equation if merged span exceeds dense cap (rare under extreme loss).
		target.nterms = 0
		return
	}
	copy(target.terms[:k], merged[:k])
	target.nterms = k
}

func (eq *fecEq) normalize() {
	if eq.nterms == 0 {
		return
	}
	c := eq.terms[0].coeff
	if c == 1 {
		return
	}
	inv := gfInv[c]
	for i := range eq.nterms {
		eq.terms[i].coeff = gfMul(eq.terms[i].coeff, inv)
	}
	gfScale(eq.data[:eq.length], inv)
}

func (eq *fecEq) findTerm(symID uint32) (int, byte) {
	for i := range eq.nterms {
		if eq.terms[i].symID == symID {
			return i, eq.terms[i].coeff
		}
		if eq.terms[i].symID > symID {
			break
		}
	}
	return -1, 0
}

func (d *FecDecoder) insertAndSolve(eq *fecEq, onRecovered func(symID uint32, body []byte)) {
	// Reduce eq against all existing pivots so eq's leading term is unique.
	for eq.nterms > 0 {
		piv := d.findPivot(eq.terms[0].symID)
		if piv == nil {
			break
		}
		eliminate(eq, piv, eq.terms[0].coeff)
	}
	if eq.nterms == 0 {
		return
	}
	eq.normalize()

	// Fast path: 1 unknown left -> immediately solved!
	if eq.nterms == 1 {
		d.commitSolved(eq.terms[0].symID, eq.data[:eq.length], onRecovered)
		return
	}

	// Copy into pivot table and back-eliminate into all other pivots (Gauss-Jordan RREF).
	slot := d.allocEq()
	*slot = *eq
	slot.inUse = true
	pivID := slot.terms[0].symID

	// Also eliminate any existing pivot that appears in slot's non-leading terms.
	for idx := 1; idx < slot.nterms; {
		if p := d.findPivot(slot.terms[idx].symID); p != nil {
			eliminate(slot, p, slot.terms[idx].coeff)
			if slot.nterms == 0 {
				slot.inUse = false
				return
			}
			slot.normalize()
			idx = 1
			continue
		}
		idx++
	}
	if slot.nterms == 1 {
		sid := slot.terms[0].symID
		var solved [fecSlotSize]byte
		slen := slot.length
		copy(solved[:slen], slot.data[:slen])
		slot.inUse = false
		d.commitSolved(sid, solved[:slen], onRecovered)
		return
	}

	// Back-substitute new pivot into existing equations.
	for i := range d.eqs {
		other := &d.eqs[i]
		if !other.inUse || other == slot {
			continue
		}
		if _, c := other.findTerm(pivID); c != 0 {
			eliminate(other, slot, c)
			if other.nterms == 0 {
				other.inUse = false
			}
		}
	}
	d.drainSolved(onRecovered)
}

func (d *FecDecoder) substituteAll(symID uint32, encoded []byte, onRecovered func(symID uint32, body []byte)) {
	var shifted []fecEq
	for i := range d.eqs {
		eq := &d.eqs[i]
		if !eq.inUse {
			continue
		}
		idx, c := eq.findTerm(symID)
		if idx < 0 {
			continue
		}
		if len(encoded) > eq.length {
			clear(eq.data[eq.length:len(encoded)])
			eq.length = len(encoded)
		}
		gfMulAdd(eq.data[:len(encoded)], encoded, c)
		copy(eq.terms[idx:], eq.terms[idx+1:eq.nterms])
		eq.nterms--
		if eq.nterms == 0 {
			eq.inUse = false
		} else if idx == 0 {
			eq.normalize()
			// Leading pivot changed! Re-insert equations with >=2 terms so RREF stays
			// strictly invariant (prevents duplicate pivots across out-of-order lanes).
			if eq.nterms >= 2 {
				shifted = append(shifted, *eq)
				eq.inUse = false
			}
		}
	}
	d.drainSolved(onRecovered)
	for i := range shifted {
		sh := &shifted[i]
		// Strip any symbols that became known during drainSolved before re-inserting!
		writeIdx := 0
		for j := 0; j < sh.nterms; j++ {
			t := sh.terms[j]
			if known, ok := d.hasSymbol(t.symID); ok {
				if known.len > sh.length {
					clear(sh.data[sh.length:known.len])
					sh.length = known.len
				}
				gfMulAdd(sh.data[:known.len], known.data[:known.len], t.coeff)
			} else {
				sh.terms[writeIdx] = t
				writeIdx++
			}
		}
		sh.nterms = writeIdx
		if sh.nterms > 0 {
			d.insertAndSolve(sh, onRecovered)
		}
	}
}

func (d *FecDecoder) drainSolved(onRecovered func(symID uint32, body []byte)) {
	for {
		found := false
		for i := range d.eqs {
			eq := &d.eqs[i]
			if !eq.inUse || eq.nterms != 1 {
				continue
			}
			eq.normalize()
			sid := eq.terms[0].symID
			var solved [fecSlotSize]byte
			slen := eq.length
			copy(solved[:slen], eq.data[:slen])
			eq.inUse = false
			found = true
			d.commitSolved(sid, solved[:slen], onRecovered)
		}
		if !found {
			return
		}
	}
}

func (d *FecDecoder) commitSolved(symID uint32, encoded []byte, onRecovered func(symID uint32, body []byte)) {
	if _, exists := d.hasSymbol(symID); exists || len(encoded) < 2 {
		return
	}
	origLen := int(be.Uint16(encoded[:2]))
	if origLen == 0 || 2+origLen > len(encoded) || origLen > MaxPlaintext {
		return
	}
	trimmed := encoded[:2+origLen]
	d.storeSymbol(symID, trimmed)
	d.substituteAll(symID, trimmed, onRecovered)
	if onRecovered != nil {
		onRecovered(symID, trimmed[2:2+origLen])
	}
}

func (d *FecDecoder) pruneOld() {
	if d.newest <= d.ringSize/2 {
		return
	}
	cutoff := d.newest - d.ringSize/2
	for i := range d.eqs {
		if d.eqs[i].inUse && d.eqs[i].nterms > 0 && d.eqs[i].terms[0].symID < cutoff {
			d.eqs[i].inUse = false
		}
	}
}
