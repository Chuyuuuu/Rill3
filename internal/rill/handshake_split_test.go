package rill

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestHandshakeSplit_DirichletCapAndDiversity(t *testing.T) {
	for _, m := range []int{2, 3, 4, 5, 8} {
		const trials = 500
		var w0Vals [trials]float64
		maxCap := handshakeSplitDirichletCap3Plus
		if m == 2 {
			maxCap = handshakeSplitDirichletCap2
		}
		var sumW0 float64
		minW0, maxW0 := 1.0, 0.0
		w := make([]float64, m)
		for tr := range trials {
			sampleDirichletCapped(w)
			var tot float64
			for i, v := range w {
				if v < 0 || v > maxCap+1e-9 {
					t.Fatalf("m=%d trial=%d w[%d]=%.6f exceeds cap %.3f", m, tr, i, v, maxCap)
				}
				if m == 2 && v < 1.0-maxCap-1e-9 {
					t.Fatalf("m=2 trial=%d w[%d]=%.6f below floor %.3f", tr, i, v, 1.0-maxCap)
				}
				tot += v
			}
			if math.Abs(tot-1.0) > 1e-9 {
				t.Fatalf("m=%d trial=%d weights sum to %.12f != 1", m, tr, tot)
			}
			w0Vals[tr] = w[0]
			sumW0 += w[0]
			if w[0] < minW0 {
				minW0 = w[0]
			}
			if w[0] > maxW0 {
				maxW0 = w[0]
			}
		}
		mean := sumW0 / trials
		var variance float64
		for _, v := range w0Vals {
			d := v - mean
			variance += d * d
		}
		stddev := math.Sqrt(variance / trials)
		if m >= 3 && stddev < 0.08 {
			t.Fatalf("m=%d Dirichlet weights lack diversity: stddev=%.4f (range [%.3f, %.3f])", m, stddev, minW0, maxW0)
		}
		if m == 2 && stddev < 0.05 {
			t.Fatalf("m=2 split weights lack diversity: stddev=%.4f (range [%.3f, %.3f])", stddev, minW0, maxW0)
		}
		t.Logf("Dirichlet(m=%d): w0 mean=%.3f stddev=%.3f range=[%.3f, %.3f] cap=%.2f",
			m, mean, stddev, minW0, maxW0, maxCap)
	}
}

// TestHandshakeSplit_StatisticalBWRAndFigure4Bound runs 50 independent 6 KiB handshake bursts over
// 4 homogeneous IPv4 lanes and validates TrafficSliver's key mathematical properties:
//   - All 4 lanes are utilized across the handshake (no collapse to 2-lane ping-pong after pkt 4);
//   - Average max single-lane share E[R_max] <= 0.60 and worst-case R_max < 0.80 (Figure 4);
//   - Significant cross-stream variance in lane-1 share (proves non-uniform Dirichlet BWR, not 1/m RR).
func TestHandshakeSplit_StatisticalBWRAndFigure4Bound(t *testing.T) {
	const (
		trials     = 50
		burstBytes = 6 << 10
	)
	now := time.Now()
	payload := make([]byte, burstBytes)
	_, _ = rand.Read(payload)

	var (
		lane1Shares  [trials]float64
		sumMaxShare  float64
		worstMax     float64
		globalUsed   = make(map[uint32]uint64)
		sawMultiRun  bool
		sawSingleRun bool
	)

	for tr := range trials {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		s := NewPlainSession(ctx, true, uint64(tr+1), SessionOptions{
			Lanes:          4,
			InitialMbps:    100,
			MaxMbps:        500,
			Stealth:        StealthStandard,
			HandshakeSplit: HandshakeSplitBWR,
			DisableRacing:  true,
		})

		var mu sync.Mutex
		bytesByLane := make(map[uint32]uint64, 4)
		var seq []uint32
		rxDone := 0
		for id := uint32(1); id <= 4; id++ {
			laneID := id
			sendBatch := func(pkts []TxPacket) error {
				mu.Lock()
				defer mu.Unlock()
				for _, pkt := range pkts {
					_ = ParseFrames(pkt.Data[StdPlainHdrLen:], func(outer Frame) error {
						return ParseFrames(outer.Body, func(f Frame) error {
							if f.Type == FrameStreamData && len(f.Data) > 0 {
								bytesByLane[laneID] += uint64(len(f.Data))
								seq = append(seq, laneID)
								rxDone += len(f.Data)
							}
							return nil
						})
					})
				}
				if rxDone >= burstBytes {
					cancel()
				}
				return nil
			}
			l := s.AddStdQUICLane(laneID, uint64(laneID), netip.AddrPort{}, false, MinSafeDatagram, func(p []byte) error {
				return sendBatch([]TxPacket{{Data: p}})
			}, sendBatch, func() bool { return true }, nil)
			// Slightly distinct RTTs (20/21/22/23ms) that used to trigger 2-lane ping-pong!
			l.cc.SRTT = time.Duration(20+laneID) * time.Millisecond
			l.cc.TrialMode = false
		}

		st := s.getOrPrecreatePeerStream(1)
		if _, err := st.Write(payload); err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()
		s.txLoop()
		s.Close()
		cancel()

		if rxDone != burstBytes {
			t.Fatalf("trial %d incomplete: %d/%d", tr, rxDone, burstBytes)
		}
		var maxShare float64
		for id := uint32(1); id <= 4; id++ {
			b := bytesByLane[id]
			globalUsed[id] += b
			sh := float64(b) / float64(burstBytes)
			if sh > maxShare {
				maxShare = sh
			}
		}
		lane1Shares[tr] = float64(bytesByLane[1]) / float64(burstBytes)
		sumMaxShare += maxShare
		if maxShare > worstMax {
			worstMax = maxShare
		}
		// Observe run lengths to verify genuine BWR variable micro-bursts (1-2 slices).
		for i := 0; i < len(seq); {
			j := i + 1
			for j < len(seq) && seq[j] == seq[i] {
				j++
			}
			if j-i >= 2 {
				sawMultiRun = true
			} else {
				sawSingleRun = true
			}
			i = j
		}
	}
	_ = now

	// 1. All 4 homogeneous lanes must carry symmetric volume (no collapse or index bias).
	for id := uint32(1); id <= 4; id++ {
		frac := float64(globalUsed[id]) / float64(trials*burstBytes)
		if frac < 0.16 || frac > 0.34 {
			t.Fatalf("lane %d unbalanced across %d trials (share=%.3f, laneTotals=%v)", id, trials, frac, globalUsed)
		}
	}
	// 2. Figure 4 bound: average max single-lane share <= 0.60, worst < 0.72 (well below 0.80 danger zone).
	avgMax := sumMaxShare / trials
	if avgMax > 0.60 || worstMax >= 0.72 {
		t.Fatalf("Figure-4 share bound violated: avgMax=%.3f (want <=0.60), worstMax=%.3f (want <0.72)", avgMax, worstMax)
	}
	// 3. Cross-stream variance proves Dirichlet diversity rather than deterministic 1/m RR.
	var mean float64
	for _, v := range lane1Shares {
		mean += v
	}
	mean /= trials
	var vari float64
	for _, v := range lane1Shares {
		d := v - mean
		vari += d * d
	}
	stddev := math.Sqrt(vari / trials)
	if stddev < 0.08 {
		t.Fatalf("lane-1 share too uniform across trials (stddev=%.4f, mean=%.3f): looks like Round-Robin", stddev, mean)
	}
	if !sawMultiRun || !sawSingleRun {
		t.Fatalf("expected variable BWR micro-burst runs (single=%v multi=%v)", sawSingleRun, sawMultiRun)
	}
	t.Logf("BWR 50-trial stats OK: avgMaxShare=%.3f worstMax=%.3f lane1(mean=%.3f stddev=%.3f) laneTotals=%v",
		avgMax, worstMax, mean, stddev, globalUsed)
}

// TestHandshakeSplit_DirectionalAntiAffinityByDirection verifies TrafficSliver Table-1 By-Direction
// decoupling: when peer's inbound handshake frames arrive on lanes {1, 2} (IPv4 QUIC), outbound
// handshake responses strongly avoid those lanes and prefer disjoint groups/lanes {3 (IPv6), 4 (TCP)}.
func TestHandshakeSplit_DirectionalAntiAffinityByDirection(t *testing.T) {
	const (
		trials     = 20
		burstBytes = 8 << 10
	)
	payload := make([]byte, burstBytes)
	_, _ = rand.Read(payload)

	var (
		totNonOverlap uint64
		totBytes      uint64
		totDirAvoided uint64
	)

	for tr := range trials {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		s := NewPlainSession(ctx, true, uint64(tr+100), SessionOptions{
			Lanes:          4,
			InitialMbps:    100,
			MaxMbps:        500,
			Stealth:        StealthStandard,
			HandshakeSplit: HandshakeSplitBWR,
			DisableRacing:  true,
		})

		var mu sync.Mutex
		rxDone := 0
		var lanes []*laneState
		add := func(id uint32, isV6, isTCP bool) *laneState {
			sendBatch := func(pkts []TxPacket) error {
				mu.Lock()
				defer mu.Unlock()
				for _, pkt := range pkts {
					_ = ParseFrames(pkt.Data[StdPlainHdrLen:], func(outer Frame) error {
						return ParseFrames(outer.Body, func(f Frame) error {
							if f.Type == FrameStreamData && len(f.Data) > 0 {
								n := uint64(len(f.Data))
								totBytes += n
								if id == 3 || id == 4 {
									totNonOverlap += n
								}
								rxDone += len(f.Data)
							}
							return nil
						})
					})
				}
				if rxDone >= burstBytes {
					cancel()
				}
				return nil
			}
			var l *laneState
			if isTCP {
				l = s.AddPlainRail(id, uint64(id), false, MinSafeDatagram, func(p []byte) error {
					return sendBatch([]TxPacket{{Data: p}})
				}, func() bool { return true }, nil)
			} else {
				l = s.AddStdQUICLane(id, uint64(id), netip.AddrPort{}, isV6, MinSafeDatagram, func(p []byte) error {
					return sendBatch([]TxPacket{{Data: p}})
				}, sendBatch, func() bool { return true }, nil)
			}
			l.cc.SRTT = 28 * time.Millisecond
			l.cc.TrialMode = false
			lanes = append(lanes, l)
			return l
		}

		in1 := add(1, false, false) // IPv4 QUIC (inbound)
		in2 := add(2, false, false) // IPv4 QUIC (inbound)
		_ = add(3, true, false)     // IPv6 QUIC (disjoint group & lane)
		_ = add(4, false, true)     // TLS-TCP   (disjoint group & lane)

		st := s.getOrPrecreatePeerStream(1)
		st.noteInboundLane(in1, 2048)
		st.noteInboundLane(in2, 2048)
		if _, err := st.Write(payload); err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()
		s.txLoop()
		totDirAvoided += s.Stats.SplitDirAvoided.Load()
		s.Close()
		cancel()
	}

	nonOverlapRatio := float64(totNonOverlap) / float64(totBytes)
	if nonOverlapRatio < 0.75 || totDirAvoided == 0 {
		t.Fatalf("directional anti-affinity too weak: nonOverlapRatio=%.3f (want >=0.75), dirAvoided=%d",
			nonOverlapRatio, totDirAvoided)
	}
	t.Logf("Directional anti-affinity (By-Direction) OK: non-inbound share=%.1f%% (random baseline 50%%), dirAvoided=%d",
		nonOverlapRatio*100, totDirAvoided)
}

// TestHandshakeSplit_ContinuousDirectionalDecayAndNoAliasing verifies:
//   - Empty control frames (0 payload bytes) do not pollute inbound directional weights;
//   - On m=2 when BOTH lanes carried inbound payload (e.g. 70% vs 30%), outbound traffic STILL
//     tilts smoothly toward the lighter-inbound lane instead of collapsing like a 1-bit mask;
//   - Rotated laneIDs differing by 64 (e.g. 1 vs 65) never alias each other.
func TestHandshakeSplit_ContinuousDirectionalDecayAndNoAliasing(t *testing.T) {
	now := time.Now()
	s := NewPlainSession(context.Background(), true, 1, SessionOptions{
		Lanes:          2,
		Stealth:        StealthStandard,
		HandshakeSplit: HandshakeSplitBWR,
	})
	defer s.Close()

	// 1. Empty control frames must not pollute inbound stats; laneID 1 and 65 must not alias.
	f := NewPathFabric(SessionOptions{Lanes: 2, InitialMbps: 80, MaxMbps: 400, HasAlternate: true}, now)
	makeLane := func(id uint32, isV6 bool) *laneState {
		cc := NewPathCC(2e6, now)
		cc.SRTT = 24 * time.Millisecond
		remote := netip.MustParseAddrPort("198.51.100.1:443")
		if isV6 {
			remote = netip.MustParseAddrPort("[2001:db8::1]:443")
		}
		l := newLaneState(id, uint64(id), nil, remote, isV6, SocketCaps{}, cc, laneActive, now)
		f.AssignGroup(l, now)
		return l
	}
	l1 := makeLane(1, false)
	l65 := makeLane(65, true) // 65 & 63 == 1 & 63: would collide under a 64-bit bitmask!
	stCheck := newStream(s, 1, true)
	defer stCheck.onReset(errSessionClosed)
	stCheck.noteInboundLane(l1, 0)
	stCheck.noteInboundLane(l65, 0)
	if stCheck.split.rxTotalBytes.Load() != 0 {
		t.Fatalf("empty control frame polluted rxTotalBytes: got %d", stCheck.split.rxTotalBytes.Load())
	}
	stCheck.noteInboundLane(l1, 2100)
	if got1, got65 := stCheck.split.inboundLaneBytes(1), stCheck.split.inboundLaneBytes(65); got1 != 2100 || got65 != 0 {
		t.Fatalf("laneID aliasing detected: lane1=%d lane65=%d", got1, got65)
	}

	// 2. m=2 with BOTH lanes carrying inbound bytes (75% on lane 1, 25% on lane 65):
	// Outbound draws must tilt meaningfully toward lighter-inbound lane 65 (not 50/50 saturation).
	const trials = 40
	var b1, b65 uint64
	lanes := []*laneState{l1, l65}
	for tr := range trials {
		st := newStream(s, uint32(3+2*tr), true)
		st.noteInboundLane(l1, 3000)  // 75% inbound
		st.noteInboundLane(l65, 1000) // 25% inbound (all lanes touched!)
		for range 12 {
			picked, wait, active := f.selectSplitLane(lanes, now, st, false, true)
			if !active || picked == nil || !wait.IsZero() {
				t.Fatalf("trial %d: unexpected selectSplitLane result (%v, %v, %v)", tr, picked, wait, active)
			}
			st.recordSplitSend(picked.id, picked.cc.GroupID, 400, true)
			if picked.id == 1 {
				b1 += 400
			} else {
				b65 += 400
			}
		}
		st.onReset(errSessionClosed)
	}
	lighterShare := float64(b65) / float64(b1+b65)
	if lighterShare < 0.56 {
		t.Fatalf("m=2 continuous directional decay too weak when all lanes touched: lighterShare=%.3f (want >=0.56, b1=%d b65=%d)",
			lighterShare, b1, b65)
	}
	t.Logf("m=2 continuous directional decay OK (all lanes touched 75%%/25%%): lighter-inbound outbound share=%.1f%% (no saturation, no laneID&63 aliasing)",
		lighterShare*100)
}

// TestHandshakeSplit_FastOpenAccountingAndControlDispersion verifies:
//   - FastOpen FrameStreamOpen frames disperse across ALL healthy low-skew lanes across streams
//     instead of concentrating 100% onto the single lowest-RTT lane;
//   - FastOpen initial payload bytes are accounted into sp.totalBytes, sp.frags, and preserved in
//     sp.entries across the first syncEntries call (respecting Figure-4 hardShare).
func TestHandshakeSplit_FastOpenAccountingAndControlDispersion(t *testing.T) {
	const numStreams = 40
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	s := NewPlainSession(ctx, false, 1, SessionOptions{
		Lanes:          4,
		InitialMbps:    100,
		MaxMbps:        500,
		Stealth:        StealthStandard,
		HandshakeSplit: HandshakeSplitBWR,
		FastOpen:       true,
		DisableRacing:  true,
	})
	defer s.Close()

	var mu sync.Mutex
	openByLane := make(map[uint32]int, 4)
	openSizeByStream := make(map[uint32]int, numStreams)
	seenChunks := make(map[uint64]struct{}, numStreams*4)
	rxDone := 0
	ch517 := make([]byte, 517)
	ch517[0], ch517[1], ch517[2] = 0x16, 0x03, 0x01
	be.PutUint16(ch517[3:5], 512)
	_, _ = rand.Read(ch517[5:])
	wantTotal := numStreams * len(ch517)

	for id := uint32(1); id <= 4; id++ {
		laneID := id
		sendBatch := func(pkts []TxPacket) error {
			mu.Lock()
			defer mu.Unlock()
			for _, pkt := range pkts {
				_ = ParseFrames(pkt.Data[StdPlainHdrLen:], func(outer Frame) error {
					return ParseFrames(outer.Body, func(f Frame) error {
						switch f.Type {
						case FrameStreamOpen:
							if _, seen := openSizeByStream[f.StreamID]; !seen {
								openByLane[laneID]++
								openSizeByStream[f.StreamID] = len(f.Data)
								rxDone += len(f.Data)
							}
						case FrameStreamData:
							key := (uint64(f.StreamID) << 32) | (f.Offset & 0xFFFFFFFF)
							if _, seen := seenChunks[key]; !seen {
								seenChunks[key] = struct{}{}
								rxDone += len(f.Data)
							}
						}
						return nil
					})
				})
			}
			if rxDone >= wantTotal {
				cancel()
			}
			return nil
		}
		l := s.AddStdQUICLane(laneID, uint64(laneID), netip.AddrPort{}, false, MinSafeDatagram, func(p []byte) error {
			return sendBatch([]TxPacket{{Data: p}})
		}, sendBatch, func() bool { return true }, nil)
		// Distinct RTTs (21/22/23/24ms): old PickSendLane pinned 100% of StreamOpen onto Lane 1!
		l.cc.SRTT = time.Duration(20+laneID) * time.Millisecond
		l.cc.TrialMode = false
	}

	streams := make([]*Stream, 0, numStreams)
	for range numStreams {
		st, err := s.OpenStream("example.com:443", ch517)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()
		streams = append(streams, st)
	}
	s.txLoop()

	if rxDone != wantTotal {
		t.Fatalf("incomplete FastOpen dispatch: %d/%d", rxDone, wantTotal)
	}
	if len(openByLane) < 3 {
		t.Fatalf("FastOpen StreamOpen still concentrated on too few lanes: %v", openByLane)
	}
	maxOpenLane := 0
	for _, c := range openByLane {
		if c > maxOpenLane {
			maxOpenLane = c
		}
	}
	if float64(maxOpenLane)/float64(numStreams) > 0.55 {
		t.Fatalf("FastOpen StreamOpen overly concentrated on one lane (%d/%d): %v", maxOpenLane, numStreams, openByLane)
	}
	for _, st := range streams {
		openLen := openSizeByStream[st.id]
		if openLen <= 0 || openLen >= len(ch517) {
			t.Fatalf("stream %d FastOpen prefix not split: openLen=%d", st.id, openLen)
		}
		if st.split.totalBytes != uint64(len(ch517)) {
			t.Fatalf("stream %d BWR ledger missed FastOpen bytes: totalBytes=%d want=%d (openLen=%d)",
				st.id, st.split.totalBytes, len(ch517), openLen)
		}
		var entrySum uint64
		for i := range st.split.nEntries {
			entrySum += st.split.entries[i].sentBytes
		}
		if entrySum != uint64(len(ch517)) {
			t.Fatalf("stream %d per-lane entries lost FastOpen bytes across syncEntries: entrySum=%d want=%d",
				st.id, entrySum, len(ch517))
		}
	}
	t.Logf("FastOpen accounting & StreamOpen dispersion OK across %d streams: openByLane=%v", numStreams, openByLane)
}

// TestHandshakeSplit_TwoStagePhase1NoSmallPacketStorm verifies that StealthHigh shapes only Stage 1a
// (5-7 KiB handshake window) to <=576B sub-MTU slices, then lifts the small-packet ceiling in Stage 1b
// (up to 14-24 KiB) to full-MTU packets while preserving BWR path dispersal and late TLS 0x16 breaking.
func TestHandshakeSplit_TwoStagePhase1NoSmallPacketStorm(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s := NewPlainSession(ctx, false, 1, SessionOptions{
		Lanes:          3,
		InitialMbps:    100,
		MaxMbps:        500,
		Stealth:        StealthHigh,
		HandshakeSplit: HandshakeSplitAuto,
		DisableRacing:  true,
	})
	defer s.Close()

	const totalLen = 32 << 10
	payload := make([]byte, totalLen)
	_, _ = rand.Read(payload)

	type frag struct {
		laneID   uint32
		offset   uint64
		size     int
		batchLen int
	}
	var mu sync.Mutex
	var frags []frag
	rxDone := 0
	for id := uint32(1); id <= 3; id++ {
		laneID := id
		sendBatch := func(pkts []TxPacket) error {
			mu.Lock()
			defer mu.Unlock()
			for _, pkt := range pkts {
				_ = ParseFrames(pkt.Data[StdPlainHdrLen:], func(outer Frame) error {
					return ParseFrames(outer.Body, func(f Frame) error {
						if f.Type == FrameStreamData && len(f.Data) > 0 {
							frags = append(frags, frag{laneID: laneID, offset: f.Offset, size: len(f.Data), batchLen: len(pkts)})
							rxDone += len(f.Data)
						}
						return nil
					})
				})
			}
			if rxDone >= totalLen {
				cancel()
			}
			return nil
		}
		l := s.AddStdQUICLane(laneID, uint64(laneID), netip.AddrPort{}, laneID == 2, MinSafeDatagram, func(p []byte) error {
			return sendBatch([]TxPacket{{Data: p}})
		}, sendBatch, func() bool { return true }, nil)
		l.cc.SRTT = 24 * time.Millisecond
		l.cc.TrialMode = false
	}

	st, err := s.OpenStream("high.example:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	s.txLoop()

	if rxDone != totalLen {
		t.Fatalf("incomplete 32KiB StealthHigh transfer: %d/%d", rxDone, totalLen)
	}
	var (
		stage1aCount, stage1aMax   int
		stage1bCount, stage1bMax   int
		stage1bLanes               = make(map[uint32]bool)
		sawPhase2Batch             bool
	)
	for _, f := range frags {
		switch {
		case f.offset < handshakeSplitSubMTUMinHigh:
			stage1aCount++
			if f.size > stage1aMax {
				stage1aMax = f.size
			}
			if f.size > handshakeSplitHighMax {
				t.Fatalf("Stage 1a (offset %d) exceeded StealthHigh 576B cap: %dB", f.offset, f.size)
			}
			if f.batchLen != 1 {
				t.Fatalf("Stage 1a (offset %d) unexpectedly batched %d pkts", f.offset, f.batchLen)
			}
		case f.offset >= handshakeSplitSubMTUMaxHigh && f.offset < handshakeSplitMinHigh:
			stage1bCount++
			stage1bLanes[f.laneID] = true
			if f.size > stage1bMax {
				stage1bMax = f.size
			}
			if f.batchLen != 1 {
				t.Fatalf("Stage 1b (offset %d) unexpectedly batched %d pkts", f.offset, f.batchLen)
			}
		case f.offset >= handshakeSplitMaxHigh && f.batchLen > 1:
			sawPhase2Batch = true
		}
	}
	if stage1aCount < 8 || stage1bCount < 4 {
		t.Fatalf("unexpected Stage 1a/1b packet counts: 1a=%d 1b=%d", stage1aCount, stage1bCount)
	}
	if stage1bMax <= handshakeSplitHighMax+256 {
		t.Fatalf("Stage 1b failed to lift StealthHigh 576B small-packet cap: maxStage1b=%dB", stage1bMax)
	}
	if len(stage1bLanes) < 2 {
		t.Fatalf("Stage 1b full-MTU packets failed to disperse across >=2 lanes: %v", stage1bLanes)
	}
	if !sawPhase2Batch {
		t.Fatal("Phase 2 did not resume GSO batching after StealthHigh budget expired")
	}

	// Verify late TLS Handshake (0x16) record in Stage 1b IS still broken, while TLS AppData (0x17) is NOT capped.
	stLate := newStream(s, 99, true)
	defer stLate.onReset(errSessionClosed)
	stLate.totalSent = stLate.split.subMTUBudget + 128
	hsRec := make([]byte, 900)
	hsRec[0], hsRec[1], hsRec[2] = 0x16, 0x03, 0x03
	be.PutUint16(hsRec[3:5], 895)
	_, _ = stLate.Write(hsRec)
	hsCap := stLate.handshakeSplitCap(1150, HandshakeSplitAuto, StealthHigh)
	if hsCap >= 900 {
		t.Fatalf("Stage 1b failed to break late 900B TLS Handshake (0x16) record: cap=%d", hsCap)
	}

	stApp := newStream(s, 101, true)
	defer stApp.onReset(errSessionClosed)
	stApp.totalSent = stApp.split.subMTUBudget + 128
	appRec := make([]byte, 900)
	appRec[0], appRec[1], appRec[2] = 0x17, 0x03, 0x03
	be.PutUint16(appRec[3:5], 895)
	_, _ = stApp.Write(appRec)
	appCap := stApp.handshakeSplitCap(1150, HandshakeSplitAuto, StealthHigh)
	if appCap != 1150 {
		t.Fatalf("Stage 1b unexpectedly capped TLS AppData (0x17) record: cap=%d want=1150", appCap)
	}
	t.Logf("Two-stage StealthHigh OK: Stage1a(%d pkts, max=%dB) -> Stage1b(%d pkts, max=%dB, lanes=%d) -> Phase2(batched=%v)",
		stage1aCount, stage1aMax, stage1bCount, stage1bMax, len(stage1bLanes), sawPhase2Batch)
}

// TestHandshakeSplit_ElasticPrewarmAndAutoScaleUp verifies:
//   - Single-stack ElasticLanes + HandshakeSplitAuto preserves 1 idle lane at startup (idle stealth);
//   - Single-stack ElasticLanes + explicit HandshakeSplitBWR pre-warms 2 hot lanes for 1st-stream split;
//   - HandshakeSplitAuto + StealthStandard triggers elastic scale-up on the very first stream (scnt==1).
func TestHandshakeSplit_ElasticPrewarmAndAutoScaleUp(t *testing.T) {
	now := time.Now()
	fAuto := NewPathFabric(SessionOptions{Lanes: 4, Stealth: StealthStandard, HandshakeSplit: HandshakeSplitAuto}, now)
	if got := fAuto.InitialTargetLanes(true); got != 1 {
		t.Fatalf("single-stack elastic auto expected 1 idle lane, got %d", got)
	}
	fBWR := NewPathFabric(SessionOptions{Lanes: 4, Stealth: StealthStandard, HandshakeSplit: HandshakeSplitBWR}, now)
	if got := fBWR.InitialTargetLanes(true); got != 2 {
		t.Fatalf("single-stack elastic explicit BWR expected 2 hot lanes, got %d", got)
	}
	fDual := NewPathFabric(SessionOptions{Lanes: 4, HasAlternate: true, HandshakeSplit: HandshakeSplitAuto}, now)
	if got := fDual.InitialTargetLanes(true); got != 2 {
		t.Fatalf("dual-stack elastic auto expected 2 idle lanes, got %d", got)
	}

	// Verify auto+StealthStandard triggers elastic scale-up on the first stream even with <32KiB traffic.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := NewPlainSession(ctx, false, 1, SessionOptions{
		Lanes:          4,
		Stealth:        StealthStandard,
		HandshakeSplit: HandshakeSplitAuto,
		ElasticLanes:   true,
	})
	defer s.Close()
	s.dialClientUDP = func(port uint16, preferFamily int) (*net.UDPConn, netip.AddrPort, bool, SocketCaps, error) {
		return nil, netip.AddrPort{}, false, SocketCaps{}, io.EOF
	}
	st, err := s.OpenStream("auto-elastic.example:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.onReset(errSessionClosed)
	if !s.elasticScaled.Load() {
		t.Fatal("HandshakeSplitAuto + StealthStandard failed to trigger elastic scale-up on first stream")
	}
}

func TestHandshakeSplit_TLSRecordBoundaryBreaking(t *testing.T) {
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{
		Stealth:        StealthStandard,
		HandshakeSplit: HandshakeSplitBWR,
	})
	defer s.Close()

	// Build a realistic 517-byte TLS 1.3 ClientHello record (5B header + 512B body) followed by more data.
	tlsBuf := make([]byte, 517+1024)
	tlsBuf[0] = 0x16 // Handshake
	tlsBuf[1] = 0x03
	tlsBuf[2] = 0x01
	be.PutUint16(tlsBuf[3:5], 512)
	_, _ = rand.Read(tlsBuf[5:])

	for i := range 100 {
		st := newStream(s, uint32(1+2*i), true)
		if _, err := st.Write(tlsBuf); err != nil {
			t.Fatal(err)
		}
		capAvail := st.handshakeSplitCap(1150, HandshakeSplitBWR, StealthStandard)
		hdrLen := StreamDataHeaderLen(st.id, 0, 517, true)
		cut := capAvail - hdrLen
		if cut < handshakeSplitFloor || cut >= 517-16 {
			t.Fatalf("iter %d: failed to cut inside 517B TLS record (cut=%d, capAvail=%d)", i, cut, capAvail)
		}
		st.onReset(errSessionClosed)
	}
}

func TestHandshakeSplit_TightLatencyGuardrailAndNonBlocking(t *testing.T) {
	now := time.Now()
	f := NewPathFabric(SessionOptions{Lanes: 5, InitialMbps: 80, MaxMbps: 400, HasAlternate: true}, now)
	makeLane := func(id uint32, isV6, isTCP bool, rtt time.Duration) *laneState {
		cc := NewPathCC(2e6, now)
		cc.SRTT = rtt
		l := newLaneState(id, uint64(id), nil, netip.AddrPort{}, isV6, SocketCaps{}, cc, laneActive, now)
		l.isTCP = isTCP
		f.AssignGroup(l, now)
		return l
	}

	fastA := makeLane(1, false, false, 24*time.Millisecond)
	fastB := makeLane(2, false, false, 28*time.Millisecond)
	// 70ms exceeds tight guardrail min(35ms, max(15ms, 24ms/2)) = 15ms ETA skew!
	slowV6 := makeLane(3, true, false, 70*time.Millisecond)
	quar := makeLane(4, true, false, 25*time.Millisecond)
	quar.cc.Quarantined = true
	congestedTCP := makeLane(5, false, true, 26*time.Millisecond)
	congestedTCP.cc.Inflight = 64 << 10

	lanes := []*laneState{fastA, fastB, slowV6, quar, congestedTCP}
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{Stealth: StealthStandard})
	defer s.Close()
	st := newStream(s, 1, true)
	defer st.onReset(errSessionClosed)

	for i := range 30 {
		l, wait, active := f.selectSplitLane(lanes, now, st, false, false)
		if !active || l == nil || !wait.IsZero() {
			t.Fatalf("step %d: expected active immediate lane, got l=%v wait=%v active=%v", i, l, wait, active)
		}
		if l.id != 1 && l.id != 2 {
			t.Fatalf("step %d: tight latency guardrail breached, picked lane %d", i, l.id)
		}
		st.recordSplitSend(l.id, l.cc.GroupID, 300, true)
	}

	// Non-blocking invariant when bulk streams coexist: when lane 2 is in 2ms pacing cooldown and
	// only lane 1 is ready now, selectSplitLane MUST dispatch immediately on lane 1.
	fastB.cc.NextSend = now.Add(2 * time.Millisecond)
	st.split.lastLaneID = fastA.id
	st.split.bwrBurstLeft = 0
	picked, wait, active := f.selectSplitLane([]*laneState{fastA, fastB}, now, st, true, false)
	if !active || picked != fastA || !wait.IsZero() {
		t.Fatalf("expected non-blocking immediate dispatch on fastA with bulk active, got picked=%v wait=%v active=%v", picked, wait, active)
	}

	// Even with no concurrent bulk stream, a sibling paced >4ms away must never stall dispatch.
	fastB.cc.NextSend = now.Add(10 * time.Millisecond)
	picked, wait, active = f.selectSplitLane([]*laneState{fastA, fastB}, now, st, false, false)
	if !active || picked != fastA || !wait.IsZero() {
		t.Fatalf("expected immediate dispatch when sibling cooldown exceeds 4ms, got picked=%v wait=%v active=%v", picked, wait, active)
	}

	// When no bulk stream is active, fastA is already over Figure-4 hardShare, and fastB is only
	// 1ms away, selectSplitLane pins fastB and waits 1ms instead of snowballing onto fastA.
	st2 := newStream(s, 3, true)
	defer st2.onReset(errSessionClosed)
	st2.split.syncEntries([]*laneState{fastA, fastB})
	st2.split.frags = 4
	st2.split.totalBytes = 2000
	st2.split.entryFor(fastA.id).sentBytes = 1600 // 80% > hardShare (64%)
	st2.split.entryFor(fastB.id).sentBytes = 400
	fastB.cc.NextSend = now.Add(1 * time.Millisecond)
	picked, wait, active = f.selectSplitLane([]*laneState{fastA, fastB}, now, st2, false, false)
	if !active || picked != nil || !wait.Equal(fastB.cc.NextSend) {
		t.Fatalf("expected sub-ms wait for under-share fastB, got picked=%v wait=%v active=%v", picked, wait, active)
	}
	// Once fastB's pacing timer expires, the pinned lane dispatches cleanly.
	picked, wait, active = f.selectSplitLane([]*laneState{fastA, fastB}, fastB.cc.NextSend, st2, false, false)
	if !active || picked != fastB || !wait.IsZero() {
		t.Fatalf("expected pinned fastB to dispatch at NextSend, got picked=%v wait=%v active=%v", picked, wait, active)
	}

	// Only 1 healthy low-latency lane -> splitting disables cleanly.
	_, _, active = f.selectSplitLane([]*laneState{fastA, slowV6, quar, congestedTCP}, now, st, false, false)
	if active {
		t.Fatal("expected splitting to disable when only 1 healthy lane passes latency guardrail")
	}
}

func TestHandshakeSplit_ConfigURICompatAndExplicitModes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want HandshakeSplitMode
	}{
		{"", HandshakeSplitAuto},
		{"auto", HandshakeSplitAuto},
		{"off", HandshakeSplitOff},
		{"none", HandshakeSplitOff},
		{"bwr", HandshakeSplitBWR},
		{"on", HandshakeSplitBWR},
	} {
		got, err := ParseHandshakeSplitMode(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseHandshakeSplitMode(%q) = (%v, %v), want %v", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseHandshakeSplitMode("invalid-mode"); err == nil {
		t.Fatal("expected error for invalid handshake-split mode")
	}

	// Explicit HandshakeSplitOff overrides StealthHigh; explicit HandshakeSplitBWR overrides StealthOff.
	if en, _ := effectiveHandshakeSplit(HandshakeSplitOff, StealthHigh); en {
		t.Fatal("HandshakeSplitOff did not override StealthHigh")
	}
	if en, _ := effectiveHandshakeSplit(HandshakeSplitBWR, StealthOff); !en {
		t.Fatal("HandshakeSplitBWR did not override StealthOff")
	}

	// URI round-trip for split=off and split=bwr.
	var seed, pub [32]byte
	_, _ = rand.Read(seed[:])
	_, _ = rand.Read(pub[:])
	for _, mode := range []string{"off", "bwr"} {
		cfg := ClientConfig{
			Server:         "198.51.100.10:443",
			ClientKey:      base64.RawURLEncoding.EncodeToString(seed[:]),
			ServerPub:      base64.RawURLEncoding.EncodeToString(pub[:]),
			HandshakeSplit: mode,
		}
		uri, err := FormatClientURI(cfg)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseClientURI(uri)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.HandshakeSplit != mode {
			t.Fatalf("URI round-trip HandshakeSplit=%q, want %q (uri=%s)", parsed.HandshakeSplit, mode, uri)
		}
	}
}

func TestHandshakeSplit_SubMTUDispersalAndPhase2Recovery(t *testing.T) {
	type capturedFrag struct {
		laneID   uint32
		streamID uint32
		offset   uint64
		size     int
		batchLen int
		kind     byte
	}

	runCase := func(mode HandshakeSplitMode, stealth StealthLevel, payload []byte, withFastOpen bool) ([]capturedFrag, []byte, uint64, uint64) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s := NewPlainSession(ctx, false, 1, SessionOptions{
			Lanes:          3,
			InitialMbps:    100,
			MaxMbps:        500,
			Stealth:        stealth,
			HandshakeSplit: mode,
			FastOpen:       withFastOpen,
			DisableRacing:  true,
		})
		defer s.Close()

		rxSess := NewPlainSession(ctx, true, 1, SessionOptions{Lanes: 3, Stealth: StealthOff})
		defer rxSess.Close()
		rxStream := newStream(rxSess, 1, true)

		var mu sync.Mutex
		var frags []capturedFrag
		var rxTotal int

		addLane := func(id uint32, isV6, isTCP bool) {
			sendBatch := func(pkts []TxPacket) error {
				mu.Lock()
				defer mu.Unlock()
				for _, pkt := range pkts {
					if err := ParseFrames(pkt.Data[StdPlainHdrLen:], func(outer Frame) error {
						return ParseFrames(outer.Body, func(f Frame) error {
							switch f.Type {
							case FrameStreamOpen:
								frags = append(frags, capturedFrag{
									laneID: id, streamID: f.StreamID, offset: 0,
									size: len(f.Data), batchLen: len(pkts), kind: FrameStreamOpen,
								})
								if len(f.Data) > 0 {
									rxStream.onData(0, f.Data, false)
									rxTotal += len(f.Data)
								}
							case FrameStreamData:
								frags = append(frags, capturedFrag{
									laneID: id, streamID: f.StreamID, offset: f.Offset,
									size: len(f.Data), batchLen: len(pkts), kind: FrameStreamData,
								})
								rxStream.onData(f.Offset, f.Data, f.Flags&StreamFlagFIN != 0)
								rxTotal += len(f.Data)
							}
							return nil
						})
					}); err != nil {
						t.Errorf("parse frames: %v", err)
					}
				}
				if rxTotal >= len(payload) {
					cancel()
				}
				return nil
			}
			var l *laneState
			if isTCP {
				l = s.AddPlainRail(id, uint64(id), false, MinSafeDatagram, func(p []byte) error {
					return sendBatch([]TxPacket{{Data: p}})
				}, func() bool { return true }, nil)
			} else {
				l = s.AddStdQUICLane(id, uint64(id), netip.AddrPort{}, isV6, MinSafeDatagram, func(p []byte) error {
					return sendBatch([]TxPacket{{Data: p}})
				}, sendBatch, func() bool { return true }, nil)
			}
			l.cc.SRTT = 25 * time.Millisecond
			l.cc.TrialMode = false
		}

		addLane(1, false, false) // IPv4 QUIC
		addLane(2, true, false)  // IPv6 QUIC
		addLane(3, false, true)  // TLS-TCP

		var st *Stream
		var err error
		if withFastOpen {
			st, err = s.OpenStream("example.com:443", payload)
		} else {
			st, err = s.OpenStream("example.com:443", nil)
			if err == nil {
				_, err = st.Write(payload)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()

		s.txLoop()

		got := make([]byte, len(payload))
		if _, err := io.ReadFull(rxStream, got); err != nil {
			t.Fatalf("reassembly read failed (mode=%v stealth=%v fastOpen=%v rxTotal=%d/%d): %v", mode, stealth, withFastOpen, rxTotal, len(payload), err)
		}
		return frags, got, s.Stats.SplitFragments.Load(), s.Stats.SplitPathSwitches.Load()
	}

	// 1. Classic 517-byte TLS 1.3 ClientHello (StrictOpen).
	ch517 := make([]byte, 517)
	ch517[0], ch517[1], ch517[2] = 0x16, 0x03, 0x01
	be.PutUint16(ch517[3:5], 512)
	_, _ = rand.Read(ch517[5:])

	frags, got, splitN, _ := runCase(HandshakeSplitAuto, StealthStandard, ch517, false)
	if !bytes.Equal(got, ch517) {
		t.Fatal("517B ClientHello reassembly mismatch")
	}
	usedLanes := make(map[uint32]bool)
	dataCount := 0
	for _, f := range frags {
		if f.kind == FrameStreamData && f.size > 0 {
			dataCount++
			usedLanes[f.laneID] = true
			if f.size >= len(ch517) {
				t.Fatalf("517B ClientHello sent unsplit in one fragment (%d bytes)", f.size)
			}
			if f.batchLen != 1 {
				t.Fatalf("Phase-1 fragment batched into %d packets on one lane", f.batchLen)
			}
		}
	}
	if dataCount < 2 || len(usedLanes) < 2 || splitN < 2 {
		t.Fatalf("expected 517B ClientHello split across >=2 lanes, got frags=%+v split=%d", frags, splitN)
	}

	// 2. FastOpen 517-byte ClientHello.
	foFrags, foGot, _, _ := runCase(HandshakeSplitAuto, StealthStandard, ch517, true)
	if !bytes.Equal(foGot, ch517) {
		t.Fatal("FastOpen 517B ClientHello reassembly mismatch")
	}
	foLanes := make(map[uint32]bool)
	for _, f := range foFrags {
		if f.size > 0 {
			foLanes[f.laneID] = true
			if f.size >= len(ch517) {
				t.Fatalf("FastOpen ClientHello sent whole in a single frame: %+v", foFrags)
			}
		}
	}
	if len(foLanes) < 2 {
		t.Fatalf("FastOpen ClientHello did not disperse across >=2 lanes: %+v", foFrags)
	}

	// 3. Explicit HandshakeSplitOff overrides StealthHigh.
	_, offGot, offSplit, offSwitch := runCase(HandshakeSplitOff, StealthHigh, ch517, false)
	if !bytes.Equal(offGot, ch517) || offSplit != 0 || offSwitch != 0 {
		t.Fatalf("HandshakeSplitOff unexpectedly split frames: split=%d switches=%d", offSplit, offSwitch)
	}

	// 4. Phase 1 (Stage 1a sub-MTU + Stage 1b full-MTU BWR) -> Phase 2 GSO transition on 64 KiB stream.
	bulk64K := make([]byte, 64<<10)
	_, _ = rand.Read(bulk64K)
	bulkFrags, bulkGot, bulkSplits, bulkSwitches := runCase(HandshakeSplitBWR, StealthOff, bulk64K, false)
	if !bytes.Equal(bulkGot, bulk64K) {
		t.Fatal("64KiB Phase 1->2 stream reassembly mismatch")
	}
	phase1BytesByLane := make(map[uint32]int)
	phase1TotalBytes := 0
	maxStage1aSize := 0
	maxStage1bSize := 0
	sawPhase2Batch := false
	for _, f := range bulkFrags {
		if f.kind != FrameStreamData {
			continue
		}
		if f.offset < handshakeSplitSubMTUMinStd && f.size > maxStage1aSize {
			maxStage1aSize = f.size
		}
		if f.offset >= handshakeSplitSubMTUMaxStd && f.offset < handshakeSplitMinStd && f.size > maxStage1bSize {
			maxStage1bSize = f.size
		}
		if f.offset < handshakeSplitMinStd {
			phase1BytesByLane[f.laneID] += f.size
			phase1TotalBytes += f.size
			if f.batchLen != 1 {
				t.Fatalf("Phase-1 offset %d batched %d pkts on lane %d", f.offset, f.batchLen, f.laneID)
			}
		}
		if f.offset >= handshakeSplitMaxStd && f.batchLen > 1 {
			sawPhase2Batch = true
		}
	}
	var maxP1Share float64
	for _, b := range phase1BytesByLane {
		if sh := float64(b) / float64(phase1TotalBytes); sh > maxP1Share {
			maxP1Share = sh
		}
	}
	if len(phase1BytesByLane) < 2 || maxP1Share >= 0.65 || bulkSplits < 8 || bulkSwitches < 3 {
		t.Fatalf("Phase-1 dispersal weak: rails=%v maxShare=%.3f splits=%d switches=%d",
			phase1BytesByLane, maxP1Share, bulkSplits, bulkSwitches)
	}
	if maxStage1aSize > handshakeSplitStdMax || maxStage1bSize <= handshakeSplitStdMax {
		t.Fatalf("Stage 1a/1b size transition mismatch: max1a=%d (want <=%d), max1b=%d (want >%d)",
			maxStage1aSize, handshakeSplitStdMax, maxStage1bSize, handshakeSplitStdMax)
	}
	if !sawPhase2Batch {
		t.Fatal("Phase 2 did not resume multi-packet GSO batching after split budget expired")
	}
	t.Logf("Verified Stage1a(max=%dB)->Stage1b(max=%dB)->Phase2 transition: splits=%d switches=%d phase1Rails=%d maxP1Share=%.3f phase2Batched=%v",
		maxStage1aSize, maxStage1bSize, bulkSplits, bulkSwitches, len(phase1BytesByLane), maxP1Share, sawPhase2Batch)
}

func startEchoTLS13Server(t *testing.T) (string, ed25519.PublicKey, func()) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "inner.example.test"},
		DNSNames:              []string{"inner.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsConf := &stdtls.Config{
		MinVersion: stdtls.VersionTLS13,
		MaxVersion: stdtls.VersionTLS13,
		Certificates: []stdtls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	ln, err := stdtls.Listen("tcp4", "127.0.0.1:0", tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), pub, func() { _ = ln.Close() }
}

func TestHandshakeSplit_EndToEndNestedTLSInTLSOverMultiLaneQUIC(t *testing.T) {
	innerAddr, innerPub, stopInner := startEchoTLS13Server(t)
	defer stopInner()

	cliID, srvID := testIdentities(t, "split-e2e")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	srvPort := srvSock.LocalAddr().(*net.UDPAddr).Port

	srv := &Server{
		Identity: srvID,
		Options: SessionOptions{
			Lanes:       4,
			InitialMbps: 100,
			MaxMbps:     500,
			Cover:       CoverStdQUIC,
			Stealth:     StealthStandard,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	proxy := startUDPCaptureProxy(t, srvPort, nil)
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity: cliID,
		Server:   fmt.Sprintf("127.0.0.1:%d", proxy.Port()),
		Options: SessionOptions{
			Lanes:       4,
			InitialMbps: 100,
			MaxMbps:     500,
			Cover:       CoverStdQUIC,
			Stealth:     StealthStandard,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	var sess *Session
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		cli.mu.Lock()
		sess = cli.session
		cli.mu.Unlock()
		if sess != nil {
			sess.stateMu.Lock()
			act := 0
			for _, l := range sess.lanes {
				if l.phase == laneActive {
					act++
				}
			}
			sess.stateMu.Unlock()
			if act >= 3 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sess == nil {
		t.Fatal("client QUIC session did not establish")
	}

	preC2S, preS2C := proxy.snapshot()
	preC2SLen, preS2CLen := len(preC2S), len(preS2C)

	rawConn := socks5Dial(t, socksLn.Addr().String(), innerAddr)
	_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
	innerTLS := stdtls.Client(rawConn, &stdtls.Config{
		ServerName:         "inner.example.test",
		MinVersion:         stdtls.VersionTLS13,
		MaxVersion:         stdtls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedEd25519Cert(innerPub, rawCerts)
		},
	})
	if err := innerTLS.Handshake(); err != nil {
		_ = rawConn.Close()
		t.Fatalf("nested TLS 1.3 handshake failed: %v", err)
	}

	hsC2SAll, hsS2CAll := proxy.snapshot()
	hsC2S := hsC2SAll[preC2SLen:]
	hsS2C := hsS2CAll[preS2CLen:]

	c2sTuples := make(map[netip.AddrPort]int)
	for _, p := range hsC2S {
		if len(p.data) > 0 && p.data[0]&0x80 == 0 {
			c2sTuples[p.from]++
		}
	}
	s2cTuples := make(map[netip.AddrPort]int)
	for _, p := range hsS2C {
		if len(p.data) > 0 && p.data[0]&0x80 == 0 {
			s2cTuples[p.from]++
		}
	}
	if len(c2sTuples) < 2 || len(s2cTuples) < 2 {
		t.Fatalf("nested TLS 1.3 handshake was not dispersed across >=2 outer 5-tuples: c2s=%v s2c=%v", c2sTuples, s2cTuples)
	}

	payload := make([]byte, 128<<10)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)
	errCh := make(chan error, 1)
	go func() {
		_, werr := innerTLS.Write(payload)
		if werr == nil {
			werr = innerTLS.CloseWrite()
		}
		errCh <- werr
	}()
	got, err := io.ReadAll(innerTLS)
	_ = innerTLS.Close()
	if werr := <-errCh; werr != nil {
		t.Fatalf("nested TLS write failed: %v", werr)
	}
	if err != nil || len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("nested TLS echo mismatch: err=%v len=%d/%d", err, len(got), len(payload))
	}

	cliSplits := sess.Stats.SplitFragments.Load()
	cliSwitches := sess.Stats.SplitPathSwitches.Load()
	cliDirAvoid := sess.Stats.SplitDirAvoided.Load()
	if cliSplits < 2 || cliSwitches < 1 {
		t.Fatalf("expected client handshake split metrics >0, got splits=%d switches=%d", cliSplits, cliSwitches)
	}
	t.Logf("E2E nested TLS 1.3 over 4-lane QUIC Fast1RTT OK: hsC2STuples=%d hsS2CTuples=%d cliSplits=%d cliSwitches=%d cliDirAvoid=%d",
		len(c2sTuples), len(s2cTuples), cliSplits, cliSwitches, cliDirAvoid)
}

func TestHandshakeSplit_EndToEndCrossProtocolQUICAndTCP(t *testing.T) {
	innerAddr, innerPub, stopInner := startEchoTLS13Server(t)
	defer stopInner()

	cliID, srvID := testIdentities(t, "split-cross-proto")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	srv := &Server{
		Identity: srvID,
		Options: SessionOptions{
			Lanes:       2,
			InitialMbps: 100,
			MaxMbps:     500,
			Cover:       CoverStdQUIC,
			Stealth:     StealthStandard,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	go func() { _ = srv.ServeRealityTCP(tcpLn, "") }()
	defer srv.Close()

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity:    cliID,
		Server:      srvSock.LocalAddr().String(),
		RealityAddr: tcpLn.Addr().String(),
		TCPMode:     "always",
		Options: SessionOptions{
			Lanes:       2,
			InitialMbps: 100,
			MaxMbps:     500,
			Cover:       CoverStdQUIC,
			Stealth:     StealthStandard,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	var sess *Session
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		cli.mu.Lock()
		sess = cli.session
		cli.mu.Unlock()
		if sess != nil {
			sess.stateMu.Lock()
			udpAct, tcpAct := 0, 0
			for _, l := range sess.lanes {
				if l.phase == laneActive {
					if l.isTCP {
						tcpAct++
					} else {
						udpAct++
					}
				}
			}
			sess.stateMu.Unlock()
			if udpAct >= 1 && tcpAct >= 1 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sess == nil {
		t.Fatal("session did not establish with both QUIC and TLS-TCP rails")
	}

	snapshotBytes := func() (udpTx, udpRx, tcpTx, tcpRx uint64) {
		sess.stateMu.Lock()
		defer sess.stateMu.Unlock()
		for _, l := range sess.lanes {
			if l.isTCP {
				tcpTx += l.txBytes.Load()
				tcpRx += l.rxBytes.Load()
			} else {
				udpTx += l.txBytes.Load()
				udpRx += l.rxBytes.Load()
			}
		}
		return
	}
	preUTx, preURx, preTTx, preTRx := snapshotBytes()

	rawConn := socks5Dial(t, socksLn.Addr().String(), innerAddr)
	_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
	innerTLS := stdtls.Client(rawConn, &stdtls.Config{
		ServerName:         "inner.example.test",
		MinVersion:         stdtls.VersionTLS13,
		MaxVersion:         stdtls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedEd25519Cert(innerPub, rawCerts)
		},
	})
	if err := innerTLS.Handshake(); err != nil {
		_ = rawConn.Close()
		t.Fatalf("cross-protocol nested TLS 1.3 handshake failed: %v", err)
	}

	hsUTx, hsURx, hsTTx, hsTRx := snapshotBytes()
	dUTx, dURx := hsUTx-preUTx, hsURx-preURx
	dTTx, dTRx := hsTTx-preTTx, hsTRx-preTRx
	if dUTx == 0 || dTTx == 0 || dURx == 0 || dTRx == 0 {
		t.Fatalf("expected nested TLS 1.3 handshake bytes on BOTH QUIC(UDP) and TLS-TCP rails in both directions; udpTx=%d tcpTx=%d udpRx=%d tcpRx=%d",
			dUTx, dTTx, dURx, dTRx)
	}

	msg := make([]byte, 64<<10)
	_, _ = rand.Read(msg)
	wantHash := sha256.Sum256(msg)
	errCh := make(chan error, 1)
	go func() {
		_, werr := innerTLS.Write(msg)
		if werr == nil {
			werr = innerTLS.CloseWrite()
		}
		errCh <- werr
	}()
	got, err := io.ReadAll(innerTLS)
	_ = innerTLS.Close()
	if werr := <-errCh; werr != nil {
		t.Fatalf("write failed: %v", werr)
	}
	if err != nil || len(got) != len(msg) || sha256.Sum256(got) != wantHash {
		t.Fatalf("echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
	}

	t.Logf("Cross-protocol QUIC+TLS-TCP nested TLS 1.3 handshake OK: udpTx=%dB tcpTx=%dB | udpRx=%dB tcpRx=%dB | splits=%d switches=%d dirAvoid=%d",
		dUTx, dTTx, dURx, dTRx,
		sess.Stats.SplitFragments.Load(), sess.Stats.SplitPathSwitches.Load(), sess.Stats.SplitDirAvoided.Load())
}

// TestHandshakeSplit_ConcurrentBulkAndNewStreamsNoStall validates that spawning 12 concurrent
// Phase-1 handshake streams alongside a 4 MiB Phase-2 bulk stream does not stall bulk delivery
// or inflate wire overhead.
func TestHandshakeSplit_ConcurrentBulkAndNewStreamsNoStall(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	cliID, srvID := testIdentities(t, "split-mixed-load")
	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	srv := &Server{
		Identity: srvID,
		Options: SessionOptions{
			Lanes:          4,
			InitialMbps:    200,
			MaxMbps:        1000,
			Cover:          CoverStdQUIC,
			Stealth:        StealthStandard,
			HandshakeSplit: HandshakeSplitBWR,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity: cliID,
		Server:   srvSock.LocalAddr().String(),
		Options: SessionOptions{
			Lanes:          4,
			InitialMbps:    200,
			MaxMbps:        1000,
			Cover:          CoverStdQUIC,
			Stealth:        StealthStandard,
			HandshakeSplit: HandshakeSplitBWR,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	bulkPayload := make([]byte, 4<<20)
	_, _ = rand.Read(bulkPayload)
	bulkHash := sha256.Sum256(bulkPayload)

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	start := time.Now()

	// 1 big 4 MiB Phase-2 bulk stream.
	wg.Add(1)
	go func() {
		defer wg.Done()
		c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(12 * time.Second))
		go func() {
			_, _ = c.Write(bulkPayload)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		got, err := io.ReadAll(c)
		if err != nil || len(got) != len(bulkPayload) || sha256.Sum256(got) != bulkHash {
			errCh <- fmt.Errorf("bulk stream failed: err=%v len=%d/%d", err, len(got), len(bulkPayload))
		}
	}()

	// 12 concurrent short Phase-1 streams arriving during the bulk transfer.
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			time.Sleep(time.Duration(idx*8) * time.Millisecond)
			msg := make([]byte, 2048)
			msg[0], msg[1], msg[2] = 0x16, 0x03, 0x03
			be.PutUint16(msg[3:5], 512)
			_, _ = rand.Read(msg[5:])
			want := sha256.Sum256(msg)
			c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			go func() {
				_, _ = c.Write(msg)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			got, err := io.ReadAll(c)
			if err != nil || len(got) != len(msg) || sha256.Sum256(got) != want {
				errCh <- fmt.Errorf("short stream %d failed: err=%v len=%d/%d", idx, err, len(got), len(msg))
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
	elapsed := time.Since(start)
	cli.mu.Lock()
	s := cli.session
	cli.mu.Unlock()
	if s == nil {
		t.Fatal("missing client session")
	}
	totPayload := uint64(len(bulkPayload) + 12*2048)
	oh := (float64(s.Stats.WireTxBytes.Load()+s.Stats.WireRxBytes.Load())/float64(2*totPayload) - 1.0) * 100
	if oh > 10.0 {
		t.Fatalf("mixed bulk + 12 concurrent split streams wire overhead too high: %.2f%%", oh)
	}
	t.Logf("Mixed 4MiB bulk + 12 concurrent split streams completed in %v (overhead=%.2f%% splits=%d switches=%d dirAvoid=%d)",
		elapsed.Round(time.Millisecond), oh,
		s.Stats.SplitFragments.Load(), s.Stats.SplitPathSwitches.Load(), s.Stats.SplitDirAvoided.Load())
}
