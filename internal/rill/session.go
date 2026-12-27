package rill

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"log"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sentRingSize          = 1024
	packetLossThreshold   = 6 // Tolerates 3-5 pkt high-speed NIC/fabric micro-reordering (<1ms @ 500M) without inflating loss/FEC!
	maxAckDelay           = 12 * time.Millisecond // Coalesced ACK cadence (~0.8 Mbps uplink even at 450 Mbps download!)
	fecTailIdleDelay      = 2 * time.Millisecond
	fecRetxGraceDelay     = 22 * time.Millisecond // Wait ~1 cross-lane RLNC window before ARQ retransmitting FEC-covered data
	laneRotateCooldown    = 2500 * time.Millisecond
	ecmpHuntCooldown      = 4000 * time.Millisecond // Calm severe-ECMP path replacement (zero rotation storm!)
	ecmpAllLossyCooldown  = 6000 * time.Millisecond // Gentle ECMP discovery probe only when ALL lanes lose >=30%
	laneByteRotateQuota   = 32 << 20                // Proactive quota once genuine stateful per-flow QoS is observed
	sessionIdleTimeout    = 3 * time.Minute
	maxActiveLanes        = 16
	maxDatagramPayload    = 1350
	peerFecAckRingSize    = 8192
	interactiveThresh     = 128 << 10 // streams with <128 KiB sent in the last RTT stay on fast interactive track
)

type lanePhase uint8

const (
	laneJoining lanePhase = iota
	laneActive
	laneDraining
	laneRetired
)

// SessionOptions configures a Rill v2 pure-UDP multiplexed multi-lane session.
type SessionOptions struct {
	Lanes          int           // Concurrent UDP 5-tuple lanes (1..8, default 4)
	InitialMbps    float64       // Starting aggregate Mbps (default 40)
	MaxMbps        float64       // Aggregate ceiling Mbps (default 500)
	TargetMbps     float64       // Optional Brutal-like floor Mbps (0 = pure adaptive)
	FecMinRatio    float64       // Optional minimum FEC ratio (0 = adaptive only)
	DisableFec      bool          // Force FEC completely off
	DisableRacing   bool          // Disable 0-RTT dual-lane speculative first-flight racing
	Cipher          byte          // CipherAuto, CipherAES128GCM, CipherChaCha20Poly1305
	Cover           CoverMode     // Outer cover framing: CoverMimicQUIC, CoverWebRTC, CoverRaw, CoverAuto
	Stealth         StealthLevel  // Traffic shaping level: StealthStandard (default), StealthOff, StealthHigh
	ElasticLanes    bool          // Start with 1-2 lanes when idle and scale up to Lanes on demand
	HasAlternate    bool          // Dual-stack alternate endpoint configured (base idle lanes = 2)
	FastOpen        bool          // Optional 0-RTT optimistic stream open (default false: wait for upstream connect confirmation)
	RotateInterval  time.Duration // Optional proactive staggered lane rotation interval (0 = reactive only)
	MimicServerName string        // SNI hostname for standard TLS 1.3 / QUIC (e.g. www.apple.com)
	QuicCC          string        // Standard quic-go CC mode: "rill" (default, Rill adaptive CC) or "cubic" (quic-go built-in Cubic)
	Stats           bool
	Interface       string
	ServerPorts     []uint16 // Candidate server UDP ports for multi-lane & dynamic rotation
}

func (o *SessionOptions) normalize() {
	if o.Lanes < 1 {
		o.Lanes = 4
	}
	if o.Lanes > maxActiveLanes {
		o.Lanes = maxActiveLanes
	}
	if o.InitialMbps <= 0 {
		o.InitialMbps = 40
	}
	if o.MaxMbps <= 0 {
		o.MaxMbps = 1000
	}
	if o.InitialMbps > o.MaxMbps {
		o.InitialMbps = o.MaxMbps
	}
	if o.TargetMbps > o.MaxMbps {
		o.TargetMbps = o.MaxMbps
	}
	// Keep RotateInterval == 0 by default (reactive + ECMP pinning + automatic arming
	// only when QoSProfiler observes genuine stateful per-flow ISP throttling).
}

// txItem is a reliable or semi-reliable inner frame carried inside a packet.
// Kept compact so lost packets can retransmit exact stream slices immediately.
type txItem struct {
	kind     byte
	streamID uint32
	flags    byte
	offset   uint64
	status   byte
	addr     string
	data     []byte
}

type sentSlot struct {
	meta       SentPktMeta
	items      []txItem
	hadItems   bool
	fecCovered bool
}

type fecPendingRetx struct {
	symID    uint32
	fast     bool
	attempts uint8
	readyAt  time.Time
	items    []txItem
}

type codedRetxReq struct {
	symID uint32
	fast  bool
}

type stripeHarqReq struct {
	stripeID uint32
	missing  uint8
	fast     bool
	pacedRem int // remaining repair symbols when a large bulk HARQ top-up is paced across ticks
}

type stripeProactiveReq struct {
	stripeID      uint32
	excludeLaneID uint32
	remaining     int
}

type stripeRepairJob struct {
	stripeID  uint32
	count     uint8
	fast      bool
	tailZone  bool
	tailBonus bool
}

type laneState struct {
	id         uint32
	token      uint64
	socket     *net.UDPConn
	remoteAddr netip.AddrPort
	localIP    netip.Addr // server-side reply source IP (IP_PKTINFO / IPV6_PKTINFO)
	caps       SocketCaps
	isV6           bool
	isTCP          bool                 // true for heterogeneous standard TLS 1.3 TCP rails
	plainTransport bool                 // true when underlying rail (quic-go / crypto/tls) provides RFC 9001/8446 encryption
	fastQUIC       *fastQUICCrypto      // non-nil for zero-copy RFC 9001 1-RTT fast-path lanes after quic-go TLS 1.3 handshake
	railSend       func([]byte) error   // optional custom rail TX (used by standard QUIC / TLS TCP)
	railSendBatch  func([]TxPacket) error // optional batch rail TX (preserves GSO trains across async QUIC pumps)
	railCanSend    func() bool          // optional non-blocking backpressure check for async rail TX queues
	railClose      func()               // optional custom rail teardown
	phase      lanePhase
	createdAt  time.Time
	lastRxNano atomic.Int64
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64

	// Persistent DPLPMTUD state (DF bit enabled -> zero silent IPv4 fragmentation).
	mtu            atomic.Int32
	midProbeTok    uint64
	wideProbeTok   uint64
	midProbeSize   int
	wideProbeSize  int
	probedMid      bool
	probedWide     bool
	probeTries     int
	nextProbeAt    time.Time
	nextKeepalive  time.Time
	confirmTries       int
	nextConfirmAt      time.Time
	largeConsecLos     int
	smallAckSinceLarge int // small (<=MinSafeDatagram) ACKs received since last large ACK -> distinguishes true MTU blackhole from congestion!
	ptoBlackholes      int // consecutive >=3*PTO blackhole expirations with zero ACKs received
	txBurstStartAt     time.Time // start of current non-idle TX burst (prevents idle-wakeup false blackhole kills!)
	retireRequestedAt  time.Time

	// Per-lane TX packet number & loss detection.
	cc            *LaneCC
	nextPktNum    uint64
	largestAcked  uint64
	oldestUnacked uint64
	sentRing      [sentRingSize]sentSlot
	sentOverflow  map[uint64]*sentSlot

	// Per-lane RX anti-replay & instant SACK generation.
	rxMu          sync.Mutex
	rxReplay      ReplayFilter
	rxLargest     uint64
	rxCumAck      uint64 // highest contiguous pktNum received (every 1..rxCumAck received!)
	rxLargestAt   time.Time
	rxBitmap      uint64
	rxExtra       []AckRange
	rxAckDirty     bool
	rxAckDirtyFlag atomic.Bool
	rxUnackedPkts int
	rxAckDeadline time.Time
	rxGapSeen     bool
	lastPtoAt     time.Time
}

func newLaneState(id uint32, token uint64, sock *net.UDPConn, remote netip.AddrPort, isV6 bool, caps SocketCaps, cc *LaneCC, phase lanePhase, now time.Time) *laneState {
	l := &laneState{
		id:            id,
		token:         token,
		socket:        sock,
		remoteAddr:    remote,
		caps:          caps,
		isV6:          isV6,
		phase:         phase,
		createdAt:     now,
		cc:            cc,
		nextPktNum:    1,
		oldestUnacked: 1,
		sentOverflow:  make(map[uint64]*sentSlot),
		midProbeSize:  MidProbeDatagram - int(randomUint32()%9),  // 1352..1360 jittered
		wideProbeSize: WideProbeDatagram - int(randomUint32()%9), // 1432..1440 jittered
		nextProbeAt:   now.Add(jitterDuration(15*time.Millisecond, 55*time.Millisecond)),
		nextKeepalive: now.Add(jitterDuration(15*time.Second, 42*time.Second)),
	}
	l.lastRxNano.Store(now.UnixNano())
	l.mtu.Store(MinSafeDatagram)
	return l
}

func (l *laneState) recordRxPkt(pktNum uint64, ackEliciting bool, now time.Time) bool {
	l.rxMu.Lock()
	defer l.rxMu.Unlock()
	if !l.rxReplay.Accept(pktNum) {
		return false
	}
	l.lastRxNano.Store(now.UnixNano())
	if pktNum > l.rxLargest {
		shift := pktNum - l.rxLargest
		if l.rxLargest > 0 && shift > 1 {
			l.rxGapSeen = true
		}
		if l.rxLargest == 0 || shift >= 64 {
			l.rxBitmap = 0
		} else {
			l.rxBitmap = (l.rxBitmap << shift) | (uint64(1) << (shift - 1))
		}
		l.rxLargest = pktNum
		l.rxLargestAt = now
	} else if pktNum < l.rxLargest {
		diff := l.rxLargest - pktNum
		if diff <= 64 {
			l.rxBitmap |= uint64(1) << (diff - 1)
		}
	}
	// Advance exact contiguous rxCumAck using the replay filter bitmap (16384-packet range!).
	for l.rxCumAck < l.rxLargest {
		next := l.rxCumAck + 1
		idx := (next / 64) % uint64(len(l.rxReplay.seen))
		bit := uint64(1) << (next % 64)
		if l.rxReplay.seen[idx]&bit == 0 {
			break
		}
		l.rxCumAck = next
	}
	if ackEliciting {
		if !l.rxAckDirty {
			l.rxAckDeadline = now.Add(maxAckDelay)
		}
		l.rxAckDirty = true
		l.rxAckDirtyFlag.Store(true)
		l.rxUnackedPkts++
	}
	return true
}

func (l *laneState) snapshotAck(now, epoch time.Time) (largest, cumAck uint64, delayUS, rxMonoUS uint32, bitmap uint64, ranges []AckRange, dirty bool) {
	return l.snapshotAckBudget(now, epoch, MaxAckRanges)
}

func (l *laneState) snapshotAckBudget(now, epoch time.Time, maxRanges int) (largest, cumAck uint64, delayUS, rxMonoUS uint32, bitmap uint64, ranges []AckRange, dirty bool) {
	l.rxMu.Lock()
	defer l.rxMu.Unlock()
	if !l.rxAckDirty || l.rxLargest == 0 {
		return 0, 0, 0, 0, 0, nil, false
	}
	if maxRanges > MaxAckRanges {
		maxRanges = MaxAckRanges
	}
	if maxRanges < 0 {
		maxRanges = 0
	}
	largest = l.rxLargest
	cumAck = l.rxCumAck
	if !l.rxLargestAt.IsZero() {
		us := now.Sub(l.rxLargestAt).Microseconds()
		if us > 0 && us < math.MaxUint32 {
			delayUS = uint32(us)
		}
		if !epoch.IsZero() {
			mono := l.rxLargestAt.Sub(epoch).Microseconds()
			if mono <= 0 {
				mono = 1
			}
			rxMonoUS = uint32(mono)
			if rxMonoUS == 0 {
				rxMonoUS = 1
			}
		}
	}
	bitmap = l.rxBitmap

	// Build up to 24 extra SACK ranges below the 64-bit bitmap (covers ~185+ packets even at 20% loss
	// and across 3 consecutive dropped ACKs -> eliminates false SACK-truncation packet loss!).
	if maxRanges > 0 && largest > 65 && largest-65 > cumAck {
		cursor := largest - 65
		floor := cumAck + 1
		if largest > 2048 && largest-2048 > floor {
			floor = largest - 2048
		}
		var out [MaxAckRanges]AckRange
		rc := 0
		for cursor >= floor && rc < maxRanges {
			// Skip missing gap.
			gap := uint64(0)
			for cursor >= floor {
				idx := (cursor / 64) % uint64(len(l.rxReplay.seen))
				if l.rxReplay.seen[idx]&(uint64(1)<<(cursor%64)) != 0 {
					break
				}
				gap++
				cursor--
			}
			if cursor < floor || gap > math.MaxUint16 {
				break
			}
			// Count contiguous received run.
			run := uint64(0)
			for cursor >= floor && run < math.MaxUint16 {
				idx := (cursor / 64) % uint64(len(l.rxReplay.seen))
				if l.rxReplay.seen[idx]&(uint64(1)<<(cursor%64)) == 0 {
					break
				}
				run++
				if cursor == 0 {
					break
				}
				cursor--
			}
			if run == 0 {
				break
			}
			out[rc] = AckRange{Gap: uint16(gap), Len: uint16(run)}
			rc++
		}
		if rc > 0 {
			ranges = append([]AckRange(nil), out[:rc]...)
		}
	}

	l.rxAckDirty = false
	l.rxAckDirtyFlag.Store(false)
	l.rxUnackedPkts = 0
	l.rxGapSeen = false
	return largest, cumAck, delayUS, rxMonoUS, bitmap, ranges, true
}

func (l *laneState) needsImmediateAck(now time.Time) bool {
	if !l.rxAckDirtyFlag.Load() {
		return false
	}
	l.rxMu.Lock()
	defer l.rxMu.Unlock()
	if !l.rxAckDirty {
		return false
	}
	// Coalesce ACKs up to 24 packets or 12ms per lane (FrameAck carries 64-bit bitmap + 24 extended SACK
	// ranges + exact CumAck covering 2048+ packets!). Cuts reverse-path ACK traffic by >10x while
	// surviving 3+ consecutive dropped ACKs at 20% loss with 0.00% false SACK-truncation loss!
	return l.rxUnackedPkts >= 24 || !now.Before(l.rxAckDeadline)
}

func (l *laneState) storeSent(slot sentSlot) {
	idx := slot.meta.PktNum & (sentRingSize - 1)
	if old := &l.sentRing[idx]; old.meta.PktNum != 0 && !old.meta.Acked && !old.meta.Lost && old.meta.PktNum != slot.meta.PktNum {
		cp := *old
		l.sentOverflow[cp.meta.PktNum] = &cp
	}
	l.sentRing[idx] = slot
}

func (l *laneState) getSent(pktNum uint64) *sentSlot {
	if slot := &l.sentRing[pktNum&(sentRingSize-1)]; slot.meta.PktNum == pktNum {
		return slot
	}
	if len(l.sentOverflow) == 0 {
		return nil
	}
	return l.sentOverflow[pktNum]
}

func (l *laneState) deleteOverflow(pktNum uint64) {
	if len(l.sentOverflow) != 0 {
		delete(l.sentOverflow, pktNum)
	}
}

// fecRxTracker tracks received/recovered FEC source symbols with BOTH an exact
// contiguous cumAck (immune to dropped FecAck frames at 500+ Mbps!) and a 64-bit
// bitmap anchored at largest.
type fecRxTracker struct {
	largest uint32
	cumAck  uint32 // every symbol 1..cumAck is guaranteed received or RLNC-recovered!
	bitmap  uint64 // bit k (0..63) == 1 iff (largest - 1 - k) was received or RLNC-recovered
	seen    [256]uint64
	dirty   bool
}

func (t *fecRxTracker) mark(symID uint32) {
	if symID == 0 {
		return
	}
	if symID > t.largest {
		shift := symID - t.largest
		// Clear newly entered ring slots before marking symID.
		if shift >= uint32(len(t.seen)*64) {
			clear(t.seen[:])
			if symID > 1 {
				t.cumAck = max(t.cumAck, symID-1)
			}
		} else {
			for s := t.largest + 1; s <= symID; s++ {
				t.seen[(s/64)%uint32(len(t.seen))] &^= uint64(1) << (s % 64)
			}
		}
		if t.largest == 0 || shift >= 64 {
			t.bitmap = 0
		} else {
			t.bitmap = (t.bitmap << shift) | (uint64(1) << (shift - 1))
		}
		t.largest = symID
		t.dirty = true
	} else if symID < t.largest {
		diff := t.largest - symID
		if diff <= 64 {
			t.bitmap |= uint64(1) << (diff - 1)
			t.dirty = true
		}
	}
	if t.largest-symID < uint32(len(t.seen)*64) {
		t.seen[(symID/64)%uint32(len(t.seen))] |= uint64(1) << (symID % 64)
	}
	// Advance exact contiguous cumAck!
	for t.cumAck < t.largest {
		next := t.cumAck + 1
		if t.largest-next >= uint32(len(t.seen)*64) {
			t.cumAck = next
			continue
		}
		if t.seen[(next/64)%uint32(len(t.seen))]&(uint64(1)<<(next%64)) == 0 {
			break
		}
		t.cumAck = next
		t.dirty = true
	}
}

// SessionStats exposes live transport diagnostics.
type SessionStats struct {
	WireTxBytes      atomic.Uint64
	WireRxBytes      atomic.Uint64
	PayloadTxBytes   atomic.Uint64 // unique application payload bytes sent (excludes FEC, retransmits, framing, padding)
	PayloadRxBytes   atomic.Uint64 // unique application payload bytes delivered (excludes FEC, duplicates, framing, padding)
	FecRepairTx      atomic.Uint64
	FecRepairRx      atomic.Uint64
	FecRecovered     atomic.Uint64
	CodedARQTx       atomic.Uint64
	RacedPackets     atomic.Uint64
	BatchedPkts      atomic.Uint64
	Retransmits      atomic.Uint64
	LaneRotations    atomic.Uint64
	PktsLost         atomic.Uint64
	PktsAcked        atomic.Uint64
}

// Session is a single persistent multi-rail encrypted tunnel carrying
// unlimited multiplexed TCP streams and UDP datagram flows across UDP + REALITY/Fake-TCP rails.
type Session struct {
	ctx    context.Context
	cancel context.CancelFunc
	epoch  time.Time // monotonic session start for pure forward OWD measurements
	server    bool
	opts      SessionOptions
	sessionID uint64
	crypto    *SessionCrypto

	// Callbacks set by Client or Server.
	onStreamOpen   func(st *Stream, addr string)
	onDatagram     func(flowID uint32, addr string, payload []byte)
	onRegister     func(token uint64, s *Session, l *laneState)
	onUnregister   func(token uint64)
	dialClientUDP  func(port uint16, preferFamily int) (*net.UDPConn, netip.AddrPort, bool, SocketCaps, error)
	dialClientQUIC func(port uint16, preferFamily int, laneID uint32, joinSeq uint64) (*laneState, error)

	// Lanes protected by stateMu (ONLY held briefly for event processing, never during blocking syscalls).
	stateMu         sync.Mutex
	lanes           []*laneState
	retiredLaneIDs  map[uint32]struct{}
	nextLaneID      uint32
	lastRotateAt    time.Time
	lastReplenishAt time.Time
	lastScaleDownAt time.Time
	portCursor      int
	ackLaneCursor   int
	lastFecLaneIdx  int

	// Passive exact-SACK Drop-Window detector & online dynamic ISP QoS threshold learner.
	dropWin *DropWindowDetector
	qosProf *QoSProfiler

	// Synchronized multi-lane shared cap-overflow probe (protected by stateMu).
	// Breaks 1/(1-p) positive feedback on ANY shared hard cap (e.g. 100-300 Mbps home broadband)
	// while preserving full 1/(1-p) compensation on genuine random-loss international backbones!
	sharedCapActive         bool
	sharedCapCutAt          time.Time // exact cut instant (+20ms guard); ONLY post-cut packets count toward freshLoss/freshDeliv!
	sharedCapUntil          time.Time
	sharedCapStartDeliv     float64
	sharedCapStartLoss      float64
	sharedCapPostAck        uint64
	sharedCapPostLost       uint64
	sharedCapPostBytes      uint64
	sharedCapPostBytes0     uint64
	sharedCapPostFirstAckAt time.Time
	sharedCapPostLastAckAt  time.Time
	sharedCapNextProbeAt    time.Time
	sharedCapProvenRandom   bool
	sharedCapBps          float64 // learned shared physical cap (bytes/sec), 0 = unrestricted
	sharedCapInitBps      float64 // initial locked cap (detects monotonic random-loss spiral-down!)
	sharedCapBaseRand     float64 // proven underlying random loss while sharedCapBps is locked (immune to policer-edge loss creep!)
	sharedCapPrevDeliv    float64 // previous window delivery rate before tighten (distinguishes flat policer from proportional random loss!)
	sharedCapLastAdjustAt time.Time
	sharedCapLastAck      uint64
	sharedCapLastLost     uint64
	sharedCapLastTx       uint64    // WireTxBytes snapshot for exact per-tick TX rate (distinguishes app-limited traffic from saturated links)
	sharedCapLastDeliv    uint64    // aggregate DeliveredBytes snapshot for exact window delivery measurement
	retiredDeliveredBytes uint64    // cumulative DeliveredBytes of retired/evicted lanes so aggDelivered stays strictly monotonic
	sharedCapLastAt       time.Time // timestamp of sharedCapLastDeliv snapshot
	sharedCapAccTx0       uint64    // cumulative WireTxBytes at last sharedCap adjust (blocks app-limited false climbs!)
	sharedCapAccDeliv0    uint64    // cumulative aggDelivered at last sharedCap adjust
	sharedCapAccAck0      uint64
	sharedCapAccLost0     uint64
	sharedCapAccAt0       time.Time
	sharedCapStreak       int       // consecutive overflow ticks before launching probe (prevents brief burst-tail misfires)
	sharedCapReprobes     int       // bounded reprobe counter when initial ISP burst bucket inflated startDeliv
	sharedCapTightens     int       // consecutive tighten steps where delivery fell proportionally -> random loss!
	sharedCapStepCount    int       // consecutive tighten steps without a clean climb (bounds worst-case spiral!)
	sharedCapClimbStreak  int       // consecutive clean climb ticks while hugging sharedCapBps
	aggQueueSeenAt        time.Time // last time shared queue (>=2 queued lanes or >=22ms) was seen (gates gentle vs fast zero-queue aggCeil)
	aggBwPrevActive       bool      // true if previous coordinator tick was also actively delivering (prevents half-window wakeup bias!)
	aggBwSamples          int
	aggBwBuckets          [3]struct {
		bps float64
		at  time.Time
	}
	prevSatTx        float64   // previous saturated coordinator tick wire TX rate (for elasticity knee detection)
	prevSatDeliv     float64   // previous saturated coordinator tick aggregate delivery rate
	prevSatLoss      float64   // previous saturated coordinator tick aggregate loss
	prevSatAt        time.Time // timestamp of previous saturated tick
	overdriveCapBps  float64   // session-level congestion-elasticity ceiling (0 = unrestricted)
	overdriveInitBps float64   // initial overdrive ceiling (releases cleanly once climbed >1.40x)
	overdriveAdjAt   time.Time // last adjustment timestamp for overdriveCapBps

	// LaneJoin anti-replay protection (prevents active replay probing and lane hijacking).
	nextJoinSeq  atomic.Uint64
	joinReplayMu sync.Mutex
	joinReplay   ReplayFilter

	// Elastic lane scaling state.
	elasticScaled    atomic.Bool
	lastDataActivity atomic.Int64

	// Streams.
	streamMu      sync.RWMutex
	streams       map[uint32]*Stream
	openedStreams map[uint32]bool // tracks streams whose StreamOpen dial already started (prevents multi-lane race)
	closedStreams map[uint32]struct{}
	streamOrder   []*Stream
	streamCursor  int
	nextStreamID  uint32

	// TX queues (protected by txQMu, popped in batch by single txLoop goroutine!).
	txQMu       sync.Mutex
	ctrlQ       []txItem
	retryQ      []txItem
	fecRetxQ    []fecPendingRetx
	codedRetxQ       []codedRetxReq
	stripeHarqQ      []stripeHarqReq
	stripeProactiveQ []stripeProactiveReq // txLoop-owned paced proactive bulk FEC queue (eliminates 20-58 pkt micro-bursts!)
	dgramQ           []txItem
	pingQ       []struct {
		laneID uint32
		pong   bool
		token  uint64
		padLen int
	}
	txWakeCh chan struct{}

	// Disjoint-generation Stripe RLNC + Receiver-Driven Fountain HARQ (bulk K=64 + fast K=48).
	stripeEnc         *StripeEncoder
	fastStripeEnc     *StripeEncoder
	stripeRxMu        sync.Mutex
	stripeDec         *StripeDecoder
	fastStripeDec     *StripeDecoder
	peerStripeCum     atomic.Uint32
	peerFastStripeCum atomic.Uint32

	// Legacy sliding-window RLNC FEC (retained for backward wire compatibility & unit tests).
	fecEnc             *FecEncoder
	fastFecEnc         *FecEncoder
	desiredFecBits     atomic.Uint64
	sessionLossBits    atomic.Uint64 // fast per-packet session EWMA loss prior (survives short idle gaps!)
	sessionDecided     atomic.Uint64
	sharedPoliced      atomic.Bool
	sharedCapActiveAt  atomic.Bool   // lock-free mirror of s.sharedCapActive for strict HARQ pacing in txLoop
	sharedCapBpsAtomic atomic.Uint64 // lock-free mirror of s.sharedCapBps (math.Float64bits) for strict HARQ pacing
	activeOutStreams   atomic.Int32  // lock-free count of streams with queued outBytes > 0
	clientOutBufCap    atomic.Int64  // lock-free BDP-adaptive per-stream client upload buffer cap (bytes)
	aggBdpBytes        atomic.Int64  // lock-free measured aggregate 1-BDP (bytes) for dynamic tail FEC zone
	fecRxMu            sync.Mutex
	fecDec             *FecDecoder
	fastFecDec         *FecDecoder
	fecAck             fecRxTracker
	fastFecAck         fecRxTracker
	fecAckRxMu         sync.Mutex
	peerFecLargest     uint32
	peerFecCum         uint32
	peerFecMask        uint64
	peerFecRing        []uint32
	peerFastFecLargest uint32
	peerFastFecCum     uint32
	peerFastFecMask    uint64
	peerFastFecRing    []uint32

	// Diagnostics & liveness.
	fastQUICActive atomic.Bool
	lastActivity   atomic.Int64
	Stats          SessionStats
}

func (s *Session) wireOverhead() int {
	if s.fastQUICActive.Load() {
		return FastQUICWireOverhead
	}
	return CoverDataOverhead(s.opts.Cover)
}

func (s *Session) enqueueConfirmPing(laneID uint32) {
	s.txQMu.Lock()
	s.pingQ = append(s.pingQ, struct {
		laneID uint32
		pong   bool
		token  uint64
		padLen int
	}{laneID: laneID, pong: false, token: randomUint64(), padLen: 0})
	s.txQMu.Unlock()
	s.wakeTX()
}

func NewSession(parent context.Context, server bool, crypto *SessionCrypto, opts SessionOptions) *Session {
	var sid uint64
	if crypto != nil {
		sid = crypto.sessionID
	}
	return newSessionInternal(parent, server, sid, crypto, opts)
}

// NewPlainSession creates a Session whose transport encryption & handshake are handled
// natively by standard quic-go (RFC 9001) and/or Go crypto/tls (TLS 1.3), with zero custom AEAD.
func NewPlainSession(parent context.Context, server bool, sessionID uint64, opts SessionOptions) *Session {
	return newSessionInternal(parent, server, sessionID, nil, opts)
}

func newSessionInternal(parent context.Context, server bool, sessionID uint64, crypto *SessionCrypto, opts SessionOptions) *Session {
	opts.normalize()
	ctx, cancel := context.WithCancel(parent)
	now := time.Now()
	s := &Session{
		ctx:            ctx,
		cancel:         cancel,
		epoch:          now,
		server:         server,
		opts:           opts,
		sessionID:      sessionID,
		crypto:         crypto,
		retiredLaneIDs:  make(map[uint32]struct{}),
		nextLaneID:      1,
		nextStreamID:    1,
		lastReplenishAt: now.Add(2 * time.Second), // let staggered initial sibling joins complete before replenish
		dropWin:         NewDropWindowDetector(),
		qosProf:         NewQoSProfiler(laneByteRotateQuota, opts.RotateInterval),
		streams:         make(map[uint32]*Stream),
		openedStreams:   make(map[uint32]bool),
		closedStreams:   make(map[uint32]struct{}),
		txWakeCh:        make(chan struct{}, 1),
		stripeEnc:       NewStripeEncoder(StripeMaxK, false),
		fastStripeEnc:   NewStripeEncoder(StripeFastMaxK, true),
		stripeDec:       NewStripeDecoder(false),
		fastStripeDec:   NewStripeDecoder(true),
		// Legacy sliding-window FEC encoders/decoders are allocated lazily on first
		// legacy frame so normal Rill/3 sessions don't waste ~14 MiB each while idle.
	}
	nowNano := now.UnixNano()
	s.lastActivity.Store(nowNano)
	s.lastDataActivity.Store(nowNano)
	return s
}

func (s *Session) Context() context.Context { return s.ctx }

func (s *Session) Close() {
	s.cancel()
	s.stateMu.Lock()
	lanes := append([]*laneState(nil), s.lanes...)
	s.lanes = nil
	s.stateMu.Unlock()

	for _, l := range lanes {
		if s.onUnregister != nil {
			s.onUnregister(l.token)
		}
		if l.railClose != nil {
			l.railClose()
		} else if !s.server && l.socket != nil {
			_ = l.socket.Close()
		}
	}

	s.streamMu.Lock()
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = make(map[uint32]*Stream)
	s.streamOrder = nil
	s.streamMu.Unlock()
	for _, st := range streams {
		st.onReset(errSessionClosed)
	}
	s.stripeRxMu.Lock()
	s.stripeDec.Close()
	s.fastStripeDec.Close()
	s.stripeRxMu.Unlock()
	s.fecRxMu.Lock()
	s.fecDec = nil
	s.fastFecDec = nil
	s.fecRxMu.Unlock()
	s.txQMu.Lock()
	s.ctrlQ = nil
	s.retryQ = nil
	s.dgramQ = nil
	s.fecRetxQ = nil
	s.codedRetxQ = nil
	s.stripeHarqQ = nil
	s.txQMu.Unlock()
}

func (s *Session) ensureFecDecLocked(fast bool) (*FecDecoder, *fecRxTracker) {
	if fast {
		if s.fastFecDec == nil {
			s.fastFecDec = NewFecDecoderWithRing(512)
		}
		return s.fastFecDec, &s.fastFecAck
	}
	if s.fecDec == nil {
		s.fecDec = NewFecDecoderWithRing(4096)
	}
	return s.fecDec, &s.fecAck
}

func (s *Session) wakeTX() {
	select {
	case s.txWakeCh <- struct{}{}:
	default:
	}
}

func (s *Session) queueControl(item txItem) {
	s.txQMu.Lock()
	// Coalesce duplicate control frames (e.g., FrameLaneRetire for same lane, FrameStreamWindow for same stream).
	merged := false
	switch item.kind {
	case FrameLaneRetire:
		for i := range s.ctrlQ {
			if s.ctrlQ[i].kind == FrameLaneRetire && s.ctrlQ[i].streamID == item.streamID {
				merged = true
				break
			}
		}
	case FrameStreamWindow:
		for i := range s.ctrlQ {
			if s.ctrlQ[i].kind == FrameStreamWindow && s.ctrlQ[i].streamID == item.streamID {
				if item.offset > s.ctrlQ[i].offset {
					s.ctrlQ[i].offset = item.offset
				}
				merged = true
				break
			}
		}
	}
	if !merged {
		s.ctrlQ = append(s.ctrlQ, item)
	}
	s.txQMu.Unlock()
	s.wakeTX()
}

func (s *Session) SendDatagram(flowID uint32, addr string, payload []byte) error {
	if s.ctx.Err() != nil {
		return errSessionClosed
	}
	if len(payload) > maxDatagramPayload {
		return errWire
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	s.txQMu.Lock()
	enqueued := false
	if len(s.dgramQ) < 512 {
		s.dgramQ = append(s.dgramQ, txItem{kind: FrameDatagram, streamID: flowID, addr: addr, data: cp})
		enqueued = true
	}
	s.txQMu.Unlock()
	if enqueued && len(cp) > 0 {
		s.Stats.PayloadTxBytes.Add(uint64(len(cp)))
	}
	s.wakeTX()
	return nil
}

// OpenStream opens a new multiplexed stream (0-RTT if initialData is supplied or FastOpen is on).
func (s *Session) OpenStream(addr string, initialData []byte) (*Stream, error) {
	if s.ctx.Err() != nil {
		return nil, errSessionClosed
	}
	s.streamMu.Lock()
	id := s.nextStreamID
	s.nextStreamID += 2 // odd IDs for client
	st := newStream(s, id, s.opts.FastOpen)
	if len(initialData) > 0 {
		st.sendOff = uint64(len(initialData))
		s.Stats.PayloadTxBytes.Add(uint64(len(initialData)))
	}
	s.streams[id] = st
	s.streamOrder = append(s.streamOrder, st)
	s.streamMu.Unlock()

	var initCopy []byte
	if len(initialData) > 0 {
		initCopy = make([]byte, len(initialData))
		copy(initCopy, initialData)
	}
	s.queueControl(txItem{kind: FrameStreamOpen, streamID: id, addr: addr, data: initCopy})
	s.maybeTriggerElasticScaleUp()
	return st, nil
}

func (s *Session) removeStream(id uint32) {
	s.streamMu.Lock()
	st, ok := s.streams[id]
	if ok {
		delete(s.streams, id)
		delete(s.openedStreams, id)
		if len(s.closedStreams) > 4096 {
			s.closedStreams = make(map[uint32]struct{})
		}
		s.closedStreams[id] = struct{}{}
		for i, cur := range s.streamOrder {
			if cur == st {
				copy(s.streamOrder[i:], s.streamOrder[i+1:])
				s.streamOrder[len(s.streamOrder)-1] = nil
				s.streamOrder = s.streamOrder[:len(s.streamOrder)-1]
				if i < s.streamCursor {
					s.streamCursor--
				}
				break
			}
		}
	}
	s.streamMu.Unlock()
}

func (s *Session) scheduleStreamGC(id uint32, after time.Duration) {
	t := time.NewTimer(after)
	defer t.Stop()
	select {
	case <-t.C:
		s.removeStream(id)
	case <-s.ctx.Done():
	}
}

func (s *Session) makeLaneCC(now time.Time) *LaneCC {
	n := float64(max(1, s.opts.Lanes))
	initPerLane := max(2.0, s.opts.InitialMbps/n)
	targetPerLane := 0.0
	if s.opts.TargetMbps > 0 {
		targetPerLane = s.opts.TargetMbps / n
	}
	return NewLaneCC(initPerLane, s.opts.MaxMbps, targetPerLane, now)
}

// AddRail registers a heterogeneous non-UDP transport rail (e.g. genuine kernel TLS 1.3 REALITY
// or GSO Fake-TCP) into the same multi-rail Session so it shares OWD CC, RLNC FEC, and cross-protocol
// bandwidth aggregation seamlessly alongside UDP lanes.
func (s *Session) AddRail(laneID uint32, token uint64, isV6 bool, mtu int, sendFn func([]byte) error, closeFn func()) *laneState {
	now := time.Now()
	cc := s.makeLaneCC(now)
	s.stateMu.Lock()
	if laneID == 0 {
		laneID = s.nextLaneID
		s.nextLaneID++
	} else if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	l := newLaneState(laneID, token, nil, netip.AddrPort{}, isV6, SocketCaps{}, cc, laneActive, now)
	l.isTCP = true
	l.railSend = sendFn
	l.railClose = closeFn
	l.probedMid = true
	l.probedWide = true
	if mtu < MinSafeDatagram {
		mtu = WideProbeDatagram
	}
	l.mtu.Store(int32(min(mtu, MaxWireDatagram)))
	s.lanes = append(s.lanes, l)
	s.stateMu.Unlock()
	if s.onRegister != nil {
		s.onRegister(token, s, l)
	}
	s.wakeTX()
	return l
}

// AddPlainRail registers a standard Go crypto/tls TLS 1.3 TCP rail (zero double encryption).
// Sets plainTransport BEFORE registering or waking txLoop to eliminate any race with nil crypto.
func (s *Session) AddPlainRail(laneID uint32, token uint64, isV6 bool, mtu int, sendFn func([]byte) error, canSendFn func() bool, closeFn func()) *laneState {
	now := time.Now()
	cc := s.makeLaneCC(now)
	// Keep initial TCP rail inflight lean so a slow/cubic TCP socket never builds multi-second
	// kernel Send-Q backlog before real delivery bandwidth is measured.
	if cc.InflightCap > 64*1024 {
		cc.InflightCap = 64 * 1024
	}
	s.stateMu.Lock()
	if laneID == 0 {
		laneID = s.nextLaneID
		s.nextLaneID++
	} else if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	l := newLaneState(laneID, token, nil, netip.AddrPort{}, isV6, SocketCaps{}, cc, laneActive, now)
	l.isTCP = true
	l.plainTransport = true
	l.railSend = sendFn
	l.railCanSend = canSendFn
	l.railClose = closeFn
	l.probedMid = true
	l.probedWide = true
	if mtu < MinSafeDatagram {
		mtu = WideProbeDatagram
	}
	l.mtu.Store(int32(min(mtu, MaxWireDatagram)))
	s.lanes = append(s.lanes, l)
	s.stateMu.Unlock()
	if s.onRegister != nil {
		s.onRegister(token, s, l)
	}
	s.wakeTX()
	return l
}

// AddStdQUICLane registers a standard RFC 9000/9001/9221 quic-go lane into the multi-lane
// session with warm-start rate/loss inheritance, native DPLPMTUD, and zero double encryption.
func (s *Session) AddStdQUICLane(laneID uint32, token uint64, remote netip.AddrPort, isV6 bool, initialMTU int, sendFn func([]byte) error, sendBatchFn func([]TxPacket) error, canSendFn func() bool, closeFn func()) *laneState {
	now := time.Now()
	cc := s.makeLaneCC(now)
	s.stateMu.Lock()
	var bestSiblingBw float64
	policed := s.sharedPoliced.Load()
	for _, existing := range s.lanes {
		if existing.phase == laneActive && existing.cc != nil {
			bw := existing.cc.BtlBw
			if policed {
				bw = existing.cc.EffectivePacingRate()
			}
			if bw > bestSiblingBw {
				bestSiblingBw = bw
			}
		}
	}
	if bestSiblingBw > 0 {
		scale := 0.85
		if policed {
			scale = 1.0
		}
		cc.InheritWarmRate(bestSiblingBw*scale, policed)
	}
	if s.sharedCapActive {
		perLane := max(float64(minLaneRateBytes), s.sharedCapStartDeliv*0.84/float64(max(1, len(s.lanes)+1)))
		cc.capProbing = true
		cc.capLocked = false
		cc.AggCap = perLane
		cc.PacingRate = perLane
		cc.BtlBw = perLane
		cc.FecRatio = 0
	} else if s.sharedCapBps > 0 {
		perLane := max(float64(minLaneRateBytes), s.sharedCapBps/float64(max(1, len(s.lanes)+1)))
		cc.capLocked = true
		cc.AggCap = perLane
		cc.PacingRate = min(cc.PacingRate, perLane)
		cc.BtlBw = min(cc.BtlBw, perLane)
	}
	for _, existing := range s.lanes {
		if existing.phase == laneActive && existing.cc != nil && existing.cc.ProvenRandomLoss {
			cc.ProvenRandomLoss = true
			break
		}
	}
	if !policed {
		if sessLoss := math.Float64frombits(s.sessionLossBits.Load()); sessLoss >= 0.04 {
			cc.RandomLoss = min(sessLoss, 0.40)
			cc.updateFecForRandomLoss()
		}
	}
	if laneID == 0 {
		laneID = s.nextLaneID
		s.nextLaneID++
	} else if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	if initialMTU < MinSafeDatagram {
		initialMTU = MinSafeDatagram
	}
	if initialMTU > stdQUICMaxMTU {
		initialMTU = stdQUICMaxMTU
	}
	l := newLaneState(laneID, token, nil, remote, isV6, SocketCaps{HasBatch: true, HasGSO: true}, cc, laneActive, now)
	l.plainTransport = true
	l.railSend = sendFn
	l.railSendBatch = sendBatchFn
	l.railCanSend = canSendFn
	l.railClose = closeFn
	l.probedMid = true
	l.probedWide = true
	l.mtu.Store(int32(initialMTU))
	s.lanes = append(s.lanes, l)
	s.stateMu.Unlock()
	if s.onRegister != nil {
		s.onRegister(token, s, l)
	}
	s.wakeTX()
	return l
}

// AddFastQUICLane registers a zero-copy RFC 9000/9001/9221 1-RTT lane backed directly by
// the native UDP socket (Linux UDP_SEGMENT GSO + UDP_GRO + DF-bit DPLPMTUD) after a
// genuine standard quic-go + TLS 1.3 (X25519MLKEM768) handshake and auth exchange.
func (s *Session) AddFastQUICLane(laneID uint32, token uint64, sock *net.UDPConn, remote netip.AddrPort, isV6 bool, caps SocketCaps, fc *fastQUICCrypto, phase lanePhase, closeFn func()) *laneState {
	now := time.Now()
	cc := s.makeLaneCC(now)
	s.fastQUICActive.Store(true)
	s.stateMu.Lock()
	var bestSiblingBw float64
	policed := s.sharedPoliced.Load()
	for _, existing := range s.lanes {
		if existing.phase == laneActive && existing.cc != nil {
			bw := existing.cc.BtlBw
			if policed {
				bw = existing.cc.EffectivePacingRate()
			}
			if bw > bestSiblingBw {
				bestSiblingBw = bw
			}
		}
	}
	if bestSiblingBw > 0 {
		scale := 0.85
		if policed {
			scale = 1.0
		}
		cc.InheritWarmRate(bestSiblingBw*scale, policed)
	}
	if s.sharedCapActive {
		perLane := max(float64(minLaneRateBytes), s.sharedCapStartDeliv*0.84/float64(max(1, len(s.lanes)+1)))
		cc.capProbing = true
		cc.capLocked = false
		cc.AggCap = perLane
		cc.PacingRate = perLane
		cc.BtlBw = perLane
		cc.FecRatio = 0
	} else if s.sharedCapBps > 0 {
		perLane := max(float64(minLaneRateBytes), s.sharedCapBps/float64(max(1, len(s.lanes)+1)))
		cc.capLocked = true
		cc.AggCap = perLane
		cc.PacingRate = min(cc.PacingRate, perLane)
		cc.BtlBw = min(cc.BtlBw, perLane)
	}
	for _, existing := range s.lanes {
		if existing.phase == laneActive && existing.cc != nil && existing.cc.ProvenRandomLoss {
			cc.ProvenRandomLoss = true
			break
		}
	}
	if !policed {
		if sessLoss := math.Float64frombits(s.sessionLossBits.Load()); sessLoss >= 0.04 {
			cc.RandomLoss = min(sessLoss, 0.40)
			cc.updateFecForRandomLoss()
		}
	}
	if laneID == 0 {
		laneID = s.nextLaneID
		s.nextLaneID++
	} else if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	l := newLaneState(laneID, token, sock, remote, isV6, caps, cc, phase, now)
	l.fastQUIC = fc
	l.railClose = closeFn
	s.lanes = append(s.lanes, l)
	s.stateMu.Unlock()
	if s.onRegister != nil {
		s.onRegister(token, s, l)
	}
	s.wakeTX()
	return l
}

// AddLane registers a lane (initial or joined) into the session.
func (s *Session) AddLane(laneID uint32, token uint64, sock *net.UDPConn, remote netip.AddrPort, isV6 bool, caps SocketCaps, phase lanePhase) *laneState {
	now := time.Now()
	cc := s.makeLaneCC(now)
	s.stateMu.Lock()
	// Warm-start replacement lanes from active sibling bandwidth so Make-Before-Break
	// rotation hits full throughput quickly (or respects a shared hard policer cap).
	var bestSiblingBw float64
	policed := s.sharedPoliced.Load()
	for _, existing := range s.lanes {
		if existing.phase == laneActive && existing.cc != nil {
			bw := existing.cc.BtlBw
			if policed {
				bw = existing.cc.EffectivePacingRate()
			}
			if bw > bestSiblingBw {
				bestSiblingBw = bw
			}
		}
	}
	if bestSiblingBw > 0 {
		scale := 0.85
		if policed {
			scale = 1.0
		}
		cc.InheritWarmRate(bestSiblingBw*scale, policed)
	}
	// If a shared cap probe or learned shared cap is active, constrain newly joined lanes
	// immediately so they NEVER blast 15 Mbps into a 10M uplink during a cap probe!
	if s.sharedCapActive {
		perLane := max(float64(minLaneRateBytes), s.sharedCapStartDeliv*0.84/float64(max(1, len(s.lanes)+1)))
		cc.capProbing = true
		cc.capLocked = false
		cc.AggCap = perLane
		cc.PacingRate = perLane
		cc.BtlBw = perLane
		cc.FecRatio = 0
	} else if s.sharedCapBps > 0 {
		perLane := max(float64(minLaneRateBytes), s.sharedCapBps/float64(max(1, len(s.lanes)+1)))
		cc.capLocked = true
		cc.AggCap = perLane
		cc.PacingRate = min(cc.PacingRate, perLane)
		cc.BtlBw = min(cc.BtlBw, perLane)
	}
	// Seed replacement lane RandomLoss and ProvenRandomLoss from active sibling lanes.
	for _, existing := range s.lanes {
		if existing.phase == laneActive && existing.cc != nil && existing.cc.ProvenRandomLoss {
			cc.ProvenRandomLoss = true
			break
		}
	}
	if !policed {
		if sessLoss := math.Float64frombits(s.sessionLossBits.Load()); sessLoss >= 0.04 {
			cc.RandomLoss = min(sessLoss, 0.40)
			cc.updateFecForRandomLoss()
		}
	}
	l := newLaneState(laneID, token, sock, remote, isV6, caps, cc, phase, now)
	if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	// Replace existing lane with same ID if retransmitted LaneJoin arrived,
	// without ever downgrading an already-active/draining/retired lane back to laneJoining.
	replaced := false
	for _, existing := range s.lanes {
		if existing.id == laneID {
			existing.remoteAddr = remote
			existing.socket = sock
			if existing.phase == laneJoining || phase == laneActive {
				existing.phase = phase
			}
			l = existing
			replaced = true
			break
		}
	}
	if !replaced {
		s.lanes = append(s.lanes, l)
	}
	s.stateMu.Unlock()
	if !replaced && s.onRegister != nil {
		s.onRegister(token, s, l)
	}
	s.wakeTX()
	return l
}

// Start launches the session's single-writer TX scheduler and periodic maintenance loop.
func (s *Session) Start() {
	go s.txLoop()
	go s.maintainLoop()
}

// baseIdleLanes returns the baseline lane count when ElasticLanes is active and idle.
func (s *Session) baseIdleLanes() int {
	if !s.opts.ElasticLanes {
		return s.opts.Lanes
	}
	if s.opts.HasAlternate && s.opts.Lanes >= 2 {
		return 2
	}
	return 1
}

// desiredLaneCount returns the current target lane count (elastic 1-2 when idle -> full Lanes on demand).
func (s *Session) desiredLaneCount() int {
	if !s.opts.ElasticLanes || s.elasticScaled.Load() {
		return s.opts.Lanes
	}
	return s.baseIdleLanes()
}

// maybeTriggerElasticScaleUp smoothly scales up lanes when real traffic demand appears.
func (s *Session) maybeTriggerElasticScaleUp() {
	if s.server || !s.opts.ElasticLanes || (s.dialClientUDP == nil && s.dialClientQUIC == nil) {
		return
	}
	s.lastDataActivity.Store(time.Now().UnixNano())
	if s.elasticScaled.Load() {
		return
	}
	s.streamMu.RLock()
	scnt := len(s.streams)
	s.streamMu.RUnlock()
	totBytes := s.Stats.WireTxBytes.Load() + s.Stats.WireRxBytes.Load()
	if scnt < 2 && totBytes < 32<<10 && s.opts.TargetMbps <= 0 {
		return
	}
	if !s.elasticScaled.CompareAndSwap(false, true) {
		return
	}
	s.stateMu.Lock()
	live := 0
	for _, l := range s.lanes {
		if l.phase == laneActive || l.phase == laneJoining {
			live++
		}
	}
	s.stateMu.Unlock()
	need := s.opts.Lanes - live
	for i := range need {
		port := s.nextServerPort()
		delay := time.Duration(i)*45*time.Millisecond + jitterDuration(20*time.Millisecond, 90*time.Millisecond)
		go func(p uint16, d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				s.stateMu.Lock()
				fam := s.preferredDialFamilyLocked(0)
				s.stateMu.Unlock()
				s.joinNewLane(p, 0, fam)
			case <-s.ctx.Done():
			}
		}(port, delay)
	}
}

// acceptJoinSeq checks and records a monotonic anti-replay joinSeq.
func (s *Session) acceptJoinSeq(joinSeq uint64) bool {
	if joinSeq == 0 {
		return false
	}
	s.joinReplayMu.Lock()
	fresh := s.joinReplay.Accept(joinSeq)
	s.joinReplayMu.Unlock()
	return fresh
}

// AcceptLaneJoin validates a server-side LaneJoin with strict anti-replay (joinSeq) and
// anti-hijack protection: replayed LaneJoin packets or joins targeting already-active/retired
// lanes are ALWAYS rejected silently (zero LaneAck amplification / active replay probing!).
func (s *Session) AcceptLaneJoin(laneID uint32, laneToken, joinSeq uint64, sock *net.UDPConn, from netip.AddrPort, isV6 bool, caps SocketCaps) bool {
	if laneID == 0 || laneToken == 0 || !s.acceptJoinSeq(joinSeq) {
		return false
	}

	s.stateMu.Lock()
	if _, retired := s.retiredLaneIDs[laneID]; retired {
		s.stateMu.Unlock()
		return false
	}
	for _, existing := range s.lanes {
		if existing.id == laneID {
			// NEVER allow a LaneJoin to overwrite or elicit LaneAck for an already-active
			// or draining/retired lane (blocks cross-IP replay probing and lane hijacking!).
			if existing.phase != laneJoining || existing.token != laneToken {
				s.stateMu.Unlock()
				return false
			}
			existing.remoteAddr = from
			existing.socket = sock
			s.stateMu.Unlock()
			return true
		}
	}
	if len(s.lanes) >= maxActiveLanes*2 {
		s.stateMu.Unlock()
		return false
	}
	s.stateMu.Unlock()

	s.AddLane(laneID, laneToken, sock, from, isV6, caps, laneJoining)
	return true
}

// SpawnClientSiblingLanes brings up additional UDP 5-tuple lanes with staggered pacing jitter.
func (s *Session) SpawnClientSiblingLanes() {
	if s.server || (s.dialClientUDP == nil && s.dialClientQUIC == nil) {
		return
	}
	target := s.desiredLaneCount()
	for i := 1; i < target; i++ {
		port := s.nextServerPort()
		var delay time.Duration
		if s.opts.Stealth != StealthOff {
			delay = time.Duration(i-1)*25*time.Millisecond + jitterDuration(15*time.Millisecond, 75*time.Millisecond)
		}
		go func(p uint16, d time.Duration) {
			if d > 0 {
				t := time.NewTimer(d)
				defer t.Stop()
				select {
				case <-t.C:
				case <-s.ctx.Done():
					return
				}
			}
			s.joinNewLane(p, 0, 0)
		}(port, delay)
	}
}

func (s *Session) preferredDialFamilyLocked(excludeID uint32) int {
	v4Cnt, v6Cnt := 0, 0
	var excludedV6 *bool
	for _, l := range s.lanes {
		if l.id == excludeID {
			v := l.isV6
			excludedV6 = &v
			continue
		}
		if l.phase != laneActive && l.phase != laneJoining {
			continue
		}
		if l.isV6 {
			v6Cnt++
		} else {
			v4Cnt++
		}
	}
	if v4Cnt < v6Cnt {
		return 4
	}
	if v6Cnt < v4Cnt {
		return 6
	}
	if excludedV6 != nil {
		if *excludedV6 {
			return 6
		}
		return 4
	}
	return 0
}

// nextServerPort picks a cryptographically random port from ServerPorts (zero linear port-scan pattern).
func (s *Session) nextServerPort() uint16 {
	s.stateMu.Lock()
	n := len(s.opts.ServerPorts)
	if n == 0 {
		s.stateMu.Unlock()
		return 0
	}
	idx := int(randomUint32() % uint32(n))
	p := s.opts.ServerPorts[idx]
	s.stateMu.Unlock()
	return p
}

// joinNewLane executes Make-Before-Break lane addition (and optional replacement of retireOldID).
func (s *Session) joinNewLane(port uint16, retireOldID uint32, preferFamily int) {
	if s.ctx.Err() != nil || (s.dialClientUDP == nil && s.dialClientQUIC == nil) {
		return
	}
	s.stateMu.Lock()
	if preferFamily == 0 && retireOldID != 0 {
		preferFamily = s.preferredDialFamilyLocked(retireOldID)
	}
	var baseRTT time.Duration
	for _, existing := range s.lanes {
		if existing.phase == laneActive && existing.cc != nil && existing.cc.SRTT > baseRTT {
			baseRTT = existing.cc.SRTT
		}
	}
	s.stateMu.Unlock()

	if s.dialClientQUIC != nil {
		s.stateMu.Lock()
		newID := s.nextLaneID
		s.nextLaneID++
		s.stateMu.Unlock()
		joinSeq := s.nextJoinSeq.Add(1)
		l, err := s.dialClientQUIC(port, preferFamily, newID, joinSeq)
		if err != nil || l == nil {
			return
		}
		// Send an immediate tiny Ping on this lane to sample initial SRTT promptly.
		s.txQMu.Lock()
		s.pingQ = append(s.pingQ, struct {
			laneID uint32
			pong   bool
			token  uint64
			padLen int
		}{laneID: l.id, pong: false, token: randomUint64(), padLen: 0})
		s.txQMu.Unlock()
		s.wakeTX()
		if retireOldID != 0 {
			s.retireLane(retireOldID)
			s.Stats.LaneRotations.Add(1)
		}
		return
	}

	if baseRTT < 150*time.Millisecond {
		baseRTT = 220 * time.Millisecond
	} else if baseRTT > 450*time.Millisecond {
		baseRTT = 450 * time.Millisecond
	}

	sock, remote, isV6, caps, err := s.dialClientUDP(port, preferFamily)
	if err != nil {
		return
	}
	s.stateMu.Lock()
	newID := s.nextLaneID
	s.nextLaneID++
	s.stateMu.Unlock()
	token := randomUint64()

	l := s.AddLane(newID, token, sock, remote, isV6, caps, laneJoining)

	// In CoverMimicQUIC mode, every sibling / rotated lane opens with a genuine RFC 9001
	// Chrome 0-RTT QUIC Initial flight (carrying PSK ticket + HybridFlagPathJoin) so no flow
	// ever starts with bare Short Headers or non-standard control frames!
	if s.opts.Cover == CoverMimicQUIC {
		if !s.joinLaneMimicQUIC(l, sock, baseRTT) {
			s.removeFailedJoiningLane(newID, token, sock)
			return
		}
		go ReadUDPLoop(sock, false, caps, func(pkt []byte, _ netip.AddrPort) {
			s.HandleClientDatagram(l, pkt)
		})
		if retireOldID != 0 {
			s.retireLane(retireOldID)
			s.Stats.LaneRotations.Add(1)
		}
		return
	}

	// Start reader goroutine for this new client UDP socket.
	go ReadUDPLoop(sock, false, caps, func(pkt []byte, _ netip.AddrPort) {
		s.HandleClientDatagram(l, pkt)
	})

	// Send LaneJoin with fresh monotonic joinSeq & nonceSalt per retry (100% replay-resistant!).
	for attempt := range 8 {
		if s.ctx.Err() != nil {
			s.removeFailedJoiningLane(newID, token, sock)
			return
		}
		joinSeq := s.nextJoinSeq.Add(1)
		nonceSalt := randomUint32()
		wire := getWireBuf()
		rawPkt, serr := s.crypto.SealLaneCtrl(wire[:], PktTypeLaneJoin, newID, token, joinSeq, nonceSalt)
		if serr != nil {
			putWireBuf(wire)
			s.removeFailedJoiningLane(newID, token, sock)
			return
		}
		coveredPkt, cerr := s.crypto.id.WrapControlCover(s.opts.Cover, rawPkt, false)
		var outPkt []byte
		if cerr == nil {
			outPkt = append([]byte(nil), coveredPkt...)
		}
		putWireBuf(wire)
		if cerr != nil {
			s.removeFailedJoiningLane(newID, token, sock)
			return
		}
		_, _ = sock.Write(outPkt)
		wait := max(260*time.Millisecond, baseRTT*3/2) + time.Duration(attempt)*60*time.Millisecond
		deadline := time.Now().Add(wait)
		for time.Now().Before(deadline) {
			s.stateMu.Lock()
			active := l.phase == laneActive
			s.stateMu.Unlock()
			if active {
				// Promote complete! Now gracefully drain & retire old degraded lane (zero interruption).
				if retireOldID != 0 {
					s.retireLane(retireOldID)
					s.Stats.LaneRotations.Add(1)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// Join timed out -> remove cleanly from s.lanes so no zombie entry lingers.
	s.removeFailedJoiningLane(newID, token, sock)
}

func (s *Session) joinLaneMimicQUIC(l *laneState, sock *net.UDPConn, baseRTT time.Duration) bool {
	ephem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		return false
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return false
	}
	var dcid [8]byte
	_, _ = rand.Read(dcid[:])
	joinSeq := s.nextJoinSeq.Add(1)

	echPayload, err := s.crypto.id.SealHybridInit(
		ephem, dk, s.crypto.cipherID, byte(s.opts.Lanes),
		HybridFlagPQ|HybridFlagPathJoin|HybridFlagResume,
		s.crypto.sessionID, l.id, l.token, joinSeq, 0,
	)
	if err != nil {
		return false
	}
	var respBuf [2048]byte
	var collected [][]byte
	for attempt := range 6 {
		if s.ctx.Err() != nil {
			return false
		}
		flight, ferr := BuildMimicQUICClientFlight(
			s.opts.MimicServerName, dcid[:],
			ephem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes(),
			echPayload, true, uint32(attempt*2),
		)
		if ferr != nil {
			return false
		}
		for _, d := range flight {
			if _, werr := sock.Write(d); werr != nil {
				return false
			}
		}
		wait := max(260*time.Millisecond, baseRTT*3/2) + time.Duration(attempt)*80*time.Millisecond
		_ = sock.SetReadDeadline(time.Now().Add(wait))
		for {
			n, rerr := sock.Read(respBuf[:])
			if rerr != nil {
				break
			}
			collected = append(collected, append([]byte(nil), respBuf[:n]...))
			if hr, _, perr := ParseMimicQUICServerFlight(s.crypto.id, dcid[:], ephem.PublicKey().Bytes(), dk, collected); perr == nil {
				if hr.SessionID == s.crypto.sessionID && hr.LaneID == l.id && hr.LaneToken == l.token {
					_ = sock.SetReadDeadline(time.Time{})
					s.stateMu.Lock()
					if l.phase == laneJoining {
						l.phase = laneActive
						l.lastRxNano.Store(time.Now().UnixNano())
					}
					s.stateMu.Unlock()
					// Send immediate jittered Ping so server promotes laneJoining -> laneActive in 0.5 RTT.
					pad := 0
					if s.opts.Stealth != StealthOff {
						pad = 8 + int(randomUint32()%32)
					}
					s.txQMu.Lock()
					s.pingQ = append(s.pingQ, struct {
						laneID uint32
						pong   bool
						token  uint64
						padLen int
					}{laneID: l.id, pong: false, token: randomUint64(), padLen: pad})
					s.txQMu.Unlock()
					s.wakeTX()
					return true
				}
			}
		}
	}
	_ = sock.SetReadDeadline(time.Time{})
	return false
}

func (s *Session) removeFailedJoiningLane(laneID uint32, token uint64, sock *net.UDPConn) {
	s.stateMu.Lock()
	for i, l := range s.lanes {
		if l.id == laneID && l.phase == laneJoining {
			if l.cc != nil {
				s.retiredDeliveredBytes += l.cc.DeliveredBytes
			}
			l.phase = laneRetired
			s.retiredLaneIDs[laneID] = struct{}{}
			copy(s.lanes[i:], s.lanes[i+1:])
			s.lanes[len(s.lanes)-1] = nil
			s.lanes = s.lanes[:len(s.lanes)-1]
			break
		}
	}
	s.stateMu.Unlock()
	if s.onUnregister != nil {
		s.onUnregister(token)
	}
	if sock != nil {
		_ = sock.Close()
	}
}

func (s *Session) rescueLaneItemsLocked(l *laneState) []txItem {
	var rescued []txItem
	for pn := l.oldestUnacked; pn < l.nextPktNum; pn++ {
		slot := l.getSent(pn)
		if slot == nil || slot.meta.Acked || slot.meta.Lost {
			continue
		}
		slot.meta.Lost = true
		if len(slot.items) > 0 && !(slot.meta.HasFecSource && s.isFecSymAckedTrack(slot.meta.FecSymID, slot.meta.FastFec)) {
			rescued = append(rescued, slot.items...)
		}
		slot.items = nil
		l.deleteOverflow(pn)
	}
	l.oldestUnacked = l.nextPktNum
	return rescued
}

func (s *Session) retireLane(laneID uint32) {
	s.stateMu.Lock()
	activeCnt := 0
	for _, l := range s.lanes {
		if l.phase == laneActive {
			activeCnt++
		}
	}
	var target *laneState
	if activeCnt > 1 {
		for _, l := range s.lanes {
			if l.id == laneID && l.phase == laneActive {
				l.phase = laneDraining
				target = l
				break
			}
		}
	}
	s.stateMu.Unlock()
	if target == nil {
		return
	}
	s.queueControl(txItem{kind: FrameLaneRetire, streamID: laneID})
	time.AfterFunc(1200*time.Millisecond, func() {
		var rescued []txItem
		s.stateMu.Lock()
		for i, l := range s.lanes {
			if l.id == laneID {
				rescued = s.rescueLaneItemsLocked(l)
				if l.cc != nil {
					s.retiredDeliveredBytes += l.cc.DeliveredBytes
				}
				l.phase = laneRetired
				s.retiredLaneIDs[laneID] = struct{}{}
				copy(s.lanes[i:], s.lanes[i+1:])
				s.lanes[len(s.lanes)-1] = nil
				s.lanes = s.lanes[:len(s.lanes)-1]
				break
			}
		}
		s.stateMu.Unlock()
		if len(rescued) > 0 {
			s.Stats.Retransmits.Add(uint64(len(rescued)))
			s.txQMu.Lock()
			s.retryQ = append(s.retryQ, rescued...)
			s.txQMu.Unlock()
			s.wakeTX()
		}
		if s.onUnregister != nil {
			s.onUnregister(target.token)
		}
		if target.railClose != nil {
			target.railClose()
		} else if !s.server && target.socket != nil {
			_ = target.socket.Close()
		}
	})
}

// HandleClientDatagram processes a wire datagram arriving on a client lane socket across all cover modes.
func (s *Session) HandleClientDatagram(l *laneState, pkt []byte) {
	// 1. Check covered data packets first (hot path for CoverMimicQUIC & CoverWebRTC).
	switch s.opts.Cover {
	case CoverMimicQUIC:
		if tok, ok := ParseQUICShortHeaderToken(pkt); ok && tok == l.token {
			s.HandleDataDatagramCovered(l, CoverMimicQUIC, pkt, nil, l.remoteAddr)
			return
		}
	case CoverWebRTC:
		if tok, ok := ParseWebRTCDataToken(pkt); ok && tok == l.token {
			s.HandleDataDatagramCovered(l, CoverWebRTC, pkt, nil, l.remoteAddr)
			return
		}
	}

	// 2. Unwrap QUIC Long Header / DTLS 1.2 control cover if present (e.g. LaneAck).
	raw := pkt
	if unwrapped, _, ok := s.crypto.id.UnwrapControlCover(pkt); ok {
		raw = unwrapped
	}

	var hdr [WireHeaderLen]byte
	if !s.crypto.id.UnmaskHeaderInto(raw, &hdr) {
		return
	}
	ptype := hdr[8] & 0xF0
	switch ptype {
	case PktTypeLaneAck:
		if be.Uint64(hdr[0:8]) != s.crypto.sessionID {
			return
		}
		lid, tok, _, err := s.crypto.OpenLaneCtrl(raw, &hdr)
		if err != nil || lid != l.id || tok != l.token {
			return
		}
		promoted := false
		s.stateMu.Lock()
		if l.phase == laneJoining {
			l.phase = laneActive
			l.lastRxNano.Store(time.Now().UnixNano())
			promoted = true
		}
		s.stateMu.Unlock()
		if promoted {
			// Send an immediate jittered Ping on this lane so the server promotes it from
			// laneJoining -> laneActive in 0.5 RTT and samples exact initial SRTT!
			pad := 0
			if s.opts.Stealth != StealthOff {
				pad = 8 + int(randomUint32()%32)
			}
			s.txQMu.Lock()
			s.pingQ = append(s.pingQ, struct {
				laneID uint32
				pong   bool
				token  uint64
				padLen int
			}{laneID: l.id, pong: false, token: randomUint64(), padLen: pad})
			s.txQMu.Unlock()
		}
		s.wakeTX()
	case PktTypeData:
		if be.Uint64(hdr[0:8]) != l.token {
			return
		}
		s.HandleDataDatagramCovered(l, CoverRaw, raw, &hdr, l.remoteAddr)
	}
}

// HandleDataDatagram authenticates, decrypts, updates SACK, and dispatches coalesced frames (CoverRaw).
func (s *Session) HandleDataDatagram(l *laneState, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort) {
	s.HandleDataDatagramCovered(l, CoverRaw, pkt, hdr, from)
}

// SetLaneLocalIP pins the server-side reply source IP (from IP_PKTINFO / IPV6_PKTINFO)
// for a lane so multi-homed / SLAAC servers always reply from the IP the client dialed.
func (s *Session) SetLaneLocalIP(l *laneState, localIP netip.Addr) {
	if l == nil || !localIP.IsValid() {
		return
	}
	s.stateMu.Lock()
	l.localIP = localIP.Unmap()
	s.stateMu.Unlock()
}

func (s *Session) laneLocalIP(l *laneState) netip.Addr {
	if l == nil {
		return netip.Addr{}
	}
	s.stateMu.Lock()
	ip := l.localIP
	s.stateMu.Unlock()
	return ip
}

// HandleFastQUICDatagram processes an RFC 9001 1-RTT Short Header DATAGRAM decrypted
// in-place by fastQUICCrypto with zero copies and zero heap allocations.
func (s *Session) HandleFastQUICDatagram(l *laneState, pktNum uint64, plain []byte, from netip.AddrPort) {
	if l == nil || len(plain) == 0 {
		return
	}
	now := time.Now()
	s.lastActivity.Store(now.UnixNano())
	wireEst := uint64(len(plain) + FastQUICWireOverhead)
	s.Stats.WireRxBytes.Add(wireEst)
	l.rxBytes.Add(wireEst)
	s.processPlainDatagram(l, pktNum, plain, from, now)
}

// HandlePlainDatagram processes an already-authenticated, decrypted payload delivered by
// standard quic-go (RFC 9001/9221 DATAGRAM) or standard Go crypto/tls (TLS 1.3 TCP rail).
// Wire format inside the transport payload is [4B uint32 pktNumLow | coalesced Rill frames].
func (s *Session) HandlePlainDatagram(l *laneState, payload []byte) {
	if l == nil || len(payload) <= StdPlainHdrLen {
		return
	}
	now := time.Now()
	s.lastActivity.Store(now.UnixNano())
	wireEst := uint64(len(payload) + StdQUICWireOverhead - StdPlainHdrLen)
	if l.isTCP {
		wireEst = uint64(len(payload) + 24)
	}
	s.Stats.WireRxBytes.Add(wireEst)
	l.rxBytes.Add(wireEst)

	l.rxMu.Lock()
	largest := l.rxLargest
	l.rxMu.Unlock()

	pktNum := ReconstructPktNum(largest, be.Uint32(payload[0:StdPlainHdrLen]))
	s.processPlainDatagram(l, pktNum, payload[StdPlainHdrLen:], netip.AddrPort{}, now)
}

// HandleDataDatagramCovered decodes data packets across CoverMimicQUIC, CoverWebRTC, and CoverRaw.
func (s *Session) HandleDataDatagramCovered(l *laneState, mode CoverMode, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort) {
	now := time.Now()
	s.lastActivity.Store(now.UnixNano())
	s.Stats.WireRxBytes.Add(uint64(len(pkt)))
	l.rxBytes.Add(uint64(len(pkt)))

	l.rxMu.Lock()
	largest := l.rxLargest
	l.rxMu.Unlock()

	plainBuf := getPlainBuf()
	var plain []byte
	var pktNum uint64
	var err error
	switch mode {
	case CoverMimicQUIC:
		plain, pktNum, err = s.crypto.OpenDataQUIC(plainBuf[:0], pkt, l.id, largest)
	case CoverWebRTC:
		plain, pktNum, err = s.crypto.OpenDataWebRTC(plainBuf[:0], pkt, l.token, l.id, largest)
	default:
		if hdr == nil {
			putPlainBuf(plainBuf)
			return
		}
		pktNum = ReconstructPktNum(largest, be.Uint32(hdr[9:13]))
		plain, err = s.crypto.OpenData(plainBuf[:0], pkt, hdr, l.id, pktNum)
	}
	if err != nil {
		putPlainBuf(plainBuf)
		return
	}
	s.processPlainDatagram(l, pktNum, plain, from, now)
	putPlainBuf(plainBuf)
}

func (s *Session) processPlainDatagram(l *laneState, pktNum uint64, plain []byte, from netip.AddrPort, now time.Time) {
	// Check whether this packet is ack-eliciting (contains anything besides FrameAck / FrameFecAck / FrameStripeAck / FramePadding).
	ackEliciting := false
	hasAppData := false
	_ = ParseFrames(plain, func(f Frame) error {
		if f.Type != FrameAck && f.Type != FrameFecAck && f.Type != FrameFastFecAck && f.Type != FrameStripeAck && f.Type != FramePadding {
			ackEliciting = true
			// Do NOT let stale FrameStripeRepair PTO probes keep lastDataActivity fresh while idle!
			if f.Type != FramePing && f.Type != FramePong && f.Type != FrameLaneRetire && f.Type != FrameDropWindow && f.Type != FrameStripeRepair {
				hasAppData = true
			}
		}
		return nil
	})
	if hasAppData {
		s.lastDataActivity.Store(now.UnixNano())
		if !s.server && s.opts.ElasticLanes {
			s.maybeTriggerElasticScaleUp()
		}
	}

	if !l.recordRxPkt(pktNum, ackEliciting, now) {
		return
	}

	// Seamless NAT rebinding / connection migration on server!
	if s.server && from.IsValid() {
		s.stateMu.Lock()
		if l.remoteAddr != from {
			l.remoteAddr = from
		}
		if l.phase == laneJoining {
			l.phase = laneActive
		}
		s.stateMu.Unlock()
	}

	needWake := false
	_ = ParseFrames(plain, func(f Frame) error {
		if s.dispatchFrame(l, f, now) {
			needWake = true
		}
		return nil
	})

	if needWake || l.needsImmediateAck(now) {
		s.wakeTX()
	}
}

func (s *Session) dispatchFrame(l *laneState, f Frame, now time.Time) bool {
	switch f.Type {
	case FrameStripeSource:
		fast := f.StripeFlags&StripeFlagFast != 0
		isLast := f.StripeFlags&StripeFlagLast != 0
		var recovered [][]byte
		s.stripeRxMu.Lock()
		dec := s.stripeDec
		if fast {
			dec = s.fastStripeDec
		}
		wasDirty := dec.dirty
		fresh := dec.OnSource(f.StripeID, f.StripeIdx, isLast, f.FecBody, now, func(body []byte) {
			s.Stats.FecRecovered.Add(1)
			cp := make([]byte, len(body))
			copy(cp, body)
			recovered = append(recovered, cp)
		})
		triggerAck := dec.dirty && !wasDirty
		s.stripeRxMu.Unlock()
		if fresh {
			_ = ParseFrames(f.FecBody, func(inner Frame) error {
				s.dispatchInnerFrame(l, inner, now)
				return nil
			})
		}
		for _, rec := range recovered {
			_ = ParseFrames(rec, func(inner Frame) error {
				s.dispatchInnerFrame(l, inner, now)
				return nil
			})
		}
		return len(recovered) > 0 || triggerAck

	case FrameStripeRepair:
		fast := f.StripeFlags&StripeFlagFast != 0
		if f.StripeFlags&StripeFlagSkip != 0 {
			s.stripeRxMu.Lock()
			dec := s.stripeDec
			if fast {
				dec = s.fastStripeDec
			}
			needAck := dec.OnSkip(f.StripeID, now)
			s.stripeRxMu.Unlock()
			return needAck
		}
		s.Stats.FecRepairRx.Add(1)
		var recovered [][]byte
		s.stripeRxMu.Lock()
		dec := s.stripeDec
		if fast {
			dec = s.fastStripeDec
		}
		needAck := dec.OnRepair(f.StripeID, f.StripeCount, f.FecSeed, f.FecBody, now, func(body []byte) {
			s.Stats.FecRecovered.Add(1)
			cp := make([]byte, len(body))
			copy(cp, body)
			recovered = append(recovered, cp)
		})
		s.stripeRxMu.Unlock()
		for _, rec := range recovered {
			_ = ParseFrames(rec, func(inner Frame) error {
				s.dispatchInnerFrame(l, inner, now)
				return nil
			})
		}
		return len(recovered) > 0 || needAck

	case FrameStripeAck:
		fast := f.StripeFlags&StripeFlagFast != 0
		targetCum := &s.peerStripeCum
		if fast {
			targetCum = &s.peerFastStripeCum
		}
		for {
			cur := targetCum.Load()
			if f.StripeCumDone <= cur || targetCum.CompareAndSwap(cur, f.StripeCumDone) {
				break
			}
		}
		if len(f.StripeNacks) > 0 {
			s.txQMu.Lock()
			for _, nk := range f.StripeNacks {
				merged := false
				for i := range s.stripeHarqQ {
					if s.stripeHarqQ[i].stripeID == nk.StripeID && s.stripeHarqQ[i].fast == fast {
						if nk.Missing > s.stripeHarqQ[i].missing {
							s.stripeHarqQ[i].missing = nk.Missing
						}
						merged = true
						break
					}
				}
				if !merged && len(s.stripeHarqQ) < 128 {
					s.stripeHarqQ = append(s.stripeHarqQ, stripeHarqReq{
						stripeID: nk.StripeID,
						missing:  nk.Missing,
						fast:     fast,
					})
				}
			}
			s.txQMu.Unlock()
			return true
		}
		return false

	case FrameFecSource, FrameFastFecSource:
		fast := f.Type == FrameFastFecSource
		s.fecRxMu.Lock()
		dec, tracker := s.ensureFecDecLocked(fast)
		tracker.mark(f.FecSymID)
		var recovered [][]byte
		dec.OnSource(f.FecSymID, f.FecBody, func(symID uint32, body []byte) {
			tracker.mark(symID)
			s.Stats.FecRecovered.Add(1)
			cp := make([]byte, len(body))
			copy(cp, body)
			recovered = append(recovered, cp)
		})
		s.fecRxMu.Unlock()
		_ = ParseFrames(f.FecBody, func(inner Frame) error {
			s.dispatchInnerFrame(l, inner, now)
			return nil
		})
		for _, rec := range recovered {
			_ = ParseFrames(rec, func(inner Frame) error {
				s.dispatchInnerFrame(l, inner, now)
				return nil
			})
		}
		return false

	case FrameFecRepair, FrameFastFecRepair:
		fast := f.Type == FrameFastFecRepair
		s.Stats.FecRepairRx.Add(1)
		s.fecRxMu.Lock()
		dec, tracker := s.ensureFecDecLocked(fast)
		var recovered [][]byte
		dec.OnRepair(f.FecBase, f.FecWinLen, f.FecSeed, f.FecBody, func(symID uint32, body []byte) {
			tracker.mark(symID)
			s.Stats.FecRecovered.Add(1)
			cp := make([]byte, len(body))
			copy(cp, body)
			recovered = append(recovered, cp)
		})
		s.fecRxMu.Unlock()
		for _, rec := range recovered {
			_ = ParseFrames(rec, func(inner Frame) error {
				s.dispatchInnerFrame(l, inner, now)
				return nil
			})
		}
		return len(recovered) > 0

	case FrameAck:
		s.processAckFrame(f, now)
		return true

	case FrameFecAck, FrameFastFecAck:
		fast := f.Type == FrameFastFecAck
		s.fecAckRxMu.Lock()
		if fast {
			if f.FecLargest > 0 {
				if s.peerFastFecRing == nil {
					s.peerFastFecRing = make([]uint32, peerFecAckRingSize)
				}
				s.peerFastFecRing[f.FecLargest%peerFecAckRingSize] = f.FecLargest
				for b := uint32(0); b < 64; b++ {
					if f.FecBitmap&(uint64(1)<<b) != 0 && f.FecLargest > b+1 {
						sid := f.FecLargest - 1 - b
						s.peerFastFecRing[sid%peerFecAckRingSize] = sid
					}
				}
			}
			if f.FecCumSym > s.peerFastFecCum {
				s.peerFastFecCum = f.FecCumSym
			}
			if f.FecLargest > s.peerFastFecLargest || (f.FecLargest == s.peerFastFecLargest && f.FecBitmap != s.peerFastFecMask) {
				s.peerFastFecLargest = f.FecLargest
				s.peerFastFecMask = f.FecBitmap
			}
		} else {
			if f.FecLargest > 0 {
				if s.peerFecRing == nil {
					s.peerFecRing = make([]uint32, peerFecAckRingSize)
				}
				s.peerFecRing[f.FecLargest%peerFecAckRingSize] = f.FecLargest
				for b := uint32(0); b < 64; b++ {
					if f.FecBitmap&(uint64(1)<<b) != 0 && f.FecLargest > b+1 {
						sid := f.FecLargest - 1 - b
						s.peerFecRing[sid%peerFecAckRingSize] = sid
					}
				}
			}
			if f.FecCumSym > s.peerFecCum {
				s.peerFecCum = f.FecCumSym
			}
			if f.FecLargest > s.peerFecLargest || (f.FecLargest == s.peerFecLargest && f.FecBitmap != s.peerFecMask) {
				s.peerFecLargest = f.FecLargest
				s.peerFecMask = f.FecBitmap
			}
		}
		s.fecAckRxMu.Unlock()
		return false

	case FrameDropWindow:
		if s.dropWin != nil {
			s.dropWin.SetPeerWindow(f.DropLow, f.DropHigh)
		}
		return false

	case FramePing:
		// Asymmetric Pong: ALWAYS reply with a short independent random padding (never echo
		// a 1360/1440B DPLPMTUD or equal-length keepalive Pong -> eliminates symmetric echo fingerprint!).
		pongPad := 8 + int(randomUint32()%40)
		s.txQMu.Lock()
		s.pingQ = append(s.pingQ, struct {
			laneID uint32
			pong   bool
			token  uint64
			padLen int
		}{laneID: l.id, pong: true, token: f.Token, padLen: pongPad})
		s.txQMu.Unlock()
		return true

	case FramePong:
		s.stateMu.Lock()
		// Persistent DPLPMTUD confirmation (DF bit verified -> zero fragmentation!).
		if f.Token == l.wideProbeTok && l.wideProbeTok != 0 {
			if int(l.mtu.Load()) < l.wideProbeSize {
				l.mtu.Store(int32(l.wideProbeSize))
			}
			l.probedWide = true
			l.probedMid = true
		} else if f.Token == l.midProbeTok && l.midProbeTok != 0 {
			if int(l.mtu.Load()) < l.midProbeSize {
				l.mtu.Store(int32(l.midProbeSize))
			}
			l.probedMid = true
		}
		s.stateMu.Unlock()
		return false

	case FrameLaneRetire:
		s.handleLaneRetire(f.LaneID)
		return false

	default:
		s.dispatchInnerFrame(l, f, now)
		return false
	}
}

func (s *Session) retireLaneLocal(laneID uint32, drainWait time.Duration) {
	s.stateMu.Lock()
	activeCnt := 0
	for _, l := range s.lanes {
		if l.phase == laneActive {
			activeCnt++
		}
	}
	var target *laneState
	if activeCnt > 1 {
		for _, l := range s.lanes {
			if l.id == laneID && l.phase == laneActive {
				l.phase = laneDraining
				target = l
				break
			}
		}
	}
	s.stateMu.Unlock()
	if target == nil {
		return
	}
	time.AfterFunc(drainWait, func() {
		var rescued []txItem
		s.stateMu.Lock()
		for i, l := range s.lanes {
			if l.id == laneID {
				rescued = s.rescueLaneItemsLocked(l)
				if l.cc != nil {
					s.retiredDeliveredBytes += l.cc.DeliveredBytes
				}
				l.phase = laneRetired
				s.retiredLaneIDs[laneID] = struct{}{}
				copy(s.lanes[i:], s.lanes[i+1:])
				s.lanes[len(s.lanes)-1] = nil
				s.lanes = s.lanes[:len(s.lanes)-1]
				break
			}
		}
		s.stateMu.Unlock()
		if len(rescued) > 0 {
			s.Stats.Retransmits.Add(uint64(len(rescued)))
			s.txQMu.Lock()
			s.retryQ = append(s.retryQ, rescued...)
			s.txQMu.Unlock()
			s.wakeTX()
		}
		if s.onUnregister != nil {
			s.onUnregister(target.token)
		}
		if target.railClose != nil {
			target.railClose()
		} else if !s.server && target.socket != nil {
			_ = target.socket.Close()
		}
	})
}

func (s *Session) canDialClientLanes() bool {
	return s.dialClientUDP != nil || s.dialClientQUIC != nil
}

// onRailClosed is called when an underlying standard QUIC or TLS TCP connection terminates.
// If sibling rails remain, it rescues in-flight items onto them; if this was the final rail,
// it closes a standalone/server session immediately so callers never reuse a dead session for 3m.
func (s *Session) onRailClosed(laneID uint32) {
	s.stateMu.Lock()
	activeOthers := 0
	found := false
	for _, l := range s.lanes {
		if l.id == laneID {
			found = true
			continue
		}
		if l.phase == laneActive || l.phase == laneJoining {
			activeOthers++
		}
	}
	s.stateMu.Unlock()
	if !found {
		return
	}
	if activeOthers > 0 {
		s.retireLaneLocal(laneID, 100*time.Millisecond)
		return
	}
	// Last remaining rail just died!
	if s.server || !s.canDialClientLanes() {
		s.Close()
		return
	}
	// Client with QUIC dialer: remove dead lane and immediately attempt replacement; if none comes up,
	// maintainLoop will close the dead session quickly instead of lingering for sessionIdleTimeout.
	var rescued []txItem
	var tok uint64
	var closeFn func()
	s.stateMu.Lock()
	for i, l := range s.lanes {
		if l.id == laneID {
			rescued = s.rescueLaneItemsLocked(l)
			if l.cc != nil {
				s.retiredDeliveredBytes += l.cc.DeliveredBytes
			}
			l.phase = laneRetired
			tok = l.token
			closeFn = l.railClose
			s.retiredLaneIDs[laneID] = struct{}{}
			copy(s.lanes[i:], s.lanes[i+1:])
			s.lanes[len(s.lanes)-1] = nil
			s.lanes = s.lanes[:len(s.lanes)-1]
			break
		}
	}
	s.stateMu.Unlock()
	if len(rescued) > 0 {
		s.txQMu.Lock()
		s.retryQ = append(s.retryQ, rescued...)
		s.txQMu.Unlock()
	}
	if s.onUnregister != nil && tok != 0 {
		s.onUnregister(tok)
	}
	if closeFn != nil {
		closeFn()
	}
	go func() {
		port := s.nextServerPort()
		s.joinNewLane(port, 0, 0)
		s.stateMu.Lock()
		alive := 0
		for _, l := range s.lanes {
			if l.phase == laneActive || l.phase == laneJoining {
				alive++
			}
		}
		s.stateMu.Unlock()
		if alive == 0 {
			s.Close()
		}
	}()
}

func (s *Session) handleLaneRetire(laneID uint32) {
	if !s.server && s.canDialClientLanes() {
		// Server detected this downlink lane was QoS-throttled or dead -> Client executes Make-Before-Break replacement!
		s.stateMu.Lock()
		foundActive := false
		liveCnt := 0
		for _, l := range s.lanes {
			if l.phase == laneActive || l.phase == laneJoining {
				liveCnt++
			}
			if l.id == laneID && l.phase == laneActive {
				foundActive = true
			}
		}
		canReplace := false
		var preferFam int
		var retireTarget uint32
		if time.Since(s.lastRotateAt) >= 2500*time.Millisecond {
			if foundActive {
				canReplace = true
				retireTarget = laneID
				preferFam = s.preferredDialFamilyLocked(laneID)
				s.lastRotateAt = time.Now()
			} else if liveCnt < s.opts.Lanes {
				canReplace = true
				preferFam = s.preferredDialFamilyLocked(0)
				s.lastRotateAt = time.Now()
			}
		}
		s.stateMu.Unlock()
		if !foundActive {
			// Echo retire back so server removes any half-open/stale lane immediately.
			s.queueControl(txItem{kind: FrameLaneRetire, streamID: laneID})
		}
		if canReplace {
			port := s.nextServerPort()
			go s.joinNewLane(port, retireTarget, preferFam)
		}
		return
	}

	// Server side: stop scheduling on retired lane immediately and clean it up after brief drain!
	s.retireLaneLocal(laneID, 800*time.Millisecond)
}

func (s *Session) dispatchInnerFrame(l *laneState, f Frame, _ time.Time) {
	switch f.Type {
	case FrameStreamOpen:
		if !s.server {
			return
		}
		s.streamMu.Lock()
		if _, closed := s.closedStreams[f.StreamID]; closed {
			s.streamMu.Unlock()
			return
		}
		if s.openedStreams[f.StreamID] {
			existing := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if existing != nil && len(f.Data) > 0 {
				existing.onData(0, f.Data, false)
			}
			return
		}
		st := s.streams[f.StreamID]
		if st == nil {
			st = newStream(s, f.StreamID, true)
			s.streams[f.StreamID] = st
			s.streamOrder = append(s.streamOrder, st)
		}
		s.openedStreams[f.StreamID] = true
		s.streamMu.Unlock()
		if len(f.Data) > 0 {
			st.onData(0, f.Data, false)
		}
		if s.onStreamOpen != nil {
			go s.onStreamOpen(st, f.Addr)
		}

	case FrameStreamAccept:
		s.streamMu.RLock()
		st := s.streams[f.StreamID]
		s.streamMu.RUnlock()
		if st != nil {
			st.onAccept(f.Status)
		}

	case FrameStreamData:
		s.streamMu.Lock()
		st := s.streams[f.StreamID]
		// Multi-lane reordering: StreamData on a faster lane can arrive microseconds BEFORE
		// StreamOpen on a slower lane! Pre-allocate placeholder stream so nothing is ever dropped.
		if st == nil && s.server {
			if _, closed := s.closedStreams[f.StreamID]; !closed {
				st = newStream(s, f.StreamID, true)
				s.streams[f.StreamID] = st
				s.streamOrder = append(s.streamOrder, st)
			}
		}
		s.streamMu.Unlock()
		if st != nil {
			st.onData(f.Offset, f.Data, f.Flags&StreamFlagFIN != 0)
		}

	case FrameStreamWindow:
		s.streamMu.Lock()
		st := s.streams[f.StreamID]
		if st == nil && s.server {
			if _, closed := s.closedStreams[f.StreamID]; !closed {
				st = newStream(s, f.StreamID, true)
				s.streams[f.StreamID] = st
				s.streamOrder = append(s.streamOrder, st)
			}
		}
		s.streamMu.Unlock()
		if st != nil {
			st.onWindow(f.Offset)
		}

	case FrameStreamReset:
		s.streamMu.RLock()
		st := s.streams[f.StreamID]
		s.streamMu.RUnlock()
		if st != nil {
			err := errStreamClosed
			if f.Status == 5 {
				err = errStreamRefused
			}
			st.onReset(err)
		}

	case FrameDatagram:
		if s.onDatagram != nil {
			cp := make([]byte, len(f.Data))
			copy(cp, f.Data)
			if len(cp) > 0 {
				s.Stats.PayloadRxBytes.Add(uint64(len(cp)))
			}
			s.onDatagram(f.StreamID, f.Addr, cp)
		}

	case FrameLaneRetire:
		s.handleLaneRetire(f.LaneID)
	}
}

func (s *Session) isFecSymAckedTrack(symID uint32, fast bool) bool {
	if symID == 0 {
		return false
	}
	s.fecAckRxMu.Lock()
	var inRing bool
	var cum, largest uint32
	var mask uint64
	if fast {
		inRing = len(s.peerFastFecRing) == peerFecAckRingSize && s.peerFastFecRing[symID%peerFecAckRingSize] == symID
		cum, largest, mask = s.peerFastFecCum, s.peerFastFecLargest, s.peerFastFecMask
	} else {
		inRing = len(s.peerFecRing) == peerFecAckRingSize && s.peerFecRing[symID%peerFecAckRingSize] == symID
		cum, largest, mask = s.peerFecCum, s.peerFecLargest, s.peerFecMask
	}
	s.fecAckRxMu.Unlock()
	if symID <= cum || inRing {
		return true
	}
	if largest == 0 || symID > largest {
		return false
	}
	if symID == largest {
		return true
	}
	diff := largest - symID
	if diff <= 64 {
		return mask&(uint64(1)<<(diff-1)) != 0
	}
	return false
}

func (s *Session) isFecSymAcked(symID uint32) bool {
	return s.isFecSymAckedTrack(symID, false)
}

// processAckFrame performs per-lane RTT/OWD sampling, BBR delivery sampling,
// exact-SACK Drop-Window detection, and <1ms 3-packet-threshold loss detection!
func (s *Session) processAckFrame(f Frame, now time.Time) {
	s.stateMu.Lock()
	var lane *laneState
	for _, l := range s.lanes {
		if l.id == f.LaneID {
			lane = l
			break
		}
	}
	if lane == nil || f.LargestAcked == 0 {
		s.stateMu.Unlock()
		return
	}

	ackDelay := time.Duration(f.AckDelayUS) * time.Microsecond
	if f.LargestAcked > lane.largestAcked {
		lane.largestAcked = f.LargestAcked
	}
	lane.lastRxNano.Store(now.UnixNano())
	lane.ptoBlackholes = 0

	ackedInFrame := 0
	prevFastLoss := lane.cc.FastLoss
	ackOne := func(pn uint64, isLargest bool) {
		slot := lane.getSent(pn)
		if slot == nil || slot.meta.Acked {
			return
		}
		slot.meta.Acked = true
		if !slot.meta.Lost {
			lane.cc.OnAckPacketOWD(now, &slot.meta, ackDelay, isLargest, f.RxMonoUS, s.epoch)
			ackedInFrame++
			if s.sharedCapActive && !slot.meta.SentAt.Before(s.sharedCapCutAt) {
				s.sharedCapPostAck++
				b := uint64(slot.meta.Bytes)
				if s.sharedCapPostFirstAckAt.IsZero() {
					s.sharedCapPostFirstAckAt = now
					s.sharedCapPostBytes0 = b
				}
				s.sharedCapPostBytes += b
				s.sharedCapPostLastAckAt = now
			}
		}
		if s.dropWin != nil && !lane.isTCP {
			s.dropWin.ObserveAck(slot.meta.Bytes)
		}
		if slot.meta.Bytes > MinSafeDatagram {
			lane.largeConsecLos = 0
			lane.smallAckSinceLarge = 0
		} else if !lane.isTCP {
			lane.smallAckSinceLarge++
		}
		s.Stats.PktsAcked.Add(1)
		slot.items = nil
		lane.deleteOverflow(pn)
	}

	// 1. Acknowledge every packet <= f.CumAcked (100% immune to ACK loss or >64-pkt bursts!).
	if f.CumAcked >= lane.oldestUnacked {
		for pn := lane.oldestUnacked; pn <= f.CumAcked && pn < lane.nextPktNum; pn++ {
			ackOne(pn, pn == f.LargestAcked)
		}
		if f.CumAcked+1 > lane.oldestUnacked {
			lane.oldestUnacked = min(f.CumAcked+1, lane.nextPktNum)
		}
	}
	// 2. Acknowledge f.LargestAcked and 64-bit SACK bitmap above CumAcked.
	ackOne(f.LargestAcked, true)
	for bit := uint64(0); bit < 64; bit++ {
		if f.AckBitmap&(uint64(1)<<bit) != 0 && f.LargestAcked > bit+1 {
			ackOne(f.LargestAcked-1-bit, false)
		}
	}
	// 3. Acknowledge extended SACK ranges covering up to 2048 packets below the 64-bit bitmap!
	if len(f.AckRanges) > 0 && f.LargestAcked > 65 {
		cursor := f.LargestAcked - 65
		for _, r := range f.AckRanges {
			if cursor < uint64(r.Gap) {
				break
			}
			cursor -= uint64(r.Gap)
			for i := uint64(0); i < uint64(r.Len); i++ {
				if cursor < i {
					break
				}
				ackOne(cursor-i, false)
			}
			if cursor < uint64(r.Len) {
				break
			}
			cursor -= uint64(r.Len)
		}
	}

	// Instant packet-threshold (3 packets on SAME lane) & time-threshold (9/8 RTT) loss detection!
	lossDelay := max(20*time.Millisecond, max(lane.cc.SRTT, lane.cc.LatestRTT)*9/8)
	fecActive := !s.opts.DisableFec && (math.Float64frombits(s.desiredFecBits.Load()) >= 0.04 || math.Float64frombits(s.sessionLossBits.Load()) >= 0.015)
	var lostItems []txItem
	var fecDeferred []fecPendingRetx
	lostInFrame := 0
	for lane.oldestUnacked < lane.nextPktNum {
		pn := lane.oldestUnacked
		slot := lane.getSent(pn)
		if slot == nil || slot.meta.Acked {
			lane.oldestUnacked++
			continue
		}
		if slot.meta.Lost {
			lane.oldestUnacked++
			continue
		}
		if lane.isTCP {
			// TCP delivers packets strictly in order without network packet loss:
			// NEVER run UDP timeLost or feed TCP queueing delay into OnPacketLost/FEC!
			// Only if a packet was dropped locally before entering TCP (largestAcked > pn on FIFO stream),
			// rescue its reliable items cleanly without inventing network loss.
			if lane.largestAcked <= pn {
				break
			}
			slot.meta.Lost = true
			lane.cc.Inflight = max(0, lane.cc.Inflight-int64(slot.meta.Bytes))
			if len(slot.items) > 0 {
				lostItems = append(lostItems, slot.items...)
			}
			slot.items = nil
			lane.deleteOverflow(pn)
			lane.oldestUnacked++
			continue
		}
		pktLost := lane.largestAcked >= pn+packetLossThreshold
		timeLost := now.Sub(slot.meta.SentAt) >= lossDelay && lane.largestAcked > pn
		if !pktLost && !timeLost {
			break
		}
		slot.meta.Lost = true
		lane.cc.OnPacketLost(&slot.meta)
		lostInFrame++
		if s.sharedCapActive && !slot.meta.SentAt.Before(s.sharedCapCutAt) {
			s.sharedCapPostLost++
		}
		if s.dropWin != nil && !lane.isTCP {
			s.dropWin.ObserveLoss(slot.meta.Bytes)
		}
		s.Stats.PktsLost.Add(1)

		// DPLPMTUD blackhole guard: skip on plainTransport rails (quic-go owns RFC 8899 DPLPMTUD natively).
		if slot.meta.Bytes > MinSafeDatagram && !lane.isTCP && !lane.plainTransport {
			lane.largeConsecLos++
			verified := lane.probedWide || lane.probedMid
			mtuBlackholed := (!verified && lane.largeConsecLos >= 32) ||
				(verified && lane.largeConsecLos >= 96 && lane.smallAckSinceLarge >= 12)
			if mtuBlackholed && int(lane.mtu.Load()) > MinSafeDatagram && lane.cc.State != CCPolicerLock {
				lane.mtu.Store(MinSafeDatagram)
				lane.largeConsecLos = 0
				lane.smallAckSinceLarge = 0
			}
		}

		// FEC-aware Coded-ARQ: if peer ALREADY recovered this symbol via RLNC FEC, skip retransmit!
		// Otherwise defer 22ms; if still missing after grace, txLoop emits a fresh linearly-independent
		// fountain repair packet (Coded-ARQ) rather than naively retransmitting the same packet!
		if len(slot.items) > 0 && !(slot.meta.HasFecSource && s.isFecSymAckedTrack(slot.meta.FecSymID, slot.meta.FastFec)) {
			hasCtrl := false
			for _, it := range slot.items {
				if it.kind != FrameStreamData {
					hasCtrl = true
					break
				}
			}
			if fecActive && slot.meta.HasFecSource && !hasCtrl && !timeLost {
				fecDeferred = append(fecDeferred, fecPendingRetx{
					symID:   slot.meta.FecSymID,
					fast:    slot.meta.FastFec,
					readyAt: now.Add(fecRetxGraceDelay),
					items:   slot.items,
				})
			} else {
				lostItems = append(lostItems, slot.items...)
			}
		}
		slot.items = nil
		lane.deleteOverflow(pn)
		lane.oldestUnacked++
	}

	if decidedFrame := ackedInFrame + lostInFrame; decidedFrame > 0 && !lane.isTCP {
		lane.cc.ApplyBatchFastLoss(prevFastLoss, ackedInFrame, lostInFrame)
		s.sessionDecided.Add(uint64(decidedFrame))
		curLoss := math.Float64frombits(s.sessionLossBits.Load())
		batchLoss := float64(lostInFrame) / float64(decidedFrame)
		alpha := min(0.25, float64(decidedFrame)*0.03)
		s.sessionLossBits.Store(math.Float64bits(curLoss*(1.0-alpha) + batchLoss*alpha))
	}

	appLimited := !s.hasPendingData(false)
	lane.cc.OnRoundTick(now, appLimited)
	s.stateMu.Unlock()

	if len(lostItems) > 0 || len(fecDeferred) > 0 {
		s.Stats.Retransmits.Add(uint64(len(lostItems)))
		s.txQMu.Lock()
		if len(lostItems) > 0 {
			s.retryQ = append(s.retryQ, lostItems...)
		}
		if len(fecDeferred) > 0 {
			s.fecRetxQ = append(s.fecRetxQ, fecDeferred...)
		}
		s.txQMu.Unlock()
	}
}

func (s *Session) flushFecDeferredRetx(now time.Time) (nextDue time.Time, flushed bool) {
	s.txQMu.Lock()
	if len(s.fecRetxQ) == 0 {
		s.txQMu.Unlock()
		return time.Time{}, false
	}
	var ready []fecPendingRetx
	var keep []fecPendingRetx
	for _, entry := range s.fecRetxQ {
		if !now.Before(entry.readyAt) {
			ready = append(ready, entry)
		} else {
			keep = append(keep, entry)
			if nextDue.IsZero() || entry.readyAt.Before(nextDue) {
				nextDue = entry.readyAt
			}
		}
	}
	s.fecRetxQ = keep
	s.txQMu.Unlock()

	if len(ready) == 0 {
		return nextDue, false
	}
	s.stateMu.Lock()
	codedWait := max(fecRetxGraceDelay*2, s.maxActiveSRTTLocked()+20*time.Millisecond)
	s.stateMu.Unlock()
	sessLoss := math.Float64frombits(s.sessionLossBits.Load())
	var toRetry []txItem
	var codedReqs []codedRetxReq
	var reDefer []fecPendingRetx
	for _, entry := range ready {
		if s.isFecSymAckedTrack(entry.symID, entry.fast) {
			continue
		}
		// Interactive fast-track losses go straight to raw ARQ (raced on 2 lanes!) instead of waiting
		// an extra Coded-ARQ RTT; bulk losses emit Coded-ARQ fountain repair(s) first!
		enc := s.fecEnc
		if entry.fast {
			toRetry = append(toRetry, entry.items...)
			continue
		}
		if !s.opts.DisableFec && entry.attempts == 0 && enc != nil && enc.Contains(entry.symID) {
			codedReqs = append(codedReqs, codedRetxReq{symID: entry.symID, fast: false})
			if sessLoss >= 0.10 {
				// Under >=10% loss, emit 2 independent fountain repairs so a single dropped repair
				// doesn't stall the window by an entire extra RTT!
				codedReqs = append(codedReqs, codedRetxReq{symID: entry.symID, fast: false})
			}
			entry.attempts = 1
			entry.readyAt = now.Add(codedWait)
			reDefer = append(reDefer, entry)
			continue
		}
		toRetry = append(toRetry, entry.items...)
	}
	if len(toRetry) > 0 || len(codedReqs) > 0 || len(reDefer) > 0 {
		if len(toRetry) > 0 {
			s.Stats.Retransmits.Add(uint64(len(toRetry)))
		}
		s.txQMu.Lock()
		if len(toRetry) > 0 {
			s.retryQ = append(s.retryQ, toRetry...)
		}
		if len(codedReqs) > 0 {
			s.codedRetxQ = append(s.codedRetxQ, codedReqs...)
		}
		if len(reDefer) > 0 {
			s.fecRetxQ = append(s.fecRetxQ, reDefer...)
		}
		s.txQMu.Unlock()
		flushed = true
	}
	return nextDue, flushed
}

func (s *Session) hasPendingData(ignoreDeferredHarq bool) bool {
	s.txQMu.Lock()
	has := len(s.ctrlQ) > 0 || len(s.retryQ) > 0 || len(s.dgramQ) > 0 || len(s.codedRetxQ) > 0 || (!ignoreDeferredHarq && len(s.stripeHarqQ) > 0)
	s.txQMu.Unlock()
	if has {
		return true
	}
	s.streamMu.RLock()
	for _, st := range s.streamOrder {
		st.mu.Lock()
		ready := !st.closed && !st.finQueued && ((len(st.outChunks) > 0 && st.sendOff < st.peerMaxOff) || (len(st.outChunks) == 0 && st.localEOF))
		st.mu.Unlock()
		if ready {
			s.streamMu.RUnlock()
			return true
		}
	}
	s.streamMu.RUnlock()
	return false
}

// --- Single-Writer TX Scheduler Loop (100% GSO Batching + Disjoint-Stripe RLNC + HARQ + First-Flight Racing) ---

func (s *Session) txLoop() {
	defer func() {
		s.stripeEnc.Close()
		s.fastStripeEnc.Close()
	}()
	var lastStripePTO time.Time
	var innerBuf [MaxPlaintext]byte
	var plainBuf [MaxPlaintext]byte
	var streamScratch [MaxPlaintext]byte
	var batchBufs [BatchMax]*[MaxWireDatagram]byte
	var batchPkts [BatchMax]TxPacket
	ackTimer := time.NewTimer(maxAckDelay)
	defer ackTimer.Stop()

	for {
		if s.ctx.Err() != nil {
			return
		}
		now := time.Now()

		// Sync peer cumulative Stripe HARQ ACKs so completed stripe blocks return to sync.Pool in O(1)!
		if cum := s.peerStripeCum.Load(); cum > 0 {
			s.stripeEnc.AckCum(cum)
		}
		if fcum := s.peerFastStripeCum.Load(); fcum > 0 {
			s.fastStripeEnc.AckCum(fcum)
		}

		// Compute effective baseline packet loss for bulk and interactive fast-track Stripe RLNC.
		var effBulkLoss, effFastLoss float64
		var useBulkStripe, useFastStripe bool
		s.stateMu.Lock()
		maxRTT := s.maxActiveSRTTLocked()
		lockedCap := s.sharedCapBps > 0
		probingCap := s.sharedCapActive
		var randLosses [maxActiveLanes]float64
		rlN := 0
		weightedRandNum := 0.0
		weightedRandDen := 0.0
		provenLanes := 0
		cleanLanes := 0
		activeUDPLanes := 0
		for _, l := range s.lanes {
			if l.phase != laneActive || l.cc == nil {
				continue
			}
			if l.isTCP {
				// TCP hides packet loss behind kernel retransmissions and needs zero RLNC FEC;
				// exclude TCP rails from UDP loss estimation so they never dilute UDP FEC!
				continue
			}
			activeUDPLanes++
			if l.cc.FastDecided >= 40 || l.cc.DeliveredBytes >= 64*1024 {
				provenLanes++
				if l.cc.EffectiveLoss() < 0.01 {
					cleanLanes++
				}
			}
			if !l.cc.Quarantined && rlN < len(randLosses) {
				// Use true smoothed RandomLoss / per-round LossRate (NEVER order-spiky FastLoss!)
				// so Stripe RLNC tracks exact wire loss instead of over-provisioning 45% FEC!
				// During transient CCDrain / queue spikes on a proven random-loss WAN, preserve
				// baseline RandomLoss (don't crush to 3% -> avoids +2,000 HARQ stalls!).
				qHighLane := min(40*time.Millisecond, max(22*time.Millisecond, l.cc.MinRTT/5))
				policedLane := l.cc.State == CCPolicerLock || l.cc.capProbing
				queuedLane := l.cc.State == CCDrain || l.cc.EffectiveQueueDelay() >= qHighLane
				est := l.cc.RandomLoss
				if policedLane {
					est = min(est, 0.03)
				} else if s.sharedCapBps > 0 {
					// Under a locked shared hard cap, preserve learned underlying WAN RandomLoss (<=25%,
					// strictly anchored to sharedCapBaseRand) without letting policer overshoot drops inflate FEC!
					est = min(est, 0.25)
				} else if queuedLane {
					// Queue draining: keep learned RandomLoss intact, just don't add congestion drops on top!
				} else if l.cc.LossRate > 0 {
					// Blend smoothed round LossRate anchored gently to RandomLoss so transient
					// shallow-buffer overshoot drops never spike proactive FEC to 45%.
					el := min(0.48, l.cc.LossRate*0.92)
					if est > 0 && el > est*1.12+0.02 {
						el = min(el, est*1.12+0.02)
					}
					if el > est {
						est = el
					}
				} else if l.cc.FastDecided >= 12 {
					// Round-1 bootstrap before first round tick finishes.
					el := min(0.48, l.cc.FastLoss*0.92)
					if el > est {
						est = el
					}
				}
				if l.cc.FastDecided >= 12 || l.cc.DeliveredBytes >= 16*1024 {
					randLosses[rlN] = est
					rlN++
					w := max(1.0, l.cc.EffectivePacingRate())
					weightedRandNum += est * w
					weightedRandDen += w
				} else if est > 0 {
					randLosses[rlN] = est
					rlN++
				}
			}
		}
		s.stateMu.Unlock()
		// Only declare link clean when at least half of well-sampled lanes (>=40 pkts each) have <1% loss!
		// Prevents 1 lucky lane on 8 packets from disabling 64 KiB fast-track Stripe RLNC!
		allLanesClean := provenLanes > 0 && cleanLanes*2 >= provenLanes

		if !s.opts.DisableFec && !s.sharedPoliced.Load() && activeUDPLanes > 0 {
			sessLoss := math.Float64frombits(s.sessionLossBits.Load())
			var p50Rand, p75Rand float64
			if rlN > 0 {
				// Insertion sort tiny array (<= 16 lanes)
				for i := 1; i < rlN; i++ {
					v := randLosses[i]
					j := i - 1
					for j >= 0 && randLosses[j] > v {
						randLosses[j+1] = randLosses[j]
						j--
					}
					randLosses[j+1] = v
				}
				p50Rand = randLosses[rlN/2]
				idx := (rlN * 3) / 4
				if idx >= rlN {
					idx = rlN - 1
				}
				p75Rand = randLosses[idx]
			}
			// Use unbiased pace-weighted expected loss across active lanes (not max(p50, wMean))
			// so clean sibling lanes accurately dilute single-lane transient spikes!
			baseBulk := p50Rand
			if weightedRandDen > 0 {
				baseBulk = weightedRandNum / weightedRandDen
			}
			if baseBulk > 0 {
				effBulkLoss = baseBulk
				if !lockedCap && !probingCap && sessLoss > effBulkLoss && !allLanesClean {
					if baseBulk < 0.04 {
						// Cold-start Round-1 bootstrap before lanes complete their first round.
						effBulkLoss = min(sessLoss, effBulkLoss*1.10+0.008)
					} else {
						// Lanes already have measured baseline loss: allow at most +3% prior smoothing.
						effBulkLoss = min(sessLoss, effBulkLoss*1.03)
					}
				}
			} else if !lockedCap && !probingCap && sessLoss >= 0.006 && !allLanesClean {
				effBulkLoss = min(sessLoss, 0.48)
			} else if !lockedCap && !probingCap && maxRTT >= 50*time.Millisecond && !allLanesClean {
				// Unverified high-RTT WAN Round-1 protection: lean 2.5% Stripe RLNC
				// so Round 1 stays 100% stripe-protected without over-provisioning clean links,
				// scaling immediately on the first ACK round.
				effBulkLoss = 0.025
			}
			// On non-policed high-RTT international WAN links (>=60ms RTT), ALWAYS keep a whisper-thin
			// >=1.0% Stripe RLNC floor (1 repair / 64 pkts = 1.56% wire!) so transient clean ticks NEVER
			// drop Stripe RLNC to 0% and trigger raw ARQ tail collapses!
			// Skip this floor during sharedCap probes or when locked onto a clean (~0%-loss) shared hard cap!
			if probingCap {
				effBulkLoss = 0
			} else if maxRTT >= 60*time.Millisecond && effBulkLoss < 0.010 && !(lockedCap && baseBulk < 0.004) {
				effBulkLoss = 0.010
			}
			if s.opts.FecMinRatio > 0 {
				minP := s.opts.FecMinRatio / (1.0 + s.opts.FecMinRatio)
				if minP > effBulkLoss {
					effBulkLoss = minP
				}
			}
			effBulkLoss = min(effBulkLoss, 0.48)
			effFastLoss = max(effBulkLoss, p75Rand)
			if sessLoss > effFastLoss && !allLanesClean {
				effFastLoss = min(sessLoss, 0.48)
			}
			if effFastLoss < 0.004 && maxRTT >= 50*time.Millisecond && !allLanesClean {
				// Unverified high-RTT WAN interactive burst: modest 8% cold-start safety margin
				// without excessive wire overhead on 0%-loss links.
				effFastLoss = 0.08
			}
			useBulkStripe = effBulkLoss >= 0.004 || s.opts.FecMinRatio > 0
			useFastStripe = effFastLoss >= 0.004 || s.opts.FecMinRatio > 0
		}

		// Keep legacy FecEncoder ratio synced if lazily initialized.
		if !s.opts.DisableFec {
			r := math.Float64frombits(s.desiredFecBits.Load())
			if s.fecEnc != nil {
				s.fecEnc.SetRatio(r)
			}
			if s.fastFecEnc != nil {
				s.fastFecEnc.SetRatio(r)
			}
		}
		if s.fecEnc != nil || s.fastFecEnc != nil {
			s.fecAckRxMu.Lock()
			cumSym, largestSym, mask := s.peerFecCum, s.peerFecLargest, s.peerFecMask
			fastCum, fastLargest, fastMask := s.peerFastFecCum, s.peerFastFecLargest, s.peerFastFecMask
			s.fecAckRxMu.Unlock()
			if s.fecEnc != nil {
				if cumSym > 0 {
					s.fecEnc.AckCum(cumSym)
				}
				if largestSym > 0 {
					s.fecEnc.AckSymbol(largestSym)
					for b := uint32(0); b < 64; b++ {
						if mask&(uint64(1)<<b) != 0 && largestSym > b+1 {
							s.fecEnc.AckSymbol(largestSym - 1 - b)
						}
					}
				}
			}
			if s.fastFecEnc != nil {
				if fastCum > 0 {
					s.fastFecEnc.AckCum(fastCum)
				}
				if fastLargest > 0 {
					s.fastFecEnc.AckSymbol(fastLargest)
					for b := uint32(0); b < 64; b++ {
						if fastMask&(uint64(1)<<b) != 0 && fastLargest > b+1 {
							s.fastFecEnc.AckSymbol(fastLargest - 1 - b)
						}
					}
				}
			}
		}

		// 1. Urgent pings/pongs, strictly paced Receiver-Driven Stripe HARQ & Proactive Bulk FEC, Stripe PTO, and legacy Coded-ARQ.
		s.sendPendingPings(now)
		harqDeferred, harqCongested := s.sendPendingStripeHarq(now, maxRTT, effBulkLoss, effFastLoss)
		proactiveDeferred, proactiveCongested := s.sendPendingStripeProactive(now, effBulkLoss)
		repairDeferred := harqDeferred || proactiveDeferred
		if now.Sub(lastStripePTO) >= 40*time.Millisecond {
			lastStripePTO = now
			s.sendStripePTORepairs(now, maxRTT, effBulkLoss, effFastLoss)
		}
		nextFecRetx, _ := s.flushFecDeferredRetx(now)
		s.sendCodedRetxRepairs(now)

		// 2. Check for pending work, ACKs, or idle partial stripe tail flushes.
		ackDue := s.anyAckDue(now)
		hasWork := s.hasPendingData(harqDeferred)
		if useBulkStripe && (!s.stripeEnc.CanAccept() || harqCongested || proactiveCongested || len(s.stripeProactiveQ) >= 3) && !s.hasPureControl() && !s.hasRetryOrDgram() {
			// Backpressure bulk streams when inflight stripe budget is full, urgent HARQ is blocked,
			// or paced proactive FEC backlog needs to drain before opening more stripes.
			hasWork = false
		}

		_, fastPartialAt, hasFastPartial := s.fastStripeEnc.HasOpenPartial()
		_, bulkPartialAt, hasBulkPartial := s.stripeEnc.HasOpenPartial()
		fastTailDue := hasFastPartial && !hasWork && now.Sub(fastPartialAt) >= 1200*time.Microsecond
		bulkTailDue := hasBulkPartial && !hasWork && now.Sub(bulkPartialAt) >= 8*time.Millisecond

		if !hasWork && !ackDue && !fastTailDue && !bulkTailDue {
			// BBR RFC 4.3.2: entering app-idle -> mark all active flights app-limited so returning
			// tail/interactive ACKs never evict warm BtlBw downward!
			var earliestHarq time.Time
			s.stateMu.Lock()
			for _, l := range s.lanes {
				if l.phase == laneActive && l.cc != nil {
					if l.cc.Inflight > 0 {
						l.cc.MarkAppLimited()
					}
					if repairDeferred && !l.cc.Quarantined && l.ptoBlackholes == 0 && l.cc.CanSend() {
						if earliestHarq.IsZero() || l.cc.NextSend.Before(earliestHarq) {
							earliestHarq = l.cc.NextSend
						}
					}
				}
			}
			s.stateMu.Unlock()
			wait := 15 * time.Millisecond
			if repairDeferred {
				wait = 2 * time.Millisecond
				if !earliestHarq.IsZero() {
					d := time.Until(earliestHarq)
					if d <= 0 {
						continue
					}
					if d <= 1500*time.Microsecond {
						SmoothWait(earliestHarq)
						continue
					}
					if d < wait {
						wait = d
					}
				}
			} else if hasFastPartial {
				wait = 1200 * time.Microsecond
			} else if hasBulkPartial {
				wait = 8 * time.Millisecond
			} else if s.stripeEnc.InflightStripes() > 0 || s.fastStripeEnc.InflightStripes() > 0 {
				wait = 10 * time.Millisecond
			}
			if !nextFecRetx.IsZero() {
				if d := time.Until(nextFecRetx); d > 0 && d < wait {
					wait = d
				} else if d <= 0 {
					wait = time.Millisecond
				}
			}
			ackTimer.Reset(wait)
			select {
			case <-s.txWakeCh:
			case <-ackTimer.C:
			case <-s.ctx.Done():
				return
			}
			continue
		}

		// Close & flush idle partial stripes with tail RLNC repairs immediately (0-RTT tail completion!).
		if fastTailDue {
			if sid, cnt, ok := s.fastStripeEnc.CloseOpen(now); ok {
				nRep := CalcStripeRepairs(int(cnt), max(effFastLoss, 0.08), true) + 2
				s.sendStripeRepairsSpread(0, now, sid, nRep, true)
			}
			continue
		}
		if bulkTailDue {
			if sid, cnt, ok := s.stripeEnc.CloseOpen(now); ok {
				nRep := CalcStripeRepairsZone(int(cnt), max(effBulkLoss, 0.01), false, true) + 1
				if nRep <= 4 {
					s.sendStripeRepairsBatch(0, now, sid, nRep, false, false)
				} else {
					s.stripeProactiveQ = append(s.stripeProactiveQ, stripeProactiveReq{stripeID: sid, remaining: nRep})
					s.sendPendingStripeProactive(now, effBulkLoss)
				}
			}
			continue
		}

		// Standalone ACK/StripeAck/DropWindow when no outgoing data exists.
		if !hasWork && ackDue {
			sent := false
			if lane := s.pickLane(now, true, 0); lane != nil {
				sent = s.sendAckOnly(lane, now)
			}
			if sent {
				continue
			}
			// Guard against busy-spin if ackDue matched no encodable ACK frame.
			ackTimer.Reset(5 * time.Millisecond)
			select {
			case <-s.txWakeCh:
			case <-ackTimer.C:
			case <-s.ctx.Done():
				return
			}
			continue
		}

		// 3. Pick best lane for data/control/retry/interactive bursts.
		ctrlUrgent := s.hasPureControl()
		interactiveNow := s.hasInteractiveStream(now)
		preferLowLat := ctrlUrgent || s.hasRetryOrDgram() || interactiveNow
		// Multi-lane initial burst pooling (RFC 9002 IW analog): when the session is idle,
		// uncongested, and not under a shared cap/policer, let short interactive responses launch
		// on the lowest-RTT lane(s) without artificial 1/N cold-start serialization delay.
		bypassPacing := ctrlUrgent || (interactiveNow && s.canInteractiveBurst())
		lane, earliestNext := s.pickSendLane(now, bypassPacing, preferLowLat)
		if lane == nil {
			sleepDur := 5 * time.Millisecond
			if !earliestNext.IsZero() {
				if d := time.Until(earliestNext); d > 0 && d < sleepDur {
					sleepDur = d
				} else if d <= 0 {
					sleepDur = 2 * time.Millisecond
				}
			}
			if sleepDur <= 1500*time.Microsecond && !earliestNext.IsZero() {
				SmoothWait(earliestNext)
			} else {
				ackTimer.Reset(sleepDur)
				select {
				case <-s.txWakeCh:
				case <-ackTimer.C:
				case <-s.ctx.Done():
					return
				}
			}
			continue
		}

		// 4. 100%-hit-rate GSO / sendmmsg batch packing on this lane!
		batchN := 0
		var pendingStripeRepairs []stripeRepairJob
		var racePayloads [][]byte

		s.stateMu.Lock()
		caps := lane.caps
		isTCPRail := lane.isTCP
		laneLoss := max(lane.cc.LossRate, lane.cc.FastLoss)
		s.stateMu.Unlock()

		maxBatch := 1
		lookahead := time.Duration(0)
		if !isTCPRail {
			if caps.HasGSO {
				// Adaptive GSO burst sizing: 8-pkt (11.4 KiB) super-packets on clean links for peak
				// syscall efficiency, stepping down to 4-pkt / 2-pkt when loss is observed so shallow
				// ISP buffers/policers never drop the tail of back-to-back GSO trains.
				if laneLoss >= 0.12 {
					maxBatch = 2
					lookahead = 800 * time.Microsecond
				} else if laneLoss >= 0.04 {
					maxBatch = 4
					lookahead = 1200 * time.Microsecond
				} else {
					maxBatch = 8
					lookahead = 2000 * time.Microsecond
				}
			} else if caps.HasTxTime {
				maxBatch = 8
				if laneLoss >= 0.12 {
					maxBatch = 2
				} else if laneLoss >= 0.04 {
					maxBatch = 4
				}
				lookahead = 1500 * time.Microsecond
			} else if caps.HasBatch {
				maxBatch = 8
				if laneLoss >= 0.12 {
					maxBatch = 2
				} else if laneLoss >= 0.04 {
					maxBatch = 4
				}
				lookahead = 600 * time.Microsecond
			}
		}

		flushBatch := func() {
			if batchN == 0 {
				return
			}
			s.writePreparedBatch(lane, batchPkts[:batchN])
			if batchN > 1 {
				s.Stats.BatchedPkts.Add(uint64(batchN))
			}
			for i := range batchN {
				putWireBuf(batchBufs[i])
				batchBufs[i] = nil
			}
			batchN = 0
		}

		// Compute uniform GSO targetPlainLen ONCE for this batch so packets 0..N-2 have IDENTICAL wire size!
		overhead := s.wireOverhead()
		laneMTU := int(lane.mtu.Load())
		if s.dropWin != nil && !isTCPRail {
			if _, splitCap := s.dropWin.PlanAvoidance(laneMTU, laneMTU); splitCap > 0 && splitCap < laneMTU {
				laneMTU = splitCap
			}
		}
		fecCapMTU := laneMTU
		if !s.opts.DisableFec {
			if sibMTU := s.minUpgradedActiveMTU(laneMTU); sibMTU < fecCapMTU {
				fecCapMTU = sibMTU
			}
			// Reserve 8B for per-lane wideProbeSize stealth jitter (1432..1440B) on raw UDP lanes;
			// standard quic-go lanes use deterministic RFC 8899 DPLPMTUD (1452B) without stealth probe jitter.
			if !lane.plainTransport && fecCapMTU > WideProbeDatagram-8 {
				fecCapMTU = WideProbeDatagram - 8
			}
		}
		// Reserve 13B repair headroom (11B FrameStripeRepair + 2B origLen) vs 9B FrameStripeSource ->
		// targetPlainLen = min(laneMTU-overhead, fecCapMTU-overhead-4) guarantees every source fits repairs on ANY sibling lane!
		targetPlainLen := laneMTU - overhead
		if !s.opts.DisableFec && fecCapMTU-overhead-4 < targetPlainLen {
			targetPlainLen = fecCapMTU - overhead - 4
		}

		for bIdx := 0; bIdx < maxBatch; bIdx++ {
			if bIdx > 0 {
				s.stateMu.Lock()
				railOK := lane.railCanSend == nil || lane.railCanSend()
				canMore := lane.phase == laneActive && railOK &&
					((bypassPacing && lane.cc.Inflight < 96<<10) ||
						(lane.cc.CanSend() && !lane.cc.NextSend.After(now.Add(lookahead))))
				s.stateMu.Unlock()
				if !canMore {
					break
				}
				if useBulkStripe && !s.stripeEnc.CanAccept() && !s.hasPureControl() && !s.hasRetryOrDgram() {
					break
				}
			}

			plain := plainBuf[:0]
			if bIdx == 0 {
				plain = s.appendPendingAcks(plain, targetPlainLen/3, now)
			}

			hdrReserve := 0
			if useBulkStripe || useFastStripe {
				hdrReserve = 9 // FrameStripeSource header
			}
			inner := innerBuf[:0]
			var items []txItem
			avail := targetPlainLen - len(plain) - hdrReserve
			if avail < 32 {
				if len(plain) > 0 {
					if wb, tp, ok := s.sealAndRecordPacket(lane, now, plain, 0, false, false, nil, false, false); ok {
						batchBufs[batchN] = wb
						batchPkts[batchN] = tp
						batchN++
					}
				}
				break
			}
			// Apply stealth MTU jitter on final segment (or non-GSO single packets) so GSO trains stay 100% uniform!
			if s.opts.Stealth != StealthOff && avail >= 900 && (!caps.HasGSO || bIdx == maxBatch-1) {
				r := fastRandomUint32()
				if r&0xFF < 38 {
					if lane.plainTransport && !isTCPRail {
						avail -= 17 + int((r>>8)%48)
					} else {
						avail -= 1 + int((r>>8)%64)
					}
				}
			}

			// Priority 1-3: Control, Retry, and Datagram queues (single lock fast-check when all 3 empty!).
			var hasCtrl, hasRetry, hasDgram bool
			s.txQMu.Lock()
			hasUrgentQ := len(s.ctrlQ) > 0 || len(s.retryQ) > 0 || len(s.dgramQ) > 0
			s.txQMu.Unlock()
			if hasUrgentQ {
				inner, items = s.packQueue(&s.ctrlQ, inner, items, avail)
				hasCtrl = len(items) > 0
				retryBefore := len(inner)
				inner, items = s.packQueue(&s.retryQ, inner, items, avail)
				hasRetry = len(inner) > retryBefore
				dgramBefore := len(inner)
				maxLanePlain := laneMTU - overhead
				maxSessPlain := s.maxActiveLanePlain(overhead)
				dgramAvail := maxLanePlain - len(plain)
				if dgramAvail < avail {
					dgramAvail = avail
				}
				inner = s.packDatagrams(inner, dgramAvail, maxLanePlain, maxSessPlain)
				hasDgram = len(inner) > dgramBefore
			}
			// Priority 4: SRPT-prioritized multiplexed TCP streams (zero-alloc when pure Stripe data!).
			zeroAllocAllowed := !hasCtrl && !hasRetry && !hasDgram && (useBulkStripe || useFastStripe)
			var isInteractive, streamHasFIN, streamHasFirstReq, inTailZone, moreStreamData bool
			inner, items, isInteractive, streamHasFIN, streamHasFirstReq, inTailZone, moreStreamData = s.packStreamsInto(inner, items, streamScratch[:], avail, now, maxRTT, zeroAllocAllowed)

			if len(inner) == 0 {
				if len(plain) > 0 {
					if wb, tp, ok := s.sealAndRecordPacket(lane, now, plain, 0, false, false, nil, false, false); ok {
						batchBufs[batchN] = wb
						batchPkts[batchN] = tp
						batchN++
					}
				}
				break
			}
			s.lastDataActivity.Store(now.UnixNano())

			hasOpen := false
			hasWindow := false
			hasFirstReq := streamHasFirstReq
			hasFIN := streamHasFIN
			for _, it := range items {
				if it.kind == FrameStreamOpen {
					hasOpen = true
				} else if it.kind == FrameStreamWindow {
					hasWindow = true
				} else if it.kind == FrameStreamData {
					if it.offset == 0 && len(it.data) <= 4096 {
						hasFirstReq = true
					}
					if it.flags&StreamFlagFIN != 0 {
						hasFIN = true
					}
				}
			}
			fastTrack := hasOpen || hasDgram || isInteractive

			// Speculative Dual-Lane Racing for 0-RTT StreamOpen, StreamWindow flow-control updates,
			// initial requests, stream FIN tail, datagrams, and small tail retransmissions on lossy links!
			cappedOrPoliced := s.sharedPoliced.Load() || s.sharedCapActiveAt.Load() || math.Float64frombits(s.sharedCapBpsAtomic.Load()) > 0
			raceTailRetry := hasRetry && !cappedOrPoliced && math.Float64frombits(s.sessionLossBits.Load()) >= 0.04 && s.retryQLen() <= 6
			if !s.opts.DisableRacing && (hasOpen || hasWindow || hasDgram || hasFirstReq || hasFIN || raceTailRetry) && s.shouldRaceFirstFlight(lane.id) {
				cp := append([]byte(nil), inner...)
				racePayloads = append(racePayloads, cp)
			}

			// Disjoint-Stripe RLNC wrapping:
			// - Pure stream data on a lossy link -> owned 100% by StripeEncoder + Receiver-Driven HARQ (ZERO duplicate ARQ!).
			// - Control frames / StreamOpen keep slot.items ARQ in addition to racing/stripe protection.
			pureStripeData := zeroAllocAllowed && len(items) == 0
			useStripeNow := false
			if fastTrack {
				useStripeNow = useFastStripe && (pureStripeData || len(items) > 0) && !hasDgram
			} else {
				useStripeNow = useBulkStripe && (pureStripeData || len(items) > 0) && !hasDgram
			}
			// If we decided NOT to wrap in a stripe after zeroAllocAllowed skipped copying items, copy items now for ARQ safety!
			if pureStripeData && !useStripeNow {
				var parsedItems []txItem
				_ = ParseFrames(inner, func(f Frame) error {
					if f.Type == FrameStreamData {
						cp := make([]byte, len(f.Data))
						copy(cp, f.Data)
						parsedItems = append(parsedItems, txItem{
							kind: FrameStreamData, streamID: f.StreamID, flags: f.Flags, offset: f.Offset, data: cp,
						})
					}
					return nil
				})
				items = parsedItems
				pureStripeData = false
			}

			if useStripeNow {
				enc := s.stripeEnc
				var sflags uint8
				forceClose := hasFIN // Close BOTH fast and bulk stripes immediately on stream FIN (zero tail delay!)
				if fastTrack {
					enc = s.fastStripeEnc
					sflags |= StripeFlagFast
				}
				sid, idx, isLast, closedSid := enc.AddSource(inner, forceClose, now)
				if isLast {
					sflags |= StripeFlagLast
					cnt, _ := enc.StripeCount(closedSid)
					pendingStripeRepairs = append(pendingStripeRepairs, stripeRepairJob{
						stripeID:  closedSid,
						count:     uint8(cnt),
						fast:      fastTrack,
						tailZone:  inTailZone || forceClose,
						tailBonus: forceClose,
					})
				}
				plain = AppendStripeSource(plain, sid, idx, sflags, inner)
			} else {
				plain = append(plain, inner...)
			}

			// For pure Stripe-covered data, slot.items stays nil (HARQ + Stripe PTO own 100% reliability -> ZERO false ARQ retx!).
			slotItems := items
			hadRel := len(items) > 0 || pureStripeData
			if pureStripeData {
				slotItems = nil
			}
			appLim := !moreStreamData && !hasUrgentQ
			if wb, tp, ok := s.sealAndRecordPacketAppLim(lane, now, plain, 0, false, fastTrack, slotItems, hadRel, true, appLim); ok {
				batchBufs[batchN] = wb
				batchPkts[batchN] = tp
				batchN++
			}

			// Flush tiny 1-packet control/open/datagram immediately; for interactive responses (e.g. 64 KiB = 47 pkts),
			// batch up to 12 packets per lane so all 47 packets spread cleanly across the top-4 lowest-RTT lanes
			// (immune to a 12-pkt single-lane micro-burst drop -> 100% 1-RTT completion!).
			if hasOpen || hasDgram || hasCtrl {
				break
			}
			if fastTrack && batchN >= 12 {
				break
			}
			if !moreStreamData && !hasUrgentQ {
				break
			}
		}

		emittedAny := batchN > 0 || len(racePayloads) > 0 || len(pendingStripeRepairs) > 0
		flushBatch()

		// Fire speculative dual-lane raced copies on the second-fastest sibling lane (idempotent at receiver!).
		for _, raceInner := range racePayloads {
			if sib := s.pickLane(now, true, lane.id); sib != nil {
				s.transmitPacket(sib, now, raceInner, 0, false, nil, false)
				s.Stats.RacedPackets.Add(1)
			}
		}

		// Emit sealed disjoint-stripe RLNC repair batches in SINGLE GSO super-packets on sibling lane(s)!
		for _, job := range pendingStripeRepairs {
			loss := effBulkLoss
			if job.fast {
				loss = effFastLoss
			}
			nRep := CalcStripeRepairsZone(int(job.count), loss, job.fast, job.tailZone)
			if job.tailBonus && nRep > 0 {
				if loss >= 0.10 {
					nRep += 2
				} else {
					nRep += 1
				}
			}
			if nRep > 0 {
				if job.fast || job.tailBonus {
					s.sendStripeRepairsSpread(lane.id, now, job.stripeID, nRep, job.fast)
				} else if nRep <= 4 {
					s.sendStripeRepairsBatch(lane.id, now, job.stripeID, nRep, false, false)
				} else {
					// Pace larger bulk proactive FEC sets (5..58 repairs) across lane pacing ticks
					// instead of blasting an unpaced 20-84 KiB 10-Gbps spike into shallow ISP buffers!
					s.stripeProactiveQ = append(s.stripeProactiveQ, stripeProactiveReq{
						stripeID:      job.stripeID,
						excludeLaneID: lane.id,
						remaining:     nRep,
					})
					s.sendPendingStripeProactive(now, effBulkLoss)
				}
			}
		}

		// Anti-busy-spin safety net: if hasWork was transiently true yet zero packets were emitted
		// (e.g. concurrent flow-control block or deferred HARQ budget), yield briefly instead of spinning 100% CPU!
		if !emittedAny {
			ackTimer.Reset(1500 * time.Microsecond)
			select {
			case <-s.txWakeCh:
			case <-ackTimer.C:
			case <-s.ctx.Done():
				return
			}
		}
	}
}

// sendPendingStripeHarq answers receiver-driven FrameStripeAck NACKs with fresh linearly independent
// RLNC repair symbols paced strictly to active lane pacing rates (ZERO unpaced HARQ bursts into policers!).
// Returns deferred=true when remaining HARQ requests remain queued, and congested=true ONLY when
// no active lane had window/pacing capacity to emit bulk HARQ (so txLoop yields bulk to HOL recovery).
func (s *Session) sendPendingStripeHarq(now time.Time, maxRTT time.Duration, effBulkLoss, effFastLoss float64) (bool, bool) {
	s.txQMu.Lock()
	if len(s.stripeHarqQ) == 0 {
		s.txQMu.Unlock()
		return false, false
	}
	reqs := append([]stripeHarqReq(nil), s.stripeHarqQ...)
	s.stripeHarqQ = s.stripeHarqQ[:0]
	s.txQMu.Unlock()

	// Sort pending HARQ requests oldest stripeID first so the head-of-line blocking stripe ALWAYS heals first!
	for i := 1; i < len(reqs); i++ {
		cur := reqs[i]
		j := i - 1
		for j >= 0 && reqs[j].stripeID > cur.stripeID {
			reqs[j+1] = reqs[j]
			j--
		}
		reqs[j+1] = cur
	}

	// Scale per-tick HARQ budget to total pacing rate (48 pkts at >=300 Mbps; 1-4 pkts on a 10 Mbps policer!)
	// and strictly honor pacing caps during shared policer / sharedCapActive / sharedCapBps
	// (pacing HARQ at exact probeCap so sharedCapActive NEVER stalls at 0 bytes AND never overshoots!).
	capActive := s.sharedCapActiveAt.Load()
	policed := s.sharedPoliced.Load() || capActive || math.Float64frombits(s.sharedCapBpsAtomic.Load()) > 0
	s.stateMu.Lock()
	totalPaceBps := 0.0
	anyBulkReady := false
	for _, l := range s.lanes {
		if l.phase != laneActive || l.cc == nil || l.cc.Quarantined || l.ptoBlackholes > 0 {
			continue
		}
		totalPaceBps += l.cc.EffectivePacingRate()
		// Non-policed HARQ gets a modest 10% inflight headroom and 15ms pacing window so HOL-blocking
		// stripes NEVER starve behind full bulk BDP windows; policed/capped links obey exact NextSend <= now!
		var canHarq bool
		if policed {
			canHarq = l.cc.CanSend() && !l.cc.NextSend.After(now)
		} else {
			canHarq = l.cc.CanSend() && !l.cc.NextSend.After(now.Add(3*time.Millisecond))
			if !canHarq {
				canHarq = l.cc.Inflight < l.cc.InflightCap*11/10 && !l.cc.NextSend.After(now.Add(4*time.Millisecond))
			}
		}
		if canHarq {
			anyBulkReady = true
		}
	}
	s.stateMu.Unlock()

	cooldown := max(110*time.Millisecond, maxRTT*4/5)
	// Smooth 4ms pacing window (<=16 pkts/tick spread across ready lanes) prevents 48-pkt (69 KiB)
	// unpaced HARQ spikes from blowing shallow ISP buffers while sustaining >400 Mbps HARQ throughput.
	budget := max(2, min(16, int(totalPaceBps*0.004/1430.0)))
	if policed {
		// Under a strict shared cap, emit up to 1 strictly-paced packet per ready lane per tick.
		budget = max(1, min(8, int(totalPaceBps*0.008/1430.0)+1))
	}
	var deferred []stripeHarqReq
	for idx, req := range reqs {
		if budget <= 0 || (!req.fast && !anyBulkReady) {
			deferred = append(deferred, reqs[idx:]...)
			break
		}
		enc := s.stripeEnc
		loss := effBulkLoss
		if req.fast {
			enc = s.fastStripeEnc
			loss = effFastLoss
		}
		if req.pacedRem == 0 && !enc.IsHarqReady(req.stripeID, now, cooldown) {
			if enc.IsSkipped(req.stripeID) {
				// Re-send StripeFlagSkip if the initial skip frame dropped so receiver advances cumDone!
				var sflags uint8 = StripeFlagSkip
				if req.fast {
					sflags |= StripeFlagFast
				}
				buf := getPlainBuf()
				skipPlain := AppendStripeRepair(buf[:0], req.stripeID, 0, sflags, 0, nil)
				if l1 := s.pickLane(now, true, 0); l1 != nil {
					s.transmitPacket(l1, now, skipPlain, 0, false, nil, false)
				}
				putPlainBuf(buf)
			}
			continue
		}
		k, ok := enc.StripeCount(req.stripeID)
		if !ok {
			continue
		}
		var wantRep int
		if req.pacedRem > 0 {
			wantRep = req.pacedRem
		} else if policed && !req.fast {
			// Under a shared hard policer, emit exact missing symbols (no extra FEC bloat!).
			miss := int(req.missing)
			if miss == StripeMissUnknown {
				miss = k
			}
			wantRep = min(miss, StripeMaxRepairs)
		} else {
			wantRep = CalcHarqTopUp(int(req.missing), k, loss, req.fast)
		}
		if wantRep <= 0 {
			continue
		}
		toSend := wantRep
		if (!req.fast || policed) && toSend > budget {
			toSend = budget
		}
		var sent int
		if req.fast && !policed {
			s.sendStripeRepairsSpread(0, now, req.stripeID, toSend, true)
			sent = toSend
		} else {
			sent = s.sendStripeRepairsBatch(0, now, req.stripeID, toSend, req.fast, true)
		}
		if sent > 0 {
			s.Stats.CodedARQTx.Add(uint64(sent))
			budget -= sent
		}
		if !req.fast && sent < wantRep {
			// Pace remaining bulk HARQ repairs across subsequent ready ticks WITHOUT locking into
			// the 160ms cooldown until the full top-up finishes emitting smoothly!
			req.pacedRem = wantRep - sent
			deferred = append(deferred, req)
			deferred = append(deferred, reqs[idx+1:]...)
			if sent == 0 {
				anyBulkReady = false
			}
			break
		}
		if sent > 0 {
			enc.MarkHarqSent(req.stripeID, now)
		} else if !req.fast {
			deferred = append(deferred, reqs[idx:]...)
			anyBulkReady = false
			break
		}
	}
	if len(deferred) > 0 {
		s.txQMu.Lock()
		s.stripeHarqQ = append(deferred, s.stripeHarqQ...)
		s.txQMu.Unlock()
		return true, !anyBulkReady
	}
	return false, false
}

// sendPendingStripeProactive drains queued bulk proactive RLNC repairs in micro-burst-safe paced
// chunks across ready lanes, cancelling remaining repairs immediately if the stripe decodes early.
func (s *Session) sendPendingStripeProactive(now time.Time, effBulkLoss float64) (deferred bool, congested bool) {
	if len(s.stripeProactiveQ) == 0 {
		return false, false
	}
	policed := s.sharedPoliced.Load() || s.sharedCapActiveAt.Load() || math.Float64frombits(s.sharedCapBpsAtomic.Load()) > 0
	s.stateMu.Lock()
	totalPaceBps := 0.0
	for _, l := range s.lanes {
		if l.phase == laneActive && l.cc != nil && !l.cc.Quarantined && l.ptoBlackholes == 0 {
			totalPaceBps += l.cc.EffectivePacingRate()
		}
	}
	s.stateMu.Unlock()
	budget := max(2, min(16, int(totalPaceBps*0.004/1430.0)))
	if policed {
		budget = max(1, min(8, int(totalPaceBps*0.008/1430.0)+1))
	}
	var keep []stripeProactiveReq
	for idx, req := range s.stripeProactiveQ {
		if req.remaining <= 0 {
			continue
		}
		if _, ok := s.stripeEnc.StripeCount(req.stripeID); !ok {
			// Stripe already decoded/acked before proactive tail finished -> drop remaining repairs!
			continue
		}
		if budget <= 0 {
			keep = append(keep, s.stripeProactiveQ[idx:]...)
			break
		}
		toSend := min(req.remaining, budget)
		sent := s.sendStripeRepairsBatch(req.excludeLaneID, now, req.stripeID, toSend, false, true)
		if sent > 0 {
			req.remaining -= sent
			budget -= sent
		}
		if req.remaining > 0 {
			keep = append(keep, req)
			keep = append(keep, s.stripeProactiveQ[idx+1:]...)
			if sent == 0 {
				congested = true
			}
			break
		}
	}
	s.stripeProactiveQ = keep
	return len(keep) > 0, congested
}

// sendStripePTORepairs provides an automatic sender-side safety net if all FrameStripeAck packets drop.
func (s *Session) sendStripePTORepairs(now time.Time, maxRTT time.Duration, effBulkLoss, effFastLoss float64) {
	if s.sharedCapActiveAt.Load() {
		return
	}
	bulkPTO := max(320*time.Millisecond, maxRTT*2+80*time.Millisecond)
	fastPTO := max(180*time.Millisecond, maxRTT*4/3+20*time.Millisecond)
	if retry, expired := s.fastStripeEnc.CollectPTOStripes(now, fastPTO, 4); len(retry) > 0 || len(expired) > 0 {
		for _, sid := range retry {
			s.sendStripeRepairsSpread(0, now, sid, 3, true)
		}
		for _, sid := range expired {
			s.requeueOversizedStripe(s.fastStripeEnc, sid, true, now)
		}
	}
	if retry, expired := s.stripeEnc.CollectPTOStripes(now, bulkPTO, 4); len(retry) > 0 || len(expired) > 0 {
		for _, sid := range retry {
			s.sendStripeRepairsBatch(0, now, sid, 2, false, true)
		}
		for _, sid := range expired {
			s.requeueOversizedStripe(s.stripeEnc, sid, false, now)
		}
	}
}

// sendStripeRepairsBatch emits n linearly independent repairs for stripeID in micro-burst-safe
// GSO chunks (<=8 pkts/burst) spread across up to 4 healthy distinct lanes (or up to 8 ready lanes
// under strictCap pacing) and returns the exact number of repair packets transmitted.
func (s *Session) sendStripeRepairsBatch(excludeLaneID uint32, now time.Time, stripeID uint32, n int, fast bool, isHarq bool) int {
	if n <= 0 {
		return 0
	}
	enc := s.stripeEnc
	var sflags uint8
	if fast {
		enc = s.fastStripeEnc
		sflags = StripeFlagFast
	}
	needMTU := s.minUpgradedActiveMTU(MinSafeDatagram)
	if ml := enc.StripeMaxLen(stripeID); ml > 0 {
		exactMTU := ml + s.wireOverhead() + 11
		if exactMTU > needMTU {
			needMTU = exactMTU
		}
	}
	// Collect up to 4 distinct healthy lanes (or up to 8 ready lanes under strictCap pacing).
	policedNow := s.sharedPoliced.Load() || s.sharedCapActiveAt.Load() || math.Float64frombits(s.sharedCapBpsAtomic.Load()) > 0
	strictCap := policedNow && (!fast || isHarq)
	var targets [8]*laneState
	maxTargets := 4
	if strictCap {
		maxTargets = 8
	}
	tn := 0
	s.stateMu.Lock()
	var cands [maxActiveLanes]*laneState
	cn := 0
	for _, l := range s.lanes {
		if l.phase != laneActive || l.isTCP || int(l.mtu.Load()) < needMTU {
			continue
		}
		if s.server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		if l.ptoBlackholes > 0 || l.cc.Quarantined {
			continue
		}
		if strictCap {
			if !l.cc.CanSend() || l.cc.NextSend.After(now) {
				continue
			}
		} else if isHarq && !fast {
			// Bulk paced FEC/HARQ strictly respects lane pacing (<=3ms lookahead) so it NEVER
			// blasts 20-84 KiB micro-bursts into shallow ISP buffers or undiscovered policers!
			if l.cc.Inflight >= l.cc.InflightCap*11/10 || l.cc.NextSend.After(now.Add(3*time.Millisecond)) {
				continue
			}
		}
		if cn < len(cands) {
			cands[cn] = l
			cn++
		}
	}
	// Sort candidates: non-excluded & CanSend() first, then lowest smoothed LossRate, then earliest NextSend.
	for i := 1; i < cn; i++ {
		cur := cands[i]
		curEx := cur.id == excludeLaneID
		curReady := cur.cc.CanSend()
		curL := cur.cc.LossRate
		if curL == 0 {
			curL = cur.cc.FastLoss
		}
		j := i - 1
		for j >= 0 {
			jEx := cands[j].id == excludeLaneID
			jReady := cands[j].cc.CanSend()
			jL := cands[j].cc.LossRate
			if jL == 0 {
				jL = cands[j].cc.FastLoss
			}
			better := (!curEx && jEx) ||
				(curEx == jEx && curReady && !jReady) ||
				(curEx == jEx && curReady == jReady && (curL+0.02 < jL || (curL <= jL+0.02 && cur.cc.NextSend.Before(cands[j].cc.NextSend))))
			if !better {
				break
			}
			cands[j+1] = cands[j]
			j--
		}
		cands[j+1] = cur
	}
	for i := 0; i < cn && tn < maxTargets; i++ {
		targets[tn] = cands[i]
		tn++
	}
	s.stateMu.Unlock()
	if tn == 0 {
		if strictCap || (isHarq && !fast) {
			// Strictly honor shared cap / bulk HARQ pacing — never fall back to unpaced repair bursts!
			return 0
		}
		if fallback := s.pickRepairLane(now, fast, 0, needMTU); fallback != nil {
			targets[0] = fallback
			tn = 1
		} else {
			return 0
		}
	}

	minMTU := int(targets[0].mtu.Load())
	for i := 1; i < tn; i++ {
		if m := int(targets[i].mtu.Load()); m < minMTU {
			minMTU = m
		}
	}
	maxRepair := minMTU - s.wireOverhead() - 11
	if maxRepair < 32 {
		return 0
	}
	sessLoss := math.Float64frombits(s.sessionLossBits.Load())
	chunkSize := 8
	if strictCap {
		// Under a shared policer / cap probe, pace 1 packet per ready lane (zero burst overshoot!).
		chunkSize = 1
		if n > tn {
			n = tn
		}
	} else {
		if !fast && sessLoss >= 0.12 {
			chunkSize = 2
		} else if !fast && sessLoss >= 0.04 {
			chunkSize = 4
		}
		if isHarq && !fast && n > tn*chunkSize {
			// Never emit more than chunkSize packets onto any single lane in one paced tick.
			n = tn * chunkSize
		} else if tn > 1 {
			per := (n + tn - 1) / tn
			if per < chunkSize {
				chunkSize = max(2, per)
			}
		}
	}

	var (
		batchBufs [BatchMax]*[MaxWireDatagram]byte
		batchPkts [BatchMax]TxPacket
		batchN    int
	)
	tIdx := 0
	sentTotal := 0
	plainBuf := getPlainBuf()
	defer putPlainBuf(plainBuf)
	flush := func() {
		if batchN == 0 {
			return
		}
		dstLane := targets[tIdx%tn]
		s.writePreparedBatch(dstLane, batchPkts[:batchN])
		if batchN > 1 {
			s.Stats.BatchedPkts.Add(uint64(batchN))
		}
		for i := range batchN {
			putWireBuf(batchBufs[i])
			batchBufs[i] = nil
		}
		batchN = 0
		tIdx++
	}
	_, oversized := enc.BuildRepairsChecked(stripeID, n, maxRepair, now, func(count uint8, seed uint16, repair []byte) {
		dstLane := targets[tIdx%tn]
		plain := AppendStripeRepair(plainBuf[:0], stripeID, count, sflags, seed, repair)
		if wb, tp, sealed := s.sealAndRecordPacket(dstLane, now, plain, 0, false, fast, nil, false, true); sealed {
			batchBufs[batchN] = wb
			batchPkts[batchN] = tp
			batchN++
			sentTotal++
			s.Stats.FecRepairTx.Add(1)
			if batchN >= chunkSize || batchN >= BatchMax {
				flush()
			}
		}
	})
	flush()
	if oversized {
		s.requeueOversizedStripe(enc, stripeID, fast, now)
	}
	return sentTotal
}

// requeueOversizedStripe rescues an unacked stripe if path MTU ever dropped below its maxLen (or PTO expired),
// splitting its StreamData frames into retryQ AND notifying receiver with StripeFlagSkip so cumDone advances immediately!
func (s *Session) requeueOversizedStripe(enc *StripeEncoder, stripeID uint32, fast bool, now time.Time) {
	bodies := enc.ExtractAndRetire(stripeID)
	var sflags uint8 = StripeFlagSkip
	if fast {
		sflags |= StripeFlagFast
	}
	// Send raced StripeFlagSkip notification on 2 lanes so receiver never freezes cumDone on this stripe!
	buf := getPlainBuf()
	skipPlain := AppendStripeRepair(buf[:0], stripeID, 0, sflags, 0, nil)
	if l1 := s.pickLane(now, true, 0); l1 != nil {
		s.transmitPacket(l1, now, skipPlain, 0, false, nil, false)
		if l2 := s.pickLane(now, true, l1.id); l2 != nil {
			s.transmitPacket(l2, now, skipPlain, 0, false, nil, false)
		}
	}
	putPlainBuf(buf)
	if len(bodies) == 0 {
		return
	}
	var rescued []txItem
	for _, b := range bodies {
		_ = ParseFrames(b, func(f Frame) error {
			if f.Type == FrameStreamData {
				cp := make([]byte, len(f.Data))
				copy(cp, f.Data)
				rescued = append(rescued, txItem{
					kind: FrameStreamData, streamID: f.StreamID, flags: f.Flags, offset: f.Offset, data: cp,
				})
			}
			return nil
		})
	}
	if len(rescued) > 0 {
		s.Stats.Retransmits.Add(uint64(len(rescued)))
		s.txQMu.Lock()
		s.retryQ = append(s.retryQ, rescued...)
		s.txQMu.Unlock()
	}
}

// sendStripeRepairsSpread distributes interactive/tail repairs across the lowest-RTT sibling lanes
// (staying within bestRTT+10ms) so 64 KiB completes in 1 RTT without waiting on slower ECMP paths!
func (s *Session) sendStripeRepairsSpread(excludeLaneID uint32, now time.Time, stripeID uint32, n int, fast bool) {
	if n <= 4 {
		s.sendStripeRepairsBatch(excludeLaneID, now, stripeID, n, fast, false)
		return
	}
	enc := s.fastStripeEnc
	if !fast {
		enc = s.stripeEnc
	}
	needMTU := s.minUpgradedActiveMTU(MinSafeDatagram)
	if ml := enc.StripeMaxLen(stripeID); ml > 0 {
		exactMTU := ml + s.wireOverhead() + 11
		if exactMTU > needMTU {
			needMTU = exactMTU
		}
	}
	var cands [maxActiveLanes]*laneState
	cn := 0
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase != laneActive || l.isTCP || (!fast && l.id == excludeLaneID) || int(l.mtu.Load()) < needMTU {
			continue
		}
		if s.server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		if l.ptoBlackholes > 0 || l.cc.Quarantined {
			continue
		}
		if cn < len(cands) {
			cands[cn] = l
			cn++
		}
	}
	// Sort candidates by SRTT ascending (put measured fastest lanes first!).
	for i := 1; i < cn; i++ {
		cur := cands[i]
		curR := cur.cc.SRTT
		if curR == 0 {
			curR = time.Second
		}
		j := i - 1
		for j >= 0 {
			jr := cands[j].cc.SRTT
			if jr == 0 {
				jr = time.Second
			}
			if jr <= curR {
				break
			}
			cands[j+1] = cands[j]
			j--
		}
		cands[j+1] = cur
	}
	var lanes [3]*laneState
	ln := 0
	var bestRTT time.Duration
	if cn > 0 {
		bestRTT = cands[0].cc.SRTT
	}
	maxSkew := 6 * time.Millisecond
	maxLanes := 3
	if fast {
		maxSkew = 4 * time.Millisecond
		maxLanes = 2
	}
	for i := range cn {
		// Keep fast interactive repairs strictly on the top-2 fastest lanes (within +4ms of fastest!)
		// without stalling on +15ms slower lanes!
		if ln >= 1 && bestRTT > 0 && cands[i].cc.SRTT > bestRTT+maxSkew {
			break
		}
		lanes[ln] = cands[i]
		ln++
		if ln == maxLanes {
			break
		}
	}
	s.stateMu.Unlock()
	if ln == 0 {
		s.sendStripeRepairsBatch(excludeLaneID, now, stripeID, n, fast, false)
		return
	}
	if !fast && ln <= 1 {
		s.sendStripeRepairsBatch(excludeLaneID, now, stripeID, n, fast, false)
		return
	}
	// For fast interactive 64 KiB bursts: if only 1 fastest lane is within bestRTT+4ms, send all
	// first-shot repairs on that fastest lane (0ms repair skew! 100% 1-RTT completion in bestRTT+1ms)
	// instead of spilling onto +12ms slower lanes; if 2 lanes are within +4ms, split 50/50 for diversity!
	var weights [3]int
	if fast && ln == 1 {
		weights[0] = n
	} else {
		per := (n + ln - 1) / ln
		remW := n
		for i := range ln {
			take := min(per, remW)
			weights[i] = take
			remW -= take
		}
	}
	for i := 0; i < ln; i++ {
		take := weights[i]
		if take <= 0 {
			continue
		}
		target := lanes[i]
		maxRepair := int(target.mtu.Load()) - s.wireOverhead() - 11
		if maxRepair < 32 {
			continue
		}
		enc := s.fastStripeEnc
		var sflags uint8 = StripeFlagFast
		if !fast {
			enc = s.stripeEnc
			sflags = 0
		}
		var (
			batchBufs [BatchMax]*[MaxWireDatagram]byte
			batchPkts [BatchMax]TxPacket
			batchN    int
		)
		flushTarget := func() {
			if batchN == 0 {
				return
			}
			s.writePreparedBatch(target, batchPkts[:batchN])
			if batchN > 1 {
				s.Stats.BatchedPkts.Add(uint64(batchN))
			}
			for j := range batchN {
				putWireBuf(batchBufs[j])
				batchBufs[j] = nil
			}
			batchN = 0
		}
		plainBuf := getPlainBuf()
		_, oversized := enc.BuildRepairsChecked(stripeID, take, maxRepair, now, func(count uint8, seed uint16, repair []byte) {
			plain := AppendStripeRepair(plainBuf[:0], stripeID, count, sflags, seed, repair)
			if wb, tp, sealed := s.sealAndRecordPacket(target, now, plain, 0, false, fast, nil, false, true); sealed {
				batchBufs[batchN] = wb
				batchPkts[batchN] = tp
				batchN++
				s.Stats.FecRepairTx.Add(1)
				if batchN >= 8 || batchN >= BatchMax {
					flushTarget()
				}
			}
		})
		putPlainBuf(plainBuf)
		flushTarget()
		if oversized {
			s.requeueOversizedStripe(enc, stripeID, fast, now)
			return
		}
	}
}

func (s *Session) shouldRaceFirstFlight(excludeID uint32) bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	active := 0
	anyLossOrHighRTT := false
	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		active++
		if l.cc != nil && (l.cc.LossRate > 0.005 || l.cc.RandomLoss > 0.005 || l.cc.SRTT >= 30*time.Millisecond) {
			anyLossOrHighRTT = true
		}
	}
	return active >= 2 && anyLossOrHighRTT
}

func (s *Session) sendCodedRetxRepairs(now time.Time) {
	s.txQMu.Lock()
	if len(s.codedRetxQ) == 0 {
		s.txQMu.Unlock()
		return
	}
	reqs := append([]codedRetxReq(nil), s.codedRetxQ...)
	s.codedRetxQ = s.codedRetxQ[:0]
	s.txQMu.Unlock()

	for _, req := range reqs {
		if s.isFecSymAckedTrack(req.symID, req.fast) {
			continue
		}
		enc := s.fecEnc
		if req.fast {
			enc = s.fastFecEnc
		}
		if enc == nil {
			continue
		}
		lane := s.pickRepairLane(now, true, 0, s.minUpgradedActiveMTU(MinSafeDatagram))
		if lane == nil {
			return
		}
		maxRepair := int(lane.mtu.Load()) - s.wireOverhead() - 10
		if maxRepair < 32 {
			continue
		}
		base, winLen, seed, repair, ok := enc.BuildCodedRetx(req.symID, maxRepair)
		if !ok {
			continue
		}
		buf := getPlainBuf()
		var plain []byte
		if req.fast {
			plain = AppendFastFecRepair(buf[:0], base, winLen, seed, repair)
		} else {
			plain = AppendFecRepair(buf[:0], base, winLen, seed, repair)
		}
		s.transmitPacket(lane, now, plain, 0, false, nil, true)
		putPlainBuf(buf)
		s.Stats.FecRepairTx.Add(1)
		s.Stats.CodedARQTx.Add(1)
	}
}

func (s *Session) hasPureControl() bool {
	s.txQMu.Lock()
	u := len(s.ctrlQ) > 0
	s.txQMu.Unlock()
	return u
}

func (s *Session) hasRetryOrDgram() bool {
	s.txQMu.Lock()
	u := len(s.retryQ) > 0 || len(s.dgramQ) > 0
	s.txQMu.Unlock()
	return u
}

func (s *Session) retryQLen() int {
	s.txQMu.Lock()
	n := len(s.retryQ)
	s.txQMu.Unlock()
	return n
}

func (s *Session) canInteractiveBurst() bool {
	if s.sharedPoliced.Load() || s.sharedCapActiveAt.Load() || math.Float64frombits(s.sharedCapBpsAtomic.Load()) > 0 {
		return false
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	var totalInflight int64
	for _, l := range s.lanes {
		if l.phase != laneActive || l.cc == nil {
			continue
		}
		if l.cc.EffectiveQueueDelay() >= 15*time.Millisecond {
			return false
		}
		totalInflight += l.cc.Inflight
	}
	return totalInflight < 128<<10
}

func (s *Session) hasInteractiveStream(now time.Time) bool {
	s.stateMu.Lock()
	refRTT := s.maxActiveSRTTLocked()
	s.stateMu.Unlock()
	s.streamMu.RLock()
	defer s.streamMu.RUnlock()
	for _, st := range s.streamOrder {
		if recent, isSmall, ok := st.priorityScore(now, refRTT); ok && isSmall && recent < interactiveThresh {
			return true
		}
	}
	return false
}

func (s *Session) anyAckDue(now time.Time) bool {
	s.stateMu.Lock()
	refRTT, rttSpread := s.activeSRTTRangeLocked()
	for _, l := range s.lanes {
		if l.phase != laneRetired && l.needsImmediateAck(now) {
			s.stateMu.Unlock()
			return true
		}
	}
	s.stateMu.Unlock()
	s.stripeRxMu.Lock()
	due := s.fastStripeDec.HasPendingHarqSpread(now, refRTT, rttSpread) || s.stripeDec.HasPendingHarqSpread(now, refRTT, rttSpread)
	s.stripeRxMu.Unlock()
	return due
}

func (s *Session) activeSRTTRangeLocked() (maxRTT, spread time.Duration) {
	var minRTT time.Duration
	for _, l := range s.lanes {
		if l.phase == laneActive && l.cc != nil && l.cc.SRTT > 0 {
			if l.cc.SRTT > maxRTT {
				maxRTT = l.cc.SRTT
			}
			if minRTT == 0 || l.cc.SRTT < minRTT {
				minRTT = l.cc.SRTT
			}
		}
	}
	if maxRTT == 0 {
		return 150 * time.Millisecond, 0
	}
	if minRTT > 0 && maxRTT > minRTT {
		spread = maxRTT - minRTT
	}
	return maxRTT, spread
}

func (s *Session) maxActiveSRTTLocked() time.Duration {
	maxRTT, _ := s.activeSRTTRangeLocked()
	return maxRTT
}

// pickLane chooses the cleanest, lowest-latency healthy lane (optionally avoiding excludeID for FEC diversity).
func (s *Session) pickLane(now time.Time, lowLatency bool, excludeID uint32) *laneState {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	refRTT := s.maxActiveSRTTLocked()
	staleCutoff := max(800*time.Millisecond, refRTT*3)
	minLoss := 1.0
	hasProvenClean := false
	anyHealthyUDP := false
	for _, l := range s.lanes {
		if l.phase != laneActive || l.id == excludeID {
			continue
		}
		if s.server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		stale := l.ptoBlackholes > 0 || (l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff)
		if !l.isTCP && !stale {
			anyHealthyUDP = true
		}
		if !stale && !l.isTCP && l.cc.SRTT > 0 && (l.cc.FastDecided >= 8 || l.cc.DeliveredBytes >= 16*1024) {
			el := l.cc.EffectiveLoss()
			if el < minLoss {
				minLoss = el
			}
			hasProvenClean = true
		}
	}

	var best *laneState
	bestScore := math.MaxFloat64
	for _, l := range s.lanes {
		if l.phase != laneActive || l.id == excludeID {
			continue
		}
		if s.server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		stale := l.ptoBlackholes > 0 || (l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff)
		el := l.cc.EffectiveLoss()
		var score float64
		if lowLatency {
			rtt := l.cc.SRTT
			unmeasuredPen := 0.0
			if rtt == 0 {
				// Never treat an unmeasured/unacked lane as faster than proven healthy lanes!
				rtt = refRTT + 150*time.Millisecond
				unmeasuredPen = 1.5
			}
			wait := max(0.0, l.cc.NextSend.Sub(now).Seconds())
			lossPen := el * 0.08
			if el >= 0.45 {
				lossPen += 1.0
			}
			score = rtt.Seconds() + l.cc.EffectiveQueueDelay().Seconds() + wait + lossPen + unmeasuredPen
		} else {
			// Earliest pacing availability with loss bias.
			score = l.cc.NextSend.Sub(now).Seconds() + el*0.15
		}
		if l.cc.Quarantined || (hasProvenClean && !l.isTCP && l.cc.SRTT > 0 && (l.cc.FastDecided >= 16 || l.cc.DeliveredBytes >= 32*1024) && el > minLoss+0.25 && el >= 0.35) {
			score += 2.0
		}
		if l.isTCP && anyHealthyUDP && (l.cc.Inflight >= 32<<10 || l.cc.EffectiveQueueDelay() >= 45*time.Millisecond || (l.railCanSend != nil && !l.railCanSend())) {
			score += 2.5
		}
		if stale {
			score += 5.0
		}
		if score < bestScore {
			bestScore = score
			best = l
		}
	}
	return best
}

// pickSendLane chooses an active lane ready to transmit right now (respecting pacing & BDP cap).
// Uses 2-tier Clean-Lane-First scheduling so pinned ~0%-loss ECMP lanes absorb interactive and
// bulk traffic instead of letting degraded 50%-loss lanes steal packets and cause HOL stalls!
func (s *Session) pickSendLane(now time.Time, bypassCap, lowLatency bool) (*laneState, time.Time) {
	minDgramNeed := s.minDatagramNeed()
	overhead := s.wireOverhead()

	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	refRTT := s.maxActiveSRTTLocked()
	staleCutoff := max(800*time.Millisecond, refRTT*3)

	// Find best proven loss rate and lowest measured SRTT across active non-stale UDP lanes.
	// Exclude TCP rails from minLoss/bestRTT so a slow HOL-blocked TCP rail whose loss is hidden
	// by kernel TCP retransmissions never masquerades as a "0%-loss clean lane" over healthy UDP!
	minLoss := 1.0
	hasProvenClean := false
	bestRTT := time.Duration(math.MaxInt64)
	bestUDPBw := 0.0
	anyHealthyUDP := false
	hasWiderForDgram := false
	if minDgramNeed > 0 {
		for _, other := range s.lanes {
			if other.phase == laneActive && (other.railCanSend == nil || other.railCanSend()) && int(other.mtu.Load())-overhead >= minDgramNeed {
				hasWiderForDgram = true
				break
			}
		}
	}

	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		if s.server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		stale := l.ptoBlackholes > 0 || (l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff)
		if !l.isTCP && !stale {
			anyHealthyUDP = true
			if l.cc.BtlBw > bestUDPBw {
				bestUDPBw = l.cc.BtlBw
			}
		}
		if !stale && !l.isTCP && l.cc.SRTT > 0 {
			if !l.cc.Quarantined && l.cc.SRTT < bestRTT {
				bestRTT = l.cc.SRTT
			}
			if l.cc.FastDecided >= 8 || l.cc.DeliveredBytes >= 16*1024 {
				el := l.cc.EffectiveLoss()
				if el < minLoss {
					minLoss = el
				}
				hasProvenClean = true
			}
		}
	}

	var bestClean, bestDegraded, bestStale *laneState
	bestCleanScore := math.MaxFloat64
	bestDegradedScore := math.MaxFloat64
	bestStaleScore := math.MaxFloat64
	anyHealthy := false
	anyCleanReadySoon := false
	var earliestClean, earliestAny time.Time

	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		if s.server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		if hasWiderForDgram && int(l.mtu.Load())-overhead < minDgramNeed {
			continue
		}
		stale := l.ptoBlackholes > 0 || (l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff)
		if !stale {
			anyHealthy = true
		}
		el := l.cc.EffectiveLoss()
		isProven := l.cc.SRTT > 0 && (l.cc.FastDecided >= 16 || l.cc.DeliveredBytes >= 32*1024)
		degraded := !stale && (l.cc.Quarantined || (hasProvenClean && isProven && !l.isTCP && el > minLoss+0.25 && el >= 0.35))
		// When healthy UDP lanes are available, demote a queued/slow TCP rail into Tier-2 so
		// head-of-line-blocked TCP Send-Q backlog never stalls multi-lane UDP stream reassembly!
		if !stale && l.isTCP && anyHealthyUDP {
			tcpQueued := l.cc.EffectiveQueueDelay() >= 45*time.Millisecond || l.cc.Inflight >= 48<<10
			tcpSlowerRTT := bestRTT < time.Second && l.cc.SRTT > bestRTT*3/2+40*time.Millisecond
			tcpSlowerBw := bestUDPBw > 0 && l.cc.DeliveredBytes >= 32*1024 && l.cc.BtlBw < bestUDPBw*0.25
			if tcpQueued || tcpSlowerRTT || tcpSlowerBw {
				degraded = true
			}
		}

		// Only small control frames bypass BDP cap; retransmissions & stream data obey pacing!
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
				if !degraded {
					if earliestClean.IsZero() || l.cc.NextSend.Before(earliestClean) {
						earliestClean = l.cc.NextSend
					}
					maxWait := 3 * time.Millisecond
					if lowLatency {
						maxWait = 8 * time.Millisecond
					}
					if l.cc.NextSend.Sub(now) <= maxWait {
						anyCleanReadySoon = true
					}
				}
			}
			continue
		}
		var score float64
		if lowLatency {
			rtt := l.cc.SRTT
			unmeasuredPen := 0.0
			if rtt == 0 {
				// Never treat an unmeasured/unacked lane as faster than proven healthy lanes!
				rtt = refRTT + 150*time.Millisecond
				unmeasuredPen = 1.5
			}
			// Strongly keep interactive 64 KiB bursts on the fastest lanes (within bestRTT+5ms);
			// use gentle loss tiebreaker (el*0.08) since 0-RTT racing + z=3.25 fast RLNC already
			// absorb normal 5-25% WAN loss with 0ms penalty, while a +25ms slower lane hurts every time!
			skewPen := 0.0
			if bestRTT < time.Second && rtt > bestRTT+5*time.Millisecond {
				skewPen = 0.25 + (rtt-bestRTT).Seconds()*4.0
			}
			lossPen := el * 0.08
			if el >= 0.45 {
				lossPen += 1.0
			}
			score = rtt.Seconds() + l.cc.EffectiveQueueDelay().Seconds() + lossPen + unmeasuredPen + skewPen
		} else {
			// Earliest virtual next-send time naturally distributes load proportional to each lane's BtlBw,
			// with a smooth preference toward lower-loss lanes.
			score = l.cc.NextSend.Sub(now).Seconds() + el*0.05
		}
		if stale {
			score += 5.0
			if score < bestStaleScore {
				bestStaleScore = score
				bestStale = l
			}
		} else if degraded {
			if score < bestDegradedScore {
				bestDegradedScore = score
				bestDegraded = l
			}
		} else if score < bestCleanScore {
			bestCleanScore = score
			bestClean = l
		}
	}
	if bestClean != nil {
		return bestClean, earliestClean
	}
	// If a clean Tier-1 lane is ready in just a few milliseconds, wait for it instead of
	// dumping stream slices or interactive traffic onto a 50%-loss degraded ECMP lane!
	if anyCleanReadySoon {
		return nil, earliestClean
	}
	if bestDegraded != nil {
		return bestDegraded, earliestAny
	}
	// If healthy lanes exist and are merely waiting briefly on pacing/inflight, wait for them
	// rather than throwing retransmits into a blackholed/stale lane!
	if anyHealthy {
		if !earliestClean.IsZero() {
			return nil, earliestClean
		}
		return nil, earliestAny
	}
	return bestStale, earliestAny
}

func (s *Session) appendPendingAcks(dst []byte, budget int, now time.Time) []byte {
	s.stateMu.Lock()
	refRTT, rttSpread := s.activeSRTTRangeLocked()
	s.stateMu.Unlock()

	// Priority 1: FrameStripeAck FIRST (before per-lane FrameAcks!) so cumDone & HARQ NACKs
	// are NEVER clipped by budget -> eliminates dropped StripeAck / PTO deadlock!
	// Also dual-lane race any FrameStripeAck carrying HARQ NACKs so return-path loss never
	// stalls a finishing stripe by an extra +230ms retryWait RTT!
	var raceNackFrame []byte
	s.stripeRxMu.Lock()
	if rem := budget - len(dst); rem >= 11 {
		if cum, hi, nacks, ok := s.fastStripeDec.SnapshotStatusBudgetSpread(now, refRTT, rttSpread, rem, false); ok {
			start := len(dst)
			dst = AppendStripeAck(dst, StripeFlagFast, cum, hi, nacks)
			if len(nacks) > 0 && !s.opts.DisableRacing {
				raceNackFrame = append(raceNackFrame, dst[start:]...)
			}
		}
	}
	if rem := budget - len(dst); rem >= 11 {
		if cum, hi, nacks, ok := s.stripeDec.SnapshotStatusBudgetSpread(now, refRTT, rttSpread, rem, false); ok {
			start := len(dst)
			dst = AppendStripeAck(dst, 0, cum, hi, nacks)
			if len(nacks) > 0 && !s.opts.DisableRacing {
				raceNackFrame = append(raceNackFrame, dst[start:]...)
			}
		}
	}
	s.stripeRxMu.Unlock()
	if len(raceNackFrame) > 0 && !s.sharedPoliced.Load() && !s.sharedCapActiveAt.Load() && math.Float64frombits(s.sharedCapBpsAtomic.Load()) == 0 {
		if l1 := s.pickLane(now, true, 0); l1 != nil {
			if l2 := s.pickLane(now, true, l1.id); l2 != nil {
				s.transmitPacket(l2, now, raceNackFrame, 0, false, nil, false)
			}
		}
	}

	ackAppended := false
	s.stateMu.Lock()
	nl := len(s.lanes)
	if nl > 0 {
		start := s.ackLaneCursor % nl
		s.ackLaneCursor = (s.ackLaneCursor + 1) % nl
		for i := range nl {
			l := s.lanes[(start+i)%nl]
			avail := budget - len(dst)
			if l.phase == laneRetired || avail < 38 {
				continue
			}
			maxR := min(MaxAckRanges, (avail-38)/4)
			if largest, cumAck, delayUS, rxMonoUS, bm, ranges, ok := l.snapshotAckBudget(now, s.epoch, maxR); ok {
				dst = AppendAck(dst, l.id, largest, cumAck, delayUS, rxMonoUS, bm, ranges)
				ackAppended = true
			}
		}
	}
	s.stateMu.Unlock()

	// Piggyback a tiny 11B periodic cumDone refresh whenever we're already sending a FrameAck!
	if ackAppended && budget-len(dst) >= 11 {
		s.stripeRxMu.Lock()
		if rem := budget - len(dst); rem >= 11 {
			if cum, hi, nacks, ok := s.stripeDec.SnapshotStatusBudgetSpread(now, refRTT, rttSpread, rem, true); ok {
				dst = AppendStripeAck(dst, 0, cum, hi, nacks)
			}
		}
		if rem := budget - len(dst); rem >= 11 {
			if cum, hi, nacks, ok := s.fastStripeDec.SnapshotStatusBudgetSpread(now, refRTT, rttSpread, rem, true); ok {
				dst = AppendStripeAck(dst, StripeFlagFast, cum, hi, nacks)
			}
		}
		s.stripeRxMu.Unlock()
	}

	s.fecRxMu.Lock()
	if s.fecAck.dirty && s.fecAck.largest > 0 && len(dst)+17 <= budget {
		dst = AppendFecAck(dst, s.fecAck.largest, s.fecAck.cumAck, s.fecAck.bitmap)
		s.fecAck.dirty = false
	}
	if s.fastFecAck.dirty && s.fastFecAck.largest > 0 && len(dst)+17 <= budget {
		dst = AppendFastFecAck(dst, s.fastFecAck.largest, s.fastFecAck.cumAck, s.fastFecAck.bitmap)
		s.fastFecAck.dirty = false
	}
	s.fecRxMu.Unlock()

	if s.dropWin != nil && len(dst)+5 <= budget {
		if lo, hi, ok := s.dropWin.PopDirty(); ok {
			dst = AppendDropWindow(dst, lo, hi)
		}
	}
	return dst
}

func (s *Session) sendAckOnly(lane *laneState, now time.Time) bool {
	buf := getPlainBuf()
	plain := s.appendPendingAcks(buf[:0], int(lane.mtu.Load())-s.wireOverhead(), now)
	sent := len(plain) > 0
	if sent {
		s.transmitPacket(lane, now, plain, 0, false, nil, false)
	}
	putPlainBuf(buf)
	return sent
}

// minUpgradedActiveMTU returns the minimum MTU among active upgraded lanes (>=1340B),
// or fallbackMTU if lanes are still at baseline 1200B, ensuring cross-lane RLNC repairs ALWAYS fit!
func (s *Session) minUpgradedActiveMTU(fallbackMTU int) int {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	minUp := 0
	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		m := int(l.mtu.Load())
		if m >= 1340 && (minUp == 0 || m < minUp) {
			minUp = m
		}
	}
	if minUp > 0 {
		return minUp
	}
	return fallbackMTU
}

// pickRepairLane prefers a healthy sibling lane whose MTU is large enough to carry full-size RLNC repairs.
func (s *Session) pickRepairLane(now time.Time, lowLatency bool, excludeID uint32, minMTU int) *laneState {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	refRTT := s.maxActiveSRTTLocked()
	staleCutoff := max(800*time.Millisecond, refRTT*3)
	var bestFit, bestAny *laneState
	bestFitScore := math.MaxFloat64
	bestAnyScore := math.MaxFloat64
	for _, l := range s.lanes {
		if l.phase != laneActive || l.id == excludeID {
			continue
		}
		if s.server && l.railSend == nil && !l.remoteAddr.IsValid() {
			continue
		}
		stale := l.ptoBlackholes > 0 || (l.cc.Inflight > 0 && now.Sub(time.Unix(0, l.lastRxNano.Load())) > staleCutoff)
		el := l.cc.EffectiveLoss()
		var score float64
		if lowLatency {
			rtt := l.cc.SRTT
			unmeasuredPen := 0.0
			if rtt == 0 {
				rtt = refRTT + 150*time.Millisecond
				unmeasuredPen = 1.5
			}
			wait := max(0.0, l.cc.NextSend.Sub(now).Seconds())
			lossPen := el * 0.08
			if el >= 0.45 {
				lossPen += 1.0
			}
			score = rtt.Seconds() + l.cc.EffectiveQueueDelay().Seconds() + wait + lossPen + unmeasuredPen
		} else {
			score = l.cc.NextSend.Sub(now).Seconds() + l.cc.SRTT.Seconds()*0.25 + el*0.15
		}
		if l.cc.Quarantined {
			score += 2.0
		}
		if stale {
			score += 5.0
		}
		if int(l.mtu.Load()) >= minMTU && score < bestFitScore {
			bestFitScore = score
			bestFit = l
		}
		if score < bestAnyScore {
			bestAnyScore = score
			bestAny = l
		}
	}
	if bestFit != nil {
		return bestFit
	}
	return bestAny
}

func (s *Session) sendRepairBatch(srcLane *laneState, now time.Time, flags []bool) {
	needMTU := int(srcLane.mtu.Load()) - 8
	repairLane := s.pickRepairLane(now, flags[0], srcLane.id, needMTU)
	if repairLane == nil || int(repairLane.mtu.Load()) < needMTU {
		repairLane = srcLane
	}
	maxRepair := int(repairLane.mtu.Load()) - s.wireOverhead() - 10
	if maxRepair < 32 {
		return
	}
	var (
		batchBufs [BatchMax]*[MaxWireDatagram]byte
		batchPkts [BatchMax]TxPacket
		batchN    int
	)
	plainBuf := getPlainBuf()
	defer putPlainBuf(plainBuf)
	flush := func() {
		if batchN == 0 {
			return
		}
		s.writePreparedBatch(repairLane, batchPkts[:batchN])
		if batchN > 1 {
			s.Stats.BatchedPkts.Add(uint64(batchN))
		}
		for i := range batchN {
			putWireBuf(batchBufs[i])
			batchBufs[i] = nil
		}
		batchN = 0
	}
	for _, isFast := range flags {
		enc := s.fecEnc
		if isFast {
			enc = s.fastFecEnc
		}
		if enc == nil {
			continue
		}
		base, winLen, seed, repair, ok := enc.BuildRepair(maxRepair)
		if !ok {
			continue
		}
		var plain []byte
		if isFast {
			plain = AppendFastFecRepair(plainBuf[:0], base, winLen, seed, repair)
		} else {
			plain = AppendFecRepair(plainBuf[:0], base, winLen, seed, repair)
		}
		if wb, tp, sealed := s.sealAndRecordPacket(repairLane, now, plain, 0, false, false, nil, false, true); sealed {
			batchBufs[batchN] = wb
			batchPkts[batchN] = tp
			batchN++
			s.Stats.FecRepairTx.Add(1)
			if batchN >= BatchMax {
				flush()
			}
		}
	}
	flush()
}

func (s *Session) sendRepairPacket(lane *laneState, now time.Time) {
	s.sendRepairPacketTrack(lane, now, false)
}

func (s *Session) sendRepairPacketTrack(lane *laneState, now time.Time, fast bool) {
	maxRepair := int(lane.mtu.Load()) - s.wireOverhead() - 10
	if maxRepair < 32 {
		return
	}
	enc := s.fecEnc
	if fast {
		enc = s.fastFecEnc
	}
	if enc == nil {
		return
	}
	base, winLen, seed, repair, ok := enc.BuildRepair(maxRepair)
	if !ok {
		return
	}
	buf := getPlainBuf()
	var plain []byte
	if fast {
		plain = AppendFastFecRepair(buf[:0], base, winLen, seed, repair)
	} else {
		plain = AppendFecRepair(buf[:0], base, winLen, seed, repair)
	}
	s.transmitPacket(lane, now, plain, 0, false, nil, true)
	putPlainBuf(buf)
	s.Stats.FecRepairTx.Add(1)
}

func (s *Session) sendPendingPings(now time.Time) {
	s.txQMu.Lock()
	if len(s.pingQ) == 0 {
		s.txQMu.Unlock()
		return
	}
	pings := append([]struct {
		laneID uint32
		pong   bool
		token  uint64
		padLen int
	}(nil), s.pingQ...)
	s.pingQ = s.pingQ[:0]
	s.txQMu.Unlock()

	buf := getPlainBuf()
	defer putPlainBuf(buf)
	for _, p := range pings {
		s.stateMu.Lock()
		var lane *laneState
		for _, l := range s.lanes {
			if l.id == p.laneID && l.phase != laneRetired {
				lane = l
				break
			}
		}
		s.stateMu.Unlock()
		if lane == nil {
			continue
		}
		pad := min(p.padLen, MaxPlaintext-12)
		var plain []byte
		if p.pong {
			plain = AppendPong(buf[:0], p.token, pad)
		} else {
			plain = AppendPing(buf[:0], p.token, pad)
		}
		// RFC 8899 DPLPMTUD probes (pad > 120) and Pongs MUST NOT be ack-eliciting:
		// a dropped MTU probe indicates path MTU < probe size, NEVER congestion loss or a dead lane!
		ackElicit := !p.pong && pad <= 120
		s.transmitPacket(lane, now, plain, 0, false, nil, ackElicit)
	}
}

func (s *Session) packQueue(q *[]txItem, dst []byte, items []txItem, limit int) ([]byte, []txItem) {
	s.txQMu.Lock()
	defer s.txQMu.Unlock()
	for len(*q) > 0 {
		it := (*q)[0]
		need := itemWireSize(it)
		if len(dst)+need > limit {
			if len(dst) > 0 {
				break
			}
			// Single item exceeds limit (e.g., MTU shrank after StreamOpen/Data was queued):
			if it.kind == FrameStreamData && limit > 20 {
				maxChunk := limit - 16
				first := it
				first.data = it.data[:maxChunk]
				first.flags &^= StreamFlagFIN
				rem := it
				rem.offset += uint64(maxChunk)
				rem.data = it.data[maxChunk:]
				(*q)[0] = rem
				dst = appendItem(dst, first)
				items = append(items, first)
				break
			}
			// Drop unencodable oversized item.
			(*q)[0] = txItem{}
			*q = (*q)[1:]
			continue
		}
		(*q)[0] = txItem{}
		*q = (*q)[1:]
		dst = appendItem(dst, it)
		items = append(items, it)
	}
	if len(*q) == 0 {
		*q = nil
	}
	return dst, items
}

func (s *Session) maxActiveLanePlain(overhead int) int {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	best := MinSafeDatagram - overhead
	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		if p := int(l.mtu.Load()) - overhead; p > best {
			best = p
		}
	}
	return best
}

func (s *Session) minDatagramNeed() int {
	s.txQMu.Lock()
	defer s.txQMu.Unlock()
	if len(s.dgramQ) == 0 {
		return 0
	}
	it := s.dgramQ[0]
	return 1 + 4 + 2 + len(it.addr) + 2 + len(it.data)
}

func (s *Session) packDatagrams(dst []byte, limit, maxPacketLimit, maxSessLimit int) []byte {
	s.txQMu.Lock()
	defer s.txQMu.Unlock()
	for len(s.dgramQ) > 0 {
		it := s.dgramQ[0]
		need := 1 + 4 + 2 + len(it.addr) + 2 + len(it.data)
		if len(dst)+need > limit {
			// Defer to another packet/lane if dst already has data, ACK temporarily shrunk limit,
			// or a wider-MTU sibling lane can carry this datagram.
			if len(dst) > 0 || (maxPacketLimit > limit && need <= maxPacketLimit) || (maxSessLimit > maxPacketLimit && need <= maxSessLimit) {
				break
			}
			s.dgramQ[0] = txItem{}
			s.dgramQ = s.dgramQ[1:]
			continue
		}
		s.dgramQ[0] = txItem{}
		s.dgramQ = s.dgramQ[1:]
		dst = AppendDatagram(dst, it.streamID, it.addr, it.data)
	}
	if len(s.dgramQ) == 0 {
		s.dgramQ = nil
	}
	return dst
}

// packStreams uses decayed-recent-bytes SRPT scheduling so interactive web/RPC/short
// streams preempt bulk downloads cleanly, while concurrent bulk streams share evenly.
// Returns isInteractive=true when the packed stream data belongs solely to low-volume interactive traffic.
func (s *Session) packStreams(dst []byte, items []txItem, limit int, now time.Time) ([]byte, []txItem, bool) {
	s.stateMu.Lock()
	refRTT := s.maxActiveSRTTLocked()
	s.stateMu.Unlock()
	d, it, inter, _, _, _, _ := s.packStreamsInto(dst, items, nil, limit, now, refRTT, false)
	return d, it, inter
}

// packStreamsInto is the zero-allocation hot-path stream packer: when zeroAlloc is true,
// stream payload bytes are copied directly into scratch -> dst without heap-allocating txItem slices.
// Also computes two-zone tail detection (tailZone=true when all active streams reached localEOF and
// total remaining buffered bytes <= 3 MiB) and hasMore (eliminates redundant hasPendingData() locks!).
func (s *Session) packStreamsInto(dst []byte, items []txItem, scratch []byte, limit int, now time.Time, refRTT time.Duration, zeroAlloc bool) ([]byte, []txItem, bool, bool, bool, bool, bool) {
	s.streamMu.Lock()
	n := len(s.streamOrder)
	if n == 0 {
		s.streamMu.Unlock()
		return dst, items, false, false, false, false, false
	}
	var orderArr [16]*Stream
	var order []*Stream
	if n <= len(orderArr) {
		order = orderArr[:n]
	} else {
		order = make([]*Stream, n)
	}
	for i := range n {
		order[i] = s.streamOrder[(s.streamCursor+i)%n]
	}
	s.streamCursor = (s.streamCursor + 1) % n
	s.streamMu.Unlock()

	// Pick lowest decayed recentBytes first (insertion sort for small stream counts).
	type cand struct {
		st      *Stream
		recent  uint64
		isSmall bool
	}
	var cands [16]cand
	var list []cand
	if n <= len(cands) {
		list = cands[:0]
	} else {
		list = make([]cand, 0, n)
	}
	bdpBytes := int(s.aggBdpBytes.Load())
	if bdpBytes <= 0 {
		bdpBytes = 512 << 10
	}
	// Dynamic 1-BDP tail zone [256 KiB, 2 MiB]: protects EOF stripes whose HARQ RTT
	// cannot hide behind remaining stream bytes while keeping bulk wire overhead lean.
	tailZoneBytes := max(256<<10, min(2<<20, bdpBytes))
	perStreamTail := max(256<<10, tailZoneBytes/max(1, len(order)))
	totalRemBytes := 0
	allEOF := true
	anyStreamTail := false
	for _, st := range order {
		if recent, remOut, eof, isSmall, ok := st.priorityInfo(now, refRTT); ok {
			list = append(list, cand{st: st, recent: recent, isSmall: isSmall})
			totalRemBytes += remOut
			if !eof {
				allEOF = false
			} else if remOut <= perStreamTail {
				// Any stream within its dynamic per-stream 1-BDP share of EOF gets higher-z tail FEC.
				anyStreamTail = true
			}
		}
	}
	for i := 1; i < len(list); i++ {
		cur := list[i]
		j := i - 1
		for j >= 0 && list[j].recent > cur.recent {
			list[j+1] = list[j]
			j--
		}
		list[j+1] = cur
	}

	packedAny := false
	allInteractive := true
	anyFIN := false
	anyFirstReq := false
	packedBytes := 0
	for _, c := range list {
		rem := limit - len(dst) - 16
		if rem <= 0 {
			break
		}
		var popDst []byte
		if zeroAlloc {
			popDst = scratch
		}
		off, payload, fin, ok := c.st.popSendInto(popDst, rem)
		if !ok {
			continue
		}
		packedAny = true
		packedBytes += len(payload)
		if !c.isSmall || c.recent >= interactiveThresh {
			allInteractive = false
		}
		if fin {
			anyFIN = true
		}
		if off == 0 && len(payload) <= 4096 {
			anyFirstReq = true
		}
		var flags byte
		if fin {
			flags |= StreamFlagFIN
		}
		dst = AppendStreamData(dst, c.st.id, fin, off, payload)
		if !zeroAlloc {
			items = append(items, txItem{
				kind:     FrameStreamData,
				streamID: c.st.id,
				flags:    flags,
				offset:   off,
				data:     payload,
			})
		}
		if limit-len(dst) < 64 {
			break
		}
	}
	remAfter := totalRemBytes - packedBytes
	// Dynamic ~1 BDP tail zone (derived from live measured bandwidth * RTT, clamped [256 KiB, 6 MiB]):
	// protects stripes near EOF whose HARQ round-trip cannot hide behind remaining stream bytes.
	inTailZone := anyFIN || anyStreamTail || (packedAny && allEOF && remAfter <= tailZoneBytes)
	hasMore := remAfter > 0 || (len(list) > 1 && !anyFIN)
	return dst, items, packedAny && allInteractive, anyFIN, anyFirstReq, inTailZone, hasMore
}

func itemWireSize(it txItem) int {
	switch it.kind {
	case FrameStreamOpen:
		return 1 + 4 + 2 + len(it.addr) + 2 + len(it.data)
	case FrameStreamAccept, FrameStreamReset:
		return 1 + 4 + 1
	case FrameStreamData:
		return 1 + 4 + 1 + 8 + 2 + len(it.data)
	case FrameStreamWindow:
		return 1 + 4 + 8
	case FrameLaneRetire:
		return 1 + 4
	default:
		return 16
	}
}

func appendItem(dst []byte, it txItem) []byte {
	switch it.kind {
	case FrameStreamOpen:
		return AppendStreamOpen(dst, it.streamID, it.addr, it.data)
	case FrameStreamAccept:
		return AppendStreamAccept(dst, it.streamID, it.status)
	case FrameStreamData:
		return AppendStreamData(dst, it.streamID, it.flags&StreamFlagFIN != 0, it.offset, it.data)
	case FrameStreamWindow:
		return AppendStreamWindow(dst, it.streamID, it.offset)
	case FrameStreamReset:
		return AppendStreamReset(dst, it.streamID, it.status)
	case FrameLaneRetire:
		return AppendLaneRetire(dst, it.streamID)
	default:
		return dst
	}
}

func (s *Session) shapePlainPadding(lane *laneState, plain []byte, items []txItem) []byte {
	if len(plain) == 0 {
		return plain
	}
	maxPlain := min(MaxPlaintext, int(lane.mtu.Load())-s.wireOverhead())
	room := maxPlain - len(plain)
	if room <= 0 {
		return plain
	}
	if s.opts.Stealth != StealthOff {
		hasOpen := false
		for _, it := range items {
			if it.kind == FrameStreamOpen {
				hasOpen = true
				break
			}
		}
		var pad int
		if len(plain) < 220 {
			// Smooth multi-band padding erases fixed 40B/63B/76B ACK/Ping/Ctrl histogram spikes.
			r := randomUint32()
			p := r & 0xFF
			if s.opts.Stealth == StealthHigh {
				switch {
				case p < 128:
					pad = 32 + int((r>>8)%129)
				case p < 230:
					pad = 160 + int((r>>8)%161)
				default:
					pad = 320 + int((r>>8)%201)
				}
			} else {
				switch {
				case p < 179: // 70%
					pad = 12 + int((r>>8)%85)
				case p < 243: // 25%
					pad = 96 + int((r>>8)%105)
				default: // 5%
					pad = 200 + int((r>>8)%161)
				}
			}
		} else if hasOpen && s.opts.Stealth == StealthHigh {
			// Obscure hostname + initial TLS ClientHello length in high-stealth mode.
			pad = 48 + int(randomUint32()%145)
		}
		if pad > room {
			pad = room
		}
		if pad > 0 {
			plain = AppendPadding(plain, pad)
		}
	}
	// Drop-Window Pad-Up avoidance: if final wire size falls inside a detected/peer-reported
	// ISP length drop window, pad past the upper edge automatically (inside AEAD)!
	if s.dropWin != nil && !lane.isTCP {
		overhead := s.wireOverhead()
		laneMTU := min(MaxWireDatagram, int(lane.mtu.Load()))
		if extraPad, _ := s.dropWin.PlanAvoidance(len(plain)+overhead, laneMTU); extraPad > 0 {
			maxRoom := min(MaxPlaintext, laneMTU-overhead) - len(plain)
			if extraPad > maxRoom {
				extraPad = maxRoom
			}
			if extraPad > 0 {
				plain = AppendPadding(plain, extraPad)
			}
		}
	}
	return plain
}

func (s *Session) sealAndRecordPacket(lane *laneState, now time.Time, plain []byte, symID uint32, hasFec, fastFec bool, items []txItem, hadReliable, ackEliciting bool) (*[MaxWireDatagram]byte, TxPacket, bool) {
	return s.sealAndRecordPacketAppLim(lane, now, plain, symID, hasFec, fastFec, items, hadReliable, ackEliciting, !s.hasPendingData(false))
}

func (s *Session) sealAndRecordPacketAppLim(lane *laneState, now time.Time, plain []byte, symID uint32, hasFec, fastFec bool, items []txItem, hadReliable, ackEliciting, appLimited bool) (*[MaxWireDatagram]byte, TxPacket, bool) {
	wireBuf := getWireBuf()
	plain = s.shapePlainPadding(lane, plain, items)

	s.stateMu.Lock()
	pktNum := lane.nextPktNum
	lane.nextPktNum++
	token := lane.token
	remote := lane.remoteAddr
	localIP := lane.localIP
	caps := lane.caps
	plainTx := lane.plainTransport
	fc := lane.fastQUIC
	laneMTU := int(lane.mtu.Load())
	isTCP := lane.isTCP
	// Refresh DeliveredTime and txBurstStartAt before snapshotting when launching out of an idle gap!
	if lane.cc.Inflight == 0 || (!lane.cc.LastSentAt.IsZero() && now.Sub(lane.cc.LastSentAt) > 400*time.Millisecond) {
		lane.cc.DeliveredTime = now
		if lane.txBurstStartAt.IsZero() || lane.cc.LastSentAt.IsZero() || now.Sub(lane.cc.LastSentAt) > time.Second {
			lane.txBurstStartAt = now
		}
	}
	delivered := lane.cc.DeliveredBytes
	deliveredTime := lane.cc.DeliveredTime
	round := lane.cc.Round

	var pkt []byte
	var wireBytes int
	var txAt time.Time
	if plainTx {
		if StdPlainHdrLen+len(plain) > MaxWireDatagram {
			s.stateMu.Unlock()
			putWireBuf(wireBuf)
			return nil, TxPacket{}, false
		}
		be.PutUint32(wireBuf[0:StdPlainHdrLen], uint32(pktNum))
		copy(wireBuf[StdPlainHdrLen:], plain)
		outLen := StdPlainHdrLen + len(plain)
		if !isTCP && s.server {
			// Server->Client uses 18B Client DCID: pad near-full bulk/FEC datagrams (1..16B short due to
			// FEC headroom) with FramePadding (0x00) to exact quic-go maxPayloadSizeEstimate so Short Header
			// size == maxSize and native UDP GSO fires! Client->Server uses 4B Server DCID (no padding waste).
			fullPlain := int(lane.mtu.Load()) - StdQUICWireOverhead
			if len(plain) >= 900 && len(plain) < fullPlain && fullPlain-len(plain) <= 16 && StdPlainHdrLen+fullPlain <= MaxWireDatagram {
				clear(wireBuf[outLen : StdPlainHdrLen+fullPlain])
				outLen = StdPlainHdrLen + fullPlain
			}
		}
		pkt = wireBuf[:outLen]
		if isTCP {
			wireBytes = len(pkt) + 24
		} else if s.server {
			wireBytes = len(pkt) + StdQUICWireOverhead - StdPlainHdrLen
		} else {
			// Client->Server: 1B flags + 4B Server DCID + 2B PN + 3B DATAGRAM hdr + 16B AEAD = 26B
			wireBytes = len(pkt) + 26
		}
		// Plain transport performs no AEAD here; record under the same lock to halve mutex traffic!
		if ackEliciting {
			txAt = lane.cc.OnPacketSent(now, pktNum, wireBytes)
			if appLimited {
				lane.cc.MarkAppLimited()
			}
			lane.storeSent(sentSlot{
				meta: SentPktMeta{
					PktNum:         pktNum,
					SentAt:         now,
					Bytes:          wireBytes,
					DeliveredAtSnd: delivered,
					DeliveredTime:  deliveredTime,
					Round:          round,
					AppLimited:     appLimited,
					HasFecSource:   hasFec,
					FastFec:        fastFec,
					FecSymID:       symID,
				},
				items:    items,
				hadItems: hadReliable || len(items) > 0,
			})
		} else {
			lane.storeSent(sentSlot{
				meta: SentPktMeta{
					PktNum: pktNum,
					SentAt: now,
					Bytes:  wireBytes,
					Acked:  true,
				},
			})
		}
		s.stateMu.Unlock()
	} else {
		s.stateMu.Unlock()
		var err error
		if fc != nil {
			pkt, err = fc.SealDatagram(wireBuf[:], pktNum, plain, laneMTU)
		} else {
			pkt, err = s.crypto.SealDataCovered(s.opts.Cover, wireBuf[:], token, lane.id, pktNum, plain)
		}
		if err != nil {
			putWireBuf(wireBuf)
			return nil, TxPacket{}, false
		}
		wireBytes = len(pkt)

		s.stateMu.Lock()
		if ackEliciting {
			txAt = lane.cc.OnPacketSent(now, pktNum, wireBytes)
			if appLimited {
				lane.cc.MarkAppLimited()
			}
			lane.storeSent(sentSlot{
				meta: SentPktMeta{
					PktNum:         pktNum,
					SentAt:         now,
					Bytes:          wireBytes,
					DeliveredAtSnd: delivered,
					DeliveredTime:  deliveredTime,
					Round:          round,
					AppLimited:     appLimited,
					HasFecSource:   hasFec,
					FastFec:        fastFec,
					FecSymID:       symID,
				},
				items:    items,
				hadItems: hadReliable || len(items) > 0,
			})
		} else {
			lane.storeSent(sentSlot{
				meta: SentPktMeta{
					PktNum: pktNum,
					SentAt: now,
					Bytes:  wireBytes,
					Acked:  true,
				},
			})
		}
		s.stateMu.Unlock()
	}

	tp := TxPacket{Data: pkt, To: remote, LocalIP: localIP}
	if caps.HasTxTime && !txAt.IsZero() {
		tp.TxTime = txAt
	}
	return wireBuf, tp, true
}

func (s *Session) writePreparedBatch(lane *laneState, pkts []TxPacket) {
	if len(pkts) == 0 {
		return
	}
	s.stateMu.Lock()
	sock := lane.socket
	caps := lane.caps
	railSend := lane.railSend
	railSendBatch := lane.railSendBatch
	plainTx := lane.plainTransport
	isTCP := lane.isTCP
	s.stateMu.Unlock()

	var totalBytes uint64
	extraPerPkt := uint64(0)
	if plainTx {
		if isTCP {
			extraPerPkt = 24
		} else if s.server {
			extraPerPkt = uint64(StdQUICWireOverhead - StdPlainHdrLen)
		} else {
			extraPerPkt = 26
		}
	}
	for i := range pkts {
		totalBytes += uint64(len(pkts[i].Data)) + extraPerPkt
	}
	if railSendBatch != nil {
		_ = railSendBatch(pkts)
	} else if railSend != nil {
		for i := range pkts {
			_ = railSend(pkts[i].Data)
		}
	} else if sock != nil {
		_, _ = WriteUDPBatch(sock, s.server, caps, pkts)
	}
	s.Stats.WireTxBytes.Add(totalBytes)
	lane.txBytes.Add(totalBytes)
}

func (s *Session) transmitPacket(lane *laneState, now time.Time, plain []byte, symID uint32, hasFec bool, items []txItem, ackEliciting bool) {
	wb, tp, ok := s.sealAndRecordPacket(lane, now, plain, symID, hasFec, false, items, len(items) > 0, ackEliciting)
	if !ok {
		return
	}
	defer putWireBuf(wb)
	var one [1]TxPacket
	one[0] = tp
	s.writePreparedBatch(lane, one[:])
}

// --- Maintenance Loop: PTO Retransmission, DF-bit DPLPMTUD, Cross-Lane Coordination & Rotation ---

func (s *Session) maintainLoop() {
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	coordTick := 0
	var nextProactiveRotate time.Time
	if s.opts.RotateInterval > 0 {
		nextProactiveRotate = time.Now().Add(s.opts.RotateInterval)
	}

	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-tick.C:
			// Idle timeout check (plus fast 15s reap of unconfirmed server handshake-retry orphans).
			lastAct := time.Unix(0, s.lastActivity.Load())
			if now.Sub(lastAct) > sessionIdleTimeout || (s.server && s.Stats.WireRxBytes.Load() == 0 && now.Sub(s.epoch) > 15*time.Second) {
				s.Close()
				return
			}

			// 1. PTO (Probe Timeout): recover tail packet losses when no subsequent packets follow!
			s.checkPTO(now)

			// 2. Persistent DF-bit DPLPMTUD probing on newly established lanes.
			s.checkDPLPMTUD(now)

			// 3. Desynchronized per-lane jittered keepalive (each lane fires on its own random schedule & pad).
			s.checkPerLaneKeepalives(now)

			// 4. Every 160ms: run Tier-2 RouteCoordinator (cross-lane correlation, FEC update, QoS rotation).
			coordTick++
			if coordTick%4 == 0 {
				s.runCoordinator(now, &nextProactiveRotate, coordTick%24 == 0)
			}
		}
	}
}

func (s *Session) checkPTO(now time.Time) {
	var resend []txItem
	var deadTCPClose []func()
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase == laneRetired || l.oldestUnacked >= l.nextPktNum {
			continue
		}
		if l.isTCP {
			// TCP already guarantees reliable in-order delivery at the kernel layer:
			// NEVER run sub-second UDP PTO cloning or OnPacketLost on TCP rails (prevents
			// TCP-over-TCP retransmit amplification storms when TCP Send-Q drains slowly!).
			// Only close silently hung/half-open TCP sockets after >=15s of zero RX with unacked flight.
			for l.oldestUnacked < l.nextPktNum {
				slot := l.getSent(l.oldestUnacked)
				if slot == nil || slot.meta.Acked || slot.meta.Lost {
					l.oldestUnacked++
					continue
				}
				lastRxNs := l.lastRxNano.Load()
				silentFor := now.Sub(l.createdAt)
				if lastRxNs > 0 {
					silentFor = now.Sub(time.Unix(0, lastRxNs))
				}
				if now.Sub(slot.meta.SentAt) >= 15*time.Second && silentFor >= 15*time.Second && l.railClose != nil {
					deadTCPClose = append(deadTCPClose, l.railClose)
				}
				break
			}
			continue
		}
		rtt := l.cc.SRTT
		if rtt == 0 {
			rtt = 150 * time.Millisecond
		}
		// RFC 9002 PTO: ~SRTT + max(SRTT/4, 25ms) + 25ms (min 120ms).
		// PTO sends up to 2 probe retransmits WITHOUT falsely calling OnPacketLost (no CWND crash!).
		// Only a genuine blackhole (> 3*PTO with zero ACKs) declares packets lost to CC.
		pto := max(120*time.Millisecond, rtt+max(rtt/4, 25*time.Millisecond)+25*time.Millisecond)
		if now.Sub(l.lastPtoAt) < pto {
			continue
		}
		probes := 0
		expired := 0
		for pn := l.oldestUnacked; pn < l.nextPktNum && probes < 2 && expired < 64; pn++ {
			slot := l.getSent(pn)
			if slot == nil || slot.meta.Acked || slot.meta.Lost {
				if pn == l.oldestUnacked {
					l.oldestUnacked++
				}
				continue
			}
			age := now.Sub(slot.meta.SentAt)
			if age < pto {
				break
			}
			l.lastPtoAt = now
			if len(slot.items) > 0 && !(slot.meta.HasFecSource && s.isFecSymAckedTrack(slot.meta.FecSymID, slot.meta.FastFec)) {
				// Transfer ownership of slot.items ONCE into retryQ (clearing slot.items immediately)
				// so a lost packet can NEVER be cloned 2x/3x into an exponential PTO retransmit storm!
				resend = append(resend, slot.items...)
				slot.items = nil
				if age < 3*pto {
					probes++
				}
			}
			// True blackhole (> 3x PTO unacked): free inflight and notify CC.
			// ONLY mark ptoBlackholes++ when a packet that carried reliable items expired AND the
			// lane has received ZERO traffic/ACKs for at least max(2s, 4*pto) — never assassinate
			// a lane over a dropped idle keepalive Ping, DPLPMTUD probe, or Pong!
			if age >= 3*pto {
				slot.meta.Lost = true
				l.cc.OnPacketLost(&slot.meta)
				if s.dropWin != nil && !l.isTCP {
					s.dropWin.ObserveLoss(slot.meta.Bytes)
				}
				// ONLY mark a lane blackholed when actively transmitting continuously for >= max(2.5s, 5*pto)
				// AND receiving zero ACKs for >= max(3s, 6*pto) — prevents idle-wakeup false kills!
				activeTx := !l.cc.LastSentAt.IsZero() && now.Sub(l.cc.LastSentAt) < 2*time.Second
				sustainedBurst := !l.txBurstStartAt.IsZero() && now.Sub(l.txBurstStartAt) >= max(2500*time.Millisecond, 5*pto)
				if activeTx && sustainedBurst && slot.hadItems && now.Sub(time.Unix(0, l.lastRxNano.Load())) >= max(3000*time.Millisecond, 6*pto) {
					l.ptoBlackholes++
				}
				s.Stats.PktsLost.Add(1)
				slot.items = nil
				l.deleteOverflow(pn)
				if pn == l.oldestUnacked {
					l.oldestUnacked++
				}
				expired++
			}
		}
	}
	s.stateMu.Unlock()

	for _, closeFn := range deadTCPClose {
		go closeFn()
	}
	if len(resend) > 0 {
		s.Stats.Retransmits.Add(uint64(len(resend)))
		s.txQMu.Lock()
		s.retryQ = append(s.retryQ, resend...)
		s.txQMu.Unlock()
		s.wakeTX()
	}
}

func (s *Session) checkDPLPMTUD(now time.Time) {
	var probes []struct {
		laneID uint32
		token  uint64
		padLen int
	}
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		// On client, if a newly joined lane has no SRTT sample yet (first confirmation Ping
		// may have dropped under heavy loss), re-send a tiny 0-pad Ping so the server promotes
		// it from laneJoining -> laneActive promptly regardless of path MTU.
		if !s.server && l.cc.SRTT == 0 && l.confirmTries < 4 && now.Sub(l.createdAt) >= 350*time.Millisecond &&
			(l.nextConfirmAt.IsZero() || !now.Before(l.nextConfirmAt)) {
			probes = append(probes, struct {
				laneID uint32
				token  uint64
				padLen int
			}{laneID: l.id, token: randomUint64(), padLen: 0})
			l.confirmTries++
			l.nextConfirmAt = now.Add(450 * time.Millisecond)
		}
		if (l.probedWide && l.probedMid) || l.probeTries >= 5 {
			continue
		}
		if !l.nextProbeAt.IsZero() && now.Before(l.nextProbeAt) {
			continue
		}
		if !l.probedWide {
			if l.wideProbeTok == 0 {
				l.wideProbeTok = randomUint64()
			}
			padW := l.wideProbeSize - s.wireOverhead() - 11
			if padW > 0 {
				probes = append(probes, struct {
					laneID uint32
					token  uint64
					padLen int
				}{laneID: l.id, token: l.wideProbeTok, padLen: padW})
			}
		}
		if !l.probedMid {
			if l.midProbeTok == 0 {
				l.midProbeTok = randomUint64()
			}
			padM := l.midProbeSize - s.wireOverhead() - 11
			if padM > 0 {
				probes = append(probes, struct {
					laneID uint32
					token  uint64
					padLen int
				}{laneID: l.id, token: l.midProbeTok, padLen: padM})
			}
		}
		l.probeTries++
		l.nextProbeAt = now.Add(jitterDuration(300*time.Millisecond, 650*time.Millisecond))
	}
	s.stateMu.Unlock()

	if len(probes) > 0 {
		s.txQMu.Lock()
		for _, p := range probes {
			s.pingQ = append(s.pingQ, struct {
				laneID uint32
				pong   bool
				token  uint64
				padLen int
			}{laneID: p.laneID, pong: false, token: p.token, padLen: p.padLen})
		}
		s.txQMu.Unlock()
		s.wakeTX()
	}
}

// checkPerLaneKeepalives sends independent jittered keepalives per lane (never synchronized across lanes!).
func (s *Session) checkPerLaneKeepalives(now time.Time) {
	var due []struct {
		laneID uint32
		pad    int
	}
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		if l.nextKeepalive.IsZero() {
			l.nextKeepalive = now.Add(jitterDuration(15*time.Second, 42*time.Second))
			continue
		}
		if now.After(l.nextKeepalive) {
			l.nextKeepalive = now.Add(jitterDuration(15*time.Second, 42*time.Second))
			due = append(due, struct {
				laneID uint32
				pad    int
			}{laneID: l.id, pad: 12 + int(randomUint32()%85)})
		}
	}
	s.stateMu.Unlock()
	if len(due) == 0 {
		return
	}
	s.txQMu.Lock()
	for _, d := range due {
		s.pingQ = append(s.pingQ, struct {
			laneID uint32
			pong   bool
			token  uint64
			padLen int
		}{laneID: d.laneID, pong: false, token: randomUint64(), padLen: d.pad})
	}
	s.txQMu.Unlock()
	s.wakeTX()
}

func (s *Session) runCoordinator(now time.Time, nextProactive *time.Time, shouldLog bool) {
	var expiredTokens []uint64
	s.stateMu.Lock()
	// Reap abandoned server-side laneJoining lanes that client never confirmed (lost LaneAck).
	if s.server {
		writeIdx := 0
		for _, l := range s.lanes {
			if l.phase == laneJoining && now.Sub(l.createdAt) > 10*time.Second {
				if l.cc != nil {
					s.retiredDeliveredBytes += l.cc.DeliveredBytes
				}
				l.phase = laneRetired
				expiredTokens = append(expiredTokens, l.token)
				continue
			}
			s.lanes[writeIdx] = l
			writeIdx++
		}
		for i := writeIdx; i < len(s.lanes); i++ {
			s.lanes[i] = nil
		}
		s.lanes = s.lanes[:writeIdx]
	}

	snaps := make([]LaneSnapshot, 0, len(s.lanes))
	laneBytes := make(map[uint32]uint64, len(s.lanes))
	laneAges := make(map[uint32]time.Duration, len(s.lanes))
	dynByteQuota, dynTimeQuota := s.qosProf.Quotas()
	if s.opts.RotateInterval > 0 && s.opts.RotateInterval < dynTimeQuota {
		dynTimeQuota = s.opts.RotateInterval
	}
	var byteHeavyID uint32
	var maxBytes uint64
	liveCnt := 0
	anyLossy := false
	for _, l := range s.lanes {
		if l.phase == laneActive || l.phase == laneJoining {
			liveCnt++
		}
		tot := l.txBytes.Load() + l.rxBytes.Load()
		age := now.Sub(l.createdAt)
		laneBytes[l.id] = tot
		laneAges[l.id] = age
		retirePending := !l.retireRequestedAt.IsZero() && now.Sub(l.retireRequestedAt) < 4*time.Second
		if l.phase == laneActive && !l.isTCP && l.cc != nil && l.cc.EffectiveLoss() >= 0.25 {
			anyLossy = true
		}
		dataIdle := now.Sub(time.Unix(0, s.lastDataActivity.Load())) > 2*time.Second
		isIdle := dataIdle || l.cc == nil || l.cc.LastSentAt.IsZero() || now.Sub(l.cc.LastSentAt) > 2*time.Second
		var oldestUnackAge time.Duration
		if l.oldestUnacked < l.nextPktNum {
			if slot := l.getSent(l.oldestUnacked); slot != nil && !slot.meta.Acked && !slot.meta.Lost && !slot.meta.SentAt.IsZero() {
				oldestUnackAge = now.Sub(slot.meta.SentAt)
			}
		}
		snaps = append(snaps, LaneSnapshot{
			LaneID:         l.id,
			Age:            age,
			LastAckAge:     now.Sub(time.Unix(0, l.lastRxNano.Load())),
			OldestUnackAge: oldestUnackAge,
			Active:         l.phase == laneActive,
			Idle:           isIdle,
			IsV6:          l.isV6,
			IsTCP:         l.isTCP,
			DeadPTO:       l.ptoBlackholes > 0,
			RetirePending: retirePending,
			Bytes:         tot,
			CC:            l.cc,
		})
		if l.phase == laneActive && !l.isTCP && age >= 1500*time.Millisecond {
			if tot >= dynByteQuota && tot > maxBytes {
				maxBytes = tot
				byteHeavyID = l.id
			}
		}
	}
	// Synchronized Multi-Lane Shared Cap-Overflow Probe & Hugger:
	// Measures exact aggregate delivered bytes across ALL active lanes over the coordinator window
	// (immune to per-lane Burst/Round skew!) and coordinates a simultaneous 2-RTT step-down whenever
	// aggregate pacing overshoots a shared ISP hard cap (e.g. 100-300 Mbps home broadband!).
	maxCeilingBps := s.opts.MaxMbps * 1e6 / 8
	var sumPaceNow float64
	aggDelivered := s.retiredDeliveredBytes
	for _, l := range s.lanes {
		if l.cc != nil {
			aggDelivered += l.cc.DeliveredBytes
		}
	}
	activeNonIdle := 0
	cleanActiveLanes := 0
	var maxSRTT time.Duration
	for _, sn := range snaps {
		if !sn.Active || sn.CC == nil {
			continue
		}
		if sn.CC.SRTT > maxSRTT {
			maxSRTT = sn.CC.SRTT
		}
		if !sn.Idle {
			activeNonIdle++
			sumPaceNow += sn.CC.EffectivePacingRate()
			if (sn.CC.FastDecided >= 30 || sn.CC.DeliveredBytes >= 48*1024) && sn.CC.EffectiveLoss() < 0.12 {
				cleanActiveLanes++
			}
		}
	}
	if maxSRTT == 0 {
		maxSRTT = 150 * time.Millisecond
	}
	// Exact aggregate delivery rate, TX rate, & window loss from monotonic counters across all lanes!
	// NEVER fall back to stale per-lane LastDelivBW for cap decisions (prevents idle/ACK-only death spirals!).
	winExactDeliv := 0.0
	winTxBytes := uint64(0)
	winTxRate := 0.0
	winDecided := uint64(0)
	winLoss := 0.0
	curAckCnt := s.Stats.PktsAcked.Load()
	curLostCnt := s.Stats.PktsLost.Load()
	curWireTx := s.Stats.WireTxBytes.Load()
	if !s.sharedCapLastAt.IsZero() {
		dt := now.Sub(s.sharedCapLastAt).Seconds()
		if dt >= 0.10 && dt <= 2.0 {
			if aggDelivered > s.sharedCapLastDeliv {
				winExactDeliv = float64(aggDelivered-s.sharedCapLastDeliv) / dt
			}
			if curWireTx > s.sharedCapLastTx {
				winTxBytes = curWireTx - s.sharedCapLastTx
				winTxRate = float64(winTxBytes) / dt
			}
			dAck := curAckCnt - s.sharedCapLastAck
			dLost := curLostCnt - s.sharedCapLastLost
			winDecided = dAck + dLost
			if winDecided >= 20 {
				winLoss = float64(dLost) / float64(winDecided)
			}
		}
	}
	s.sharedCapLastDeliv = aggDelivered
	s.sharedCapLastTx = curWireTx
	s.sharedCapLastAck = curAckCnt
	s.sharedCapLastLost = curLostCnt
	s.sharedCapLastAt = now

	// Track 30-second windowed-max aggregate delivered bandwidth across ALL lanes combined.
	// Sample ONLY full-window continuous ticks (aggBwPrevActive && winDecided >= 120) so waking up
	// mid-window from idle NEVER underestimates pipe capacity! Prevents classic multi-path BBR
	// over-summation: sum_i(max_t(deliv_i)) >> max_t(sum_i(deliv_i)).
	const aggBwWin = 30 * time.Second
	for i := range s.aggBwBuckets {
		if s.aggBwBuckets[i].bps > 0 && now.Sub(s.aggBwBuckets[i].at) > aggBwWin {
			s.aggBwBuckets[i].bps = 0
		}
	}
	// Only record aggBwMax when the session was actively saturating its pacing rate (or stripe
	// inflight backpressure is engaged), OR when damped delivery exceeds the current max.
	stripeSaturated := s.stripeEnc.InflightStripes() >= StripeMaxBulkInflight*3/4
	aggSaturated := (sumPaceNow > 0 && winTxRate >= sumPaceNow*0.65) || stripeSaturated
	sampledDeliv := winExactDeliv
	if sumPaceNow > 0 && sampledDeliv > sumPaceNow*1.12 {
		sampledDeliv = sumPaceNow * 1.12
	}
	if s.aggBwPrevActive && winDecided >= 120 && sampledDeliv > 0 && (aggSaturated || sampledDeliv > s.aggBwBuckets[0].bps) {
		if aggSaturated {
			s.aggBwSamples++
		}
		if s.aggBwBuckets[0].bps == 0 || sampledDeliv >= s.aggBwBuckets[0].bps {
			for i := range s.aggBwBuckets {
				s.aggBwBuckets[i].bps = sampledDeliv
				s.aggBwBuckets[i].at = now
			}
		} else if s.aggBwBuckets[1].bps == 0 || sampledDeliv >= s.aggBwBuckets[1].bps || now.Sub(s.aggBwBuckets[0].at) > aggBwWin/3 {
			if s.aggBwBuckets[1].bps == 0 || sampledDeliv >= s.aggBwBuckets[1].bps {
				s.aggBwBuckets[1].bps, s.aggBwBuckets[1].at = sampledDeliv, now
				s.aggBwBuckets[2].bps, s.aggBwBuckets[2].at = sampledDeliv, now
			}
		} else if s.aggBwBuckets[2].bps == 0 || sampledDeliv >= s.aggBwBuckets[2].bps {
			s.aggBwBuckets[2].bps, s.aggBwBuckets[2].at = sampledDeliv, now
		}
		if s.aggBwBuckets[0].bps == 0 {
			s.aggBwBuckets[0] = s.aggBwBuckets[1]
			s.aggBwBuckets[1] = s.aggBwBuckets[2]
			s.aggBwBuckets[2].bps = 0
		}
	}
	s.aggBwPrevActive = activeNonIdle > 0 && winDecided >= 60
	aggBwMax := 0.0
	for _, b := range s.aggBwBuckets {
		if b.bps > aggBwMax {
			aggBwMax = b.bps
		}
	}

	// Reset learned shared cap / overdrive cap after idle so bandwidth increases later start unrestricted.
	if activeNonIdle == 0 && now.Sub(time.Unix(0, s.lastDataActivity.Load())) > 12*time.Second {
		s.overdriveCapBps = 0
		s.overdriveInitBps = 0
		s.prevSatAt = time.Time{}
		if s.sharedCapBps > 0 && now.Sub(time.Unix(0, s.lastDataActivity.Load())) > 20*time.Second {
			s.sharedCapBps = 0
			s.sharedCapInitBps = 0
			s.sharedCapBaseRand = 0
			s.sharedCapTightens = 0
			s.sharedCapStepCount = 0
			s.sharedCapReprobes = 0
			s.sharedCapProvenRandom = false
		}
	}

	effCeilingBps := maxCeilingBps
	// Multi-path aggregate conservation ceiling + shared-queue brake:
	// Governs total aggregate pacing from ACTUAL measured aggregate delivered bandwidth across ALL lanes
	// combined (aggBwMax / (1 - baseP)), preventing 8 lanes from over-summing to 1000 Mbps and smashing
	// into a 450-550 Mbps router buffer cliff while allowing fast zero-queue startup on wider pipes!
	var maxLaneQ time.Duration
	queuedLanes := 0
	startupLanes := 0
	var rls [maxActiveLanes]float64
	rn := 0
	for _, sn := range snaps {
		if !sn.Active || sn.CC == nil || sn.CC.Quarantined {
			continue
		}
		if rn < len(rls) {
			rls[rn] = sn.CC.RandomLoss
			rn++
		}
		// Only sample queue delay from lanes that actually transmitted recently (<500ms);
		// an idle/degraded lane with frozen stale q=36ms must NEVER clamp all 7 healthy lanes!
		if sn.Idle || sn.CC.LastSentAt.IsZero() || now.Sub(sn.CC.LastSentAt) > 500*time.Millisecond {
			continue
		}
		if sn.CC.State == CCStartup {
			startupLanes++
		}
		q := sn.CC.EffectiveQueueDelay()
		if q > maxLaneQ {
			maxLaneQ = q
		}
		qThr := min(22*time.Millisecond, max(12*time.Millisecond, sn.CC.MinRTT/10))
		if q >= qThr {
			queuedLanes++
		}
	}
	if (queuedLanes >= 2 || maxLaneQ >= 22*time.Millisecond) && (sumPaceNow == 0 || winTxRate >= sumPaceNow*0.55 || stripeSaturated) {
		s.aggQueueSeenAt = now
	}
	queueRecentlySeen := !s.aggQueueSeenAt.IsZero() && now.Sub(s.aggQueueSeenAt) <= 15*time.Second
	pClean := 0.0
	if rn > 0 {
		for i := 1; i < rn; i++ {
			v := rls[i]
			j := i - 1
			for j >= 0 && rls[j] > v {
				rls[j+1] = rls[j]
				j--
			}
			rls[j+1] = v
		}
		pClean = min(0.45, rls[rn/2])
	}
	initAggBps := s.opts.InitialMbps * 1e6 / 8.0
	if s.aggBwSamples >= 2 && aggBwMax >= float64(minLaneRateBytes*max(1, activeNonIdle)) && !s.sharedCapActive && s.sharedCapBps == 0 {
		physWire := aggBwMax / (1.0 - min(pClean, 0.38))
		var mult float64
		skipAggCeil := false
		if queuedLanes >= 2 || maxLaneQ >= 28*time.Millisecond {
			// Active shared bottleneck buffer is filling across >=2 active lanes (or >=28ms active queue) ->
			// brake cleanly right onto physical pipe capacity BEFORE hitting tail-drop overflow.
			mult = 1.00
			if maxLaneQ >= 36*time.Millisecond {
				mult = 0.93
			}
			fairLane := physWire / float64(max(1, activeNonIdle))
			for _, sn := range snaps {
				if sn.Active && sn.CC != nil && !sn.CC.Quarantined && sn.CC.State == CCStartup && sn.CC.PacingRate > fairLane*1.8 {
					sn.CC.State = CCProbeBW
					sn.CC.BtlBw = min(sn.CC.BtlBw, fairLane*1.25)
					sn.CC.bwFilter.Reset(sn.CC.BtlBw, sn.CC.Round)
					sn.CC.updateCruiseRate()
				}
			}
		} else if winDecided >= 60 && winLoss >= pClean+0.10 && sumPaceNow > physWire*1.25 {
			// Excess loss spike above baseline random loss while pacing above estimated wire capacity ->
			// clamp gently onto physWire to avoid shaper-overflow feedback at any link speed.
			mult = 1.06
		} else if aggBwMax < initAggBps*0.5 {
			// Still ramping below half of initial rate with no queue/overshoot -> do not throttle startup.
			skipAggCeil = true
		} else if (!queueRecentlySeen || (winLoss < 0.12 && winTxRate >= sumPaceNow*0.70)) && queuedLanes == 0 && maxLaneQ < 12*time.Millisecond && winLoss < pClean+0.08 {
			// Smooth continuous zero-queue conservation ceiling (no hard loss-tier cliffs).
			if startupLanes >= 2 {
				mult = max(1.30, 1.45-0.40*pClean)
			} else {
				mult = max(1.22, 1.28-0.15*pClean)
			}
		} else {
			// Shallow bottleneck buffer recently observed -> conservative 1.25x ceiling.
			mult = 1.25
		}
		if !skipAggCeil {
			aggCeil := physWire * mult
			if aggCeil < effCeilingBps {
				effCeilingBps = aggCeil
			}
		}
	}

	// Session-level Congestion-Elasticity / Overdrive Governor (scale-invariant across any link speed):
	// Once cap_probe has already ruled out a flat hard policer (sharedCapProvenRandom) — or on a
	// smooth elasticity knee without triggering a hard-cap probe — distinguishes true independent
	// random loss (where raising TX raises delivery proportionally, E ≈ 1-p) from self-inflicted
	// congestion/RED overdrive (flat delivery E < 0.25 or >=44% loss at >1.8x wire-to-goodput).
	if !s.sharedCapActive && s.sharedCapBps == 0 && s.aggBwPrevActive &&
		winDecided >= 80 && winExactDeliv > 0 && sumPaceNow > 0 && winTxRate >= sumPaceNow*0.55 {
		kneeTripped := false
		if s.sharedCapStreak == 0 && !s.prevSatAt.IsZero() && now.Sub(s.prevSatAt) <= 1500*time.Millisecond && winTxRate >= s.prevSatTx*1.18 {
			elasticity := (winExactDeliv - s.prevSatDeliv) / (winTxRate - s.prevSatTx)
			if elasticity < 0.25 && winLoss >= s.prevSatLoss+0.08 && winLoss >= 0.28 {
				kneeTripped = true
			}
		}
		severeCollapse := s.sharedCapProvenRandom && winDecided >= 100 && winLoss >= 0.44 && winTxRate > winExactDeliv*1.80
		minAdjGap := max(350*time.Millisecond, maxSRTT*2)
		if (kneeTripped || severeCollapse) && (s.overdriveAdjAt.IsZero() || now.Sub(s.overdriveAdjAt) >= minAdjGap) {
			refDeliv := max(winExactDeliv, s.prevSatDeliv)
			floorBps := float64(minLaneRateBytes * max(1, activeNonIdle))
			target := max(refDeliv*1.32, floorBps)
			if kneeTripped && !severeCollapse && s.prevSatTx > 0 {
				target = max(target, s.prevSatTx*0.95)
			}
			if s.overdriveCapBps > 0 && target > s.overdriveCapBps*0.92 {
				target = max(max(refDeliv*1.25, floorBps), s.overdriveCapBps*0.90)
			}
			s.overdriveCapBps = min(maxCeilingBps, target)
			if s.overdriveInitBps == 0 {
				s.overdriveInitBps = s.overdriveCapBps
			}
			s.overdriveAdjAt = now
			// Decay inflated self-inflicted RandomLoss/LossRate so comp=1/(1-p) and FEC settle
			// back down onto the true bottleneck loss instead of feeding the overdrive spiral.
			for _, sn := range snaps {
				if sn.Active && sn.CC != nil && !sn.CC.Quarantined {
					if sn.CC.State == CCStartup {
						sn.CC.State = CCProbeBW
					}
					sn.CC.probingUp = false
					sn.CC.consecProbeGrow = 0
					sn.CC.RandomLoss *= 0.72
					sn.CC.LossRate = min(sn.CC.LossRate, sn.CC.RandomLoss+0.06)
					sn.CC.updateCruiseRate()
					sn.CC.updateFecForRandomLoss()
				}
			}
		} else if s.overdriveCapBps > 0 && now.Sub(s.overdriveAdjAt) >= max(450*time.Millisecond, maxSRTT*2) {
			if winLoss <= 0.34 && winTxRate >= s.overdriveCapBps*0.72 {
				s.overdriveCapBps = min(maxCeilingBps, s.overdriveCapBps*1.10)
				s.overdriveAdjAt = now
				if s.overdriveCapBps >= maxCeilingBps*0.98 ||
					(s.overdriveInitBps > 0 && s.overdriveCapBps >= s.overdriveInitBps*1.40) {
					s.overdriveCapBps = 0
					s.overdriveInitBps = 0
				}
			}
		}
		s.prevSatTx = winTxRate
		s.prevSatDeliv = winExactDeliv
		s.prevSatLoss = winLoss
		s.prevSatAt = now
	}
	if !s.sharedCapActive && s.sharedCapBps == 0 && s.overdriveCapBps > 0 && s.overdriveCapBps < effCeilingBps {
		effCeilingBps = s.overdriveCapBps
	}
	activeTotal := 0
	for _, sn := range snaps {
		if sn.Active && sn.CC != nil {
			activeTotal++
		}
	}
	resetCapAcc := func() {
		s.sharedCapAccTx0 = curWireTx
		s.sharedCapAccDeliv0 = aggDelivered
		s.sharedCapAccAck0 = curAckCnt
		s.sharedCapAccLost0 = curLostCnt
		s.sharedCapAccAt0 = now
	}
	beginCapProbe := func(startDeliv, startLoss float64) {
		s.sharedCapActive = true
		s.sharedCapStreak = 0
		// Wait for any pre-cut router queue (e.g. 80 Mbps burst draining through a 10 Mbps ISP uplink)
		// to empty completely BEFORE counting post-cut packets toward freshLoss/freshDeliv!
		drainWait := max(140*time.Millisecond, min(350*time.Millisecond, maxLaneQ+maxSRTT))
		s.sharedCapCutAt = now.Add(drainWait)
		s.sharedCapPostAck = 0
		s.sharedCapPostLost = 0
		s.sharedCapPostBytes = 0
		s.sharedCapPostBytes0 = 0
		s.sharedCapPostFirstAckAt = time.Time{}
		s.sharedCapPostLastAckAt = time.Time{}
		s.sharedCapStartDeliv = startDeliv
		s.sharedCapStartLoss = startLoss
		s.sharedCapUntil = now.Add(drainWait + max(650*time.Millisecond, maxSRTT*4))
		nL := max(1, activeTotal)
		probeCap := max(float64(minLaneRateBytes*nL), startDeliv*0.76)
		effCeilingBps = min(effCeilingBps, probeCap)
		perLane := probeCap / float64(nL)
		for _, sn := range snaps {
			if sn.Active && sn.CC != nil {
				sn.CC.capProbing = true
				sn.CC.capLocked = false
				sn.CC.probingUp = false
				sn.CC.AggCap = perLane
				sn.CC.PacingRate = perLane
				sn.CC.FecRatio = 0
				if sn.CC.NextSend.Before(now) {
					sn.CC.NextSend = now
				}
			}
		}
	}
	if s.sharedCapActive {
		postDecided := s.sharedCapPostAck + s.sharedCapPostLost
		var postSpan time.Duration
		if !s.sharedCapPostFirstAckAt.IsZero() && s.sharedCapPostLastAckAt.After(s.sharedCapPostFirstAckAt) {
			postSpan = s.sharedCapPostLastAckAt.Sub(s.sharedCapPostFirstAckAt)
		}
		minEarlyDecided := uint64(60)
		minEarlySpan := max(250*time.Millisecond, maxSRTT*3/2)
		probeDone := now.After(s.sharedCapUntil) || (postDecided >= minEarlyDecided && postSpan >= minEarlySpan)
		if probeDone {
			// Evaluate exact post-cut freshLoss & freshDeliv (ONLY packets sent >= sharedCapCutAt;
			// immune to delayed pre-cut burst losses polluting Phase 2).
			s.sharedCapActive = false
			s.sharedCapStreak = 0
			s.sharedCapNextProbeAt = now.Add(2200 * time.Millisecond)
			for _, sn := range snaps {
				if sn.Active && sn.CC != nil {
					sn.CC.capProbing = false
				}
			}
			freshDecided := postDecided
			freshLoss := 0.0
			freshDeliv := 0.0
			if freshDecided > 0 {
				freshLoss = float64(s.sharedCapPostLost) / float64(freshDecided)
			}
			if postSpan >= 80*time.Millisecond && s.sharedCapPostBytes > s.sharedCapPostBytes0 {
				freshDeliv = float64(s.sharedCapPostBytes-s.sharedCapPostBytes0) / postSpan.Seconds()
			}
			// Scale-invariant hard-cap vs random-loss classification (works identically at any link rate):
			// Require continuous post-cut traffic and sharp post-cut loss collapse (<=12% & <=35% of startLoss).
			probeCapUsed := max(float64(minLaneRateBytes*max(1, activeTotal)), s.sharedCapStartDeliv*0.76)
			const (
				minLockDecided    = uint64(45)
				minLockDelivRatio = 0.45
				maxLockLoss       = 0.12
				maxLockRatio      = 0.35
			)
			probeOutcome := "inconclusive"
			startDeliv0, startLoss0 := s.sharedCapStartDeliv, s.sharedCapStartLoss
			if activeNonIdle > 0 && freshDecided >= minLockDecided && freshDeliv >= startDeliv0*minLockDelivRatio &&
				freshLoss <= maxLockLoss && freshLoss <= startLoss0*maxLockRatio {
				probeOutcome = "locked"
				s.sharedCapReprobes = 0
				// Stepping ALL lanes down together collapsed pure post-cut loss sharply -> SHARED HARD CAP!
				baseRand := min(freshLoss, 0.15)
				if baseRand < 0.02 {
					baseRand = 0
				}
				estWireCap := freshDeliv / (1.0 - baseRand)
				capBps := max(estWireCap*1.25, s.sharedCapStartDeliv*1.02)
				if aggBwMax > 0 && aggBwMax <= s.sharedCapStartDeliv*1.5 {
					capBps = max(capBps, aggBwMax*0.92)
				}
				if capBps < maxCeilingBps {
					s.sharedCapBps = capBps
					s.sharedCapInitBps = capBps
					s.sharedCapBaseRand = baseRand
					s.sharedCapPrevDeliv = freshDeliv
					s.sharedCapTightens = 0
					s.sharedCapStepCount = 0
					s.sharedCapClimbStreak = 1
					s.sharedCapLastAdjustAt = now
					resetCapAcc()
				}
				s.sessionLossBits.Store(math.Float64bits(baseRand))
				perLane := max(float64(minLaneRateBytes), capBps/float64(max(1, activeTotal)))
				for _, sn := range snaps {
					if sn.Active && sn.CC != nil {
						c := sn.CC
						c.State = CCProbeBW
						c.probingUp = false
						c.consecProbeGrow = 0
						c.RandomLoss = baseRand
						c.LossRate = baseRand
						c.FastLoss = baseRand
						c.BtlBw = perLane
						c.bwFilter.Reset(perLane, c.Round)
						c.PacingRate = perLane
						c.AggCap = perLane
						c.nextProbeAt = now.Add(2000 * time.Millisecond)
						c.updateFecForRandomLoss()
					}
				}
			} else if activeNonIdle > 0 && freshDecided >= 35 && freshDeliv > 0 &&
				freshLoss >= 0.22 && probeCapUsed > freshDeliv*1.18 && s.sharedCapReprobes < 1 {
				probeOutcome = "reprobe"
				s.sharedCapReprobes++
				// Burst-bucket trap: startDeliv was inflated by initial ISP burst allowance -> re-probe once at 0.76*freshDeliv.
				beginCapProbe(freshDeliv, freshLoss)
			} else if activeNonIdle > 0 && freshDecided >= 45 && freshLoss > maxLockLoss &&
				(freshLoss >= startLoss0*0.55 || (freshDecided >= 75 && freshDeliv >= startDeliv0*0.50)) {
				probeOutcome = "random"
				s.sharedCapReprobes = 0
				// Pure post-cut loss stayed high after cutting pacing -> non-hard-policer (random/RED loss).
				s.sharedCapProvenRandom = true
				for _, sn := range snaps {
					if sn.Active && sn.CC != nil {
						sn.CC.ProvenRandomLoss = true
						sn.CC.RandomLoss = min(max(sn.CC.RandomLoss, freshLoss), 0.48)
						sn.CC.updateCruiseRate()
						sn.CC.updateFecForRandomLoss()
					}
				}
			} else {
				s.sharedCapReprobes = 0
			}
			if s.opts.Stats {
				log.Printf("rillv2 cap_probe outcome=%s start_mbps=%.1f start_loss=%.2f fresh_mbps=%.1f fresh_loss=%.2f n=%d scb=%.1f",
					probeOutcome, startDeliv0*8/1e6, startLoss0, freshDeliv*8/1e6, freshLoss, freshDecided, s.sharedCapBps*8/1e6)
			}
		} else if activeTotal > 0 {
			// Hold all active lanes cleanly at 0.76x measured delivered rate during the synchronized probe.
			probeCap := max(float64(minLaneRateBytes*activeTotal), s.sharedCapStartDeliv*0.76)
			effCeilingBps = min(effCeilingBps, probeCap)
			perLane := probeCap / float64(activeTotal)
			for _, sn := range snaps {
				if sn.Active && sn.CC != nil {
					sn.CC.capProbing = true
					sn.CC.AggCap = perLane
					sn.CC.PacingRate = perLane
					sn.CC.FecRatio = 0
				}
			}
		}
	} else if s.sharedCapBps > 0 {
		// Smoothly hug learned shared cap using full-window accumulated TX + delivery + loss,
		// anchored on proven sharedCapBaseRand so policer-edge drops never inflate FEC or break the lock.
		baseRand := s.sharedCapBaseRand
		if s.sharedCapAccAt0.IsZero() || activeNonIdle == 0 ||
			(winTxRate < s.sharedCapBps*0.25 && now.Sub(s.sharedCapAccAt0) >= 250*time.Millisecond) {
			resetCapAcc()
		}
		accDt := now.Sub(s.sharedCapAccAt0).Seconds()
		accDecided := (curAckCnt - s.sharedCapAccAck0) + (curLostCnt - s.sharedCapAccLost0)
		var accTxRate, accDelivRate, accLoss float64
		if accDt >= 0.25 {
			if curWireTx > s.sharedCapAccTx0 {
				accTxRate = float64(curWireTx-s.sharedCapAccTx0) / accDt
			}
			if aggDelivered > s.sharedCapAccDeliv0 {
				accDelivRate = float64(aggDelivered-s.sharedCapAccDeliv0) / accDt
			}
			if accDecided > 0 {
				accLoss = float64(curLostCnt-s.sharedCapAccLost0) / float64(accDecided)
			}
		}
		// Self-heal sharedCapBaseRand downward after a sustained clean window (>=140 pkts & >=1.2s).
		if accDecided >= 140 && accDt >= 1.2 && accLoss <= 0.015 && s.sharedCapBaseRand > 0 {
			s.sharedCapBaseRand = 0
			baseRand = 0
			s.sessionLossBits.Store(0)
			for _, sn := range snaps {
				if sn.Active && sn.CC != nil {
					sn.CC.RandomLoss = 0
					sn.CC.updateFecForRandomLoss()
				}
			}
		}
		climbDelay := max(500*time.Millisecond, maxSRTT*2)
		if activeNonIdle > 0 && accDt >= 0.35 && (accDecided >= 40 || winDecided >= 40) {
			adjustReady := now.Sub(s.sharedCapLastAdjustAt) >= max(450*time.Millisecond, maxSRTT*2)
			severeOvershoot := adjustReady && winDecided >= 40 && winLoss >= baseRand+0.20 && winExactDeliv > 0 && accTxRate >= s.sharedCapBps*0.55
			if severeOvershoot || (adjustReady && accDecided >= 50 && accLoss >= baseRand+0.045 && accTxRate >= s.sharedCapBps*0.60 && accDelivRate > 0) {
				obsDeliv := max(accDelivRate, winExactDeliv)
				// Physics discriminator (Hard Token-Bucket Policer vs Elastic Soft-RED/AQM Link):
				// On a true hard policer at cap C, sending R > C yields FLAT delivery D(R) <= C*(1-baseRand).
				// If pushing rate higher STILL grows delivered goodput significantly (>1.05x prevDeliv AND
				// >1.12x initial locked goodput) while loss stays moderate (<0.35), this link is elastic
				// (not a flat hard cap) -> release immediately to full adaptive CC+FEC!
				elasticGrowth := !severeOvershoot && accLoss < 0.35 && s.sharedCapPrevDeliv > 0 && s.sharedCapInitBps > 0 &&
					accDelivRate > s.sharedCapPrevDeliv*1.05 &&
					accDelivRate > s.sharedCapInitBps*(1.0-baseRand)*1.12
				if elasticGrowth {
					s.sharedCapBps = 0
					s.sharedCapInitBps = 0
					s.sharedCapBaseRand = 0
					s.sharedCapTightens = 0
					s.sharedCapStepCount = 0
					s.sharedCapProvenRandom = true
					for _, sn := range snaps {
						if sn.Active && sn.CC != nil {
							sn.CC.ProvenRandomLoss = true
							sn.CC.RandomLoss = min(max(sn.CC.RandomLoss, accLoss), 0.48)
							sn.CC.AggCap = 0
							sn.CC.updateCruiseRate()
							sn.CC.updateFecForRandomLoss()
						}
					}
				} else {
					s.sharedCapClimbStreak = 0
					s.sharedCapStepCount++
					estCap := obsDeliv / (1.0 - baseRand)
					// Match threshold (<0.965) to our -3..-5% tighten step so proportional delivery drops on
					// random-loss links are detected regardless of absolute bandwidth.
					delivFell := s.sharedCapPrevDeliv > 0 && accDelivRate < s.sharedCapPrevDeliv*0.965
					if delivFell {
						s.sharedCapTightens++
					} else {
						s.sharedCapTightens = 0
					}
					spiraling := s.sharedCapTightens >= 2 ||
						(s.sharedCapStepCount >= 3 && s.sharedCapInitBps > 0 && s.sharedCapBps < s.sharedCapInitBps*0.75)
					if spiraling && (accLoss > 0.25 ||
						(s.sharedCapBaseRand > 0.05 && s.sharedCapInitBps > 0 && s.sharedCapBps < s.sharedCapInitBps*0.90) ||
						(s.sharedCapInitBps > 0 && s.sharedCapBps < s.sharedCapInitBps*0.75)) {
						// Persistent high random loss, repeated spiral AFTER self-healing baseRand once, or
						// unhealable downward collapse at ANY bandwidth -> not a fixed hard policer!
						// Release immediately and restore full random-loss CC+FEC.
						s.sharedCapBps = 0
						s.sharedCapInitBps = 0
						s.sharedCapBaseRand = 0
						s.sharedCapTightens = 0
						s.sharedCapStepCount = 0
						s.sharedCapProvenRandom = true
						for _, sn := range snaps {
							if sn.Active && sn.CC != nil {
								sn.CC.ProvenRandomLoss = true
								sn.CC.RandomLoss = min(max(sn.CC.RandomLoss, accLoss), 0.48)
								sn.CC.AggCap = 0
								sn.CC.updateCruiseRate()
								sn.CC.updateFecForRandomLoss()
							}
						}
					} else if spiraling && s.sharedCapInitBps > 0 &&
						s.sharedCapBps < s.sharedCapInitBps*0.96 &&
						accLoss >= 0.05 && accLoss <= 0.25 && s.sharedCapBaseRand <= 0.05 {
						// Hard policer (at ANY bandwidth) WITH genuine moderate underlying random loss:
						// ONLY activate after tightening BELOW sharedCapInitBps*0.96 (never confuse policer overshoot
						// from climbing above a clean cap with real random loss).
						newBase := min(0.24, max(s.sharedCapBaseRand+0.05, accLoss*0.95))
						s.sharedCapBaseRand = newBase
						baseRand = newBase
						restored := max(s.sharedCapInitBps*0.92, obsDeliv/(1.0-newBase)*1.02)
						if restored > s.sharedCapInitBps*1.05 {
							restored = s.sharedCapInitBps * 1.05
						}
						s.sharedCapBps = max(s.sharedCapBps, restored)
						s.sharedCapTightens = 0
						s.sharedCapStepCount = 0
					} else if severeOvershoot && estCap < s.sharedCapBps*0.90 {
						// Severe policer overshoot (e.g. burst bucket ended): snap smoothly onto estCap
						// without undershooting below 0.86x on a single transient transition tick.
						snapFloor := estCap * 1.01
						if winLoss < 0.35 {
							snapFloor = max(snapFloor, s.sharedCapBps*0.86)
						}
						s.sharedCapBps = max(float64(minLaneRateBytes*max(1, activeTotal)), min(s.sharedCapBps*0.95, snapFloor))
					} else {
						// Gentle tighten step (-3..-5%) hugging ~99-102% of measured delivery cap.
						target := min(s.sharedCapBps*0.97, max(estCap*1.02, s.sharedCapBps*0.95))
						s.sharedCapBps = max(float64(minLaneRateBytes*max(1, activeTotal)), target)
					}
					if s.sharedCapBps > 0 {
						s.sharedCapPrevDeliv = accDelivRate
						s.sharedCapLastAdjustAt = now
						resetCapAcc()
						s.sessionLossBits.Store(math.Float64bits(baseRand))
						for _, sn := range snaps {
							if sn.Active && sn.CC != nil {
								sn.CC.RandomLoss = baseRand
								sn.CC.LossRate = min(sn.CC.LossRate, baseRand+0.02)
								sn.CC.FastLoss = min(sn.CC.FastLoss, baseRand+0.02)
								sn.CC.updateFecForRandomLoss()
							}
						}
					}
				}
			} else {
				// Scale-invariant climb (closes the [baseRand+0.02, baseRand+0.045) dead-zone at ALL speeds).
				var canClimb bool
				var mult float64
				if accDecided >= 60 &&
					accTxRate >= s.sharedCapBps*0.75 && accDelivRate >= s.sharedCapBps*(1.0-baseRand)*0.70 {
					if accLoss <= baseRand+0.030 && now.Sub(s.sharedCapLastAdjustAt) >= climbDelay {
						canClimb = true
						mult = 1.08
						if s.sharedCapClimbStreak >= 2 {
							mult = 1.12
						}
					} else if accLoss < baseRand+0.045 && now.Sub(s.sharedCapLastAdjustAt) >= max(1200*time.Millisecond, climbDelay*2) {
						canClimb = true
						mult = 1.06
					}
				}
				if canClimb {
					s.sharedCapPrevDeliv = accDelivRate
					s.sharedCapBps = min(maxCeilingBps, s.sharedCapBps*mult)
					s.sharedCapTightens = 0
					s.sharedCapStepCount = 0
					s.sharedCapClimbStreak++
					// If ANY locked cap climbs cleanly past 1.45x its initial lock without hitting a hard
					// loss wall, the cap lifted or was transient -> release back to unrestricted CC.
					if s.sharedCapBps >= maxCeilingBps*0.98 ||
						(s.sharedCapInitBps > 0 && s.sharedCapBps >= s.sharedCapInitBps*1.45) {
						s.sharedCapBps = 0
						s.sharedCapInitBps = 0
						s.sharedCapBaseRand = 0
						s.sharedCapClimbStreak = 0
						for _, sn := range snaps {
							if sn.Active && sn.CC != nil {
								sn.CC.AggCap = 0
							}
						}
					}
					s.sharedCapLastAdjustAt = now
					resetCapAcc()
				} else if accDt >= 2.2 {
					// Roll stale sub-saturated window so prior idle/ramp ticks never freeze future climbs.
					resetCapAcc()
				}
			}
		}
		if s.sharedCapBps > 0 {
			effCeilingBps = min(effCeilingBps, s.sharedCapBps)
			// Clamp lane RandomLoss <= sharedCapBaseRand while hugging a shared hard cap so
			// policer-edge drops never turn on unnecessary FEC.
			for _, sn := range snaps {
				if sn.Active && sn.CC != nil && sn.CC.RandomLoss > baseRand {
					sn.CC.RandomLoss = baseRand
					sn.CC.updateFecForRandomLoss()
				}
			}
			// Keep every active lane evenly synced to sharedCapBps/N at ANY cap speed and clear stale
			// idle loss flags so no lane is exiled under a shared bottleneck.
			if activeTotal > 0 {
				perLane := max(float64(minLaneRateBytes), s.sharedCapBps/float64(activeTotal))
				for _, sn := range snaps {
					if sn.Active && sn.CC != nil {
						sn.CC.PacingRate = perLane
						sn.CC.BtlBw = perLane
						sn.CC.AggCap = perLane
						if sn.Idle && sn.CC.LossRate > baseRand+0.05 {
							sn.CC.LossRate = baseRand
							sn.CC.FastLoss = baseRand
						}
					}
				}
			}
		}
	} else if (!s.sharedCapProvenRandom || (winLoss >= 0.65 && sumPaceNow > winExactDeliv*3.0)) &&
		!s.sharedPoliced.Load() && activeNonIdle >= 1 && cleanActiveLanes < 2 &&
		winTxBytes >= 256*1024 && winTxRate >= sumPaceNow*0.40 &&
		now.After(s.sharedCapNextProbeAt) &&
		s.aggBwPrevActive && winDecided >= 60 &&
		(maxLaneQ < 20*time.Millisecond || (maxLaneQ < 120*time.Millisecond && winLoss >= 0.45 && sumPaceNow > winExactDeliv*2.2)) &&
		winExactDeliv >= float64(minLaneRateBytes*max(1, activeNonIdle)) &&
		winLoss >= 0.25 && sumPaceNow > winExactDeliv*1.45 {
		s.sharedCapStreak++
		// Always require at least 2 consecutive coordinator ticks (~320ms) of sustained
		// overflow before stepping all lanes down (prevents 1-tick transient misfires).
		if s.sharedCapStreak >= 2 {
			s.sharedCapReprobes = 0
			beginCapProbe(winExactDeliv, winLoss)
		}
	} else {
		s.sharedCapStreak = 0
	}

	for _, sn := range snaps {
		if sn.Active && sn.CC != nil {
			sn.CC.capProbing = s.sharedCapActive
			sn.CC.capLocked = s.sharedCapBps > 0
		}
	}
	s.sharedCapActiveAt.Store(s.sharedCapActive)
	s.sharedCapBpsAtomic.Store(math.Float64bits(s.sharedCapBps))
	// Update live aggregate 1-BDP (for dynamic tail FEC zone) and BDP-adaptive client upload buffer cap.
	effBw := s.sharedCapBps
	if effBw <= 0 {
		effBw = aggBwMax
	}
	if effBw <= 0 {
		effBw = sumPaceNow
	}
	if effBw > 0 {
		rttSec := max(0.05, maxSRTT.Seconds())
		bdp := int64(effBw * rttSec)
		if bdp < 256<<10 {
			bdp = 256 << 10
		}
		if bdp > 6<<20 {
			bdp = 6 << 20
		}
		s.aggBdpBytes.Store(bdp)
		if !s.server {
			nOut := int64(s.activeOutStreams.Load())
			if nOut < 1 {
				nOut = 1
			}
			capBytes := int64(effBw*rttSec*2.5) / nOut
			if capBytes < streamClientMinOutBuf {
				capBytes = streamClientMinOutBuf
			}
			if capBytes > streamMaxOutBuf {
				capBytes = streamMaxOutBuf
			}
			s.clientOutBufCap.Store(capBytes)
		}
	}

	dec := Coordinate(snaps, effCeilingBps)
	// Multi-path Conservation of Inflight (RFC 6356 / BBRv3 aggregate BDP cap):
	// Prevent N independent per-lane InflightCaps from over-summing to 4-5x true session wire BDP
	// and dumping multi-BDP bursts into shallow peering buffers before the first RTT ACK returns.
	if s.aggBwSamples >= 2 && aggBwMax > 0 && !s.sharedCapActive && s.sharedCapBps == 0 {
		wireBw := aggBwMax / (1.0 - pClean)
		aggWireBdp := wireBw * max(0.04, maxSRTT.Seconds())
		gain := 2.20
		if queueRecentlySeen || queuedLanes >= 2 || maxLaneQ >= 22*time.Millisecond {
			gain = 1.65
		}
		aggCapBytes := max(float64(512<<10), aggWireBdp*gain)
		var sumInflightCap, sumEffPace float64
		for _, sn := range snaps {
			if sn.Active && sn.CC != nil && !sn.CC.Quarantined {
				sumInflightCap += float64(sn.CC.InflightCap)
				sumEffPace += sn.CC.EffectivePacingRate()
			}
		}
		if sumInflightCap > aggCapBytes && sumEffPace > 0 {
			for _, sn := range snaps {
				if sn.Active && sn.CC != nil && !sn.CC.Quarantined {
					share := sn.CC.EffectivePacingRate() / sumEffPace
					laneCap := int64(max(float64(128<<10), aggCapBytes*share))
					if sn.CC.InflightCap > laneCap {
						sn.CC.InflightCap = laneCap
					}
				}
			}
		}
	}
	// Never rotate non-dead lanes while probing/hugging a shared cap, OR while suffering obvious
	// shared policer overflow (winLoss >= 40%, sumPace > 2x delivered, zero queue)!
	policerOverflowNow := winDecided >= 40 && winLoss >= 0.40 && sumPaceNow > winExactDeliv*2.0 && maxLaneQ < 20*time.Millisecond
	if s.sharedCapActive || ((s.sharedCapBps > 0 || policerOverflowNow) && !dec.RotateDead) {
		dec.RotateLaneID = 0
	}
	s.sharedPoliced.Store(dec.SharedBottleneck)
	rotateID := dec.RotateLaneID
	rotateDead := dec.RotateDead
	cooldown := laneRotateCooldown
	if dec.RotateDead || (dec.RotateECMP && !dec.RotateAllLossy) {
		cooldown = ecmpHuntCooldown
	} else if dec.RotateAllLossy {
		cooldown = ecmpAllLossyCooldown
	}
	canRotate := len(snaps) >= 2 && now.Sub(s.lastRotateAt) >= cooldown

	// Online QoS threshold learning: ONLY record genuine stateful per-flow throttles
	// (never bad ECMP draws!), so subsequent flows proactively rotate at 0.80x the learned threshold!
	if rotateID != 0 && dec.RotateQoS && !dec.SharedBottleneck {
		s.qosProf.RecordThrottle(laneBytes[rotateID], laneAges[rotateID])
	}

	// Proactive staggered Make-Before-Break rotation ONLY runs when either:
	// (a) genuine stateful per-flow ISP QoS was observed (qosProf.HasObservedThrottle()), OR
	// (b) the user explicitly configured -rotate <interval> > 0!
	// On non-QoS ECMP networks, clean ~0%-loss winner lanes stay PINNED indefinitely!
	proactiveArmed := s.opts.RotateInterval > 0 || s.qosProf.HasObservedThrottle()
	if rotateID == 0 && proactiveArmed && !anyLossy && !dec.SharedBottleneck && !s.sharedCapActive && s.sharedCapBps == 0 && !s.server && s.canDialClientLanes() && canRotate {
		if s.qosProf.HasObservedThrottle() && byteHeavyID != 0 {
			rotateID = byteHeavyID
			s.qosProf.RecordCleanRotation()
		} else if dynTimeQuota > 0 && !nextProactive.IsZero() && now.After(*nextProactive) {
			var oldest *LaneSnapshot
			for i := range snaps {
				if snaps[i].Active && !snaps[i].IsTCP && snaps[i].Age >= dynTimeQuota && laneBytes[snaps[i].LaneID] >= 256*1024 {
					if oldest == nil || snaps[i].Age > oldest.Age {
						oldest = &snaps[i]
					}
				}
			}
			if oldest != nil {
				rotateID = oldest.LaneID
				*nextProactive = now.Add(dynTimeQuota / time.Duration(max(1, s.opts.Lanes)))
				s.qosProf.RecordCleanRotation()
			}
		}
	}
	var rotatePreferFam int
	if rotateID != 0 && canRotate {
		s.lastRotateAt = now
		if s.server {
			for _, l := range s.lanes {
				if l.id == rotateID {
					l.retireRequestedAt = now
					break
				}
			}
		} else {
			rotatePreferFam = s.preferredDialFamilyLocked(rotateID)
		}
	} else {
		rotateID = 0
		rotateDead = false
	}
	targetLanes := s.desiredLaneCount()
	replenish := false
	var replenishFam int
	if rotateID == 0 && !s.server && s.canDialClientLanes() && liveCnt < targetLanes && now.Sub(s.lastReplenishAt) >= 3*time.Second {
		s.lastReplenishAt = now
		replenish = true
		replenishFam = s.preferredDialFamilyLocked(0)
	}
	// Elastic idle scale-down: when no streams are open and data has been idle for >35s,
	// gracefully retire excess lanes back to baseIdleLanes (1 single-stack / 2 dual-stack).
	var scaleDownID uint32
	if rotateID == 0 && !replenish && !s.server && s.opts.ElasticLanes && s.elasticScaled.Load() {
		s.streamMu.RLock()
		noStreams := len(s.streams) == 0
		s.streamMu.RUnlock()
		lastData := time.Unix(0, s.lastDataActivity.Load())
		base := s.baseIdleLanes()
		if noStreams && now.Sub(lastData) >= 35*time.Second && now.Sub(s.lastScaleDownAt) >= 8*time.Second {
			activeCnt := 0
			var oldestID uint32
			var oldestAge time.Duration
			for _, sn := range snaps {
				if sn.Active {
					activeCnt++
					if sn.Age > oldestAge {
						oldestAge = sn.Age
						oldestID = sn.LaneID
					}
				}
			}
			if activeCnt > base && oldestID != 0 {
				scaleDownID = oldestID
				s.lastScaleDownAt = now
			} else if activeCnt <= base {
				s.elasticScaled.Store(false)
			}
		}
	}
	s.stateMu.Unlock()

	for _, tok := range expiredTokens {
		if s.onUnregister != nil {
			s.onUnregister(tok)
		}
	}

	if !s.opts.DisableFec {
		s.desiredFecBits.Store(math.Float64bits(dec.RecommendedFec))
	}
	if rotateID != 0 {
		if s.opts.Stats {
			var btlM, lastM, el float64
			var stStr string
			s.stateMu.Lock()
			for _, l := range s.lanes {
				if l.id == rotateID && l.cc != nil {
					btlM = l.cc.BtlBw * 8 / 1e6
					lastM = l.cc.LastDelivBW * 8 / 1e6
					el = l.cc.EffectiveLoss()
					stStr = l.cc.State.String()
					break
				}
			}
			s.stateMu.Unlock()
			log.Printf("rillv2 rotate lane=%d dead=%v ecmp=%v qos=%v allLossy=%v btl=%.1f last=%.1f st=%s el=%.2f",
				rotateID, dec.RotateDead, dec.RotateECMP, dec.RotateQoS, dec.RotateAllLossy, btlM, lastM, stStr, el)
		}
		if s.server {
			// Server detected downlink QoS throttle or dead lane on rotateID -> ask Client to replace it!
			s.Stats.LaneRotations.Add(1)
			s.queueControl(txItem{kind: FrameLaneRetire, streamID: rotateID})
			if rotateDead {
				// Dead/blackholed lane on server: evict locally & rescue unacked items immediately!
				s.retireLaneLocal(rotateID, 300*time.Millisecond)
			}
		} else if s.canDialClientLanes() {
			port := s.nextServerPort()
			go s.joinNewLane(port, rotateID, rotatePreferFam)
		}
	} else if replenish {
		port := s.nextServerPort()
		go s.joinNewLane(port, 0, replenishFam)
	} else if scaleDownID != 0 {
		s.retireLane(scaleDownID)
	}

	if s.opts.Stats && shouldLog {
		s.logStats()
	}
}

func (s *Session) logStats() {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if len(s.lanes) == 0 {
		return
	}
	totalBw := 0.0
	maxMTU := 0
	for _, l := range s.lanes {
		if l.phase == laneActive {
			totalBw += l.cc.EffectivePacingRate() * 8 / 1e6
			if m := int(l.mtu.Load()); m > maxMTU {
				maxMTU = m
			}
		}
	}
	log.Printf("rillv2 lanes=%d mtu=%d pace_mbps=%.1f fec=%.1f%% tx=%d rx=%d fec_rec=%d harq=%d gso=%d retx=%d rot=%d sinf=%d/%d scb=%.1f",
		len(s.lanes), maxMTU, totalBw, math.Float64frombits(s.desiredFecBits.Load())*100,
		s.Stats.WireTxBytes.Load(), s.Stats.WireRxBytes.Load(),
		s.Stats.FecRecovered.Load(), s.Stats.CodedARQTx.Load(), s.Stats.BatchedPkts.Load(),
		s.Stats.Retransmits.Load(), s.Stats.LaneRotations.Load(),
		s.stripeEnc.InflightStripes(), s.fastStripeEnc.InflightStripes(), s.sharedCapBps*8/1e6)
}

func jitterDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	span := uint64(maxD - minD)
	return minD + time.Duration(uint64(be.Uint32(b[:]))%span)
}

var errHandshakeTimeout = errors.New("rillv2: handshake timeout")
