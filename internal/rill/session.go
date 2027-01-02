package rill

import (
	"context"
	"crypto/rand"
	"errors"
	"log"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Rill/4 Session Orchestrator
//
// Session components:
//   - Varint Wire Protocol (wire.go)
//   - Selective repeat ARQ (arq.go)
//   - Bottleneck-Group Coupled Elasticity CC (coupled_cc.go)
//   - Elastic Path Fabric + Stream-Affinity + DAPS Flowlet Alignment (path_fabric.go)
//   - Formally Verified QUIC v1 / TLS 1.3 Fast1RTT & Reality TCP Rails + DropWindow + QoSProfiler

const (
	sentRingSize         = 4096
	packetLossThreshold  = 5 // Absorbs OCI/ISP micro-reordering; per-lane adaptive up to 8 on real reordering (RFC 8985)
	maxLossThreshold     = 8
	maxAckDelay          = 12 * time.Millisecond
	laneRotateCooldown   = 2500 * time.Millisecond
	ecmpHuntCooldown     = 4000 * time.Millisecond
	ecmpAllLossyCooldown = 6000 * time.Millisecond
	laneByteRotateQuota  = 32 << 20
	sessionIdleTimeout   = 3 * time.Minute
	maxActiveLanes       = 16
	maxDatagramPayload   = 1350
)

type lanePhase uint8

const (
	laneJoining lanePhase = iota
	laneActive
	laneDraining
	laneRetired
)

// SessionOptions configures a Rill/4 multi-rail encrypted session.
type SessionOptions struct {
	Lanes           int           // Max UDP 5-tuple lanes (1..16; fabric starts lean at 1-2 and scales on demand!)
	InitialMbps     float64       // Starting aggregate Mbps (default 40)
	MaxMbps         float64       // Aggregate ceiling Mbps (default 1000)
	TargetMbps      float64       // Optional Brutal-like floor Mbps (0 = pure adaptive)
	DisableRacing   bool          // Disable cross-path racing for first flights, datagrams and tail retries
	Cipher          byte          // CipherAuto, CipherAES128GCM, CipherChaCha20Poly1305
	Cover           CoverMode          // Outer cover framing: CoverStdQUIC, CoverAuto, CoverWebRTC, CoverRaw
	Stealth         StealthLevel       // Traffic shaping: StealthStandard (default), StealthOff, StealthHigh
	HandshakeSplit  HandshakeSplitMode // Phase-1 Dirichlet BWR + directional anti-affinity split: auto (default), off, or bwr
	ElasticLanes    bool               // Scale idle lanes back down when unused
	HasAlternate    bool          // Dual-stack alternate endpoint configured
	FastOpen        bool          // Optional 0-RTT optimistic stream open
	RotateInterval  time.Duration // Optional proactive Make-Before-Break rotation interval (0 = reactive/QoS-driven)
	MimicServerName string        // SNI hostname for standard TLS 1.3 / QUIC
	MasquePath      string        // Optional explicit HTTP/3 MASQUE / HTTP/2 HTTPT secret URL path
	TLSInsecure     bool          // Skip X.509 CA verification in CoverMasque (mutual Ed25519 pinning still enforced)
	CAFile          string        // Optional custom root CA PEM file for CoverMasque verification
	CAPEM           []byte        // Optional inline custom root CA PEM bytes (tests / embedded PKI)
	QuicCC          string        // Standard quic-go CC mode: "rill" (default) or "cubic"
	Stats           bool
	Interface       string
	Interfaces      []string // Optional multi-interface list for TrafficSliver multihoming
	AutoBypassTUN   bool     // Automatically bind public upstream sockets to the primary physical NIC to bypass proxy TUN interfaces
	ServerPorts     []uint16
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
}

// txItem represents a queued control, datagram, or rescued stream-split frame.
type txItem struct {
	kind     byte
	streamID uint32
	flags    byte
	offset   uint64
	status   byte
	addr     string
	data     []byte
}

// sentSlot is a zero-pointer, zero-GC-scan per-packet slot mapping pathPN -> session SymID!
type sentSlot struct {
	meta SentPktMeta
}

type laneState struct {
	id             uint32
	token          uint64
	socket         *net.UDPConn
	remoteAddr     netip.AddrPort
	localIP        netip.Addr
	remoteCache    atomic.Pointer[netip.AddrPort]
	localIPCache   atomic.Pointer[netip.Addr]
	notJoining     atomic.Bool
	caps           SocketCaps
	isV6           bool
	isTCP          bool
	entryID        uint16
	ifaceID        uint16
	groupID        atomic.Uint32
	plainTransport bool
	fastQUIC       *fastQUICCrypto
	railSend       func([]byte) error
	railSendBatch  func([]TxPacket) error
	railCanSend    func() bool
	railClose      func()
	phase          lanePhase
	createdAt      time.Time
	lastRxNano     atomic.Int64
	txBytes        atomic.Uint64
	rxBytes        atomic.Uint64

	// Persistent DPLPMTUD state.
	mtu                atomic.Int32
	midProbeTok        uint64
	wideProbeTok       uint64
	midProbeSize       int
	wideProbeSize      int
	probedMid          bool
	probedWide         bool
	txMTULimited       atomic.Bool
	pendingFrom        uint64
	pendingGroupRate   float64
	probeTries         int
	nextProbeAt        time.Time
	nextKeepalive      time.Time
	largeConsecLos     int
	smallAckSinceLarge int
	consecPTO          int
	ptoBlackholes      int
	retireRequestedAt  time.Time

	// Per-path CC telemetry & zero-pointer sent ring.
	cc            *PathCC
	lossThreshold int
	nextPktNum    uint64
	largestAcked  uint64
	lossBefore    uint64
	cumAcked      uint64
	oldestUnacked uint64
	sentRing      [sentRingSize]sentSlot
	sentOverflow  map[uint64]*sentSlot

	// Per-path RX anti-replay & instant SACK generation.
	rxMu             sync.Mutex
	rxReplay         ReplayFilter
	rxLargest        uint64
	rxCumAck         uint64
	rxLargestAt      time.Time
	rxBitmap         uint64
	// 保留本轮和上一轮最早的新包号。64 位图之外只补这两轮的范围，
	// 既能覆盖一次 ACK 丢失，又不会在路径首次丢包后永久重扫旧历史。
	rxFirstNew       uint64
	rxPrevFirst      uint64
	rxAckDirty       bool
	rxAckDirtyFlag   atomic.Bool
	rxImmediateAck   bool
	rxUnackedPkts    int
	rxAckDeadline    time.Time
	lastPtoAt      time.Time
	rttVar         time.Duration

	// Per-lane proactive rotation jitter factor in [0.875, 1.0625) so proactive rotations
	// spread smoothly across ~0.70x..0.85x of learned throttle points instead of a fixed tick.
	proactiveJitter float64

	// Lightweight RX-side downlink loss & throughput estimator (updated under rxMu,
	// read lock-free via atomics) so download-dominated clients observe UDP policing locally.
	rxWinStart    time.Time
	rxWinStartMax uint64
	rxWinPkts     uint64
	rxWinBytes    uint64
	rxLossBits    atomic.Uint64
	rxRateBits    atomic.Uint64
	rxDecidedPkts atomic.Uint64
}

func (l *laneState) rxLossRate() float64 {
	if l == nil {
		return 0
	}
	return math.Float64frombits(l.rxLossBits.Load())
}

func (l *laneState) rxRateBps() float64 {
	if l == nil {
		return 0
	}
	return math.Float64frombits(l.rxRateBits.Load())
}

func newLaneState(id uint32, token uint64, sock *net.UDPConn, remote netip.AddrPort, isV6 bool, caps SocketCaps, cc *PathCC, phase lanePhase, now time.Time) *laneState {
	l := &laneState{
		id:              id,
		token:           token,
		socket:          sock,
		remoteAddr:      remote,
		caps:            caps,
		isV6:            isV6,
		phase:           phase,
		createdAt:       now,
		cc:              cc,
		lossThreshold:   packetLossThreshold,
		nextPktNum:      1,
		oldestUnacked:   1,
		sentOverflow:    make(map[uint64]*sentSlot),
		midProbeSize:    MidProbeDatagram - int(randomUint32()%9),
		wideProbeSize:   WideProbeDatagram - int(randomUint32()%9),
		nextProbeAt:     now.Add(jitterDuration(15*time.Millisecond, 55*time.Millisecond)),
		nextKeepalive:   now.Add(jitterDuration(15*time.Second, 42*time.Second)),
		proactiveJitter: 0.875 + float64(fastRandomUint32()%1875)/10000.0,
		rxWinStart:      now,
	}
	l.lastRxNano.Store(now.UnixNano())
	l.mtu.Store(MinSafeDatagram)
	if remote.IsValid() {
		cp := remote
		l.remoteCache.Store(&cp)
	}
	if phase != laneJoining {
		l.notJoining.Store(true)
	}
	return l
}

func (l *laneState) recordRxPkt(pktNum uint64, ackEliciting bool, now time.Time) bool {
	return l.recordRxPktBytes(pktNum, 0, ackEliciting, now)
}

func (l *laneState) recordRxPktBytes(pktNum uint64, wireBytes int, ackEliciting bool, now time.Time) bool {
	l.rxMu.Lock()
	defer l.rxMu.Unlock()
	if !l.rxReplay.Accept(pktNum) {
		return false
	}
	l.lastRxNano.Store(now.UnixNano())
	if l.rxFirstNew == 0 || pktNum < l.rxFirstNew {
		l.rxFirstNew = pktNum
	}
	if pktNum > l.rxLargest {
		shift := pktNum - l.rxLargest
		if l.rxLargest == 0 || shift > 64 {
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
	// Update lightweight downlink loss & rate window for download-dominated QoS detection.
	if l.rxWinStart.IsZero() {
		l.rxWinStart = now
		l.rxWinStartMax = l.rxLargest
	}
	l.rxWinPkts++
	if wireBytes > 0 {
		l.rxWinBytes += uint64(wireBytes)
	}
	dt := now.Sub(l.rxWinStart)
	expected := uint64(0)
	if l.rxLargest > l.rxWinStartMax {
		expected = l.rxLargest - l.rxWinStartMax
	}
	if dt > 3*time.Second && l.rxWinPkts < 4 {
		l.rxWinStart = now
		l.rxWinStartMax = l.rxLargest
		l.rxWinPkts = 0
		l.rxWinBytes = 0
	} else if (dt >= 500*time.Millisecond && expected >= 8) || (dt >= 50*time.Millisecond && expected >= 32) {
		var sampleLoss float64
		if l.rxWinPkts < expected {
			sampleLoss = float64(expected-l.rxWinPkts) / float64(expected)
		}
		oldLoss := math.Float64frombits(l.rxLossBits.Load())
		newLoss := 0.65*oldLoss + 0.35*sampleLoss
		if l.rxDecidedPkts.Load() == 0 {
			newLoss = sampleLoss
		}
		l.rxLossBits.Store(math.Float64bits(newLoss))

		sampleRate := float64(l.rxWinBytes) / max(0.05, dt.Seconds())
		oldRate := math.Float64frombits(l.rxRateBits.Load())
		newRate := 0.65*oldRate + 0.35*sampleRate
		if oldRate == 0 {
			newRate = sampleRate
		}
		l.rxRateBits.Store(math.Float64bits(newRate))

		l.rxDecidedPkts.Add(expected)
		l.rxWinStart = now
		l.rxWinStartMax = l.rxLargest
		l.rxWinPkts = 0
		l.rxWinBytes = 0
	}
	for l.rxCumAck < l.rxLargest {
		next := l.rxCumAck + 1
		if l.rxLargest-next >= replayWindowBits {
			break
		}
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

// 热路径仅返回实际写入的区间数，让发送端的临时数组留在栈上。
func (l *laneState) snapshotAckInto(now, epoch time.Time, rangeDst []AckRange) (largest, cumAck uint64, delayUS, rxMonoUS uint32, bitmap uint64, count int, dirty bool) {
	l.rxMu.Lock()
	defer l.rxMu.Unlock()
	if !l.rxAckDirty || l.rxLargest == 0 {
		return 0, 0, 0, 0, 0, 0, false
	}
	maxRanges := len(rangeDst)
	if maxRanges > MaxAckRanges {
		maxRanges = MaxAckRanges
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
	if maxRanges > 0 && largest > 65 && largest-65 > cumAck {
		cursor := largest - 65
		floor := cumAck + 1
		if l.rxFirstNew != 0 {
			first := l.rxFirstNew
			if l.rxPrevFirst != 0 {
				first = min(first, l.rxPrevFirst)
			}
			floor = max(floor, first)
		}
		if largest >= replayWindowBits {
			floor = max(floor, largest-replayWindowBits+1)
		}
		rc := 0
		for cursor >= floor && rc < maxRanges {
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
			rangeDst[rc] = AckRange{Gap: uint16(gap), Len: uint16(run)}
			rc++
		}
		count = rc
	}
	l.rxPrevFirst, l.rxFirstNew = l.rxFirstNew, 0
	l.rxAckDirty = false
	l.rxImmediateAck = false
	l.rxAckDirtyFlag.Store(false)
	l.rxUnackedPkts = 0
	return largest, cumAck, delayUS, rxMonoUS, bitmap, count, true
}

func ackPacketThreshold(lossy bool) int {
	if lossy {
		return 10
	}
	return 32
}

func (l *laneState) ackDeadline(now time.Time, lossy bool) time.Time {
	l.rxMu.Lock()
	defer l.rxMu.Unlock()
	if !l.rxAckDirty {
		return time.Time{}
	}
	if l.rxImmediateAck || l.rxUnackedPkts >= ackPacketThreshold(lossy) {
		return now
	}
	if lossy {
		return l.rxAckDeadline.Add(-maxAckDelay / 2)
	}
	return l.rxAckDeadline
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

// SessionStats exposes live transport diagnostics.
type SessionStats struct {
	WireTxBytes    atomic.Uint64
	WireRxBytes    atomic.Uint64
	PayloadTxBytes atomic.Uint64
	PayloadRxBytes atomic.Uint64
	RacedPackets   atomic.Uint64
	BatchedPkts    atomic.Uint64
	Retransmits    atomic.Uint64
	LaneRotations  atomic.Uint64
	PktsLost       atomic.Uint64
	UDPUnsent      atomic.Uint64 // 本地发送未提交的报文，不计入路径丢包
	UDPTooLarge    atomic.Uint64 // 其中因 EMSGSIZE 被拒的批次后缀
	PktsAcked         atomic.Uint64
	PeakOOBytes       atomic.Int64
	SplitFragments    atomic.Uint64
	SplitPathSwitches atomic.Uint64
	SplitDirAvoided   atomic.Uint64
}

// Session is a Rill/4 persistent multi-rail encrypted tunnel engine.
type Session struct {
	ackIdleWake atomic.Int64 // 空闲发送循环已安排的最早唤醒，相对 epoch 的单调时间。
	ctx              context.Context
	cancel           context.CancelFunc
	epoch            time.Time
	server           bool
	opts             SessionOptions
	interactiveBytes uint64 // 初始发送预算内，一个延迟确认周期能交付的字节数。
	sessionID        uint64
	owner            clientPublicKey
	crypto           *SessionCrypto

	// Callbacks set by Client or Server.
	onStreamOpen   func(st *Stream, addr string)
	onDatagram     func(flowID uint32, addr string, payload []byte)
	onRegister     func(token uint64, s *Session, l *laneState)
	onUnregister   func(token uint64)
	dialClientUDP  func(port uint16, preferFamily int) (*net.UDPConn, netip.AddrPort, bool, SocketCaps, error)
	dialClientQUIC func(port uint16, preferFamily int, laneID uint32, joinSeq uint64) (*laneState, error)

	// Lanes, BottleneckGroups, and Elastic Path Fabric protected by stateMu.
	stateMu         sync.Mutex
	gapDeadline     time.Time
	waitCapacity    bool // stateMu 保护。仅在发送线程因没有可用路径而休眠时置位。
	closed          bool
	lanes           []*laneState
	retiredLaneIDs  map[uint32]struct{}
	nextLaneID      uint32
	fabric          *PathFabric
	lastRotateAt    time.Time
	lastReplenishAt time.Time
	lastScaleDownAt time.Time

	// Passive exact-SACK Drop-Window detector & online QoS threshold learner.
	dropWin *DropWindowDetector
	qosProf *QoSProfiler

	// Bidirectional QoS coordination & UDP dial health (protects against mild / full-IP UDP policing).
	udpDialFailStreak atomic.Int32
	localQoSHint      atomic.Uint32 // Last FrameQoSHint bitmask sent to peer
	peerQoSHint       atomic.Uint32 // Latest FrameQoSHint bitmask received from peer
	qosHintBadTicks   int           // stateMu protected: consecutive 200ms ticks of !appLimited UDP throttling
	qosHintCleanTicks int           // stateMu protected: consecutive 200ms ticks of clean UDP delivery

	// LaneJoin anti-replay protection (formally verified Z3/Tamarin boundary).
	nextJoinSeq  atomic.Uint64
	joinReplayMu sync.Mutex
	joinReplay   ReplayFilter

	// Elastic scaling & activity tracking.
	elasticScaled    atomic.Bool
	dialingLanes     atomic.Int32
	lastDataActivity atomic.Int64

	// Streams.
	streamMu      sync.RWMutex
	streams       map[uint32]*Stream
	openedStreams map[uint32]bool
	closedStreams map[uint32]struct{}
	streamOrder   []*Stream
	streamClock   uint64 // txLoop 独占，已提交的首发流帧的最大虚拟完成位置。
	nextStreamID  uint32

	// TX queues (protected by txQMu).
	txQMu  sync.Mutex
	ctrlQ  []txItem
	retryQ []txItem // Only used for MTU-shrink split rescue of oversized stream frames
	dgramQ []txItem
	pingQ  []struct {
		laneID uint32
		pong   bool
		token  uint64
		padLen int
	}
	txWakeCh chan struct{}

	// Selective repeat ARQ.
	arqTx *arqSender
	arqRx arqReceiver

	// Lock-free hot-path metrics & backpressure hints.
	activeOutStreams atomic.Int32
	clientOutBufCap  atomic.Int64
	fastQUICActive   atomic.Bool
	fastQUICOverhead atomic.Int32
	txQUrgent        atomic.Bool
	txQHasCtrl       atomic.Bool
	txQHasDgram      atomic.Bool
	txQHasPing       atomic.Bool
	lossyHint        atomic.Bool
	lastActivity     atomic.Int64
	Stats            SessionStats
}

func (s *Session) syncTxQFlagsLocked() {
	hasCtrl := len(s.ctrlQ) > 0
	hasDgram := len(s.dgramQ) > 0
	s.txQHasCtrl.Store(hasCtrl)
	s.txQHasDgram.Store(hasDgram)
	s.txQUrgent.Store(hasCtrl || len(s.retryQ) > 0 || hasDgram)
	s.txQHasPing.Store(len(s.pingQ) > 0)
}

func (s *Session) wireOverhead() int {
	if s.fastQUICActive.Load() {
		if oh := int(s.fastQUICOverhead.Load()); oh > FastQUICWireOverhead {
			return oh
		}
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
	s.syncTxQFlagsLocked()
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

func NewPlainSession(parent context.Context, server bool, sessionID uint64, opts SessionOptions) *Session {
	return newSessionInternal(parent, server, sessionID, nil, opts)
}

func newSessionInternal(parent context.Context, server bool, sessionID uint64, crypto *SessionCrypto, opts SessionOptions) *Session {
	opts.normalize()
	ctx, cancel := context.WithCancel(parent)
	now := time.Now()
	s := &Session{
		ctx:              ctx,
		cancel:           cancel,
		epoch:            now,
		server:           server,
		opts:             opts,
		interactiveBytes: max(128<<10, uint64(opts.InitialMbps*1e6/8*maxAckDelay.Seconds())),
		sessionID:        sessionID,
		crypto:           crypto,
		retiredLaneIDs:   make(map[uint32]struct{}),
		nextLaneID:       1,
		nextStreamID:     1,
		fabric:           NewPathFabric(opts, now),
		lastReplenishAt:  now.Add(2 * time.Second),
		dropWin:          NewDropWindowDetector(),
		qosProf:          NewQoSProfiler(laneByteRotateQuota, opts.RotateInterval),
		streams:          make(map[uint32]*Stream),
		openedStreams:    make(map[uint32]bool),
		closedStreams:    make(map[uint32]struct{}),
		txWakeCh:         make(chan struct{}, 1),
		arqTx:            newARQSender(),
	}
	nowNano := now.UnixNano()
	s.lastActivity.Store(nowNano)
	s.lastDataActivity.Store(nowNano)
	return s
}

func (s *Session) Context() context.Context { return s.ctx }

func (s *Session) Close() {
	s.joinReplayMu.Lock()
	s.cancel()
	s.joinReplayMu.Unlock()
	s.stateMu.Lock()
	s.closed = true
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
	s.arqTx.Close()
	s.txQMu.Lock()
	s.ctrlQ = nil
	s.retryQ = nil
	s.dgramQ = nil
	s.pingQ = nil
	s.syncTxQFlagsLocked()
	s.txQMu.Unlock()
}

func (s *Session) wakeTX() {
	select {
	case s.txWakeCh <- struct{}{}:
	default:
	}
}

func (s *Session) queueControl(item txItem) {
	s.txQMu.Lock()
	merged := false
	switch item.kind {
	case FrameLaneRetire:
		for i := range s.ctrlQ {
			if s.ctrlQ[i].kind == FrameLaneRetire && s.ctrlQ[i].streamID == item.streamID {
				merged = true
				break
			}
		}
	case FrameQoSHint:
		for i := range s.ctrlQ {
			if s.ctrlQ[i].kind == FrameQoSHint {
				s.ctrlQ[i].status = item.status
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
	s.syncTxQFlagsLocked()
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
		s.syncTxQFlagsLocked()
	}
	s.txQMu.Unlock()
	if enqueued && len(cp) > 0 {
		s.Stats.PayloadTxBytes.Add(uint64(len(cp)))
	}
	s.wakeTX()
	return nil
}

func (s *Session) hasHealthySplitLanesNow() bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.fabric.hasHealthySplitLanes(s.lanes, time.Now(), s.server)
}

func (s *Session) OpenStream(addr string, initialData []byte) (*Stream, error) {
	if s.ctx.Err() != nil {
		return nil, errSessionClosed
	}
	openData := initialData
	var tailData []byte
	splitEnabled, _ := effectiveHandshakeSplit(s.opts.HandshakeSplit, s.opts.Stealth)
	if len(initialData) >= handshakeSplitFirstMinInput && splitEnabled && s.hasHealthySplitLanesNow() {
		openData, tailData = splitInitialOpenData(initialData, s.opts.HandshakeSplit, s.opts.Stealth)
	}
	s.streamMu.Lock()
	id := s.nextStreamID
	s.nextStreamID += 2
	st := newStream(s, id, s.opts.FastOpen)
	if len(openData) > 0 {
		st.headOff = uint64(len(openData))
		st.totalSent = uint64(len(openData))
		s.Stats.PayloadTxBytes.Add(uint64(len(openData)))
	}
	s.streams[id] = st
	s.streamOrder = append(s.streamOrder, st)
	s.streamMu.Unlock()

	var initCopy []byte
	if len(openData) > 0 {
		initCopy = make([]byte, len(openData))
		copy(initCopy, openData)
	}
	s.queueControl(txItem{kind: FrameStreamOpen, streamID: id, addr: addr, data: initCopy})
	if len(tailData) > 0 {
		if _, err := st.Write(tailData); err != nil {
			st.onReset(err)
			return nil, err
		}
	}
	s.maybeTriggerElasticScaleUp()
	return st, nil
}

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
	splitEnabled, _ := effectiveHandshakeSplit(s.opts.HandshakeSplit, s.opts.Stealth)
	if scnt < 2 && totBytes < 32<<10 && s.opts.TargetMbps <= 0 && !(splitEnabled && scnt >= 1) {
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
	inFlight := int(s.dialingLanes.Load())
	need := s.opts.Lanes - (live + inFlight)
	fams := s.planBalancedDialFamiliesLocked(need)
	s.stateMu.Unlock()
	if need <= 0 {
		return
	}
	for i := range need {
		port := s.nextServerPort()
		fam := fams[i]
		delay := time.Duration(i)*40*time.Millisecond + jitterDuration(15*time.Millisecond, 65*time.Millisecond)
		s.dialingLanes.Add(1)
		go func(p uint16, d time.Duration, f int) {
			defer s.dialingLanes.Add(-1)
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				s.joinNewLaneImpl(p, 0, f, true)
			case <-s.ctx.Done():
			}
		}(port, delay, fam)
	}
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

func (s *Session) makePathCC(now time.Time) *PathCC {
	initBps := max(float64(minPathRateBytes), s.opts.InitialMbps*1e6/8.0)
	return NewPathCC(initBps, now)
}

func (s *Session) attachLaneLocked(l *laneState, now time.Time, trial bool) {
	g := s.fabric.AssignGroup(l, now)
	if trial && !l.isTCP {
		// Trial-before-trust ONLY when at least one active, non-trial, non-quarantined sibling exists in the same group!
		for _, sib := range s.lanes {
			if sib.phase == laneActive && !sib.isTCP && sib.cc != nil && sib.cc.GroupID == g.ID &&
				!sib.cc.TrialMode && !sib.cc.Quarantined {
				l.cc.TrialMode = true
				break
			}
		}
	}
	s.lanes = append(s.lanes, l)
	s.redistributeLocked(g)
	if s.onRegister != nil {
		s.onRegister(l.token, s, l)
	}
}

// 接入、认证完成时即更新份额，否则新路径直到首次 ACK 都可能独占整组速率。
func (s *Session) redistributeLocked(g *GroupCC) {
	if g == nil || g.IsTCP {
		return
	}
	var buf [maxActiveLanes * 2]*PathCC
	members := buf[:0]
	var rtt time.Duration
	for _, x := range s.lanes {
		if x.phase == laneActive && x.cc != nil && x.cc.GroupID == g.ID {
			members = append(members, x.cc)
			rtt = max(rtt, x.cc.SRTT)
		}
	}
	g.distributeToPaths(members, 0, max(rtt, g.horizon))
	s.fabric.limitUDP(s.lanes)
}

// 首批发送前把回收的临时额度同步到路径速率和在途窗口。
// 这里只调整预算，发送段与反馈轮次仍等到内核接受报文后再推进。
func (s *Session) reclaimIdleLocked(g *GroupCC, now time.Time) {
	if g != nil && g.startupAdded > 0 && g.idle(now) {
		g.cancelStartupCredit()
		s.redistributeLocked(g)
	}
}

func (s *Session) activateLaneLocked(l *laneState) {
	if l.phase != laneActive {
		l.phase = laneActive
		l.notJoining.Store(true)
		s.redistributeLocked(s.fabric.GroupFor(l))
	}
}

func (s *Session) AddPlainRail(laneID uint32, token uint64, isV6 bool, mtu int, sendFn func([]byte) error, canSendFn func() bool, closeFn func()) *laneState {
	return s.AddPlainRailWithEntry(laneID, token, isV6, 0, 0, mtu, sendFn, canSendFn, closeFn)
}

func (s *Session) AddPlainRailWithEntry(laneID uint32, token uint64, isV6 bool, entryID, ifaceID uint16, mtu int, sendFn func([]byte) error, canSendFn func() bool, closeFn func()) *laneState {
	now := time.Now()
	cc := s.makePathCC(now)
	cc.BtlBw = 0 // Seed only from real measured TCP delivery, never server InitialMbps.
	cc.InflightCap = 64 * 1024
	s.stateMu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.stateMu.Unlock()
		return nil
	}
	if laneID == 0 {
		laneID = s.nextLaneID
		s.nextLaneID++
	} else if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	l := newLaneState(laneID, token, nil, netip.AddrPort{}, isV6, SocketCaps{}, cc, laneActive, now)
	l.isTCP = true
	l.entryID = entryID
	l.ifaceID = ifaceID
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
	s.attachLaneLocked(l, now, false)
	s.stateMu.Unlock()
	s.wakeTX()
	return l
}

func (s *Session) AddStdQUICLane(laneID uint32, token uint64, remote netip.AddrPort, isV6 bool, initialMTU int, sendFn func([]byte) error, sendBatchFn func([]TxPacket) error, canSendFn func() bool, closeFn func()) *laneState {
	return s.AddStdQUICLaneWithEntry(laneID, token, remote, isV6, 0, 0, initialMTU, sendFn, sendBatchFn, canSendFn, closeFn)
}

func (s *Session) AddStdQUICLaneWithEntry(laneID uint32, token uint64, remote netip.AddrPort, isV6 bool, entryID, ifaceID uint16, initialMTU int, sendFn func([]byte) error, sendBatchFn func([]TxPacket) error, canSendFn func() bool, closeFn func()) *laneState {
	now := time.Now()
	cc := s.makePathCC(now)
	s.stateMu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.stateMu.Unlock()
		return nil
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
	l.entryID = entryID
	l.ifaceID = ifaceID
	l.plainTransport = true
	l.railSend = sendFn
	l.railSendBatch = sendBatchFn
	l.railCanSend = canSendFn
	l.railClose = closeFn
	l.probedMid = true
	l.probedWide = true
	l.mtu.Store(int32(initialMTU))
	s.attachLaneLocked(l, now, laneID > uint32(s.opts.Lanes))
	s.stateMu.Unlock()
	s.wakeTX()
	return l
}

func (s *Session) AddFastQUICLane(laneID uint32, token uint64, sock *net.UDPConn, remote netip.AddrPort, isV6 bool, caps SocketCaps, fc *fastQUICCrypto, phase lanePhase, closeFn func()) *laneState {
	return s.AddFastQUICLaneWithEntry(laneID, token, sock, remote, isV6, 0, 0, caps, fc, phase, closeFn)
}

func (s *Session) AddFastQUICLaneWithEntry(laneID uint32, token uint64, sock *net.UDPConn, remote netip.AddrPort, isV6 bool, entryID, ifaceID uint16, caps SocketCaps, fc *fastQUICCrypto, phase lanePhase, closeFn func()) *laneState {
	now := time.Now()
	cc := s.makePathCC(now)
	s.stateMu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.stateMu.Unlock()
		return nil
	}
	s.fastQUICActive.Store(true)
	if oh := int32(fc.WireOverhead()); oh > s.fastQUICOverhead.Load() {
		s.fastQUICOverhead.Store(oh)
	}
	if laneID == 0 {
		laneID = s.nextLaneID
		s.nextLaneID++
	} else if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	l := newLaneState(laneID, token, sock, remote, isV6, caps, cc, phase, now)
	l.entryID = entryID
	l.ifaceID = ifaceID
	l.fastQUIC = fc
	l.railClose = closeFn
	s.attachLaneLocked(l, now, laneID > uint32(s.opts.Lanes))
	s.stateMu.Unlock()
	s.wakeTX()
	return l
}

func (s *Session) AddLane(laneID uint32, token uint64, sock *net.UDPConn, remote netip.AddrPort, isV6 bool, caps SocketCaps, phase lanePhase) *laneState {
	now := time.Now()
	cc := s.makePathCC(now)
	s.stateMu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.stateMu.Unlock()
		return nil
	}
	if laneID >= s.nextLaneID {
		s.nextLaneID = laneID + 1
	}
	for _, existing := range s.lanes {
		if existing.id == laneID {
			existing.remoteAddr = remote
			if remote.IsValid() {
				cp := remote
				existing.remoteCache.Store(&cp)
			}
			existing.socket = sock
			if phase == laneActive {
				s.activateLaneLocked(existing)
			} else if existing.phase == laneJoining {
				existing.phase = phase
				if phase != laneJoining {
					existing.notJoining.Store(true)
				}
			}
			s.stateMu.Unlock()
			s.wakeTX()
			return existing
		}
	}
	l := newLaneState(laneID, token, sock, remote, isV6, caps, cc, phase, now)
	s.attachLaneLocked(l, now, laneID > uint32(s.opts.Lanes))
	s.stateMu.Unlock()
	s.wakeTX()
	return l
}

func (s *Session) Start() {
	go s.txLoop()
	go s.maintainLoop()
}

func (s *Session) acceptJoinSeq(joinSeq uint64) bool {
	if joinSeq == 0 {
		return false
	}
	s.joinReplayMu.Lock()
	fresh := s.joinReplay.Accept(joinSeq)
	s.joinReplayMu.Unlock()
	return fresh
}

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
			if existing.phase != laneJoining || existing.token != laneToken {
				s.stateMu.Unlock()
				return false
			}
			existing.remoteAddr = from
			if from.IsValid() {
				cp := from
				existing.remoteCache.Store(&cp)
			}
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

// SpawnClientSiblingLanes brings up ONLY the lean initial path count (1-2 paths, NOT 8!).
// Additional paths are spawned elastically ONLY if per-5-tuple QoS gain is observed.
func (s *Session) SpawnClientSiblingLanes() {
	if s.server || (s.dialClientUDP == nil && s.dialClientQUIC == nil) {
		return
	}
	target := s.fabric.InitialTargetLanes(s.opts.ElasticLanes && !s.elasticScaled.Load())
	s.stateMu.Lock()
	live := 0
	for _, l := range s.lanes {
		if l.phase == laneActive || l.phase == laneJoining {
			live++
		}
	}
	need := target - (live + int(s.dialingLanes.Load()))
	fams := s.planBalancedDialFamiliesLocked(need)
	s.stateMu.Unlock()
	if need <= 0 {
		return
	}
	for i := range need {
		port := s.nextServerPort()
		fam := fams[i]
		var delay time.Duration
		if s.opts.Stealth != StealthOff {
			if i == 0 {
				delay = jitterDuration(15*time.Millisecond, 55*time.Millisecond)
			} else {
				delay = time.Duration(i)*45*time.Millisecond + jitterDuration(15*time.Millisecond, 85*time.Millisecond)
			}
		}
		s.dialingLanes.Add(1)
		go func(p uint16, d time.Duration, f int) {
			defer s.dialingLanes.Add(-1)
			if d > 0 {
				t := time.NewTimer(d)
				defer t.Stop()
				select {
				case <-t.C:
				case <-s.ctx.Done():
					return
				}
			}
			s.joinNewLaneImpl(p, 0, f, true)
		}(port, delay, fam)
	}
}

// planBalancedDialFamiliesLocked 为即将并发发起的 count 条新通道预先分配均衡的 IPv4/IPv6 地址族，
// 防止高 RTT 握手尚未完成前多个并发 goroutine 读到同一份旧快照而全部偏向单一地址族。
func (s *Session) planBalancedDialFamiliesLocked(count int) []int {
	if count <= 0 {
		return nil
	}
	fams := make([]int, count)
	if !s.opts.HasAlternate {
		return fams
	}
	v4Cnt, v6Cnt := 0, 0
	for _, l := range s.lanes {
		if (l.phase != laneActive && l.phase != laneJoining) || l.isTCP {
			continue
		}
		if l.isV6 {
			v6Cnt++
		} else {
			v4Cnt++
		}
	}
	for i := range count {
		if v6Cnt < v4Cnt {
			fams[i] = 6
			v6Cnt++
		} else if v4Cnt < v6Cnt {
			fams[i] = 4
			v4Cnt++
		} else if i%2 == 0 {
			fams[i] = 6
			v6Cnt++
		} else {
			fams[i] = 4
			v4Cnt++
		}
	}
	return fams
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

func (s *Session) nextServerPort() uint16 {
	s.stateMu.Lock()
	n := len(s.opts.ServerPorts)
	if n == 0 {
		s.stateMu.Unlock()
		return 0
	}
	p := s.opts.ServerPorts[int(randomUint32()%uint32(n))]
	s.stateMu.Unlock()
	return p
}

func (s *Session) joinNewLane(port uint16, retireOldID uint32, preferFamily int) {
	s.joinNewLaneImpl(port, retireOldID, preferFamily, false)
}

func (s *Session) joinNewLaneImpl(port uint16, retireOldID uint32, preferFamily int, preReserved bool) {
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
		if retireOldID == 0 && !preReserved {
			s.dialingLanes.Add(1)
			defer s.dialingLanes.Add(-1)
		}
		s.stateMu.Lock()
		newID := s.nextLaneID
		s.nextLaneID++
		s.stateMu.Unlock()
		joinSeq := s.nextJoinSeq.Add(1)
		l, err := s.dialClientQUIC(port, preferFamily, newID, joinSeq)
		if err != nil || l == nil {
			if s.ctx.Err() == nil {
				s.udpDialFailStreak.Add(1)
			}
			return
		}
		s.udpDialFailStreak.Store(0)
		// FastQUIC 在绑定套接字后已排入一次确认，标准通道在这里补发。
		if l.fastQUIC == nil {
			s.enqueueConfirmPing(l.id)
		} else {
			// 一次确认丢失时不能等到常规保活，服务端届时可能已清理新路。
			// 只在一个探测周期后仍未收到任何回包时补发。
			s.stateMu.Lock()
			l.nextKeepalive = time.Now().Add(max(l.cc.SRTT, baseRTT) + max(4*l.rttVar, maxAckDelay) + maxAckDelay)
			s.stateMu.Unlock()
		}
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
		if s.ctx.Err() == nil {
			s.udpDialFailStreak.Add(1)
		}
		return
	}
	s.stateMu.Lock()
	newID := s.nextLaneID
	s.nextLaneID++
	s.stateMu.Unlock()
	token := randomUint64()

	l := s.AddLane(newID, token, sock, remote, isV6, caps, laneJoining)
	if l == nil {
		_ = sock.Close()
		return
	}
	go ReadUDPLoop(sock, false, caps, func(pkt []byte, _ netip.AddrPort) {
		s.HandleClientDatagram(l, pkt)
	})

	for attempt := range 8 {
		if s.ctx.Err() != nil {
			s.removeFailedJoiningLane(newID, token, sock)
			return
		}
		joinSeq := s.nextJoinSeq.Add(1)
		wire := getWireBuf()
		rawPkt, serr := s.crypto.SealLaneCtrl(wire[:], PktTypeLaneJoin, newID, token, joinSeq, randomUint32())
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
				s.udpDialFailStreak.Store(0)
				if retireOldID != 0 {
					s.retireLane(retireOldID)
					s.Stats.LaneRotations.Add(1)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if s.ctx.Err() == nil {
		s.udpDialFailStreak.Add(1)
	}
	s.removeFailedJoiningLane(newID, token, sock)
}

func (s *Session) removeUnconfirmedLane(target *laneState) {
	if target == nil {
		return
	}
	var removed bool
	s.stateMu.Lock()
	for i, l := range s.lanes {
		if l == target {
			l.phase = laneRetired
			s.retiredLaneIDs[l.id] = struct{}{}
			copy(s.lanes[i:], s.lanes[i+1:])
			s.lanes[len(s.lanes)-1] = nil
			s.lanes = s.lanes[:len(s.lanes)-1]
			removed = true
			break
		}
	}
	s.stateMu.Unlock()
	if removed && s.onUnregister != nil {
		s.onUnregister(target.token)
	}
}

func (s *Session) removeFailedJoiningLane(laneID uint32, token uint64, sock *net.UDPConn) {
	s.stateMu.Lock()
	for i, l := range s.lanes {
		if l.id == laneID && l.phase == laneJoining {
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

func (s *Session) retireLane(laneID uint32) {
	s.queueControl(txItem{kind: FrameLaneRetire, streamID: laneID})
	s.retireLaneLocal(laneID, 1200*time.Millisecond, false)
}

func (s *Session) retireLaneLocal(laneID uint32, drainWait time.Duration, isDead bool) {
	var target *laneState
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.id == laneID && l.phase != laneRetired {
			l.phase = laneDraining
			target = l
			break
		}
	}
	s.stateMu.Unlock()
	if target == nil {
		return
	}
	// Only re-queue in-flight symbols immediately when the lane is actually DEAD/blackholed!
	// For graceful Make-Before-Break rotation, the socket stays open for drainWait so all live
	// in-flight packets arrive and get ACKed naturally (zero spurious retransmit storms!).
	if isDead && s.arqTx.MarkPathDead(laneID) > 0 {
		s.wakeTX()
	}
	go func(l *laneState) {
		t := time.NewTimer(drainWait)
		defer t.Stop()
		select {
		case <-t.C:
		case <-s.ctx.Done():
			return
		}
		s.stateMu.Lock()
		for i, cur := range s.lanes {
			if cur == l {
				l.phase = laneRetired
				s.retiredLaneIDs[l.id] = struct{}{}
				copy(s.lanes[i:], s.lanes[i+1:])
				s.lanes[len(s.lanes)-1] = nil
				s.lanes = s.lanes[:len(s.lanes)-1]
				break
			}
		}
		s.stateMu.Unlock()
		if s.onUnregister != nil {
			s.onUnregister(l.token)
		}
		if l.railClose != nil {
			l.railClose()
		} else if !s.server && l.socket != nil {
			_ = l.socket.Close()
		}
	}(target)
}

func (s *Session) canDialClientLanes() bool {
	return s.dialClientUDP != nil || s.dialClientQUIC != nil
}

func (s *Session) onRailClosed(laneID uint32) {
	var target *laneState
	var activeLeft int
	var preferFam int
	s.stateMu.Lock()
	for i, l := range s.lanes {
		if l.id == laneID {
			target = l
			l.phase = laneRetired
			s.retiredLaneIDs[l.id] = struct{}{}
			copy(s.lanes[i:], s.lanes[i+1:])
			s.lanes[len(s.lanes)-1] = nil
			s.lanes = s.lanes[:len(s.lanes)-1]
			break
		}
	}
	for _, l := range s.lanes {
		if l.phase == laneActive || l.phase == laneJoining {
			activeLeft++
		}
	}
	if target != nil {
		preferFam = s.preferredDialFamilyLocked(0)
	}
	s.stateMu.Unlock()

	if target != nil {
		if s.onUnregister != nil {
			s.onUnregister(target.token)
		}
		if s.arqTx.MarkPathDead(laneID) > 0 {
			s.wakeTX()
		}
	}
	if activeLeft == 0 {
		if !s.server && s.canDialClientLanes() {
			go func(fam int) {
				s.joinNewLane(s.nextServerPort(), 0, fam)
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
			}(preferFam)
			return
		}
		s.Close()
	}
}

func (s *Session) handleLaneRetire(laneID uint32) {
	if !s.server && s.canDialClientLanes() {
		now := time.Now()
		s.stateMu.Lock()
		found := false
		alreadyRetiring := false
		for _, l := range s.lanes {
			if l.id == laneID && l.phase == laneActive {
				found = true
				if !l.retireRequestedAt.IsZero() && now.Sub(l.retireRequestedAt) < 8*time.Second {
					alreadyRetiring = true
				} else {
					l.retireRequestedAt = now
				}
				break
			}
		}
		fam := s.preferredDialFamilyLocked(laneID)
		s.stateMu.Unlock()
		if found {
			if !alreadyRetiring {
				go s.joinNewLane(s.nextServerPort(), laneID, fam)
			}
			return
		}
	}
	s.retireLaneLocal(laneID, 1200*time.Millisecond, false)
}

// --- Inbound Packet Decryption & Dispatch ---

func (s *Session) SetLaneLocalIP(l *laneState, localIP netip.Addr) {
	if l == nil || !localIP.IsValid() {
		return
	}
	ip := localIP.Unmap()
	if p := l.localIPCache.Load(); p != nil && *p == ip {
		return
	}
	s.stateMu.Lock()
	if l.localIP != ip {
		l.localIP = ip
		cp := ip
		l.localIPCache.Store(&cp)
	}
	s.stateMu.Unlock()
}

func (s *Session) laneLocalIP(l *laneState) netip.Addr {
	if l == nil {
		return netip.Addr{}
	}
	if p := l.localIPCache.Load(); p != nil {
		return *p
	}
	s.stateMu.Lock()
	ip := l.localIP
	s.stateMu.Unlock()
	return ip
}

func (s *Session) HandleClientDatagram(l *laneState, pkt []byte) {
	if s.opts.Cover == CoverUPGen {
		if _, ok := s.crypto.id.ParseUPGenDataToken(pkt); ok {
			s.HandleDataDatagramCovered(l, CoverUPGen, pkt, nil, netip.AddrPort{})
			return
		}
		if raw, _, ok := s.crypto.id.UnwrapControlCover(pkt); ok {
			pkt = raw
		}
	} else if s.opts.Cover == CoverWebRTC {
		if _, ok := ParseWebRTCDataToken(pkt); ok {
			s.HandleDataDatagramCovered(l, CoverWebRTC, pkt, nil, netip.AddrPort{})
			return
		}
		if raw, _, ok := s.crypto.id.UnwrapControlCover(pkt); ok {
			pkt = raw
		}
	}
	var hdr [WireHeaderLen]byte
	if !s.crypto.id.UnmaskHeaderInto(pkt, &hdr) {
		return
	}
	switch hdr[8] & 0xF0 {
	case PktTypeData:
		s.HandleDataDatagramCovered(l, CoverRaw, pkt, &hdr, netip.AddrPort{})
	case PktTypeLaneAck:
		laneID, laneToken, _, err := s.crypto.OpenLaneCtrl(pkt, &hdr)
		if err == nil && laneID == l.id && laneToken == l.token {
			s.stateMu.Lock()
			if l.phase == laneJoining {
				s.activateLaneLocked(l)
			}
			s.stateMu.Unlock()
			s.wakeTX()
		}
	}
}

func (s *Session) HandleDataDatagramCovered(l *laneState, mode CoverMode, pkt []byte, hdr *[WireHeaderLen]byte, from netip.AddrPort) {
	now := time.Now()
	l.rxMu.Lock()
	largest := l.rxLargest
	l.rxMu.Unlock()
	buf := getPlainBuf()
	defer putPlainBuf(buf)
	var plain []byte
	var pktNum uint64
	var err error
	if mode == CoverUPGen {
		plain, pktNum, err = s.crypto.OpenDataUPGen(buf[:0], pkt, l.token, l.id, largest)
	} else if mode == CoverWebRTC {
		plain, pktNum, err = s.crypto.OpenDataWebRTC(buf[:0], pkt, l.token, l.id, largest)
	} else {
		pktNum = ReconstructPktNum(largest, be.Uint32(hdr[9:13]))
		plain, err = s.crypto.OpenData(buf[:0], pkt, hdr, l.id, pktNum)
	}
	if err != nil {
		return
	}
	if mode == CoverUPGen && s.server {
		s.crypto.ConfirmPQDataReceived()
	}
	l.rxBytes.Add(uint64(len(pkt)))
	s.Stats.WireRxBytes.Add(uint64(len(pkt)))
	s.observePeerSize(l, len(pkt))
	s.processPlainDatagram(l, pktNum, plain, from, now)
}

func (s *Session) HandleFastQUICDatagram(l *laneState, pktNum uint64, plain []byte, from netip.AddrPort) {
	now := time.Now()
	oh := FastQUICWireOverhead
	if l != nil && l.fastQUIC != nil {
		oh = l.fastQUIC.RXWireOverhead()
	}
	wireLen := len(plain) + oh
	l.rxBytes.Add(uint64(wireLen))
	s.Stats.WireRxBytes.Add(uint64(wireLen))
	s.observePeerSize(l, wireLen)
	s.processPlainDatagram(l, pktNum, plain, from, now)
}

func (s *Session) HandlePlainDatagram(l *laneState, payload []byte) {
	if len(payload) <= StdPlainHdrLen {
		return
	}
	now := time.Now()
	pktNumLow := be.Uint32(payload[:StdPlainHdrLen])
	l.rxMu.Lock()
	largest := l.rxLargest
	l.rxMu.Unlock()
	pktNum := ReconstructPktNum(largest, pktNumLow)
	l.rxBytes.Add(uint64(len(payload)))
	s.Stats.WireRxBytes.Add(uint64(len(payload)))
	s.processPlainDatagram(l, pktNum, payload[StdPlainHdrLen:], netip.AddrPort{}, now)
}

func (s *Session) processPlainDatagram(l *laneState, pktNum uint64, plain []byte, from netip.AddrPort, now time.Time) {
	if !l.recordRxPktBytes(pktNum, len(plain)+s.wireOverhead(), false, now) {
		return
	}
	s.lastActivity.Store(now.UnixNano())
	if s.server {
		needAddr := from.IsValid()
		if needAddr {
			if rp := l.remoteCache.Load(); rp != nil && *rp == from {
				needAddr = false
			}
		}
		if needAddr || !l.notJoining.Load() {
			s.stateMu.Lock()
			if from.IsValid() && l.remoteAddr != from {
				l.remoteAddr = from
				cp := from
				l.remoteCache.Store(&cp)
			}
			if l.phase == laneJoining {
				s.activateLaneLocked(l)
			} else {
				l.notJoining.Store(true)
			}
			s.stateMu.Unlock()
		}
	}

	ackEliciting := false
	sawFin := false
	hadGap := s.arqRx.HasGap()
	var acks *ackFrames
	_ = ParseFrames(plain, func(f Frame) error {
		if f.Type == FramePathAck {
			if acks == nil {
				acks = pathAckPool.Get().(*ackFrames)
			}
			acks.add(f)
			return nil
		}
		ae, fin := s.dispatchFrame(l, f, now)
		if ae {
			ackEliciting = true
		}
		if fin {
			sawFin = true
		}
		return nil
	})
	if acks != nil {
		s.processPathAcks(acks.frames, now)
		acks.release()
	}
	if ackEliciting {
		l.rxMu.Lock()
		if !l.rxAckDirty {
			l.rxAckDeadline = now.Add(maxAckDelay)
		}
		l.rxAckDirty = true
		l.rxAckDirtyFlag.Store(true)
		l.rxUnackedPkts++
		unacked := l.rxUnackedPkts
		immediate := false
		// 收到流 FIN 时立即回复 ACK，消除 6-12ms 尾包延迟确认；
		// 常规中间空洞沿用自然延迟确认周期以吸收骨干微乱序。
		if sawFin {
			l.rxImmediateAck = true
			immediate = true
		}
		l.rxMu.Unlock()
		// 先登记路径 ACK，再通知发送线程。缺口仍在扩大时只按包数或期限反馈。
		gap := s.arqRx.HasGap()
		lossy := s.lossyHint.Load() || gap
		// 共享一个发送循环。如果已安排更早的 ACK 检查，其他路径的首包
		// 无需唤醒它。缺口变化和达到包数阈值仍立即通知。
		first := unacked == 1 && lossy
		if first {
			alarm := s.ackIdleWake.Load()
			first = alarm == 0 || alarm > int64(now.Sub(s.epoch)+maxAckDelay/2)
		}
		if immediate || gap != hadGap || first || unacked == ackPacketThreshold(lossy) {
			s.wakeTX()
		}
	}
}

func (s *Session) dispatchFrame(l *laneState, f Frame, now time.Time) (ackEliciting, sawFin bool) {
	switch f.Type {
	case FrameSymAck:
		if s.arqTx.ApplySymAck(f.CumSym, f.SymBitmap) {
			s.wakeTX()
		}
		return false, false
	case FrameSymSkip:
		s.arqRx.OnSource(f.SymID)
		return true, false
	case FrameSymTail:
		s.lastDataActivity.Store(now.UnixNano())
		if len(f.Body) > 0 && s.arqRx.OnSource(f.SymID) {
			_ = ParseFrames(f.Body, func(inner Frame) error {
				if inner.Type == FrameStreamData && inner.Flags&StreamFlagFIN != 0 {
					sawFin = true
				}
				s.dispatchInnerFrame(l, inner)
				return nil
			})
		}
		return true, sawFin
	case FramePing:
		s.txQMu.Lock()
		s.pingQ = append(s.pingQ, struct {
			laneID uint32
			pong   bool
			token  uint64
			padLen int
		}{laneID: l.id, pong: true, token: f.Token, padLen: 0})
		s.syncTxQFlagsLocked()
		s.txQMu.Unlock()
		s.wakeTX()
		return false, false
	case FramePong:
		s.stateMu.Lock()
		if f.Token != 0 && f.Token == l.midProbeTok && l.midProbeSize > int(l.mtu.Load()) {
			l.mtu.Store(int32(l.midProbeSize))
			l.probedMid = true
			l.largeConsecLos = 0
			// Mid MTU probe succeeded: schedule wide probe immediately on next tick instead of waiting 350-650ms.
			if !l.probedWide {
				l.nextProbeAt = now
			}
		} else if f.Token != 0 && f.Token == l.wideProbeTok && l.wideProbeSize > int(l.mtu.Load()) {
			l.mtu.Store(int32(l.wideProbeSize))
			l.probedWide = true
			l.largeConsecLos = 0
		}
		s.stateMu.Unlock()
		return false, false
	case FrameDropWindow:
		if s.dropWin != nil {
			s.dropWin.SetPeerWindow(f.DropLow, f.DropHigh)
		}
		return false, false
	case FrameQoSHint:
		s.peerQoSHint.Store(uint32(f.QoSHint))
		if s.fabric != nil {
			s.fabric.SetPeerQoSHint(f.QoSHint)
		}
		return true, false
	case FrameLaneRetire:
		go s.handleLaneRetire(f.LaneID)
		return true, false
	default:
		if f.Type == FrameStreamData && f.Flags&StreamFlagFIN != 0 {
			sawFin = true
		}
		s.dispatchInnerFrame(l, f)
		return true, sawFin
	}
}

func (s *Session) dispatchInnerFrame(l *laneState, f Frame) {
	switch f.Type {
	case FrameStreamOpen:
		s.streamMu.Lock()
		if _, closed := s.closedStreams[f.StreamID]; closed {
			s.streamMu.Unlock()
			return
		}
		st, exists := s.streams[f.StreamID]
		if !exists {
			st = newStream(s, f.StreamID, true)
			s.streams[f.StreamID] = st
			s.streamOrder = append(s.streamOrder, st)
		}
		alreadyDialed := s.openedStreams[f.StreamID]
		if !alreadyDialed {
			s.openedStreams[f.StreamID] = true
		}
		s.streamMu.Unlock()
		if len(f.Data) > 0 {
			st.noteInboundLane(l, len(f.Data))
			st.onData(0, f.Data, false)
		}
		if !alreadyDialed && s.onStreamOpen != nil {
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
		st := s.getOrPrecreatePeerStream(f.StreamID)
		if st != nil {
			if len(f.Data) > 0 {
				st.noteInboundLane(l, len(f.Data))
			}
			st.onData(f.Offset, f.Data, f.Flags&StreamFlagFIN != 0)
		}
	case FrameStreamWindow:
		st := s.getOrPrecreatePeerStream(f.StreamID)
		if st != nil {
			st.onWindow(f.Offset)
		}
	case FrameStreamReset:
		s.streamMu.Lock()
		st := s.streams[f.StreamID]
		if st == nil && s.isPeerInitiatedStreamID(f.StreamID) {
			if len(s.closedStreams) > 4096 {
				s.closedStreams = make(map[uint32]struct{})
			}
			s.closedStreams[f.StreamID] = struct{}{}
		}
		s.streamMu.Unlock()
		if st != nil {
			st.onReset(errStreamClosed)
		}
	case FrameDatagram:
		if len(f.Data) > 0 {
			s.Stats.PayloadRxBytes.Add(uint64(len(f.Data)))
		}
		if s.onDatagram != nil {
			cp := make([]byte, len(f.Data))
			copy(cp, f.Data)
			s.onDatagram(f.StreamID, f.Addr, cp)
		}
	case FrameLaneRetire:
		go s.handleLaneRetire(f.LaneID)
	case FrameQoSHint:
		s.peerQoSHint.Store(uint32(f.QoSHint))
		if s.fabric != nil {
			s.fabric.SetPeerQoSHint(f.QoSHint)
		}
	}
}

func (s *Session) isPeerInitiatedStreamID(id uint32) bool {
	if id == 0 {
		return false
	}
	if s.server {
		return id%2 == 1
	}
	return id%2 == 0
}

// getOrPrecreatePeerStream returns the stream for id, lazily allocating an
// unopened stream slot if a peer-initiated FrameStreamData/Window arrives
// out-of-order ahead of its FrameStreamOpen (for example across multipath or
// when FrameStreamOpen suffers packet loss and arrives 1 RTT later via ARQ).
func (s *Session) getOrPrecreatePeerStream(id uint32) *Stream {
	s.streamMu.RLock()
	st := s.streams[id]
	s.streamMu.RUnlock()
	if st != nil || !s.isPeerInitiatedStreamID(id) {
		return st
	}
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if st = s.streams[id]; st != nil {
		return st
	}
	if _, closed := s.closedStreams[id]; closed {
		return nil
	}
	if len(s.streams) >= 4096 {
		return nil
	}
	st = newStream(s, id, true)
	s.streams[id] = st
	s.streamOrder = append(s.streamOrder, st)
	return st
}

// ParseFrames 的扩展确认区间只在本次回调内有效。跨帧保存区间时使用
// 本报文独享的缓冲区。只有携带路径 ACK 的报文才需要借用它。
type ackFrames struct {
	frames []Frame
	ranges []AckRange
}

var pathAckPool = sync.Pool{New: func() any { return new(ackFrames) }}

func (b *ackFrames) add(f Frame) {
	start := len(b.ranges)
	b.ranges = append(b.ranges, f.AckRanges...)
	f.AckRanges = b.ranges[start:]
	b.frames = append(b.frames, f)
}

func (b *ackFrames) release() {
	clear(b.frames)
	b.frames = b.frames[:0]
	b.ranges = b.ranges[:0]
	pathAckPool.Put(b)
}

type pathFeedback struct {
	lane  *laneState
	acked int
}

// 同一报文先收齐所有路径的送达，再逐路径判丢、逐组调速。否则排在
// 首位的路径可能独自触发过载重置，抹去同一个报文后续路径的送达。
func (s *Session) processPathAcks(frames []Frame, now time.Time) {
	var ackedArr [256]uint32
	var lostArr [128]LostSymEvent
	var paths [maxActiveLanes * 2]pathFeedback
	ackedSyms := ackedArr[:0]
	touched := paths[:0]
	s.stateMu.Lock()
	for _, f := range frames {
		var change pathFeedback
		change, ackedSyms = s.applyPathAckLocked(f, now, ackedSyms)
		if change.lane == nil {
			continue
		}
		i := 0
		for i < len(touched) && touched[i].lane != change.lane {
			i++
		}
		if i == len(touched) {
			touched = append(touched, change)
		} else {
			touched[i].acked += change.acked
		}
	}
	prev := s.gapDeadline
	lostSyms := s.finishFeedbackLocked(touched, now, lostArr[:0])
	earlier := s.gapDeadline != prev
	resume := s.waitCapacity && len(touched) > 0
	if resume {
		s.waitCapacity = false
	}
	s.stateMu.Unlock()

	// 路径与会话锁分开持有，迟到 ACK 也能撤销排队中的重传。
	wake := (len(ackedSyms) > 0 || len(lostSyms) > 0) && s.arqTx.Feedback(ackedSyms, lostSyms)
	if wake || earlier || resume {
		s.wakeTX()
	}
}

func (s *Session) applyPathAckLocked(f Frame, now time.Time, ackedSyms []uint32) (pathFeedback, []uint32) {
	var lane *laneState
	for _, l := range s.lanes {
		if l.id == f.LaneID {
			lane = l
			break
		}
	}
	if lane == nil || f.LargestAcked == 0 || f.LargestAcked >= lane.nextPktNum || f.CumAcked > f.LargestAcked {
		return pathFeedback{}, ackedSyms
	}
	grp := s.fabric.GroupFor(lane)
	ackDelay := time.Duration(f.AckDelayUS) * time.Microsecond
	if f.LargestAcked > lane.largestAcked {
		lane.largestAcked = f.LargestAcked
	}
	lane.lastRxNano.Store(now.UnixNano())
	lane.consecPTO = 0
	lane.ptoBlackholes = 0

	ackedInFrame := 0

	ackOne := func(pn uint64, isLargest bool) {
		slot := lane.getSent(pn)
		if slot == nil || slot.meta.Acked {
			return
		}
		slot.meta.Acked = true
		if !slot.meta.Lost {
			previous := lane.cc.SRTT
			lane.cc.OnAckPacketOWD(now, &slot.meta, ackDelay, isLargest, f.RxMonoUS, s.epoch)
			if isLargest {
				// 与 SRTT 同一个已扣除 ACK 延迟的样本，统计路径抖动。
				if previous == 0 {
					lane.rttVar = lane.cc.LatestRTT / 2
				} else {
					lane.rttVar = (3*lane.rttVar + (previous - lane.cc.LatestRTT).Abs()) / 4
				}
			}
			if grp != nil {
				grp.OnAckPacket(now, &slot.meta)
			}
			ackedInFrame++
		} else if !lane.isTCP {
			lane.cc.onLateAck(&slot.meta)
			if grp != nil {
				grp.onLateAck(now, &slot.meta)
			}
			// RFC 8985 adaptive reordering threshold: if a fast-retransmitted packet actually arrived
			// late on this 5-tuple, gently raise its packet threshold up to maxLossThreshold.
			if pn < lane.lossBefore && lane.lossThreshold < maxLossThreshold {
				lane.lossThreshold++
			}
		}
		if slot.meta.SymID != 0 {
			ackedSyms = append(ackedSyms, slot.meta.SymID)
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
		lane.deleteOverflow(pn)
	}

	if f.CumAcked > lane.cumAcked {
		// 已判丢的包可能落后于 oldestUnacked。单独推进累计 ACK 游标，
		// 让迟到的确认可以取消重传。旧包最多回看现有发送环的长度。
		first := lane.cumAcked + 1
		if lane.oldestUnacked > sentRingSize {
			first = max(first, lane.oldestUnacked-sentRingSize)
		}
		for pn := first; pn <= f.CumAcked; pn++ {
			ackOne(pn, pn == f.LargestAcked)
		}
		lane.cumAcked = f.CumAcked
		lane.oldestUnacked = max(lane.oldestUnacked, f.CumAcked+1)
	}
	// 单个跳到高包号的 ACK 可能只是批次内部重排。只有明确收到
	// 足够多的后继包，才可不等时间门槛就快速修复更早的空洞。
	thresh := lane.lossThreshold
	if thresh < packetLossThreshold {
		thresh = packetLossThreshold
	}
	successors := 0
	note := func(pn uint64) {
		successors++
		if successors == thresh {
			lane.lossBefore = max(lane.lossBefore, pn)
		}
	}
	if f.LargestAcked > f.CumAcked {
		note(f.LargestAcked)
		ackOne(f.LargestAcked, true)
		for bm := f.AckBitmap; bm != 0; bm &= bm - 1 {
			distance := uint64(bits.TrailingZeros64(bm)) + 1
			if distance >= f.LargestAcked-f.CumAcked {
				break
			}
			note(f.LargestAcked - distance)
			ackOne(f.LargestAcked-distance, false)
		}
	}
	if len(f.AckRanges) > 0 && f.LargestAcked > 65 {
		cursor := f.LargestAcked - 65
		for _, r := range f.AckRanges {
			if cursor < uint64(r.Gap) {
				break
			}
			cursor -= uint64(r.Gap)
			for i := uint64(0); i < uint64(r.Len); i++ {
				if cursor <= i || cursor-i <= f.CumAcked {
					break
				}
				note(cursor - i)
				ackOne(cursor-i, false)
			}
			if cursor < uint64(r.Len) {
				break
			}
			cursor -= uint64(r.Len)
		}
	}

	return pathFeedback{lane, ackedInFrame}, ackedSyms
}

func (s *Session) finishFeedbackLocked(touched []pathFeedback, now time.Time, lost []LostSymEvent) []LostSymEvent {
	if len(touched) == 0 {
		return lost
	}
	for _, p := range touched {
		lost = s.detectPathLossLocked(p.lane, s.fabric.GroupFor(p.lane), now, p.acked, lost)
	}
	// 未确认序号跨度可能包含已交付空洞，只有当待重传队列仍有大量连续积压（>= 4*BatchMax）时，
	// 才视作发送端仍处于饱和排空而非尾包断供，允许 CC 从 CCDrain 正常恢复且避免尾包稀释容量。
	appLim := s.activeOutStreams.Load() == 0 && !s.txQHasDgram.Load() && s.arqTx.PendingCount() < 4*BatchMax
outer:
	for i, p := range touched {
		for _, earlier := range touched[:i] {
			if earlier.lane.cc.GroupID == p.lane.cc.GroupID {
				continue outer
			}
		}
		s.fabric.TickGroup(p.lane, s.lanes, now, appLim)
	}
	return lost
}

func (s *Session) detectPathLossLocked(lane *laneState, grp *GroupCC, now time.Time, ackedInFrame int, lostSyms []LostSymEvent) []LostSymEvent {
	lostInFrame := 0
	lossDelay := max(20*time.Millisecond, max(lane.cc.SRTT, lane.cc.LatestRTT)*9/8)
	for lane.oldestUnacked < lane.nextPktNum {
		pn := lane.oldestUnacked
		slot := lane.getSent(pn)
		if slot == nil || slot.meta.Acked || slot.meta.Lost {
			lane.oldestUnacked++
			continue
		}
		if lane.isTCP {
			if lane.largestAcked <= pn {
				break
			}
			slot.meta.Lost = true
			lane.cc.Inflight = max(0, lane.cc.Inflight-int64(slot.meta.Bytes))
			if slot.meta.SymID != 0 {
				lostSyms = append(lostSyms, LostSymEvent{ID: slot.meta.SymID, SentAt: slot.meta.SentAt})
			}
			lane.deleteOverflow(pn)
			lane.oldestUnacked++
			continue
		}
		pktLost := pn < lane.lossBefore
		timeLost := now.Sub(slot.meta.SentAt) >= lossDelay && lane.largestAcked > pn
		if !pktLost && !timeLost {
			// 只为同路径已有后续确认的缺口设定时限。纯尾丢仍由 PTO 处理。
			if pn < lane.largestAcked {
				at := slot.meta.SentAt.Add(lossDelay)
				if s.gapDeadline.IsZero() || at.Before(s.gapDeadline) {
					s.gapDeadline = at
				}
			}
			break
		}
		slot.meta.Lost = true
		lane.cc.OnPacketLost(&slot.meta)
		if grp != nil {
			grp.OnPacketLost(&slot.meta)
		}
		lostInFrame++
		s.Stats.PktsLost.Add(1)
		if s.dropWin != nil && !lane.isTCP {
			s.dropWin.ObserveLoss(slot.meta.Bytes)
		}
		if slot.meta.Bytes > MinSafeDatagram && !lane.isTCP && !lane.plainTransport {
			lane.largeConsecLos++
			verified := lane.probedWide || lane.probedMid
			// Only shrink MTU on genuine PMTU blackhole (small packets succeeding while large packets drop!),
			// NEVER on bulk congestion loss bursts!
			if lane.smallAckSinceLarge >= 12 &&
				((!verified && lane.largeConsecLos >= 32) || (verified && lane.largeConsecLos >= 96)) &&
				int(lane.mtu.Load()) > MinSafeDatagram && lane.cc.State != CCDrain {
				lane.mtu.Store(MinSafeDatagram)
				lane.largeConsecLos = 0
				lane.smallAckSinceLarge = 0
			}
		}
		if slot.meta.SymID != 0 {
			lostSyms = append(lostSyms, LostSymEvent{ID: slot.meta.SymID, SentAt: slot.meta.SentAt})
		}
		lane.deleteOverflow(pn)
		lane.oldestUnacked++
	}

	if ackedInFrame+lostInFrame > 0 && !lane.isTCP {
		lane.cc.ApplyBatchLoss(ackedInFrame, lostInFrame, now)
	}
	return lostSyms
}

// ACK 热路径只提前全局期限。到期才重查各路径的当前缺口，已补齐的缺口自动失效。
func (s *Session) checkGapsLocked(now time.Time) []LostSymEvent {
	if s.gapDeadline.IsZero() || now.Before(s.gapDeadline) {
		return nil
	}
	s.gapDeadline = time.Time{}
	var paths [maxActiveLanes * 2]pathFeedback
	touched := paths[:0]
	for _, l := range s.lanes {
		if !l.isTCP && l.oldestUnacked < l.largestAcked {
			touched = append(touched, pathFeedback{lane: l})
		}
	}
	return s.finishFeedbackLocked(touched, now, nil)
}

// --- TX Scheduler Loop (Path Scheduling + Reactive ARQ + GSO Batching) ---

func (s *Session) txLoop() {
	defer func() {
		s.arqTx.Close()
	}()
	var innerBuf [MaxPlaintext]byte
	var plainBuf [MaxPlaintext]byte
	var batchBufs [BatchMax]*[MaxWireDatagram]byte
	var batchPkts [BatchMax]TxPacket
	var backlog txBacklog
	var eligibleBuf [maxActiveLanes * 2]*laneState
	var ecfBuf [maxActiveLanes * 2]*laneState
	var nextPTOCheck time.Time
	var lastRepair bool
	var previousStreamID uint32
	ptoByPath := make(map[uint32]time.Duration, maxActiveLanes)
	bulkPTOByPath := make(map[uint32]time.Duration, maxActiveLanes)
	ackTimer := time.NewTimer(maxAckDelay)
	defer ackTimer.Stop()

schedule:
	for {
		if s.ctx.Err() != nil {
			return
		}
		now := time.Now()

		// 1. Sample clean BottleneckGroup baseline loss & RTT in ONE zero-alloc pass.
		sampleDue := runtime.GOOS == "linux" && !now.Before(backlog.next)
		s.stateMu.Lock()
		gapLost := s.checkGapsLocked(now)
		deadline := s.gapDeadline
		snap := s.fabric.SnapshotTXState(s.lanes)
		if sampleDue {
			backlog.snapshot(s, now)
		}
		s.stateMu.Unlock()
		if sampleDue {
			backlog.sample(now)
		}
		if len(gapLost) > 0 {
			s.arqTx.Feedback(nil, gapLost)
		}
		gapWait := func(wait time.Duration) time.Duration {
			if !deadline.IsZero() {
				return min(wait, time.Until(deadline))
			}
			return wait
		}
		maxRTT := snap.MaxRTT
		bulkLoss, fastLoss := snap.BulkLoss, snap.FastLoss
		draining := snap.Draining
		lossy := bulkLoss >= 0.04 || fastLoss >= 0.04 || s.arqRx.HasGap()
		s.lossyHint.Store(lossy)

		if s.txQHasPing.Load() {
			s.sendPendingPings(now)
		}
		if s.arqTx.InflightCount() == 0 {
			nextPTOCheck = time.Time{}
		} else {
			// 至少每个 ACK 周期更新一次各路 RTT 和新队首。若某个队首
			// 会更早到期，直接在该时刻复查，避免两种轮询周期叠加。
			if !now.Before(nextPTOCheck) {
				at := s.sweepArqPTO(now, maxRTT, ptoByPath, bulkPTOByPath)
				nextPTOCheck = now.Add(maxAckDelay)
				if !at.IsZero() && at.Before(nextPTOCheck) {
					nextPTOCheck = at
				}
			}
			if deadline.IsZero() || nextPTOCheck.Before(deadline) {
				deadline = nextPTOCheck
			}
		}

		ackDue, ackAt := s.checkAckStatus(now, lossy)
		// 复用缺口重检的唤醒点。已到期但暂无可用路径时仍沿用原退避。
		if !ackDue && !ackAt.IsZero() && (deadline.IsZero() || ackAt.Before(deadline)) {
			deadline = ackAt
		}
		// 复用数据包的限速、封包和批量发送路径。优先发送窗口更新，
		// 但窗口已满时必须允许重传推进确认，不能被等待分配新序号的帧阻塞。
		var retryID, retryPath uint32
		var retrySize int
		var repeated bool
		if s.arqTx.HasLostPending() && (!s.arqTx.CanAcceptUrgent() || !s.hasPureControl()) {
			retryID, retryPath, retrySize, repeated = s.arqTx.nextRepair()
		}
		// 一批只选一次。全部流被窗口阻塞时由 onWindow 唤醒，不分配空批。
		var pickedStream *Stream
		var isInteractive bool
		var activeBulkCnt int
		hasWork := s.hasUrgentQueue()
		switch {
		case !s.arqTx.CanAcceptUrgent():
			hasWork = s.hasDatagramOnly()
		case retryID != 0 && !(lastRepair && repeated) && (hasWork || s.activeOutStreams.Load() > 0):
			hasWork = hasWork || s.arqTx.CanAccept()
		case s.arqTx.CanAccept():
			st, small, bulk := s.selectStream()
			hasWork = hasWork || st != nil
			// 已修过的同一缺口可能在一个批次耗尽之前又超时。首修
			// 仍有优先权，但连续重试不能无限饿死可提交的首发数据。
			if st != nil && repeated && lastRepair {
				retryID = 0
			}
			if retryID == 0 {
				pickedStream, isInteractive, activeBulkCnt = st, small, bulk
			}
		}
		if !hasWork && !ackDue && retryID == 0 {
			if !deadline.IsZero() {
				s.ackIdleWake.Store(int64(deadline.Sub(s.epoch)))
			}
			ackTimer.Reset(gapWait(maxAckDelay))
			select {
			case <-s.txWakeCh:
			case <-ackTimer.C:
			case <-s.ctx.Done():
				return
			}
			s.ackIdleWake.Store(0)
			continue
		}

		// Standalone ACK / SymAck / DropWindow when no outgoing data exists.
		if ackDue && (!hasWork || retryID != 0) {
			if s.trySendAckOnly(now) {
				continue
			}
			ackTimer.Reset(gapWait(5 * time.Millisecond))
			select {
			case <-s.txWakeCh:
			case <-ackTimer.C:
			case <-s.ctx.Done():
				return
			}
			continue
		}

		// 4. Select stream priority & target path (Phase-1 Dirichlet BWR Split vs Phase-2 Stream-Affinity/DAPS).
		ctrlUrgent := s.hasPureControl()
		urgentQ := s.hasUrgentQueue()
		preferLowLat := ctrlUrgent || urgentQ || isInteractive
		bypassPacing := retryID == 0 && ctrlUrgent
		var groupRate float64
		var groupInf, groupCap int64
		minDgramNeed := s.minDatagramNeed()
		overhead := s.wireOverhead()
		splitEnabled, _ := effectiveHandshakeSplit(s.opts.HandshakeSplit, s.opts.Stealth)
		wantHandshakeSplit := splitEnabled && !urgentQ && retryID == 0 && minDgramNeed == 0 &&
			pickedStream != nil && pickedStream.inHandshakeSplit(s.opts.HandshakeSplit, s.opts.Stealth)
		wantSplitCtrl := splitEnabled && urgentQ && retryID == 0 && minDgramNeed == 0 && s.onlyStreamOpenOrAcceptCtrl()

		// Combined pre-batch stateMu snapshot: pick lane, DAPS offset, MTU, batch pacing & sealing parameters in ONE lock!
		var (
			lane            *laneState
			earliestNext    time.Time
			dapsAhead       uint64
			handshakeSplit  bool
			splitGroupID    uint32
			caps            SocketCaps
			isTCPRail       bool
			laneLoss        float64
			lanePaceRate    float64
			laneFastDecided int
			laneMTU         int
			hasMultiLanes   bool
			batchRemote     netip.AddrPort
			batchLocalIP    netip.Addr
			batchIsPlain    bool
			batchFastFC     *fastQUICCrypto
			batchGrp        *GroupCC
			batchBasePN     uint64
			batchInflight   int64
			batchInfCap     int64
			batchNextSend   time.Time
			batchRailCan    func() bool
			batchCanSeal    bool
		)
		s.stateMu.Lock()
		for _, group := range s.fabric.groups {
			s.reclaimIdleLocked(group, now)
		}
		eligible := s.lanes
		var released time.Time
		filtered := runtime.GOOS == "linux" && backlog.active && !urgentQ && retryID == 0
		if filtered {
			eligible, released = backlog.candidates(s.lanes, eligibleBuf[:0], now)
		}
		if wantHandshakeSplit {
			lane, earliestNext, handshakeSplit = s.fabric.selectSplitLane(eligible, now, pickedStream, activeBulkCnt > 0, s.server)
		} else if wantSplitCtrl {
			lane = s.fabric.selectSplitControlLane(eligible, now, s.server)
		}
		if !handshakeSplit && !urgentQ && pickedStream != nil && isInteractive && minDgramNeed == 0 {
			lane, earliestNext, groupRate, groupInf, groupCap = s.fabric.pickStreamPathBudget(eligible, now, activeBulkCnt == 0, s.server)
		}
		var streamRemBytes uint64
		if pickedStream != nil && !urgentQ && !handshakeSplit && retryID == 0 {
			if rem, finite := pickedStream.remainingBytes(); finite && rem > 0 {
				streamRemBytes = rem
			}
		}
		if retryID != 0 {
			lane, earliestNext, groupRate, groupInf, groupCap = s.fabric.pickRepairPathBudget(s.lanes, now, retryPath, retrySize+overhead, s.server, !hasWork)
			minDgramNeed = retrySize
		}
		if lane == nil && earliestNext.IsZero() {
			pickFrom := eligible
			// 仅在有限尾段（<= 128 KiB）且多路径存在真实 RTT 异构时启用 ECF（CoNEXT '17），
			// 避免大流主体阶段或快路满窗时误阻断可用路径。
			if streamRemBytes > 0 && streamRemBytes <= 2*streamChunkSize && len(eligible) >= 2 && !urgentQ && !handshakeSplit && retryID == 0 {
				ecfCand := ecfBuf[:0]
				for _, cand := range eligible {
					if !s.fabric.ecfSlowPathBlocked(cand, eligible, now, streamRemBytes, max(1, activeBulkCnt), s.server) {
						ecfCand = append(ecfCand, cand)
					}
				}
				if len(ecfCand) > 0 && len(ecfCand) < len(eligible) {
					pickFrom = ecfCand
				}
			}
			lane, earliestNext = s.fabric.PickSendLane(pickFrom, now, bypassPacing, preferLowLat, 0, minDgramNeed, overhead, s.server)
			if len(ecfBuf) > 0 {
				clear(ecfBuf[:])
			}
		}
		waitCapacity := lane == nil && earliestNext.IsZero() && len(eligible) != 0
		if filtered {
			clear(eligible)
		}
		held := lane == nil && !released.IsZero() && (earliestNext.IsZero() || released.Before(earliestNext))
		if held {
			earliestNext = released
		}
		if lane != nil {
			// 控制和分拆修复仍可发送，但不借其优先级夹带新的流正文。
			if runtime.GOOS == "linux" && backlog.active && urgentQ && !backlog.held(lane, now).IsZero() {
				pickedStream = nil
			}
			if !urgentQ && !handshakeSplit && pickedStream != nil && !isInteractive && activeBulkCnt > 0 {
				// 快路径可发送的提前量由所有活跃大流共享。
				dapsAhead = ComputeDapsAheadOffset(lane, s.lanes, now) / uint64(activeBulkCnt)
			}
			if lane.cc != nil {
				splitGroupID = lane.cc.GroupID
			}
			caps = lane.caps
			isTCPRail = lane.isTCP
			laneLoss = lane.cc.EffectiveLoss()
			lanePaceRate = lane.cc.EffectivePacingRate()
			laneFastDecided = lane.cc.FastDecided
			laneMTU = int(lane.mtu.Load())
			if pickedStream != nil && !urgentQ && !isTCPRail {
				laneMTU = sharedStreamMTU(lane, s.lanes)
			}
			hasMultiLanes = s.hasMultipleActiveLanesLocked()
			batchRemote = lane.remoteAddr
			batchLocalIP = lane.localIP
			batchIsPlain = lane.plainTransport
			batchFastFC = lane.fastQUIC
			batchGrp = s.fabric.GroupFor(lane)
			batchBasePN = lane.nextPktNum
			batchInflight = lane.cc.Inflight
			batchInfCap = lane.cc.InflightCap
			if groupRate > 0 && groupCap > batchInfCap {
				batchInflight = groupInf
				batchInfCap = groupCap
			}
			batchNextSend = lane.cc.NextSend
			batchRailCan = lane.railCanSend
			batchCanSeal = lane.phase != laneRetired && (!s.server || lane.railSend != nil || batchRemote.IsValid())
		}
		// 与 ACK 释放额度在同一个临界区交接，避免查完窗口再登记时错过唤醒。
		s.waitCapacity = waitCapacity
		s.stateMu.Unlock()

		if lane == nil {
			// 双向都有积压时，不能互等对端的 ACK 才能释放数据窗口。
			if ackDue && s.trySendAckOnly(now) {
				continue
			}
			sleepDur := 5 * time.Millisecond
			if !earliestNext.IsZero() {
				if d := time.Until(earliestNext); d > 0 && d < sleepDur {
					sleepDur = d
				} else if d <= 0 {
					sleepDur = 2 * time.Millisecond
				}
			}
			if held {
				// 复用 ACK 定时器，可被控制、修复和既有截止时间提前唤醒。
				sleepDur = time.Until(released)
				if sleepDur <= 0 {
					continue
				}
			}
			if !held && sleepDur <= 4*time.Millisecond && !earliestNext.IsZero() && (deadline.IsZero() || !deadline.Before(earliestNext)) {
				SmoothWait(earliestNext)
			} else {
				ackTimer.Reset(gapWait(sleepDur))
				select {
				case <-s.txWakeCh:
				case <-ackTimer.C:
				case <-s.ctx.Done():
					return
				}
			}
			continue
		}

		// 5. Uniform-length GSO / sendmmsg batch packing on chosen lane (zero stateMu locks inside loop!).
		maxBatch := 1
		lookahead := time.Duration(0)
		if !isTCPRail && !handshakeSplit {
			if caps.HasGSO || caps.HasTxTime || caps.HasBatch {
				batchRate := lanePaceRate
				if groupRate > batchRate {
					batchRate = groupRate
				}
				maxBatch, lookahead = udpQuantum(batchRate, laneMTU, laneLoss, batchInfCap)
			}
		}

		if s.dropWin != nil && !isTCPRail {
			if _, splitCap := s.dropWin.PlanAvoidance(laneMTU, laneMTU); splitCap > 0 && splitCap < laneMTU {
				laneMTU = splitCap
			}
		}
		targetPlainLen := min(MaxPlaintext, laneMTU-overhead)
		if s.server && isInteractive && !urgentQ && !handshakeSplit && pickedStream != nil && !isTCPRail && previousStreamID != pickedStream.id {
			previousStreamID = pickedStream.id
			if !ackDue && activeBulkCnt == 0 && s.activeOutStreams.Load() == 1 && !s.arqTx.HasLostPending() && pickedStream.coalescePrefix(targetPlainLen) {
				// 只给相邻写入一个报文的串行化时间。后续数据、控制信号和
				// 缺口到期都能提前唤醒，不累积额外填充，也不推迟 EOF。
				budget := time.Duration(float64(laneMTU) * 8 * float64(time.Second) / (s.opts.InitialMbps * 1e6))
				budget = min(maxAckDelay, budget)
				ackTimer.Reset(gapWait(budget))
				select {
				case <-s.txWakeCh:
				case <-ackTimer.C:
				case <-s.ctx.Done():
					return
				}
				continue
			}
		}
		if retryID != 0 && retrySize > targetPlainLen {
			s.rescueOversizedSymbol(retryID, min(targetPlainLen, MinSafeDatagram-overhead))
			continue
		}

		type batchCommitEntry struct {
			pktNum       uint64
			wireLen      int
			symID        uint32
			streamLen    uint16
			ackEliciting bool
		}
		var batchCommits [BatchMax]batchCommitEntry
		batchN := 0
		var racePayloads [][]byte
		estPaceBps := max(float64(minPathRateBytes), lanePaceRate)
		estNextSend := batchNextSend
		if groupRate > 0 {
			estPaceBps = groupRate
			estNextSend = now
		}
		estInflight := batchInflight

		sealIntoBatch := func(plain []byte, symID uint32, ackEliciting bool) bool {
			if !batchCanSeal || len(plain) == 0 || batchN >= BatchMax {
				return false
			}
			pktNum := batchBasePN + uint64(batchN)
			wire := getWireBuf()
			var pkt []byte
			var err error
			switch {
			case batchFastFC != nil:
				pkt, err = batchFastFC.SealDatagram(wire[:], pktNum, plain, MaxWireDatagram)
			case batchIsPlain:
				if StdPlainHdrLen+len(plain) > MaxWireDatagram {
					err = errWire
				} else {
					be.PutUint32(wire[:StdPlainHdrLen], uint32(pktNum))
					copy(wire[StdPlainHdrLen:], plain)
					pkt = wire[:StdPlainHdrLen+len(plain)]
				}
			default:
				pkt, err = s.crypto.SealDataCovered(s.opts.Cover, wire[:], lane.token, lane.id, pktNum, plain)
			}
			if err != nil {
				putWireBuf(wire)
				return false
			}
			wireLen := len(pkt)
			batchBufs[batchN] = wire
			batchPkts[batchN] = TxPacket{
				Data:    pkt,
				To:      batchRemote,
				LocalIP: batchLocalIP,
			}
			batchCommits[batchN] = batchCommitEntry{
				pktNum:       pktNum,
				wireLen:      wireLen,
				symID:        symID,
				ackEliciting: ackEliciting,
			}
			batchN++
			if ackEliciting {
				estInflight += int64(wireLen)
				dur := time.Duration(float64(wireLen) / estPaceBps * float64(time.Second))
				if estNextSend.Before(now) {
					estNextSend = now.Add(dur)
				} else {
					estNextSend = estNextSend.Add(dur)
				}
			}
			return true
		}

		flushBatch := func() int {
			if batchN == 0 {
				return 0
			}
			var totWire, tracked uint64
			s.stateMu.Lock()
			lane.nextPktNum = batchBasePN + uint64(batchN)
			train := batchGrp.nextTrain(now)
			for i := range batchN {
				c := &batchCommits[i]
				totWire += uint64(c.wireLen)
				if c.ackEliciting {
					var ns time.Time
					if groupRate > 0 {
						// 同一批由组时钟排程。内核使用该包之前的字节量，
						// 批次提交后再把实际占用的时间分摊给同组路径。
						ns = now.Add(time.Duration(float64(tracked) / groupRate * float64(time.Second)))
						lane.cc.recordSent(now, c.wireLen)
						lane.pendingGroupRate = groupRate
					} else {
						ns = lane.cc.OnPacketSent(now, c.wireLen)
					}
					tracked += uint64(c.wireLen)
					lane.storeSent(sentSlot{
						meta: SentPktMeta{
							PktNum: c.pktNum,
							train:  train,
 service:batchGrp.serviceTime(c.wireLen),
							SentAt: now,
							Bytes:  c.wireLen,
							SymID:  c.symID,
						},
					})
					if caps.HasTxTime && !ns.IsZero() {
						batchPkts[i].TxTime = ns
					}
				}
			}
			lane.reserveWrite(batchBasePN, tracked)
			s.stateMu.Unlock()
			n := s.writePreparedBatch(lane, batchPkts[:batchN], totWire, tracked, now, batchGrp)
			if n > 1 {
				s.Stats.BatchedPkts.Add(uint64(n))
			}
			if retryID != 0 {
				s.Stats.Retransmits.Add(uint64(n))
			}
			service := 0
			for i := range batchN {
				if i < n {
					service += int(batchCommits[i].streamLen)
				}
				putWireBuf(batchBufs[i])
				batchBufs[i] = nil
			}
			s.chargeStream(pickedStream, service)
			batchN = 0
			return n
		}

		var ctrlSplitBuf [8]ctrlSplitEvent
		ctrlSplitEvents := ctrlSplitBuf[:0]
		emittedSplitBytes := 0

		moreStreamData := false
		for bIdx := 0; bIdx < maxBatch; bIdx++ {
			if bIdx > 0 {
				railOK := batchRailCan == nil || batchRailCan()
				canMore := railOK &&
					((bypassPacing && estInflight < 96<<10) ||
						(estInflight < batchInfCap && !estNextSend.After(now.Add(lookahead))))
				if !canMore || (retryID == 0 && !s.arqTx.CanAccept() && !s.hasUrgentQueue()) {
					break
				}
			}

			plain := plainBuf[:0]
			if retryID != 0 {
				frame, id := s.arqTx.Retransmit(plain, targetPlainLen, lane.id, now)
				if id == 0 {
					// 首包在选路前已检查过长度。此时取不到说明迟到 ACK
					// 或新缺口改变了队首，直接重选，不走本机提交失败的退避。
					if bIdx == 0 {
						continue schedule
					}
					break
				}
				if s.dropWin != nil && !isTCPRail {
					// 在帧前填充，保持尾帧的长度省略语义，不改变重传的原始数据。
					pad, _ := s.dropWin.PlanAvoidance(len(frame)+overhead, laneMTU)
					if repeated && len(frame)+overhead < laneMTU-128 {
						// Repeated loss of a sub-MTU packet (including a Phase-1 split fragment)
						// can stall across an unmapped middlebox length drop window; jump to
						// targetPlainLen (already capped by PlanAvoidance splitCap) to escape in 1 PTO.
						pad = max(pad, targetPlainLen-len(frame))
					}
					if pad > 0 && len(frame)+pad <= targetPlainLen {
						n := len(frame)
						frame = frame[:n+pad]
						copy(frame[pad:], frame[:n])
						clear(frame[:pad])
					}
				}
				if !sealIntoBatch(frame, id, true) {
					s.arqTx.Feedback(nil, []LostSymEvent{{ID: id, SentAt: now}})
					break
				}
				continue
			}
			if bIdx == 0 {
				plain = s.appendPendingAcks(plain, targetPlainLen/3, now, lossy)
			}

			symHdrReserve := s.arqTx.HeaderLen()
			avail := targetPlainLen - len(plain) - symHdrReserve
			if avail < 32 {
				if len(plain) > 0 {
					sealIntoBatch(plain, 0, false)
				}
				break
			}
			// Stealth subtle length jitter on final segment (keeps GSO trains uniform!).
			if !urgentQ && s.opts.Stealth != StealthOff && avail >= 900 && (!caps.HasGSO || bIdx == maxBatch-1) {
				if r := fastRandomUint32(); r&0xFF < 32 {
					avail -= 1 + int((r>>8)%48)
				}
			}

			inner := innerBuf[:0]
			hasCtrl, hasRetry, hasDgram := false, false, false
			hasOpen, hasWindow := false, false

			if s.txQUrgent.Load() {
				if s.arqTx.CanAcceptUrgent() {
					before := len(inner)
					inner, hasOpen, hasWindow, ctrlSplitEvents = s.packQueueTrack(&s.ctrlQ, inner, avail, ctrlSplitEvents)
					hasCtrl = len(inner) > before
					before = len(inner)
					inner, _, _ = s.packQueue(&s.retryQ, inner, avail)
					hasRetry = len(inner) > before
				}
				if !hasCtrl && !hasRetry && s.txQHasDgram.Load() {
					dgramAvail := (laneMTU - overhead) - len(plain)
					maxSessPlain := s.maxActiveLanePlain(overhead)
					before := len(inner)
					inner = s.packDatagrams(inner, dgramAvail, laneMTU-overhead, maxSessPlain)
					hasDgram = len(inner) > before
				}
			}

			skipPiggyback := pickedStream != nil && hasMultiLanes && splitEnabled && !handshakeSplit &&
				(hasCtrl || hasRetry) && pickedStream.inHandshakeSplit(s.opts.HandshakeSplit, s.opts.Stealth)

			moreStreamData = false
			streamStart := len(inner)
			inPhase1 := pickedStream != nil && pickedStream.inHandshakeSplit(s.opts.HandshakeSplit, s.opts.Stealth)
			tcpPhase1Slice := !handshakeSplit && isTCPRail && inPhase1 && s.opts.Stealth != StealthOff
			if pickedStream != nil && !skipPiggyback && !hasDgram && streamStart < avail-24 && s.arqTx.CanAccept() {
				var dLen int
				var more, ok bool
				streamAvail := avail - streamStart
				if handshakeSplit || tcpPhase1Slice {
					streamAvail = pickedStream.handshakeSplitCap(streamAvail, s.opts.HandshakeSplit, s.opts.Stealth)
				}
				inner, dLen, _, more, ok = pickedStream.popStreamFrameInto(inner, streamAvail, dapsAhead, streamStart == 0)
				if ok {
					if handshakeSplit && dLen > 0 {
						emittedSplitBytes += dLen
					}
					if dapsAhead > 0 {
						dapsAhead += uint64(dLen)
					}
					moreStreamData = more
				}
			}

			if len(inner) == 0 {
				if len(plain) > 0 {
					sealIntoBatch(plain, 0, false)
				}
				break
			}
			s.lastDataActivity.Store(now.UnixNano())
			if !s.server && s.opts.ElasticLanes && !s.elasticScaled.Load() {
				s.maybeTriggerElasticScaleUp()
			}

			// Pure unreliable datagram -> send unwrapped without SymID.
			if hasDgram && !hasCtrl && !hasRetry {
				plain = append(plain, inner...)
				sealIntoBatch(plain, 0, true)
				if !s.opts.DisableRacing && !draining && fastLoss >= 0.03 && hasMultiLanes {
					racePayloads = append(racePayloads, append([]byte(nil), inner...))
				}
				break
			}

			symID, ok := s.arqTx.Register(inner, hasCtrl || hasRetry, lane.id, now)
			if !ok {
				break
			}

			// Stealth padding on control/open packets, TCP Phase-1 inner TLS handshake frames,
			// or when DropWindow demands Pad-Up.
			padNeeded := s.computeStealthPad(lane, len(plain)+SymHeaderLen(symID, len(inner), true)+len(inner), hasOpen, hasCtrl, inPhase1)
			if padNeeded > 0 && len(plain)+SymHeaderLen(symID, len(inner), false)+len(inner)+padNeeded <= laneMTU-overhead {
				plain = AppendSymLen(plain, symID, inner)
				plain = AppendPadding(plain, padNeeded)
			} else {
				plain = AppendSymTail(plain, symID, inner)
			}

			if !sealIntoBatch(plain, symID, true) {
				s.arqTx.Feedback(nil, []LostSymEvent{{ID: symID, SentAt: now}})
				break
			}
			batchCommits[batchN-1].streamLen = uint16(len(inner) - streamStart)

			// Speculative 1-packet racing for tiny StreamOpen & tiny interactive requests (e.g. HTTP GET
			// <= 512B -> <0.0004% wire cost, cuts 1-RTT PTO stalls from p to p^2 on lossy/cold links!)
			// and StreamWindow on lossy links. Auto-disabled on proven 0%-loss, draining, or Phase-1 split frames!
			openRace := hasOpen && !(splitEnabled && s.opts.FastOpen) && (fastLoss >= 0.015 || laneFastDecided < 32)
			reqRace := !handshakeSplit && isInteractive && len(inner) <= 512 && !hasCtrl && (fastLoss >= 0.015 || laneFastDecided < 32)
			winRace := hasWindow && fastLoss >= 0.03
			if !s.opts.DisableRacing && !draining && (openRace || reqRace || winRace) && hasMultiLanes {
				var rbuf [MaxPlaintext]byte
				rplain := AppendSymTail(rbuf[:0], symID, inner)
				racePayloads = append(racePayloads, append([]byte(nil), rplain...))
			}

			if hasCtrl || hasOpen || handshakeSplit || !moreStreamData {
				break
			}
		}

		prepared := batchN
		emitted := flushBatch()
		if emitted != 0 {
			lastRepair = retryID != 0
			if len(ctrlSplitEvents) > 0 && splitEnabled {
				s.streamMu.RLock()
				for _, ev := range ctrlSplitEvents {
					if cst := s.streams[ev.streamID]; cst != nil && cst.split.budget > 0 {
						switched, dirAvoided := cst.recordSplitSend(lane.id, splitGroupID, ev.dataLen, ev.dataLen > 0)
						if ev.dataLen > 0 {
							s.Stats.SplitFragments.Add(1)
							if switched {
								s.Stats.SplitPathSwitches.Add(1)
							}
							if dirAvoided {
								s.Stats.SplitDirAvoided.Add(1)
							}
						}
					}
				}
				s.streamMu.RUnlock()
			}
			if handshakeSplit && emittedSplitBytes > 0 && pickedStream != nil {
				switched, dirAvoided := pickedStream.recordSplitSend(lane.id, splitGroupID, emittedSplitBytes, true)
				s.Stats.SplitFragments.Add(1)
				if switched {
					s.Stats.SplitPathSwitches.Add(1)
				}
				if dirAvoided {
					s.Stats.SplitDirAvoided.Add(1)
				}
			}
		}
		if emitted != prepared {
			racePayloads = nil
		}
		emittedAny := emitted > 0 || len(racePayloads) > 0

		// 仅在已判丢且新数据已发完时，允许一次受发送时钟约束的跨路径重试。
		// 不附加校验帧。每次均以同一序号交付，任一路返回确认即可停止。
		if retryID != 0 && !hasWork && hasMultiLanes && !s.opts.DisableRacing && !draining && !isTCPRail &&
			s.arqTx.CanAccept() && uint64(s.arqTx.InflightCount())*uint64(laneMTU) <= s.interactiveBytes {
			for i := 0; i < emitted; i++ {
				c := &batchCommits[i]
				at := time.Now()
				s.stateMu.Lock()
				sib := s.fabric.PickRepairLane(s.lanes, at, lane.id, c.wireLen, s.server)
				if sib == lane || sib == nil || sib.cc.SRTT == 0 || lane.cc.SRTT == 0 || sib.cc.SRTT/2 > lane.cc.SRTT {
					sib = nil
				}
				s.stateMu.Unlock()
				if sib != nil {
					if !at.After(now) {
						continue
					}
					data := s.arqTx.retryCopy(innerBuf[:0], c.symID, now, laneLoss)
					if len(data) > 0 && s.transmitPacket(sib, at, data, c.symID, true) {
						s.arqTx.commitCopy(c.symID, now, sib.id, at)
						s.Stats.Retransmits.Add(1)
						s.Stats.RacedPackets.Add(1)
					}
				}
			}
		}

		for _, racePlain := range racePayloads {
			s.stateMu.Lock()
			sib := s.fabric.PickLowestLatencyLane(s.lanes, now, lane.id, s.server)
			s.stateMu.Unlock()
			if sib != nil && s.transmitPacket(sib, now, racePlain, 0, false) {
				s.Stats.RacedPackets.Add(1)
			}
		}

		if !emittedAny {
			ackTimer.Reset(gapWait(1500 * time.Microsecond))
			select {
			case <-s.txWakeCh:
			case <-ackTimer.C:
			case <-s.ctx.Done():
				return
			}
		}
	}
}

func (s *Session) sweepArqPTO(now time.Time, maxRTT time.Duration, limits, bulkLimits map[uint32]time.Duration) time.Time {
	clear(limits)
	clear(bulkLimits)
	s.stateMu.Lock()
	var grpSRTT [4]time.Duration
	for _, l := range s.lanes {
		if l.phase == laneActive && l.cc != nil && l.cc.SRTT > 0 && l.cc.GroupID >= 1 && l.cc.GroupID <= 3 {
			if cur := grpSRTT[l.cc.GroupID]; cur == 0 || l.cc.SRTT < cur {
				grpSRTT[l.cc.GroupID] = l.cc.SRTT
			}
		}
	}
	for _, l := range s.lanes {
		if l.cc == nil {
			continue
		}
		srtt := l.cc.SRTT
		if srtt == 0 && l.cc.GroupID >= 1 && l.cc.GroupID <= 3 {
			srtt = grpSRTT[l.cc.GroupID]
		}
		if srtt == 0 {
			continue
		}
		// 尾包及已稳态无排队链路 PTO = 平滑 RTT + max(4*rttVar, maxAckDelay) + 对端 ACK 延迟。
		// 在冷启动首轮大突发（FastDecided < 32）或检测到真实排队抬头时放宽 bulkLimits，
		// 既防首轮 FIFO 队列虚假重传风暴，又不拖慢稳态无排队多流（down4）尾包修复。
		limits[l.id] = srtt + max(4*l.rttVar, maxAckDelay) + maxAckDelay
		if l.cc.FastDecided < 32 || l.cc.EffectiveQueueDelay() > 2*maxAckDelay || (l.cc.LatestRTT > srtt+2*maxAckDelay) {
			refRTT := max(srtt, l.cc.LatestRTT)
			bulkLimits[l.id] = refRTT + max(4*l.rttVar, refRTT/2, maxAckDelay) + maxAckDelay
		}
	}
	s.stateMu.Unlock()
	return s.arqTx.SweepPTOWithBulk(now, limits, bulkLimits, 2*maxRTT+maxAckDelay)
}

// rescueOversizedSymbol splits a frame after MTU shrink. The original ID carries a reliable Skip.
func (s *Session) rescueOversizedSymbol(symID uint32, maxPlain int) {
	body := s.arqTx.ExtractAndSkip(symID)
	if len(body) == 0 {
		return
	}
	var rescued []txItem
	var rescuedCtrl []txItem
	_ = ParseFrames(body, func(f Frame) error {
		switch f.Type {
		case FrameStreamOpen:
			open := txItem{kind: FrameStreamOpen, streamID: f.StreamID, addr: f.Addr, data: f.Data}
			// Open 的首段从流偏移 0 开始。若新 MTU 放不下，单独重发
			// 地址并沿用下方的数据拆分逻辑，不再推进流的发送偏移。
			if itemWireSize(open)+SymHeaderLen(math.MaxUint32, 0, true) <= maxPlain {
				rescuedCtrl = append(rescuedCtrl, open)
				break
			}
			open.data = nil
			rescuedCtrl = append(rescuedCtrl, open)
			f.Offset, f.Flags = 0, 0
			fallthrough
		case FrameStreamData:
			data := f.Data
			off := f.Offset
			// 为拆分后可能变长的序号和偏移量预留足够空间。
			safeChunk := maxPlain - SymHeaderLen(math.MaxUint32, 0, true) - StreamDataHeaderLen(f.StreamID, off+uint64(len(data)), len(data), false)
			for len(data) > 0 || f.Flags&StreamFlagFIN != 0 {
				take := min(len(data), safeChunk)
				cp := make([]byte, take)
				copy(cp, data[:take])
				data = data[take:]
				var fl byte
				if len(data) == 0 {
					fl = f.Flags
				}
				rescued = append(rescued, txItem{
					kind: FrameStreamData, streamID: f.StreamID, flags: fl, offset: off, data: cp,
				})
				off += uint64(take)
				if len(data) == 0 {
					break
				}
			}
		case FrameStreamAccept, FrameStreamReset:
			rescuedCtrl = append(rescuedCtrl, txItem{kind: f.Type, streamID: f.StreamID, status: f.Status})
		case FrameStreamWindow:
			rescuedCtrl = append(rescuedCtrl, txItem{kind: FrameStreamWindow, streamID: f.StreamID, offset: f.Offset})
		case FrameLaneRetire:
			rescuedCtrl = append(rescuedCtrl, txItem{kind: FrameLaneRetire, streamID: f.LaneID})
		case FrameQoSHint:
			rescuedCtrl = append(rescuedCtrl, txItem{kind: FrameQoSHint, status: f.QoSHint})
		}
		return nil
	})
	if len(rescued) > 0 || len(rescuedCtrl) > 0 {
		s.Stats.Retransmits.Add(uint64(len(rescued) + len(rescuedCtrl)))
		s.txQMu.Lock()
		s.ctrlQ = append(s.ctrlQ, rescuedCtrl...)
		s.retryQ = append(s.retryQ, rescued...)
		s.syncTxQFlagsLocked()
		s.txQMu.Unlock()
	}
}

// --- Stream & Helper Scheduling Primitives ---

func (s *Session) hasPureControl() bool {
	return s.txQHasCtrl.Load()
}

func (s *Session) hasUrgentQueue() bool {
	return s.txQUrgent.Load()
}

func (s *Session) hasDatagramOnly() bool {
	return s.txQHasDgram.Load()
}

func (s *Session) hasMultipleActiveLanesLocked() bool {
	n := 0
	for _, l := range s.lanes {
		if l.phase == laneActive && l.cc != nil && !l.cc.Quarantined {
			n++
			if n >= 2 {
				return true
			}
		}
	}
	return false
}

func (s *Session) hasMultipleActiveLanes() bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.hasMultipleActiveLanesLocked()
}

func (s *Session) maxActiveSRTTLocked() time.Duration {
	var maxR time.Duration
	for _, l := range s.lanes {
		if l.phase == laneActive && l.cc != nil && l.cc.SRTT > maxR {
			maxR = l.cc.SRTT
		}
	}
	if maxR == 0 {
		return 150 * time.Millisecond
	}
	return maxR
}

// 同时考虑路径确认和会话缺口。正常顺序包不会单独触发会话确认。
func (s *Session) checkAckStatus(now time.Time, lossy bool) (due bool, next time.Time) {
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase == laneRetired || !l.rxAckDirtyFlag.Load() {
			continue
		}
		at := l.ackDeadline(now, lossy)
		if at.IsZero() {
			continue
		}
		if !now.Before(at) {
			s.stateMu.Unlock()
			return true, at
		}
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	s.stateMu.Unlock()
	if at := s.arqRx.symAckDeadline(now); !at.IsZero() && (next.IsZero() || at.Before(next)) {
		next = at
	}
	return !next.IsZero() && !now.Before(next), next
}

func (s *Session) appendPendingAcks(dst []byte, budget int, now time.Time, lossy bool) []byte {
	startLen := len(dst)
	if s.dropWin != nil {
		if lo, hi, ok := s.dropWin.PopDirty(); ok && len(dst)-startLen+5 <= budget {
			dst = AppendDropWindow(dst, lo, hi)
		}
	}
	// Compact 14B Session SymAck when gaps/recoveries occurred or periodic sync due.
	if len(dst)-startLen+16 <= budget {
		if cum, hi, bm, ok := s.arqRx.SnapshotSymAck(now); ok {
			dst = AppendSymAck(dst, cum, hi, bm)
		}
	}
	// Compact Per-Path FramePathAckClean (12B) or FramePathAck (~24B), zero heap allocs!
	var laneBuf [maxActiveLanes * 2]*laneState
	nLanes := 0
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase != laneRetired && l.rxAckDirtyFlag.Load() && nLanes < len(laneBuf) {
			laneBuf[nLanes] = l
			nLanes++
		}
	}
	s.stateMu.Unlock()
	if nLanes == 0 {
		return dst
	}
	var rangeBuf [MaxAckRanges]AckRange
	for i := range nLanes {
		l := laneBuf[i]
		rem := budget - (len(dst) - startLen)
		if rem < 14 {
			break
		}
		maxRanges := min(MaxAckRanges, max(0, (rem-26)/4))
		largest, cum, delayUS, rxMonoUS, bm, count, dirty := l.snapshotAckInto(now, s.epoch, rangeBuf[:maxRanges])
		if dirty {
			dst = AppendPathAck(dst, l.id, largest, cum, delayUS, rxMonoUS, bm, rangeBuf[:count])
		}
	}
	return dst
}

func (s *Session) trySendAckOnly(now time.Time) bool {
	s.stateMu.Lock()
	lane := s.fabric.PickLowestLatencyLane(s.lanes, now, 0, s.server)
	s.stateMu.Unlock()
	return lane != nil && s.sendAckOnly(lane, now)
}

func (s *Session) sendAckOnly(lane *laneState, now time.Time) bool {
	buf := getPlainBuf()
	defer putPlainBuf(buf)
	limit := int(lane.mtu.Load()) - s.wireOverhead()
	plain := s.appendPendingAcks(buf[:0], limit, now, true)
	if len(plain) == 0 {
		return false
	}
	// Stealth subtle ACK padding only when StealthStandard/High and packet is tiny.
	if s.opts.Stealth != StealthOff && len(plain) < 64 {
		pad := int(fastRandomUint32() % 24)
		if s.opts.Stealth == StealthHigh {
			pad = 16 + int(fastRandomUint32()%64)
		}
		if len(plain)+pad <= limit {
			plain = AppendPadding(plain, pad)
		}
	}
	return s.transmitPacket(lane, now, plain, 0, false)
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
	s.syncTxQFlagsLocked()
	s.txQMu.Unlock()

	buf := getPlainBuf()
	defer putPlainBuf(buf)
	for _, p := range pings {
		s.stateMu.Lock()
		var target *laneState
		for _, l := range s.lanes {
			if l.id == p.laneID && l.phase != laneRetired {
				target = l
				break
			}
		}
		s.stateMu.Unlock()
		if target == nil {
			continue
		}
		padLen := p.padLen
		if padLen == 0 && s.opts.Stealth != StealthOff {
			// Randomize idle keepalive/confirm Ping & Pong sizes (avoid fixed 37B signature).
			padLen = 16 + int(fastRandomUint32()%81)
		}
		var plain []byte
		if p.pong {
			plain = AppendPong(buf[:0], p.token, padLen)
		} else {
			plain = AppendPing(buf[:0], p.token, padLen)
		}
		// Ping 由 Pong 直接应答，不触发路径 ACK。记入在途环会在空闲时误报 PTO。
		s.transmitPacket(target, now, plain, 0, false)
	}
}

func (s *Session) maxActiveLanePlain(overhead int) int {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	best := MinSafeDatagram - overhead
	for _, l := range s.lanes {
		if l.phase == laneActive {
			if p := int(l.mtu.Load()) - overhead; p > best {
				best = p
			}
		}
	}
	return best
}

func (s *Session) minDatagramNeed() int {
	if !s.txQHasDgram.Load() {
		return 0
	}
	s.txQMu.Lock()
	defer s.txQMu.Unlock()
	if len(s.dgramQ) == 0 {
		return 0
	}
	it := s.dgramQ[0]
	return itemWireSize(it)
}

type ctrlSplitEvent struct {
	streamID uint32
	dataLen  int
}

// onlyStreamOpenOrAcceptCtrl reports whether urgent queues contain ONLY FrameStreamOpen or
// FrameStreamAccept items (no retryQ, dgramQ, StreamWindow, StreamReset, or LaneRetire).
func (s *Session) onlyStreamOpenOrAcceptCtrl() bool {
	if !s.txQHasCtrl.Load() || s.txQHasDgram.Load() {
		return false
	}
	s.txQMu.Lock()
	defer s.txQMu.Unlock()
	if len(s.ctrlQ) == 0 || len(s.retryQ) > 0 || len(s.dgramQ) > 0 {
		return false
	}
	for _, it := range s.ctrlQ {
		if it.kind != FrameStreamOpen && it.kind != FrameStreamAccept {
			return false
		}
	}
	return true
}

func (s *Session) packQueue(q *[]txItem, dst []byte, limit int) (out []byte, hasOpen, hasWindow bool) {
	out, hasOpen, hasWindow, _ = s.packQueueTrack(q, dst, limit, nil)
	return out, hasOpen, hasWindow
}

func (s *Session) packQueueTrack(q *[]txItem, dst []byte, limit int, splitEvents []ctrlSplitEvent) (out []byte, hasOpen, hasWindow bool, outSplitEvents []ctrlSplitEvent) {
	s.txQMu.Lock()
	defer s.txQMu.Unlock()
	cur := *q
	if len(cur) == 0 {
		return dst, false, false, splitEvents
	}
	consumed := 0
	for _, it := range cur {
		sz := itemWireSize(it)
		if len(dst)+sz > limit {
			// 排队后可用空间还会因 ACK 或二次 MTU 收缩变小。
			// 仅拆空包仍装不下的数据，剩余部分留在队头并保留 FIN。
			if len(dst) == 0 && it.kind == FrameStreamData {
				take := limit - (sz - len(it.data))
				if take > 0 {
					dst = AppendStreamData(dst, it.streamID, false, it.offset, it.data[:take], false)
					cur[consumed].offset += uint64(take)
					cur[consumed].data = it.data[take:]
				}
			}
			break
		}
		dst = appendItem(dst, it)
		if it.kind == FrameStreamOpen {
			hasOpen = true
			if splitEvents != nil && len(splitEvents) < cap(splitEvents) {
				splitEvents = append(splitEvents, ctrlSplitEvent{streamID: it.streamID, dataLen: len(it.data)})
			}
		} else if it.kind == FrameStreamAccept {
			if splitEvents != nil && len(splitEvents) < cap(splitEvents) {
				splitEvents = append(splitEvents, ctrlSplitEvent{streamID: it.streamID, dataLen: 0})
			}
		} else if it.kind == FrameStreamWindow {
			hasWindow = true
		}
		consumed++
	}
	if consumed > 0 {
		rem := copy(cur, cur[consumed:])
		for i := rem; i < len(cur); i++ {
			cur[i] = txItem{}
		}
		*q = cur[:rem]
		s.syncTxQFlagsLocked()
	}
	return dst, hasOpen, hasWindow, splitEvents
}

func (s *Session) packDatagrams(dst []byte, limit, maxPacketLimit, maxSessLimit int) []byte {
	s.txQMu.Lock()
	defer s.txQMu.Unlock()
	cur := s.dgramQ
	if len(cur) == 0 {
		return dst
	}
	consumed := 0
	for _, it := range cur {
		sz := itemWireSize(it)
		if sz > maxSessLimit {
			consumed++
			continue
		}
		if len(dst)+sz > limit {
			if len(dst) == 0 && sz <= maxPacketLimit {
				dst = appendItem(dst, it)
				consumed++
			}
			break
		}
		dst = appendItem(dst, it)
		consumed++
	}
	if consumed > 0 {
		rem := copy(cur, cur[consumed:])
		for i := rem; i < len(cur); i++ {
			cur[i] = txItem{}
		}
		s.dgramQ = cur[:rem]
		s.syncTxQFlagsLocked()
	}
	return dst
}

func itemWireSize(it txItem) int {
	switch it.kind {
	case FrameStreamOpen:
		return 1 + quicVarintLen(uint64(it.streamID)) + quicVarintLen(uint64(len(it.addr))) + len(it.addr) + quicVarintLen(uint64(len(it.data))) + len(it.data)
	case FrameStreamAccept, FrameStreamReset:
		return 2 + quicVarintLen(uint64(it.streamID))
	case FrameStreamWindow:
		return 1 + quicVarintLen(uint64(it.streamID)) + quicVarintLen(it.offset)
	case FrameStreamData:
		return StreamDataHeaderLen(it.streamID, it.offset, len(it.data), false) + len(it.data)
	case FrameDatagram:
		return 1 + quicVarintLen(uint64(it.streamID)) + quicVarintLen(uint64(len(it.addr))) + len(it.addr) + quicVarintLen(uint64(len(it.data))) + len(it.data)
	case FrameLaneRetire:
		return 1 + quicVarintLen(uint64(it.streamID))
	case FrameQoSHint:
		return 2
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
	case FrameStreamWindow:
		return AppendStreamWindow(dst, it.streamID, it.offset)
	case FrameStreamReset:
		return AppendStreamReset(dst, it.streamID, it.status)
	case FrameStreamData:
		return AppendStreamData(dst, it.streamID, it.flags&StreamFlagFIN != 0, it.offset, it.data, false)
	case FrameDatagram:
		return AppendDatagram(dst, it.streamID, it.addr, it.data)
	case FrameLaneRetire:
		return AppendLaneRetire(dst, it.streamID)
	case FrameQoSHint:
		return AppendQoSHint(dst, it.status)
	default:
		return dst
	}
}

func (s *Session) computeStealthPad(lane *laneState, curPlainLen int, hasOpen, hasCtrl, inPhase1 bool) int {
	wireLen := curPlainLen + s.wireOverhead()
	laneMTU := int(lane.mtu.Load())
	if s.dropWin != nil && !lane.isTCP {
		if extraPad, _ := s.dropWin.PlanAvoidance(wireLen, laneMTU); extraPad > 0 {
			return extraPad
		}
	}
	if s.opts.Stealth == StealthOff {
		return 0
	}
	maxPad := laneMTU - s.wireOverhead() - curPlainLen - 4
	if maxPad <= 0 {
		return 0
	}
	// On TCP rails, obscure Phase-1 inner TLS handshake & control record lengths to defeat
	// USENIX '24 TLS-in-TLS record-size fingerprinting even on single-path TCP fallback.
	if lane.isTCP {
		if !inPhase1 && !hasOpen && !hasCtrl {
			return 0
		}
		pad := 48 + int(fastRandomUint32()%209) // 48..256B
		if s.opts.Stealth == StealthHigh {
			pad = 96 + int(fastRandomUint32()%289) // 96..384B
		}
		if pad > maxPad {
			pad = maxPad
		}
		return pad
	}
	if hasOpen && curPlainLen < 240 {
		// Avoid inflating already-split FastOpen handshake fragments with extra dummy padding.
		if splitEnabled, _ := effectiveHandshakeSplit(s.opts.HandshakeSplit, s.opts.Stealth); splitEnabled && curPlainLen >= handshakeSplitFloor {
			return 0
		}
		target := 120 + int(fastRandomUint32()%140)
		if s.opts.Stealth == StealthHigh {
			target = 220 + int(fastRandomUint32()%280)
		}
		if target > curPlainLen && target+s.wireOverhead() <= laneMTU {
			return target - curPlainLen
		}
	}
	// Pad tiny control frames (e.g. FrameStreamAccept) so StrictOpen does not emit a fixed ~34B reply.
	if hasCtrl && !hasOpen && curPlainLen < 96 {
		pad := 24 + int(fastRandomUint32()%121) // 24..144B
		if s.opts.Stealth == StealthHigh {
			pad = 48 + int(fastRandomUint32()%177) // 48..224B
		}
		if pad > maxPad {
			pad = maxPad
		}
		return pad
	}
	return 0
}

// --- Zero-Copy Sealing & Transmission ---

func (s *Session) sealAndRecordPacket(lane *laneState, now time.Time, plain []byte, symID uint32, ackEliciting bool) (*[MaxWireDatagram]byte, TxPacket, bool) {
	if len(plain) == 0 {
		return nil, TxPacket{}, false
	}
	s.stateMu.Lock()
	if lane.phase == laneRetired || (s.server && lane.railSend == nil && !lane.remoteAddr.IsValid()) {
		s.stateMu.Unlock()
		return nil, TxPacket{}, false
	}
	if ackEliciting {
		s.reclaimIdleLocked(s.fabric.GroupFor(lane), now)
	}
	pktNum := lane.nextPktNum
	lane.nextPktNum++
	remote := lane.remoteAddr
	localIP := lane.localIP
	isPlain := lane.plainTransport
	fastFC := lane.fastQUIC
	s.stateMu.Unlock()

	wire := getWireBuf()
	var pkt []byte
	var err error
	switch {
	case fastFC != nil:
		pkt, err = fastFC.SealDatagram(wire[:], pktNum, plain, MaxWireDatagram)
	case isPlain:
		if StdPlainHdrLen+len(plain) > MaxWireDatagram {
			err = errWire
		} else {
			be.PutUint32(wire[:StdPlainHdrLen], uint32(pktNum))
			copy(wire[StdPlainHdrLen:], plain)
			pkt = wire[:StdPlainHdrLen+len(plain)]
		}
	default:
		pkt, err = s.crypto.SealDataCovered(s.opts.Cover, wire[:], lane.token, lane.id, pktNum, plain)
	}
	if err != nil {
		putWireBuf(wire)
		return nil, TxPacket{}, false
	}

	wireLen := len(pkt)
	s.stateMu.Lock()
	var nextSend time.Time
	if ackEliciting {
		nextSend = lane.cc.OnPacketSent(now, wireLen)
		lane.reserveWrite(pktNum, uint64(wireLen))
		lane.storeSent(sentSlot{
			meta: SentPktMeta{
				PktNum: pktNum,
				train:  s.fabric.GroupFor(lane).nextTrain(now),
service:s.fabric.GroupFor(lane).serviceTime(wireLen),
				SentAt: now,
				Bytes:  wireLen,
				SymID:  symID,
			},
		})
	}
	s.stateMu.Unlock()

	var txTime time.Time
	if lane.caps.HasTxTime && !nextSend.IsZero() {
		txTime = nextSend
	}
	return wire, TxPacket{
		Data:    pkt,
		To:      remote,
		LocalIP: localIP,
		TxTime:  txTime,
	}, true
}

func (s *Session) writePreparedBatch(lane *laneState, pkts []TxPacket, wire, tracked uint64, now time.Time, grp *GroupCC) int {
	if len(pkts) == 0 {
		return 0
	}
	n := len(pkts)
	var err error
	if lane.railSendBatch != nil {
		_ = lane.railSendBatch(pkts)
	} else if lane.railSend != nil {
		for i := range pkts {
			_ = lane.railSend(pkts[i].Data)
		}
	} else if lane.socket != nil {
		n, err = WriteUDPBatch(lane.socket, s.server, lane.caps, pkts)
	} else {
		n, err = 0, net.ErrClosed
	}
	return s.finishWrite(lane, pkts, wire, tracked, now, grp, n, err)
}

func (s *Session) transmitPacket(lane *laneState, now time.Time, plain []byte, symID uint32, ackEliciting bool) bool {
	wire, tp, ok := s.sealAndRecordPacket(lane, now, plain, symID, ackEliciting)
	if !ok {
		if symID != 0 {
			s.arqTx.Feedback(nil, []LostSymEvent{{ID: symID, SentAt: now}})
		}
		return false
	}
	var one [1]TxPacket
	one[0] = tp
	var tracked uint64
	if ackEliciting {
		tracked = uint64(len(tp.Data))
	}
	n := s.writePreparedBatch(lane, one[:], uint64(len(tp.Data)), tracked, now, nil)
	putWireBuf(wire)
	return n == 1
}

// --- Periodic Maintenance Loop (PTO, DPLPMTUD, Keepalives, Fabric Evaluation) ---

func (s *Session) maintainLoop() {
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	coordEvery := 0
	var nextProactive time.Time
	if s.opts.RotateInterval > 0 {
		nextProactive = time.Now().Add(s.opts.RotateInterval)
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-tick.C:
			if now.Sub(time.Unix(0, s.lastActivity.Load())) > sessionIdleTimeout {
				s.Close()
				return
			}
			s.checkPathPTO(now)
			s.checkDPLPMTUD(now)
			s.checkPerLaneKeepalives(now)
			coordEvery++
			if coordEvery%5 == 0 { // Every 200ms
				s.runFabricMaintenance(now, &nextProactive, coordEvery%25 == 0)
			}
		}
	}
}

func (s *Session) checkPathPTO(now time.Time) {
	var expiredSyms []LostSymEvent
	s.stateMu.Lock()
	hasSiblingUDP := false
	for _, x := range s.lanes {
		if x.phase == laneActive && !x.isTCP && x.ptoBlackholes == 0 && (x.cc == nil || !x.cc.Quarantined) {
			hasSiblingUDP = true
			break
		}
	}
	for _, l := range s.lanes {
		if l.phase != laneActive || l.cc == nil || l.cc.Inflight == 0 {
			continue
		}
		if l.isTCP {
			// Cross-lane TCP HOL rescue: when a TCP rail stalls (e.g., CUBIC cwnd collapse /
			// Send-Q bloat) while live UDP sibling lanes exist, re-emit stalled symbols onto
			// fast UDP without mutating TCP's ordered packet inflight accounting.
			if !hasSiblingUDP {
				continue
			}
			srtt := l.cc.SRTT
			if srtt == 0 {
				srtt = 250 * time.Millisecond
			}
			tcpPTO := max(600*time.Millisecond, srtt*3)
			if !l.lastPtoAt.IsZero() && now.Sub(l.lastPtoAt) < tcpPTO {
				continue
			}
			rescued := 0
			for pn := l.oldestUnacked; pn < l.nextPktNum && (l.pendingFrom == 0 || pn < l.pendingFrom) && len(expiredSyms) < 32; pn++ {
				sl := l.getSent(pn)
				if sl == nil || sl.meta.Acked || sl.meta.Lost {
					continue
				}
				if now.Sub(sl.meta.SentAt) < tcpPTO {
					break
				}
				if sl.meta.SymID != 0 {
					expiredSyms = append(expiredSyms, LostSymEvent{ID: sl.meta.SymID, SentAt: sl.meta.SentAt})
					sl.meta.SymID = 0 // Rescue once; late TCP ACK still clears Inflight cleanly.
					rescued++
				}
			}
			if rescued > 0 {
				l.lastPtoAt = now
				s.fabric.TickGroup(l, s.lanes, now, false)
			}
			continue
		}
		srtt := l.cc.SRTT
		if srtt == 0 {
			srtt = 200 * time.Millisecond
		}
		pto := max(300*time.Millisecond, srtt*3)
		if !l.lastPtoAt.IsZero() && now.Sub(l.lastPtoAt) < pto {
			continue
		}
		// Find oldest unacked packet on this path.
		for l.oldestUnacked < l.nextPktNum && (l.pendingFrom == 0 || l.oldestUnacked < l.pendingFrom) {
			slot := l.getSent(l.oldestUnacked)
			if slot == nil || slot.meta.Acked || slot.meta.Lost {
				l.oldestUnacked++
				continue
			}
			if now.Sub(slot.meta.SentAt) < pto {
				break
			}
			l.lastPtoAt = now
			l.consecPTO++
			if l.consecPTO >= 3 {
				l.ptoBlackholes++
			}
			// Declare stalled packets lost so Reactive ARQ rescues them on healthy sibling paths!
			grp := s.fabric.GroupFor(l)
			for l.oldestUnacked < l.nextPktNum && (l.pendingFrom == 0 || l.oldestUnacked < l.pendingFrom) && len(expiredSyms) < 64 {
				pn := l.oldestUnacked
				sl := l.getSent(pn)
				if sl == nil || sl.meta.Acked || sl.meta.Lost {
					l.oldestUnacked++
					continue
				}
				if now.Sub(sl.meta.SentAt) < pto {
					break
				}
				sl.meta.Lost = true
				l.cc.OnPacketLost(&sl.meta)
				if grp != nil {
					grp.OnPacketLost(&sl.meta)
				}
				if s.dropWin != nil && !l.isTCP {
					s.dropWin.ObserveLoss(sl.meta.Bytes)
				}
				s.Stats.PktsLost.Add(1)
				if sl.meta.SymID != 0 {
					expiredSyms = append(expiredSyms, LostSymEvent{ID: sl.meta.SymID, SentAt: sl.meta.SentAt})
				}
				l.deleteOverflow(pn)
				l.oldestUnacked++
			}
			// PTO 没有后继 ACK 作证，沿用只计入慢窗的规则。
			// 单列零权重批次，防止迟到时误扣相邻 SACK 的损失。
			l.cc.lossHistory.commit(0, 0)
			break
		}
	}
	s.stateMu.Unlock()

	if len(expiredSyms) > 0 && s.arqTx.Feedback(nil, expiredSyms) {
		s.wakeTX()
	}
}

func (s *Session) checkDPLPMTUD(now time.Time) {
	type probeJob struct {
		laneID uint32
		tok    uint64
		size   int
	}
	var jobs []probeJob
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase != laneActive || l.isTCP || l.plainTransport || !l.caps.DontFragment || (s.server && !l.txMTULimited.Load()) {
			continue
		}
		if l.probedWide || l.probeTries >= 6 || now.Before(l.nextProbeAt) {
			continue
		}
		l.probeTries++
		l.nextProbeAt = now.Add(jitterDuration(350*time.Millisecond, 650*time.Millisecond))
		if !l.probedMid {
			l.midProbeTok = randomUint64()
			jobs = append(jobs, probeJob{laneID: l.id, tok: l.midProbeTok, size: l.midProbeSize})
		} else {
			l.wideProbeTok = randomUint64()
			jobs = append(jobs, probeJob{laneID: l.id, tok: l.wideProbeTok, size: l.wideProbeSize})
		}
	}
	s.stateMu.Unlock()

	if len(jobs) == 0 {
		return
	}
	oh := s.wireOverhead()
	enqueued := false
	s.txQMu.Lock()
	for _, j := range jobs {
		padLen := j.size - oh - 12
		if padLen < 0 {
			continue
		}
		s.pingQ = append(s.pingQ, struct {
			laneID uint32
			pong   bool
			token  uint64
			padLen int
		}{laneID: j.laneID, pong: false, token: j.tok, padLen: padLen})
		enqueued = true
	}
	if enqueued {
		s.syncTxQFlagsLocked()
	}
	s.txQMu.Unlock()
	if enqueued {
		s.wakeTX()
	}
}

func (s *Session) checkPerLaneKeepalives(now time.Time) {
	if s.server {
		return
	}
	var due []*laneState
	s.stateMu.Lock()
	for _, l := range s.lanes {
		if l.phase != laneActive {
			continue
		}
		if !l.nextKeepalive.IsZero() && now.After(l.nextKeepalive) {
			l.nextKeepalive = now.Add(jitterDuration(16*time.Second, 38*time.Second))
			lastRx := time.Unix(0, l.lastRxNano.Load())
			if now.Sub(lastRx) >= 12*time.Second || (l.fastQUIC != nil && lastRx.Equal(l.createdAt)) {
				due = append(due, l)
			}
		}
	}
	s.stateMu.Unlock()
	for _, l := range due {
		s.enqueueConfirmPing(l.id)
	}
}

func (s *Session) runFabricMaintenance(now time.Time, nextProactive *time.Time, shouldLog bool) {
	var expiredTokens []uint64
	s.stateMu.Lock()
	if s.server {
		writeIdx := 0
		for _, l := range s.lanes {
			if l.phase == laneJoining && now.Sub(l.createdAt) > 10*time.Second {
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

	// Update adaptive client upload buffer cap from measured aggregate BDP.
	if !s.server {
		aggRate := s.fabric.AggregatePacingRate(s.lanes)
		rttSec := max(0.05, s.maxActiveSRTTLocked().Seconds())
		nOut := max(int64(1), int64(s.activeOutStreams.Load()))
		capBytes := int64(aggRate*rttSec*2.5) / nOut
		capBytes = max(int64(streamClientMinOutBuf), min(int64(streamMaxOutBuf), capBytes))
		s.clientOutBufCap.Store(capBytes)
	}

	lastDataAt := time.Unix(0, s.lastDataActivity.Load())
	dec := s.fabric.EvaluateFabric(s.lanes, now, lastDataAt, s.qosProf, s.opts.RotateInterval)

	// Record stateful QoS threshold into the lane's BottleneckGroup QoSProfiler (and mirror to
	// session-level qosProf for backwards compatibility/telemetry) for 0.70x..0.85x proactive rotation.
	if dec.RotateLaneID != 0 && dec.RotateQoS {
		for _, l := range s.lanes {
			if l.id == dec.RotateLaneID {
				totBytes := l.txBytes.Load() + l.rxBytes.Load()
				age := now.Sub(l.createdAt)
				if gp := s.fabric.GroupQoSProfiler(l, nil); gp != nil {
					gp.RecordThrottle(totBytes, age)
				}
				s.qosProf.RecordThrottle(totBytes, age)
				break
			}
		}
	}

	// Proactive staggered Make-Before-Break rotation driven by whichever endpoint is actively
	// sending bulk traffic (client on uploads, server on downloads via FrameLaneRetire!).
	// Each BottleneckGroup uses its own isolated QoSProfiler so throttling on IPv4 never forces
	// unnecessary rotations on healthy IPv6 or sibling Entry ASNs.
	canProactiveRotate := s.server || s.canDialClientLanes()
	if dec.RotateLaneID == 0 && canProactiveRotate && now.Sub(s.lastRotateAt) >= laneRotateCooldown {
		var heavyLane *laneState
		var heavyProf *QoSProfiler
		var maxBytes uint64
		var oldestLane *laneState
		var oldestProf *QoSProfiler
		var oldestQuota time.Duration

		for _, l := range s.lanes {
			if l.phase != laneActive || l.isTCP || l.cc == nil {
				continue
			}
			age := now.Sub(l.createdAt)
			if age < 1500*time.Millisecond {
				continue
			}
			if !l.retireRequestedAt.IsZero() && now.Sub(l.retireRequestedAt) < 4*time.Second {
				continue
			}
			g := s.fabric.GroupFor(l)
			if g != nil && g.State == CCDrain {
				continue
			}
			gp := s.fabric.GroupQoSProfiler(l, s.qosProf)
			groupThrottled := gp != nil && gp.HasObservedThrottle()
			// Only the endpoint actually transmitting significant traffic on this lane triggers
			// proactive quota rotation, avoiding duplicate rotations and idle churn.
			if s.server && !groupThrottled {
				continue
			}
			if !groupThrottled && s.opts.RotateInterval <= 0 {
				continue
			}
			txB := l.txBytes.Load()
			tot := txB + l.rxBytes.Load()
			if s.server && txB < 256*1024 {
				continue
			}
			if !s.server && tot < 256*1024 {
				continue
			}

			dynByteQuota, dynTimeQuota := gp.QuotasWithJitter(l.proactiveJitter)
			if s.opts.RotateInterval > 0 {
				jInt := time.Duration(float64(s.opts.RotateInterval) * l.proactiveJitter)
				if jInt < dynTimeQuota {
					dynTimeQuota = jInt
				}
			}
			if groupThrottled && tot >= dynByteQuota && tot > maxBytes {
				maxBytes = tot
				heavyLane = l
				heavyProf = gp
			} else if !s.server && dynTimeQuota > 0 && !nextProactive.IsZero() && now.After(*nextProactive) && age >= dynTimeQuota {
				if oldestLane == nil || l.createdAt.Before(oldestLane.createdAt) {
					oldestLane = l
					oldestProf = gp
					oldestQuota = dynTimeQuota
				}
			} else if s.server && groupThrottled && dynTimeQuota > 0 && age >= dynTimeQuota && txB >= 256*1024 {
				if oldestLane == nil || l.createdAt.Before(oldestLane.createdAt) {
					oldestLane = l
					oldestProf = gp
					oldestQuota = dynTimeQuota
				}
			}
		}

		if heavyLane != nil {
			dec.RotateLaneID = heavyLane.id
			dec.RotateGroupID = heavyLane.cc.GroupID
			dec.RotateCooldown = laneRotateCooldown
			if heavyProf != nil {
				heavyProf.RecordCleanRotation()
			}
			s.qosProf.RecordCleanRotation()
		} else if oldestLane != nil {
			dec.RotateLaneID = oldestLane.id
			dec.RotateGroupID = oldestLane.cc.GroupID
			dec.RotateCooldown = laneRotateCooldown
			if !s.server && oldestQuota > 0 {
				*nextProactive = now.Add(oldestQuota / time.Duration(max(1, len(s.lanes))))
			}
			if oldestProf != nil {
				oldestProf.RecordCleanRotation()
			}
			s.qosProf.RecordCleanRotation()
		}
	}

	cooldown := dec.RotateCooldown
	if cooldown <= 0 {
		cooldown = laneRotateCooldown
		if dec.RotateDead || (dec.RotateECMP && !dec.RotateAllLossy) {
			cooldown = ecmpHuntCooldown
		} else if dec.RotateAllLossy {
			cooldown = ecmpAllLossyCooldown
		}
	}
	rotateID := dec.RotateLaneID
	rotateDead := dec.RotateDead
	var rotateFam int
	if rotateID != 0 && len(s.lanes) >= 2 && now.Sub(s.lastRotateAt) >= cooldown {
		s.lastRotateAt = now
		if dec.RotateAllLossy {
			var baseLoss float64
			for _, l := range s.lanes {
				if l.id == rotateID && l.cc != nil {
					baseLoss = l.cc.EffectiveLoss()
					break
				}
			}
			s.fabric.RecordAllLossyRotation(dec.RotateGroupID, baseLoss)
		} else if dec.RotateSyncProbe {
			for _, l := range s.lanes {
				if l.id == rotateID && l.cc != nil {
					s.fabric.RecordSyncProbeRotation(dec.RotateGroupID, l.cc.LastDelivBW, l.txBytes.Load()+l.rxBytes.Load(), now.Sub(l.createdAt))
					break
				}
			}
		}
		if s.server {
			for _, l := range s.lanes {
				if l.id == rotateID {
					l.retireRequestedAt = now
					break
				}
			}
		} else {
			for _, l := range s.lanes {
				if l.id == rotateID {
					l.retireRequestedAt = now
					break
				}
			}
			rotateFam = s.preferredDialFamilyLocked(rotateID)
		}
	} else {
		rotateID = 0
		rotateDead = false
	}

	// Evaluate sender-side UDP QoS advisory (FrameQoSHint) so download-dominated clients are
	// immediately notified when all server-side UDP groups suffer mild or full-IP policing
	// while real origin data is waiting (!appLimited).
	var qosHintToSend byte
	sendQoSHint := false
	if s.server {
		hint, changed := s.evaluateLocalQoSHintLocked(now, lastDataAt)
		if changed {
			qosHintToSend = hint
			sendQoSHint = true
		}
	}

	// Replenish if live lanes dropped below initial lean target (1-2), OR expand on proven QoS gain.
	liveCnt := 0
	v4Live, v6Live := 0, 0
	for _, l := range s.lanes {
		if l.phase == laneActive || l.phase == laneJoining {
			liveCnt++
			if !l.isTCP {
				if l.isV6 {
					v6Live++
				} else {
					v4Live++
				}
			}
		}
	}
	inFlightDials := int(s.dialingLanes.Load())
	if inFlightDials > 0 {
		liveCnt += inFlightDials
	}
	replenish := false
	replenish2 := false
	var replenishFam, replenishFam2 int
	wantTarget := s.fabric.InitialTargetLanes(s.opts.ElasticLanes && !s.elasticScaled.Load())
	if dec.WantExpand && liveCnt < s.opts.Lanes {
		wantTarget = min(s.opts.Lanes, liveCnt+2)
	}
	if rotateID == 0 && !s.server && s.canDialClientLanes() && liveCnt < wantTarget && now.Sub(s.lastReplenishAt) >= 2*time.Second {
		s.lastReplenishAt = now
		replenish = true
		replenishFam = s.preferredDialFamilyLocked(0)
		if liveCnt+1 < wantTarget {
			replenish2 = true
			if s.opts.HasAlternate {
				// 并发补两条时按虚拟计数分配第二条地址族，避免双栈同时偏向同一族。
				v4After, v6After := v4Live, v6Live
				if replenishFam == 4 {
					v4After++
				} else if replenishFam == 6 {
					v6After++
				}
				if v4After < v6After {
					replenishFam2 = 4
				} else if v6After < v4After {
					replenishFam2 = 6
				} else if replenishFam == 4 {
					replenishFam2 = 6
				} else if replenishFam == 6 {
					replenishFam2 = 4
				}
			}
		}
	}
	// 双栈自愈：若配置了 Alternate 且所有通道都退化到了单一地址族（如早期某族握手超时回退），
	// 定期轮换一条最老的富余通道并强制指定缺失地址族，防止双栈永久退化为单栈。
	if rotateID == 0 && !replenish && !s.server && s.opts.HasAlternate && s.canDialClientLanes() &&
		inFlightDials == 0 && liveCnt >= 2 && (v4Live == 0 || v6Live == 0) &&
		now.Sub(s.lastRotateAt) >= 12*time.Second {
		var oldest *laneState
		for _, l := range s.lanes {
			if l.phase != laneActive || l.isTCP {
				continue
			}
			if !l.retireRequestedAt.IsZero() && now.Sub(l.retireRequestedAt) < 8*time.Second {
				continue
			}
			if oldest == nil || l.createdAt.Before(oldest.createdAt) {
				oldest = l
			}
		}
		if oldest != nil {
			s.lastRotateAt = now
			oldest.retireRequestedAt = now
			rotateID = oldest.id
			if v6Live == 0 {
				rotateFam = 6
			} else {
				rotateFam = 4
			}
		}
	}

	// Elastic idle scale-down when ElasticLanes is enabled and idle for >35s.
	var scaleDownID uint32
	if rotateID == 0 && !replenish && !s.server && s.opts.ElasticLanes && s.elasticScaled.Load() {
		s.streamMu.RLock()
		noStreams := len(s.streams) == 0
		s.streamMu.RUnlock()
		baseIdle := s.fabric.InitialTargetLanes(true)
		if noStreams && now.Sub(lastDataAt) >= 35*time.Second && now.Sub(s.lastScaleDownAt) >= 8*time.Second {
			activeCnt := 0
			activeV4, activeV6 := 0, 0
			for _, l := range s.lanes {
				if l.phase == laneActive {
					activeCnt++
					if !l.isTCP {
						if l.isV6 {
							activeV6++
						} else {
							activeV4++
						}
					}
				}
			}
			var oldestID uint32
			var oldestAge time.Duration
			for _, l := range s.lanes {
				if l.phase == laneActive {
					// 双栈缩容时保留每个活跃地址族的最后一条通道，避免缩容把双栈退化为单栈。
					if !l.isTCP && activeV4 > 0 && activeV6 > 0 {
						if (l.isV6 && activeV6 == 1) || (!l.isV6 && activeV4 == 1) {
							continue
						}
					}
					if age := now.Sub(l.createdAt); age > oldestAge {
						oldestAge = age
						oldestID = l.id
					}
				}
			}
			if activeCnt > baseIdle && oldestID != 0 {
				scaleDownID = oldestID
				s.lastScaleDownAt = now
			} else if activeCnt <= baseIdle {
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
	if sendQoSHint {
		s.queueControl(txItem{kind: FrameQoSHint, status: qosHintToSend})
	}

	if rotateID != 0 {
		if s.server {
			s.Stats.LaneRotations.Add(1)
			s.queueControl(txItem{kind: FrameLaneRetire, streamID: rotateID})
			if rotateDead {
				s.retireLaneLocal(rotateID, 300*time.Millisecond, true)
			}
		} else if s.canDialClientLanes() {
			go s.joinNewLane(s.nextServerPort(), rotateID, rotateFam)
		}
	} else if replenish {
		s.dialingLanes.Add(1)
		go func(p uint16, fam int) {
			defer s.dialingLanes.Add(-1)
			s.joinNewLaneImpl(p, 0, fam, true)
		}(s.nextServerPort(), replenishFam)
		if replenish2 {
			s.dialingLanes.Add(1)
			go func(p uint16, fam int) {
				defer s.dialingLanes.Add(-1)
				s.joinNewLaneImpl(p, 0, fam, true)
			}(s.nextServerPort(), replenishFam2)
		}
	} else if scaleDownID != 0 {
		s.retireLane(scaleDownID)
	}

	if s.opts.Stats && shouldLog {
		s.logStats()
	}
}

// evaluateLocalQoSHintLocked computes the sender-side FrameQoSHint advisory (under stateMu)
// every 200ms. It distinguishes genuine !appLimited UDP policing/degradation from low-rate
// interactive app traffic and prevents empty-UDP false recovery while a TCP rail is active.
func (s *Session) evaluateLocalQoSHintLocked(now, lastDataAt time.Time) (byte, bool) {
	cur := byte(s.localQoSHint.Load())
	activeUDP := 0
	allDegraded := true
	allPoliced := true
	anyLoadedCleanUDP := false

	appLimited := s.activeOutStreams.Load() == 0 && !s.txQHasDgram.Load()
	recentData := !lastDataAt.IsZero() && now.Sub(lastDataAt) < 1500*time.Millisecond
	hasDemand := !appLimited && recentData

	for _, l := range s.lanes {
		if l.phase != laneActive || l.isTCP || l.cc == nil {
			continue
		}
		activeUDP++
		c := l.cc
		g := s.fabric.GroupFor(l)

		grpDegraded := g != nil && g.Degraded
		if !grpDegraded {
			allDegraded = false
		}

		qDelay := c.EffectiveQueueDelay()
		loss := c.EffectiveLoss()
		highQueue := c.MinRTT > 0 && qDelay >= max(80*time.Millisecond, c.MinRTT*4/5)
		mildThrottle := false
		preThrottled := false
		if g != nil && g.LastDeliveredBps > 0 {
			if g.PeakCleanGroupBW >= 1500*1024 && g.LastDeliveredBps < min(g.PeakCleanGroupBW*0.25, 1500*1024) &&
				(loss >= 0.03 || qDelay >= 40*time.Millisecond) {
				mildThrottle = true
			} else if g.LastDeliveredBps <= 350*1024 && (loss >= 0.05 || qDelay >= 50*time.Millisecond) {
				mildThrottle = true
			} else if g.LastDeliveredBps <= 1200*1024 && (loss >= 0.06 || (qDelay >= 60*time.Millisecond && loss >= 0.03)) {
				// Sustained pre-throttled UDP band (~3-10 Mbps with sustained loss/queuing from byte 0).
				preThrottled = true
			}
		}

		// On long-RTT links with non-congestive stochastic random loss (e.g. evening-peak
		// trans-Pacific paths with 15-20% random loss while UDP cruises at >=12 Mbps with
		// low queue delay), do NOT misclassify healthy high-throughput UDP as throttled!
		fastStochasticUDP := c.MinRTT >= 40*time.Millisecond && !grpDegraded && l.ptoBlackholes == 0 &&
			!c.Quarantined && (g == nil || g.State != CCDrain) && !highQueue && qDelay < 45*time.Millisecond &&
			((g != nil && g.LastDeliveredBps >= 1500*1024) || c.LastDelivBW >= 1500*1024)

		lanePoliced := l.ptoBlackholes > 0 || c.Quarantined || grpDegraded ||
			(g != nil && g.State == CCDrain) || (!fastStochasticUDP && loss >= 0.15) || highQueue || mildThrottle || preThrottled
		if !lanePoliced {
			allPoliced = false
		}

		// Require recent actual traffic on this UDP lane before treating it as recovered,
		// preventing idle-UDP false-clear oscillations when a TCP rail carries all traffic.
		loadedRecently := !c.LastSentAt.IsZero() && now.Sub(c.LastSentAt) < 1500*time.Millisecond && c.FastDecided >= 16
		if loadedRecently && !lanePoliced && !c.TrialMode && (loss < 0.08 || fastStochasticUDP) && qDelay < 40*time.Millisecond {
			anyLoadedCleanUDP = true
		}
	}

	if activeUDP == 0 {
		s.qosHintBadTicks = 0
		s.qosHintCleanTicks = 0
		return cur, false
	}

	want := cur
	switch {
	case allDegraded:
		want = QoSHintWantTCP | QoSHintUDPDegraded
		s.qosHintBadTicks = 10
		s.qosHintCleanTicks = 0
	case hasDemand && allPoliced:
		s.qosHintBadTicks++
		s.qosHintCleanTicks = 0
		if s.qosHintBadTicks >= 10 { // 2.0s sustained !appLimited UDP policing
			want = QoSHintWantTCP
			if cur&QoSHintUDPDegraded != 0 {
				want |= QoSHintUDPDegraded
			}
		}
	case anyLoadedCleanUDP:
		s.qosHintBadTicks = 0
		s.qosHintCleanTicks++
		if s.qosHintCleanTicks >= 25 { // 5.0s sustained loaded clean UDP delivery
			want = 0
		}
	case !lastDataAt.IsZero() && now.Sub(lastDataAt) >= 30*time.Second && appLimited:
		// Clear stale advisory once the session has been completely idle.
		s.qosHintBadTicks = 0
		s.qosHintCleanTicks = 0
		want = 0
	default:
		if s.qosHintBadTicks > 0 {
			s.qosHintBadTicks--
		}
		s.qosHintCleanTicks = 0
	}

	if want != cur {
		s.localQoSHint.Store(uint32(want))
		return want, true
	}
	return cur, false
}

func (s *Session) logStats() {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if len(s.lanes) == 0 {
		return
	}
	aggPace := s.fabric.AggregatePacingRate(s.lanes) * 8 / 1e6
	aggDeliv := s.fabric.AggregateDelivRate(s.lanes) * 8 / 1e6
	ccState := s.fabric.PrimaryStateString(s.lanes)
	bulkLoss, _ := s.fabric.GroupBaselineLoss(s.lanes)
	maxMTU := 0
	v4Cnt, v6Cnt := 0, 0
	for _, l := range s.lanes {
		if l.phase == laneActive {
			if !l.isTCP {
				if l.isV6 {
					v6Cnt++
				} else {
					v4Cnt++
				}
			}
			if m := int(l.mtu.Load()); m > maxMTU {
				maxMTU = m
			}
		}
	}
	hlCnt := 0
	for _, g := range s.fabric.groups {
		if !g.IsTCP && g.highLossEscalated() {
			hlCnt++
		}
	}
	log.Printf("rill4 state=%s lanes=%d fam=%d/%d hl=%d mtu=%d pace=%.1f deliv=%.1f base_loss=%.1f%% wire_tx=%d pay_tx=%d wire_rx=%d pay_rx=%d retx=%d split=%d/%d/%d syminf=%d peak_oo=%d unsent=%d emsgsize=%d",
		ccState, len(s.lanes), v4Cnt, v6Cnt, hlCnt, maxMTU, aggPace, aggDeliv, bulkLoss*100,
		s.Stats.WireTxBytes.Load(), s.Stats.PayloadTxBytes.Load(),
		s.Stats.WireRxBytes.Load(), s.Stats.PayloadRxBytes.Load(),
		s.Stats.Retransmits.Load(),
		s.Stats.SplitFragments.Load(), s.Stats.SplitPathSwitches.Load(), s.Stats.SplitDirAvoided.Load(),
		s.arqTx.InflightCount(), s.Stats.PeakOOBytes.Load(),
		s.Stats.UDPUnsent.Load(), s.Stats.UDPTooLarge.Load())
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

var errHandshakeTimeout = errors.New("rill: handshake timeout")
