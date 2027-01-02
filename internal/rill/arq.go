package rill

import (
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

// 发送与接收共用一个序号空间。保留部分槽位给窗口更新和 MTU 拆包，
// 避免大流占满窗口时，双向传输互等对方的控制帧。
const (
	arqWindow      = 1 << 15
	arqBulkLimit   = arqWindow * 3 / 4
	arqUrgentLimit = arqWindow - 512
)

// 零保留给不可靠帧。所有活动序号跨度都小于半个 uint32 空间。
func nextSym(id uint32) uint32 {
	if id++; id == 0 {
		id++
	}
	return id
}

type LostSymEvent struct {
	ID     uint32
	SentAt time.Time
}

type txSymbol struct {
	buf        *[MaxPlaintext]byte
	sentAt     time.Time
	id, pathID uint32
	n          uint16
	prev, next uint32
	copied     bool
	retried    bool
}

// arqSender 只保留尚未确认的原始帧。不同路径的包号都可以确认同一序号，
// 但只有最近一次发送的丢失事件才能再次排队。
type arqSender struct {
	paths                   map[uint32]*sendQueue
	live                    int
	mu                      sync.Mutex
	ring                    [arqWindow]txSymbol
	lost                    [arqWindow / 64]uint64
	oldest, next, firstLost uint32
	inflight, pending       atomic.Int32
}

// 每条路径只检查最早未确认的报文。超时队列直接串接窗口槽，
// 窗口中一个早期缺口不会迫使计时器反复遍历后面所有已确认的序号。
type sendQueue struct{ head, tail uint32 }

func newARQSender() *arqSender {
	return &arqSender{oldest: 1, next: 1, paths: make(map[uint32]*sendQueue)}
}

func (s *arqSender) link(sl *txSymbol) {
	q := s.paths[sl.pathID]
	if q == nil {
		q = &sendQueue{}
		s.paths[sl.pathID] = q
	}
	sl.prev, sl.next = q.tail, 0
	if q.tail == 0 {
		q.head = sl.id
	} else {
		s.ring[q.tail&(arqWindow-1)].next = sl.id
	}
	q.tail = sl.id
}

func (s *arqSender) unlink(sl *txSymbol) {
	q := s.paths[sl.pathID]
	if sl.prev == 0 {
		q.head = sl.next
	} else {
		s.ring[sl.prev&(arqWindow-1)].next = sl.next
	}
	if sl.next == 0 {
		q.tail = sl.prev
	} else {
		s.ring[sl.next&(arqWindow-1)].prev = sl.prev
	}
	sl.prev, sl.next = 0, 0
}

func (s *arqSender) InflightCount() int    { return int(s.inflight.Load()) }
func (s *arqSender) PendingCount() int     { return int(s.pending.Load()) }
func (s *arqSender) CanAccept() bool       { return s.inflight.Load() < arqBulkLimit }
func (s *arqSender) CanAcceptUrgent() bool { return s.inflight.Load() < arqUrgentLimit }
func (s *arqSender) HasLostPending() bool  { return s.pending.Load() != 0 }

// 只有 txLoop 分配序号。按下个序号的实际变长编码预留空间。
func (s *arqSender) HeaderLen() int { return SymHeaderLen(s.next, 0, true) }

func (s *arqSender) Register(body []byte, urgent bool, pathID uint32, now time.Time) (uint32, bool) {
	if len(body) == 0 || len(body) > MaxPlaintext {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.CanAcceptUrgent() || (!urgent && !s.CanAccept()) {
		return 0, false
	}
	id := s.next
	s.next = nextSym(id)
	buf := getPlainBuf()
	copy(buf[:], body)
	s.ring[id&(arqWindow-1)] = txSymbol{
		id: id, pathID: pathID, sentAt: now, buf: buf, n: uint16(len(body)),
	}
	s.link(&s.ring[id&(arqWindow-1)])
	s.live++
	s.inflight.Store(int32(s.next - s.oldest))
	return id, true
}

// 活动序号跨度小于窗口。位图与发送环共用槽位，确认和重发都必须清位。
func (s *arqSender) lostLocked(id uint32) bool {
	return s.lost[(id%arqWindow)/64]&(uint64(1)<<(id%64)) != 0
}

func (s *arqSender) clearLostLocked(id uint32) {
	s.lost[(id%arqWindow)/64] &^= uint64(1) << (id % 64)
	s.pending.Add(-1)
}

func (s *arqSender) ackLocked(id uint32) {
	sl := &s.ring[id&(arqWindow-1)]
	if sl.id != id || sl.buf == nil {
		return
	}
	if s.lostLocked(id) {
		s.clearLostLocked(id)
	} else {
		s.unlink(sl)
	}
	s.live--
	putPlainBuf(sl.buf)
	*sl = txSymbol{}
}

func (s *arqSender) advanceLocked() {
	for s.oldest != s.next && s.ring[s.oldest&(arqWindow-1)].buf == nil {
		s.oldest = nextSym(s.oldest)
	}
	s.inflight.Store(int32(s.next - s.oldest))
}

func (s *arqSender) markLostLocked(sl *txSymbol) bool {
	if sl.buf == nil || s.lostLocked(sl.id) {
		return false
	}
	s.unlink(sl)
	s.lost[(sl.id%arqWindow)/64] |= uint64(1) << (sl.id % 64)
	if s.pending.Add(1) == 1 || int32(sl.id-s.firstLost) < 0 {
		s.firstLost = sl.id
	}
	return true
}

// 将同一批 SACK 中的送达与丢失合并处理，防止跨路径迟到的报告触发重复重传。
func (s *arqSender) Feedback(acked []uint32, lost []LostSymEvent) (wake bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	full := !s.CanAccept()
	for _, id := range acked {
		s.ackLocked(id)
	}
	s.advanceLocked()
	for _, ev := range lost {
		sl := &s.ring[ev.ID&(arqWindow-1)]
		if sl.id == ev.ID && sl.sentAt.Equal(ev.SentAt) && s.markLostLocked(sl) {
			wake = true
		}
	}
	return wake || (full && s.CanAccept())
}

// 缺口可能来自不同 RTT 的路径。会话位图只确认已收到的帧，
// 丢包判断保留在各自路径的 SACK 及超时逻辑中。
func (s *arqSender) ApplySymAck(cum uint32, bitmap uint64) (wake bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	full := !s.CanAccept()
	if cum-s.oldest < s.next-s.oldest {
		for id := s.oldest; id != nextSym(cum); id = nextSym(id) {
			s.ackLocked(id)
		}
	}
	for bitmap != 0 {
		s.ackLocked(cum + 1 + uint32(bits.TrailingZeros64(bitmap)))
		bitmap &= bitmap - 1
	}
	s.advanceLocked()
	return full && s.CanAccept()
}

func (s *arqSender) MarkPathDead(pathID uint32) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.paths[pathID]
	for q != nil && q.head != 0 {
		s.markLostLocked(&s.ring[q.head&(arqWindow-1)])
		n++
	}
	delete(s.paths, pathID)
	return n
}

// 仅按实际发包路径判断超时。已退役路径保留回退时限，防止无反馈时卡住窗口。
// 大流在途（live > 64）时按 RFC 9002 §6.2.4 容忍队列突发且每次纯 PTO 仅释放少量探测包，
// 防止 30ms FIFO 队列抬头诱发千包虚假重传风暴；小流/尾包保持快速 PTO 及时收尾。
func (s *arqSender) SweepPTO(now time.Time, limits map[uint32]time.Duration, fallback time.Duration) (next time.Time) {
	return s.SweepPTOWithBulk(now, limits, nil, fallback)
}

func (s *arqSender) SweepPTOWithBulk(now time.Time, limits, bulkLimits map[uint32]time.Duration, fallback time.Duration) (next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	isBulk := s.live > 64
	for path, q := range s.paths {
		pto := limits[path]
		if pto <= 0 {
			pto = fallback
			if q.head == 0 {
				delete(s.paths, path)
				continue
			}
		}
		if isBulk && bulkLimits != nil {
			if bl := bulkLimits[path]; bl > pto {
				pto = bl
			}
		}
		marked := 0
		for q.head != 0 {
			sl := &s.ring[q.head&(arqWindow-1)]
			if now.Sub(sl.sentAt) < pto {
				if at := sl.sentAt.Add(pto); next.IsZero() || at.Before(next) {
					next = at
				}
				break
			}
			if isBulk && marked >= 2 {
				// 队列突发期间每路每次纯 PTO 最多释放 2 个探测重传（RFC 9002 §6.2.4），
				// 等实测 ACK 带回真实队列 RTT 后再决定是否重传其余在途包。
				at := now.Add(maxAckDelay)
				if next.IsZero() || at.Before(next) {
					next = at
				}
				break
			}
			s.markLostLocked(sl)
			marked++
		}
	}
	return next
}

func (s *arqSender) firstLostLocked() *txSymbol {
	if !s.HasLostPending() {
		return nil
	}
	if int32(s.firstLost-s.oldest) < 0 {
		s.firstLost = s.oldest
	}
	// 跨路径反馈可将游标退回旧缺口。按字跳过已交付和仍在途的区间，
	// 不持锁逐个读取发送槽。uint32 回绕时保留位 0 始终为空。
	for int32(s.next-s.firstLost) > 0 {
		shift := s.firstLost % 64
		word := s.lost[(s.firstLost%arqWindow)/64] >> shift
		if word != 0 {
			s.firstLost += uint32(bits.TrailingZeros64(word))
			return &s.ring[s.firstLost&(arqWindow-1)]
		}
		s.firstLost += 64 - shift
	}
	return nil
}

func (s *arqSender) NextLost() (id, pathID uint32, size int) {
	id, pathID, size, _ = s.nextRepair()
	return
}

func (s *arqSender) nextRepair() (id, pathID uint32, size int, repeated bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sl := s.firstLostLocked(); sl != nil {
		return sl.id, sl.pathID, SymHeaderLen(sl.id, int(sl.n), true) + int(sl.n), sl.retried
	}
	return 0, 0, 0, false
}

// 在锁内仅复制待重传的明文。ACK 可立即回收原缓冲区，不必等待封包或网络写入。
func (s *arqSender) Retransmit(dst []byte, limit int, pathID uint32, now time.Time) ([]byte, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.firstLostLocked()
	if sl == nil || len(dst)+SymHeaderLen(sl.id, int(sl.n), true)+int(sl.n) > limit {
		return dst, 0
	}
	if sl.n == 0 {
		dst = AppendSymSkip(dst, sl.id)
	} else {
		dst = AppendSymTail(dst, sl.id, sl.buf[:sl.n])
	}
	sl.sentAt, sl.pathID, sl.retried = now, pathID, true
	s.link(sl)
	s.clearLostLocked(sl.id)
	s.firstLost = nextSym(sl.id)
	return dst, sl.id
}

// 尾部仅为已判丢的重传准备一次异路副本。此时原有重传仍在途，
// 不能因副本本地短提交而过早注销原计时器。
func (s *arqSender) retryCopy(dst []byte, id uint32, sentAt time.Time, loss float64) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := &s.ring[id&(arqWindow-1)]
	if sl.id != id || sl.n == 0 || s.lostLocked(id) || sl.copied || !sl.sentAt.Equal(sentAt) ||
		(s.live != 1 && float64(s.live)*loss < 1) {
		return nil
	}
	return AppendSymTail(dst, id, sl.buf[:sl.n])
}

func (s *arqSender) commitCopy(id uint32, sentAt time.Time, path uint32, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := &s.ring[id&(arqWindow-1)]
	// 发送期间到达的 ACK 或判丢已经更新槽位，不能复活它。
	if sl.id != id || s.lostLocked(id) || !sl.sentAt.Equal(sentAt) {
		return
	}
	s.unlink(sl)
	sl.sentAt, sl.pathID, sl.copied = now, path, true
	s.link(sl)
}

// 原帧改为可靠的 Skip，数据由调用方按新 MTU 拆分后用新序号重发。
// 如果 Skip 本身丢失，仍可按原序号重试，避免接收窗口永久卡在已拆分的帧。
func (s *arqSender) ExtractAndSkip(id uint32) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := &s.ring[id&(arqWindow-1)]
	if sl.id != id || !s.lostLocked(id) || sl.n == 0 {
		return nil
	}
	body := append([]byte(nil), sl.buf[:sl.n]...)
	sl.n = 0
	return body
}

func (s *arqSender) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.oldest != s.next {
		s.ackLocked(s.oldest)
		s.oldest = nextSym(s.oldest)
	}
	s.inflight.Store(0)
}

// 接收端只需一位表示某序号已经交付或被跳过，负载的有序重组由 Stream 负责。
type arqReceiver struct {
	mu               sync.Mutex
	seen             [arqWindow / 64]uint64
	cum, highest     uint32
	gap              atomic.Bool
	dirty, closedGap bool
	reportedGap      bool
	lastAck          time.Time
}

func (r *arqReceiver) HasGap() bool { return r.gap.Load() }

func (r *arqReceiver) OnSource(id uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == 0 || id-r.cum > arqWindow || id == r.cum {
		return false
	}
	word := &r.seen[(id/64)%uint32(len(r.seen))]
	bit := uint64(1) << (id % 64)
	if *word&bit != 0 {
		return false
	}
	*word |= bit
	hadGap := r.cum != r.highest
	if int32(id-r.highest) > 0 {
		r.highest = id
	}
	for r.cum != r.highest {
		next := nextSym(r.cum)
		word := &r.seen[(next/64)%uint32(len(r.seen))]
		bit := uint64(1) << (next % 64)
		if *word&bit == 0 {
			break
		}
		*word &^= bit
		r.cum = next
	}
	r.gap.Store(r.cum != r.highest)
	// 只有已通知过对端的缺口才需立即撤销。未报告就补齐的乱序沿用路径 ACK。
	r.closedGap = r.closedGap || (hadGap && r.cum == r.highest && r.reportedGap)
	r.dirty = true
	return true
}

func (r *arqReceiver) symAckDeadline(now time.Time) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closedGap {
		return now
	}
	if r.dirty && r.cum != r.highest {
		return r.lastAck.Add(maxAckDelay)
	}
	return time.Time{}
}

func (r *arqReceiver) NeedsSymAck(now time.Time) bool {
	at := r.symAckDeadline(now)
	return !at.IsZero() && !now.Before(at)
}

// 顺序包由路径 ACK 确认。会话 ACK 只在出现缺口、补齐缺口或已有 ACK 可搭载时发送。
func (r *arqReceiver) SnapshotSymAck(now time.Time) (cum, highest uint32, bitmap uint64, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closedGap && (!r.dirty || now.Sub(r.lastAck) < maxAckDelay) {
		return
	}
	start := r.cum + 1
	idx := start / 64 % uint32(len(r.seen))
	shift := start % 64
	bitmap = r.seen[idx] >> shift
	if shift != 0 {
		bitmap |= r.seen[(idx+1)%uint32(len(r.seen))] << (64 - shift)
	}
	r.lastAck = now
	r.reportedGap = r.cum != r.highest
	r.dirty, r.closedGap = false, false
	return r.cum, r.highest, bitmap, true
}
