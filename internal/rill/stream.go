package rill

import (
	"context"
	"errors"
	"io"
	"math/bits"
	"net"
	"sync"
	"time"
)

const (
	streamInitWindow       = 16 << 20
	streamMaxWindow        = 32 << 20  // Cap auto-tuning at the receive reassembly limit.
	streamWindowUpdate     = 256 << 10 // 既有窗口通知粒度，同时作为首次扩窗所需的实际接收量。
	streamChunkSize        = 64 << 10
	streamMaxOutBuf        = 8 << 20   // 8 MiB max per-stream write buffer (plenty for DAPS ahead-offset!)
	streamClientMinOutBuf  = 256 << 10 // 256 KiB floor for BDP-adaptive client upload buffer
	streamClientInitOutBuf = 512 << 10 // 512 KiB initial per-stream client upload buffer
	streamMaxInOO          = 32 << 20  // 32 MiB out-of-order reassembly cap
)

var (
	errStreamClosed  = errors.New("rill: stream closed")
	errStreamRefused = errors.New("rill: upstream refused")
	errSessionClosed = errors.New("rill: session closed")
)

type streamChunk struct {
	start, end int
	buf        [streamChunkSize]byte
}

var (
	streamChunkPool = sync.Pool{New: func() any { return new(streamChunk) }}
	bridgeBufPool   = sync.Pool{New: func() any { b := make([]byte, 128<<10); return &b }}
)

func getStreamChunk() *streamChunk {
	c := streamChunkPool.Get().(*streamChunk)
	c.start, c.end = 0, 0
	return c
}

// 乱序页按流偏移定位。单个片段沿用报文缓冲，避免每个零散小包占用 64 KiB。
// 正常大流从第二个片段开始直接写入最终页，页满时可整体移交给 Read。
type rxPage struct {
	small *[MaxPlaintext]byte
	start int
	chunk *streamChunk
	seen  *pageBits
	n     int
}

// 一位对应一个字节。即使出现大量重叠和碎片，元数据也不随片段数量增长。
type pageBits [streamChunkSize / 64]uint64

var pageBitsPool = sync.Pool{New: func() any { return new(pageBits) }}

func (p *rxPage) release() {
	if p.small != nil {
		putPlainBuf(p.small)
	}
	if p.chunk != nil {
		streamChunkPool.Put(p.chunk)
	}
	if p.seen != nil {
		clear(p.seen[:])
		pageBitsPool.Put(p.seen)
	}
}

// mark 只统计尚未收到的字节，重复包和 MTU 拆包重叠不会重复占用窗口。
func (p *rxPage) mark(start, end int) int {
	added := 0
	for start < end {
		word := &p.seen[start/64]
		stop := min(end, (start/64+1)*64)
		mask := ((uint64(1) << (stop - start)) - 1) << (start % 64)
		added += bits.OnesCount64(mask &^ *word)
		*word |= mask
		start = stop
	}
	return added
}

func (p *rxPage) insert(start int, data []byte) int {
	end := start + len(data)
	if p.n == 0 && len(data) <= MaxPlaintext {
		p.small = getPlainBuf()
		p.start, p.n = start, len(data)
		copy(p.small[:], data)
		return p.n
	}
	if p.small != nil && start >= p.start && end <= p.start+p.n {
		return 0
	}
	if p.chunk == nil {
		p.chunk = getStreamChunk()
		p.seen = pageBitsPool.Get().(*pageBits)
		if p.small != nil {
			copy(p.chunk.buf[p.start:], p.small[:p.n])
			p.mark(p.start, p.start+p.n)
			putPlainBuf(p.small)
			p.small = nil
		}
	}
	added := p.mark(start, end)
	if added > 0 {
		copy(p.chunk.buf[start:end], data)
		p.n += added
	}
	return added
}

// takePrefix 只交付从 start 开始的连续部分。窗口首尾可能共用同一环形页，
// 因此不能从页首开始扫描或在跨页时丢弃尚未交付的低位字节。
func (p *rxPage) takePrefix(start int) []byte {
	if p.small != nil {
		if p.start != start {
			return nil
		}
		data := p.small[:p.n]
		p.n = 0
		return data
	}
	end := start
	for end < streamChunkSize {
		word := &p.seen[end/64]
		shift := end % 64
		n := min(64-shift, bits.TrailingZeros64(^(*word)>>shift))
		if n == 0 {
			break
		}
		*word &^= ((uint64(1) << n) - 1) << shift
		end += n
		if end%64 != 0 {
			break
		}
	}
	p.n -= end - start
	return p.chunk.buf[start:end]
}

// sentSpan tracks a contiguous range [start, end) already pulled ahead of headOff
// by DAPS arrival-time-aligned scheduling on a slower heterogeneous path.
type sentSpan struct {
	start, end uint64
}

// Stream is a lightweight multiplexed ordered byte stream inside a Rill/4 Session.
// Supports both zero-overhead head pull and DAPS ahead-offset flowlet pull without
// ever duplicating or dropping a single byte.
type Stream struct {
	session *Session
	id      uint32
	ctx     context.Context
	cancel  context.CancelFunc

	mu        sync.Mutex
	accepted  bool
	acceptCh  chan struct{}
	acceptErr error
	readWake  chan struct{}
	writeWake chan struct{}

	// Outgoing stream buffer starting at headOff.
	// Bytes in [headOff, headOff+outBytes) reside in outChunks; any sub-ranges already
	// popped ahead by slower DAPS paths are recorded in coalesced sorted aheadSpans.
	outChunks    []*streamChunk
	outBytes     int        // Total physical bytes retained in outChunks
	aheadSpans   []sentSpan // Disjoint sorted spans already dispatched ahead of headOff
	aheadBytes   int        // Sum of (end - start) across aheadSpans
	hasOut       bool
	headOff      uint64 // Stream offset of outChunks[0].buf[start]
	totalSent    uint64 // Total unique bytes dispatched (head + ahead)
	prefixWaited bool   // 首段不足一个报文时仅合并一次，不反复推迟小消息。
	peerMaxOff   uint64
	localEOF     bool
	finQueued    bool

	// 仅 txLoop 读写。阻塞期间不积攒服务额度。
	txEnd   uint64
	txReady bool

	// Phase-1 handshake Dirichlet BWR + directional anti-affinity state (zero heap alloc).
	split streamSplitState

	// Incoming stream data (in-order ready queue + out-of-order reassembly).
	inChunks    []*streamChunk
	inBytes     int
	ooPages     map[uint64]*rxPage
	ooBytes     int
	recvNext    uint64
	consumed    uint64
	reported    uint64
	recvWindow  uint64
	readStarted bool
	remoteFIN   bool
	finOffset   uint64
	hasFinOff   bool

	closed   bool
	resetErr error
}

func newStream(s *Session, id uint32, accepted bool) *Stream {
	ctx, cancel := context.WithCancel(s.ctx)
	var splitSubMTU, splitBudget uint64
	var splitAgg bool
	if s != nil {
		splitSubMTU, splitBudget, splitAgg = initStreamSplitState(s.opts.HandshakeSplit, s.opts.Stealth)
	}
	st := &Stream{
		session:    s,
		id:         id,
		ctx:        ctx,
		cancel:     cancel,
		accepted:   accepted,
		acceptCh:   make(chan struct{}),
		readWake:   make(chan struct{}, 1),
		writeWake:  make(chan struct{}, 1),
		peerMaxOff: streamInitWindow,
		recvWindow: streamInitWindow,
		split: streamSplitState{
			subMTUBudget: splitSubMTU,
			budget:       splitBudget,
			aggressive:   splitAgg,
		},
	}
	if accepted {
		close(st.acceptCh)
	}
	return st
}

func wakeChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (st *Stream) ID() uint32 { return st.id }

// WaitAccept blocks until the server confirms or refuses the upstream dial.
func (st *Stream) WaitAccept(ctx context.Context) error {
	select {
	case <-st.acceptCh:
		st.mu.Lock()
		err := st.acceptErr
		st.mu.Unlock()
		return err
	case <-st.ctx.Done():
		st.mu.Lock()
		err := st.resetErr
		st.mu.Unlock()
		if err != nil {
			return err
		}
		return errStreamClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (st *Stream) onAccept(status byte) {
	st.mu.Lock()
	if st.accepted {
		st.mu.Unlock()
		return
	}
	st.accepted = true
	if status != 0 {
		st.acceptErr = errStreamRefused
		st.resetErr = errStreamRefused
		st.closed = true
		st.freeOOLocked()
	}
	close(st.acceptCh)
	wakeChan(st.readWake)
	wakeChan(st.writeWake)
	st.mu.Unlock()
	if status != 0 {
		st.cancel()
		st.session.removeStream(st.id)
	}
}

func (st *Stream) onReset(err error) {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	st.closed = true
	if st.resetErr == nil {
		st.resetErr = err
	}
	if !st.accepted {
		st.accepted = true
		st.acceptErr = st.resetErr
		close(st.acceptCh)
	}
	for _, c := range st.outChunks {
		streamChunkPool.Put(c)
	}
	st.outChunks = nil
	st.outBytes = 0
	st.aheadSpans = nil
	st.aheadBytes = 0
	if st.hasOut {
		st.hasOut = false
		st.session.activeOutStreams.Add(-1)
	}
	if err == errSessionClosed {
		st.freeInChunksLocked()
	}
	st.freeOOLocked()
	wakeChan(st.readWake)
	wakeChan(st.writeWake)
	st.mu.Unlock()
	st.cancel()
	st.session.removeStream(st.id)
}

func (st *Stream) freeInChunksLocked() {
	for i, c := range st.inChunks {
		streamChunkPool.Put(c)
		st.inChunks[i] = nil
	}
	st.inChunks = nil
	st.inBytes = 0
}

func (st *Stream) onWindow(maxOff uint64) {
	st.mu.Lock()
	if maxOff > st.peerMaxOff {
		st.peerMaxOff = maxOff
		wakeChan(st.writeWake)
		st.mu.Unlock()
		st.session.wakeTX()
		return
	}
	st.mu.Unlock()
}

// onData inserts an incoming stream segment (in-order or out-of-order) and notifies readers.
func (st *Stream) onData(offset uint64, data []byte, fin bool) {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	end := offset + uint64(len(data))
	if end < offset || end > st.reported+st.recvWindow+streamMaxWindow || end > st.recvNext+streamMaxInOO {
		st.mu.Unlock()
		st.Reset(1)
		return
	}
	if fin {
		st.hasFinOff = true
		st.finOffset = end
	}
	if offset < st.recvNext {
		if end <= st.recvNext {
			if st.hasFinOff && st.recvNext >= st.finOffset && !st.remoteFIN {
				st.remoteFIN = true
				wakeChan(st.readWake)
			}
			st.mu.Unlock()
			return
		}
		trim := int(st.recvNext - offset)
		data = data[trim:]
		offset = st.recvNext
	}

	prevNext := st.recvNext
	if offset == prevNext && st.ooBytes == 0 {
		st.appendInLocked(data)
		st.recvNext += uint64(len(data))
	} else if len(data) > 0 {
		st.insertOOLocked(offset, data)
		if offset == prevNext {
			st.drainOOLocked()
		}
	}
	if offset == prevNext {
		delivered := st.recvNext - prevNext
		if st.hasFinOff && st.recvNext >= st.finOffset {
			st.remoteFIN = true
		}
		wakeChan(st.readWake)
		st.maybeCleanupLocked()
		st.mu.Unlock()
		if delivered > 0 && st.session != nil {
			st.session.Stats.PayloadRxBytes.Add(delivered)
		}
		return
	}

	if st.session != nil {
		curOO := int64(st.ooBytes)
		for {
			peak := st.session.Stats.PeakOOBytes.Load()
			if curOO <= peak || st.session.Stats.PeakOOBytes.CompareAndSwap(peak, curOO) {
				break
			}
		}
		// 一个前缀缺口会阻塞 Read，不能把已到达的后续数据当作零需求。
		// 仅给已开始读取的流提前扩窗一次。窗口基准仍是已消费偏移，
		// 乱序字节不推进基准；发送端必须等收到正式的窗口通知。
		if st.readStarted && st.recvWindow < streamMaxWindow && !st.hasFinOff &&
			st.recvNext+uint64(st.ooBytes) >= min(uint64(streamWindowUpdate), st.recvWindow/4) {
			st.recvWindow = min(uint64(streamMaxWindow), st.recvWindow*2)
			newMax := st.reported + st.recvWindow
			st.mu.Unlock()
			st.session.queueControl(txItem{kind: FrameStreamWindow, streamID: st.id, offset: newMax})
			return
		}
	}
	st.mu.Unlock()
}

func (st *Stream) appendInLocked(data []byte) {
	for len(data) > 0 {
		if len(st.inChunks) == 0 || st.inChunks[len(st.inChunks)-1].end == streamChunkSize {
			st.inChunks = append(st.inChunks, getStreamChunk())
		}
		c := st.inChunks[len(st.inChunks)-1]
		n := copy(c.buf[c.end:], data)
		c.end += n
		st.inBytes += n
		data = data[n:]
	}
}

// 仅在收到乱序数据时分配页。窗口跨度不超过 streamMaxInOO，因此不同的
// 在途字节不会映射到同一位置，稀疏写入的页缓冲总容量也不超过该上限。
func rxPageIndex(offset uint64) uint64 {
	return (offset / streamChunkSize) % (streamMaxInOO / streamChunkSize)
}

func (st *Stream) insertOOLocked(offset uint64, data []byte) {
	for len(data) > 0 {
		idx := rxPageIndex(offset)
		start := int(offset % streamChunkSize)
		n := min(len(data), streamChunkSize-start)
		page := st.ooPages[idx]
		// 常见的单包乱序只需拼接两个片段，不必为了补齐前缀分配整页。
		if offset == st.recvNext && (page == nil || (page.small != nil && start+n <= page.start)) {
			st.appendInLocked(data[:n])
			st.recvNext += uint64(n)
		} else {
			if page == nil {
				page = new(rxPage)
				if st.ooPages == nil {
					st.ooPages = make(map[uint64]*rxPage)
				}
				st.ooPages[idx] = page
			}
			st.ooBytes += page.insert(start, data[:n])
		}
		data = data[n:]
		offset += uint64(n)
	}
}

func (st *Stream) drainOOLocked() {
	for st.ooBytes != 0 {
		idx := rxPageIndex(st.recvNext)
		page := st.ooPages[idx]
		if page == nil {
			break
		}
		start := int(st.recvNext % streamChunkSize)
		n := page.n
		if start == 0 && n == streamChunkSize {
			// 已满页的所有权只转交一次，回收页元数据时不归还读队列持有的 chunk。
			page.chunk.end = n
			st.inChunks = append(st.inChunks, page.chunk)
			st.inBytes += n
			page.chunk = nil
			page.n = 0
		} else {
			data := page.takePrefix(start)
			n = len(data)
			if n == 0 {
				break
			}
			st.appendInLocked(data)
		}
		st.ooBytes -= n
		st.recvNext += uint64(n)
		if page.n == 0 {
			delete(st.ooPages, idx)
			page.release()
		}
		if start+n != streamChunkSize {
			break
		}
	}
}

func (st *Stream) freeOOLocked() {
	for _, page := range st.ooPages {
		page.release()
	}
	st.ooPages = nil
	st.ooBytes = 0
}

func (st *Stream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
		st.readStarted = true
		if len(st.inChunks) > 0 {
			c := st.inChunks[0]
			n := copy(p, c.buf[c.start:c.end])
			c.start += n
			st.inBytes -= n
			st.consumed += uint64(n)
			if c.start == c.end {
				st.inChunks[0] = nil
				st.inChunks = st.inChunks[1:]
				if len(st.inChunks) == 0 {
					st.inChunks = nil
				}
				streamChunkPool.Put(c)
			}
			sendWin := false
			var newMax uint64
			thresh := min(uint64(streamWindowUpdate), st.recvWindow/4)
			// FIN 已给出最终偏移，剩余缺口都在已通告的窗口内。
			if !st.hasFinOff && st.consumed-st.reported >= thresh {
				if st.consumed >= streamWindowUpdate && st.recvWindow < streamMaxWindow {
					st.recvWindow = min(uint64(streamMaxWindow), st.recvWindow*2)
				}
				st.reported = st.consumed
				newMax = st.reported + st.recvWindow
				sendWin = true
			}
			st.mu.Unlock()
			if sendWin {
				st.session.queueControl(txItem{kind: FrameStreamWindow, streamID: st.id, offset: newMax})
			}
			return n, nil
		}
		if st.remoteFIN {
			st.mu.Unlock()
			return 0, io.EOF
		}
		if st.closed {
			err := st.resetErr
			st.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		st.mu.Unlock()

		select {
		case <-st.readWake:
		case <-st.ctx.Done():
			st.mu.Lock()
			hasData := len(st.inChunks) > 0
			rfin := st.remoteFIN
			err := st.resetErr
			st.mu.Unlock()
			if hasData {
				continue
			}
			if rfin {
				return 0, io.EOF
			}
			if err != nil {
				return 0, err
			}
			return 0, errStreamClosed
		}
	}
}

func (st *Stream) maxOutBuf() int {
	if st.session == nil || st.session.server {
		return streamMaxOutBuf
	}
	c := int(st.session.clientOutBufCap.Load())
	if c <= 0 {
		return streamClientInitOutBuf
	}
	if c < streamClientMinOutBuf {
		return streamClientMinOutBuf
	}
	if c > streamMaxOutBuf {
		return streamMaxOutBuf
	}
	return c
}

func (st *Stream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		st.mu.Lock()
		if st.closed || st.localEOF {
			err := st.resetErr
			st.mu.Unlock()
			if err == nil {
				err = errStreamClosed
			}
			return total, err
		}
		maxOut := st.maxOutBuf()
		if st.outBytes >= maxOut {
			st.mu.Unlock()
			select {
			case <-st.writeWake:
				continue
			case <-st.ctx.Done():
				return total, errStreamClosed
			}
		}
		space := maxOut - st.outBytes
		take := min(len(p), space)
		chunkData := p[:take]
		for len(chunkData) > 0 {
			if len(st.outChunks) == 0 || st.outChunks[len(st.outChunks)-1].end == streamChunkSize {
				st.outChunks = append(st.outChunks, getStreamChunk())
			}
			c := st.outChunks[len(st.outChunks)-1]
			n := copy(c.buf[c.end:], chunkData)
			c.end += n
			st.outBytes += n
			chunkData = chunkData[n:]
		}
		if !st.hasOut && st.unsentBytesLocked() > 0 {
			st.hasOut = true
			st.session.activeOutStreams.Add(1)
		}
		p = p[take:]
		total += take
		st.mu.Unlock()
		st.session.wakeTX()
	}
	return total, nil
}

func (st *Stream) unsentBytesLocked() int {
	u := st.outBytes - st.aheadBytes
	if u < 0 {
		return 0
	}
	return u
}

func (st *Stream) remainingBytes() (uint64, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return uint64(st.unsentBytesLocked()), st.localEOF
}

// 首个非空片段可能只是应用在两次 Write 之间的一个短暂前缀。
// 标记和检查在同一把锁下完成，等下一次写入时不持有流锁。
func (st *Stream) coalescePrefix(capacity int) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.prefixWaited || st.localEOF || st.closed || st.totalSent != 0 || st.outBytes <= 0 || st.outBytes >= capacity {
		return false
	}
	st.prefixWaited = true
	return true
}

// discardHeadLocked removes n already-sent bytes from the head of outChunks and advances headOff.
func (st *Stream) discardHeadLocked(n int) {
	rem := n
	for rem > 0 && len(st.outChunks) > 0 {
		c := st.outChunks[0]
		avail := c.end - c.start
		drop := min(rem, avail)
		c.start += drop
		st.outBytes -= drop
		st.headOff += uint64(drop)
		rem -= drop
		if c.start == c.end {
			st.outChunks[0] = nil
			st.outChunks = st.outChunks[1:]
			if len(st.outChunks) == 0 {
				st.outChunks = nil
			}
			streamChunkPool.Put(c)
		}
	}
}

// consumeLeadingAheadLocked drains any aheadSpans that now meet headOff and recomputes aheadBytes exactly.
func (st *Stream) consumeLeadingAheadLocked() {
	for len(st.aheadSpans) > 0 && st.aheadSpans[0].start <= st.headOff {
		sp := st.aheadSpans[0]
		st.aheadSpans = st.aheadSpans[1:]
		if sp.end > st.headOff {
			st.discardHeadLocked(int(sp.end - st.headOff))
		}
	}
	if len(st.aheadSpans) == 0 {
		st.aheadSpans = nil
		st.aheadBytes = 0
		return
	}
	sum := 0
	for _, sp := range st.aheadSpans {
		if sp.end > sp.start {
			sum += int(sp.end - sp.start)
		}
	}
	st.aheadBytes = sum
}

// copyFromOutLocked copies n bytes starting at relative offset relOff inside outChunks into dst.
func (st *Stream) copyFromOutLocked(dst []byte, relOff, n int) int {
	skip := relOff
	copied := 0
	for _, c := range st.outChunks {
		avail := c.end - c.start
		if skip >= avail {
			skip -= avail
			continue
		}
		take := min(n-copied, avail-skip)
		copy(dst[copied:copied+take], c.buf[c.start+skip:c.start+skip+take])
		copied += take
		skip = 0
		if copied == n {
			break
		}
	}
	return copied
}

// insertAheadSpanLocked merges [start, end) into strictly sorted disjoint aheadSpans
// and maintains exact st.aheadBytes invariant (never drifts or misorders!).
func (st *Stream) insertAheadSpanLocked(start, end uint64) {
	if end <= start {
		return
	}
	n := len(st.aheadSpans)
	// Fast path: append strictly at or after the tail span.
	if n > 0 && start >= st.aheadSpans[n-1].end {
		if start == st.aheadSpans[n-1].end {
			st.aheadSpans[n-1].end = end
		} else {
			st.aheadSpans = append(st.aheadSpans, sentSpan{start: start, end: end})
		}
		st.aheadBytes += int(end - start)
		return
	}
	// Insert in strictly ascending order of `start`, then coalesce all touching/overlapping spans.
	idx := 0
	for idx < n && st.aheadSpans[idx].start < start {
		idx++
	}
	st.aheadSpans = append(st.aheadSpans, sentSpan{})
	copy(st.aheadSpans[idx+1:], st.aheadSpans[idx:])
	st.aheadSpans[idx] = sentSpan{start: start, end: end}

	out := st.aheadSpans[:0]
	sum := 0
	for _, sp := range st.aheadSpans {
		if len(out) > 0 && sp.start <= out[len(out)-1].end {
			if sp.end > out[len(out)-1].end {
				sum += int(sp.end - out[len(out)-1].end)
				out[len(out)-1].end = sp.end
			}
		} else {
			out = append(out, sp)
			sum += int(sp.end - sp.start)
		}
	}
	st.aheadSpans = out
	st.aheadBytes = sum
}

// popSendInto pulls up to maxBytes of stream data into dst.
// When dapsAheadBytes == 0, pulls strictly from headOff (zero-overhead fast path).
// When dapsAheadBytes > 0 (slow heterogeneous path in DAPS mode), pulls from the first unsent
// offset >= headOff + dapsAheadBytes so slow-path chunks arrive at the receiver in order with
// fast-path head chunks!
func (st *Stream) popSendInto(dst []byte, maxBytes int, dapsAheadBytes uint64) (offset uint64, payload []byte, fin bool, ok bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.finQueued {
		return 0, nil, false, false
	}
	st.consumeLeadingAheadLocked()

	unsent := st.unsentBytesLocked()
	if unsent == 0 {
		if st.localEOF && st.outBytes == 0 && len(st.aheadSpans) == 0 {
			st.finQueued = true
			off := st.headOff
			st.maybeCleanupLocked()
			return off, nil, true, true
		}
		return 0, nil, false, false
	}

	bufEnd := st.headOff + uint64(st.outBytes)
	maxAllowed := min(bufEnd, st.peerMaxOff)
	if st.headOff >= maxAllowed {
		return 0, nil, false, false
	}

	// Determine target pull offset [pullStart, pullLimit).
	var pullStart, pullLimit uint64
	isAhead := false
	if dapsAheadBytes > 0 {
		want := st.headOff + dapsAheadBytes
		if want < maxAllowed {
			// Find first unsent gap at or after want.
			cur := want
			pullLimit = maxAllowed
			for _, sp := range st.aheadSpans {
				if sp.end <= cur {
					continue
				}
				if sp.start <= cur {
					cur = sp.end
					continue
				}
				// Gap [cur, sp.start) exists!
				pullLimit = min(maxAllowed, sp.start)
				break
			}
			if cur < pullLimit {
				pullStart = cur
				isAhead = pullStart > st.headOff
			}
		}
	}
	if pullStart == 0 && !isAhead {
		// Standard head pull (or fallback when buffer doesn't extend dapsAheadBytes yet).
		pullStart = st.headOff
		pullLimit = maxAllowed
		if len(st.aheadSpans) > 0 && st.aheadSpans[0].start < pullLimit {
			pullLimit = st.aheadSpans[0].start
		}
		if pullStart >= pullLimit {
			return 0, nil, false, false
		}
	}

	take := int(min(uint64(maxBytes), pullLimit-pullStart))
	if take <= 0 {
		return 0, nil, false, false
	}
	var buf []byte
	if cap(dst) >= take {
		buf = dst[:take]
	} else {
		buf = make([]byte, take)
	}

	var copied int
	if !isAhead {
		// Fast destructive head pop from outChunks.
		for copied < take && len(st.outChunks) > 0 {
			c := st.outChunks[0]
			n := copy(buf[copied:], c.buf[c.start:c.end])
			c.start += n
			st.outBytes -= n
			copied += n
			if c.start == c.end {
				st.outChunks[0] = nil
				st.outChunks = st.outChunks[1:]
				if len(st.outChunks) == 0 {
					st.outChunks = nil
				}
				streamChunkPool.Put(c)
			}
		}
		st.headOff += uint64(copied)
		st.consumeLeadingAheadLocked()
	} else {
		// Non-destructive DAPS ahead copy; record span so head pull skips it cleanly later!
		copied = st.copyFromOutLocked(buf, int(pullStart-st.headOff), take)
		st.insertAheadSpanLocked(pullStart, pullStart+uint64(copied))
	}

	st.totalSent += uint64(copied)
	if copied > 0 && st.session != nil {
		st.session.Stats.PayloadTxBytes.Add(uint64(copied))
	}
	remUnsent := st.unsentBytesLocked()
	if st.hasOut && remUnsent == 0 {
		st.hasOut = false
		st.session.activeOutStreams.Add(-1)
	}
	if st.outBytes < st.maxOutBuf()/2 {
		wakeChan(st.writeWake)
	}
	// Only attach FIN when ALL stream bytes up to EOF have been dispatched and outChunks is completely drained!
	if remUnsent == 0 && st.localEOF && st.outBytes == 0 && len(st.aheadSpans) == 0 && pullStart+uint64(copied) == bufEnd {
		fin = true
		st.finQueued = true
		st.maybeCleanupLocked()
	}
	return pullStart, buf[:copied], fin, true
}

// popStreamFrameInto appends a complete FrameStreamData directly onto dst from outChunks in ONE
// single copy and ONE mutex acquisition.
func (st *Stream) popStreamFrameInto(dst []byte, avail int, dapsAheadBytes uint64, isTail bool) (out []byte, dataLen int, fin, moreData, ok bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.finQueued {
		return dst, 0, false, false, false
	}
	if st.outBytes == 0 {
		if st.localEOF {
			hdrLen := StreamDataHeaderLen(st.id, st.headOff, 0, isTail)
			if hdrLen > avail {
				return dst, 0, false, true, false
			}
			st.finQueued = true
			off := st.headOff
			st.maybeCleanupLocked()
			return AppendStreamData(dst, st.id, true, off, nil, isTail), 0, true, false, true
		}
		return dst, 0, false, false, false
	}

	bufEnd := st.headOff + uint64(st.outBytes)
	maxAllowed := min(bufEnd, st.peerMaxOff)
	if st.headOff >= maxAllowed {
		return dst, 0, false, false, false
	}

	var pullStart, pullLimit uint64
	isAhead := false
	if dapsAheadBytes > 0 {
		want := st.headOff + dapsAheadBytes
		if want < maxAllowed {
			cur := want
			pullLimit = maxAllowed
			for _, sp := range st.aheadSpans {
				if sp.end <= cur {
					continue
				}
				if sp.start <= cur {
					cur = sp.end
					continue
				}
				pullLimit = min(maxAllowed, sp.start)
				break
			}
			if cur < pullLimit {
				pullStart = cur
				isAhead = pullStart > st.headOff
			}
		}
	}
	if pullStart == 0 && !isAhead {
		pullStart = st.headOff
		pullLimit = maxAllowed
		if len(st.aheadSpans) > 0 && st.aheadSpans[0].start < pullLimit {
			pullLimit = st.aheadSpans[0].start
		}
		if pullStart >= pullLimit {
			return dst, 0, false, false, false
		}
	}

	// Exact FrameStreamData header length for (st.id, pullStart, take, isTail).
	hdrLen := 1 + quicVarintLen(uint64(st.id))
	if pullStart > 0 {
		hdrLen += quicVarintLen(pullStart)
	}
	if !isTail {
		hdrLen += 2 // 2B varint length covers up to 16383B
	}
	maxData := avail - hdrLen
	if maxData <= 0 {
		return dst, 0, false, true, false
	}
	take := int(min(uint64(maxData), pullLimit-pullStart))
	// 收尾只差一个短片段时，将最后两包均分，避免整条流等一个
	// 很小的尾包。不填充、不跨越已预发区间，也不增加报文数。
	if isTail && st.localEOF && !isAhead && pullLimit == bufEnd && len(st.aheadSpans) == 0 {
		left := int(pullLimit - pullStart)
		if left > maxData && left <= 2*maxData {
			first := (left + 1) / 2
			if left-first+StreamDataHeaderLen(st.id, pullStart+uint64(first), left-first, true) <= avail {
				take = first
			}
		}
	}
	if take <= 0 {
		return dst, 0, false, false, false
	}
	if !isTail {
		// Exact length varint size (1B if <64, 2B otherwise)
		exactHdr := StreamDataHeaderLen(st.id, pullStart, take, false)
		if exactHdr+take > avail {
			take = avail - exactHdr
		}
		if take <= 0 {
			return dst, 0, false, true, false
		}
	}

	// Determine FIN up-front so we write exact flags in one pass!
	remAfter := st.unsentBytesLocked() - take
	if remAfter == 0 && st.localEOF && !isAhead && len(st.aheadSpans) == 0 && pullStart+uint64(take) == bufEnd {
		fin = true
	}
	var flags byte
	if fin {
		flags |= StreamFlagFIN
	}
	if !isTail {
		flags |= streamFlagHasLen
	}
	if pullStart > 0 {
		flags |= streamFlagHasOff
	}
	dst = append(dst, FrameStreamDataBase|flags)
	dst = appendQUICVarint(dst, uint64(st.id))
	if pullStart > 0 {
		dst = appendQUICVarint(dst, pullStart)
	}
	if !isTail {
		dst = appendQUICVarint(dst, uint64(take))
	}

	baseLen := len(dst)
	dst = dst[:baseLen+take]
	payloadDst := dst[baseLen : baseLen+take]

	var copied int
	if !isAhead {
		for copied < take && len(st.outChunks) > 0 {
			c := st.outChunks[0]
			n := copy(payloadDst[copied:], c.buf[c.start:c.end])
			c.start += n
			st.outBytes -= n
			copied += n
			if c.start == c.end {
				st.outChunks[0] = nil
				st.outChunks = st.outChunks[1:]
				if len(st.outChunks) == 0 {
					st.outChunks = nil
				}
				streamChunkPool.Put(c)
			}
		}
		st.headOff += uint64(copied)
		st.consumeLeadingAheadLocked()
	} else {
		copied = st.copyFromOutLocked(payloadDst, int(pullStart-st.headOff), take)
		st.insertAheadSpanLocked(pullStart, pullStart+uint64(copied))
	}

	st.totalSent += uint64(copied)
	if copied > 0 && st.session != nil {
		st.session.Stats.PayloadTxBytes.Add(uint64(copied))
	}
	remUnsent := st.unsentBytesLocked()
	if st.hasOut && remUnsent == 0 {
		st.hasOut = false
		st.session.activeOutStreams.Add(-1)
	}
	if st.outBytes < st.maxOutBuf()/2 {
		wakeChan(st.writeWake)
	}
	if fin {
		st.finQueued = true
		st.maybeCleanupLocked()
		moreData = false
	} else {
		moreData = (remUnsent > 0 && st.headOff < st.peerMaxOff) || (remUnsent == 0 && st.localEOF)
	}
	return dst[:baseLen+copied], copied, fin, moreData, true
}

func (st *Stream) CloseWrite() error {
	st.mu.Lock()
	if st.closed || st.localEOF {
		st.mu.Unlock()
		return nil
	}
	st.localEOF = true
	st.mu.Unlock()
	st.session.wakeTX()
	return nil
}

func (st *Stream) Reset(code byte) {
	st.mu.Lock()
	if st.closed {
		st.freeInChunksLocked()
		st.mu.Unlock()
		return
	}
	st.freeInChunksLocked()
	st.mu.Unlock()
	st.session.queueControl(txItem{kind: FrameStreamReset, streamID: st.id, status: code})
	st.onReset(errStreamClosed)
}

func (st *Stream) Close() error {
	st.mu.Lock()
	st.freeInChunksLocked()
	bothDone := st.remoteFIN && st.finQueued
	st.mu.Unlock()
	if bothDone {
		st.onReset(nil)
		return nil
	}
	_ = st.CloseWrite()
	return nil
}

func (st *Stream) maybeCleanupLocked() {
	if st.finQueued && st.remoteFIN && len(st.inChunks) == 0 {
		go st.session.scheduleStreamGC(st.id, 10*time.Second)
	}
}

// BridgeConn pipes a local or remote net.Conn bidirectionally onto a Rill Stream.
func (st *Stream) BridgeConn(app net.Conn) error {
	errCh := make(chan error, 2)
	go func() {
		bp := bridgeBufPool.Get().(*[]byte)
		defer bridgeBufPool.Put(bp)
		buf := *bp
		for {
			n, err := app.Read(buf)
			if n > 0 {
				if _, werr := st.Write(buf[:n]); werr != nil {
					_ = app.Close()
					errCh <- werr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = st.CloseWrite()
					errCh <- nil
					return
				}
				st.Reset(2)
				_ = app.Close()
				errCh <- err
				return
			}
		}
	}()
	go func() {
		bp := bridgeBufPool.Get().(*[]byte)
		defer bridgeBufPool.Put(bp)
		buf := *bp
		for {
			n, err := st.Read(buf)
			if n > 0 {
				if _, werr := app.Write(buf[:n]); werr != nil {
					st.Reset(3)
					_ = app.Close()
					errCh <- werr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					if cw, ok := app.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					errCh <- nil
					return
				}
				_ = app.Close()
				errCh <- err
				return
			}
		}
	}()
	var firstErr error
	for range 2 {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
