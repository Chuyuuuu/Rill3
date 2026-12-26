package rill

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	streamInitWindow       = 8 << 20   // 8 MiB initial window (lazy 64 KiB pooled chunks; auto-tunes smoothly to 32 MiB)
	streamMaxWindow        = 32 << 20  // 32 MiB max auto-tuned window (>2x BDP @ 600 Mbps x 200ms)
	streamChunkSize        = 64 << 10
	streamMaxOutBuf        = 8 << 20   // 8 MiB max per-stream write buffer (lazy pooled chunks)
	streamClientMinOutBuf  = 256 << 10 // 256 KiB floor for BDP-adaptive client upload buffer
	streamClientInitOutBuf = 512 << 10 // 512 KiB initial per-stream client upload buffer before BDP is measured
	streamMaxInOO          = 32 << 20  // 32 MiB out-of-order reassembly cap (strictly > StripeMaxBulkInflight ~28 MiB -> zero OOO deadlock)
)

var (
	errStreamClosed  = errors.New("rillv2: stream closed")
	errStreamRefused = errors.New("rillv2: upstream refused")
	errSessionClosed = errors.New("rillv2: session closed")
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

type rxSegment struct {
	offset uint64
	data   []byte
	fin    bool
}

// Stream is a lightweight multiplexed ordered byte stream inside a Rill v2 UDP Session.
// Each stream has independent reordering and flow control -> zero cross-stream HOL blocking.
type Stream struct {
	session *Session
	id      uint32
	ctx     context.Context
	cancel  context.CancelFunc

	mu         sync.Mutex
	accepted   bool
	acceptCh   chan struct{}
	acceptErr  error
	readWake   chan struct{}
	writeWake  chan struct{}

	// Outgoing stream data awaiting transmission.
	outChunks   []*streamChunk
	outBytes    int
	hasOut      bool
	sendOff     uint64
	peerMaxOff  uint64
	recentBytes uint64 // decayed bytes sent recently -> SRPT / interactive stream priority!
	lastDecayAt time.Time
	localEOF    bool
	finQueued   bool

	// Incoming stream data (in-order ready queue + out-of-order reassembly).
	inChunks   []*streamChunk
	inBytes    int
	ooSegs     map[uint64]rxSegment
	ooBytes    int
	ooMinOff   uint64
	recvNext   uint64
	consumed   uint64
	reported   uint64
	recvWindow uint64
	remoteFIN  bool
	finOffset  uint64
	hasFinOff  bool

	closed   bool
	resetErr error
}

func newStream(s *Session, id uint32, accepted bool) *Stream {
	ctx, cancel := context.WithCancel(s.ctx)
	st := &Stream{
		session:     s,
		id:          id,
		ctx:         ctx,
		cancel:      cancel,
		accepted:    accepted,
		acceptCh:    make(chan struct{}),
		readWake:    make(chan struct{}, 1),
		writeWake:   make(chan struct{}, 1),
		peerMaxOff:  streamInitWindow,
		recvWindow:  streamInitWindow,
		lastDecayAt: time.Now(),
		ooSegs:      make(map[uint64]rxSegment),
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
	if st.hasOut {
		st.hasOut = false
		st.session.activeOutStreams.Add(-1)
	}
	if err == errSessionClosed {
		st.freeInChunksLocked()
	}
	st.ooSegs = nil
	st.ooBytes = 0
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
	if end > st.reported+st.recvWindow+streamMaxWindow {
		st.mu.Unlock()
		st.Reset(1)
		return
	}
	if fin {
		st.hasFinOff = true
		st.finOffset = end
	}
	// Trim any already-delivered prefix (duplicate from ARQ/FEC).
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

	if offset == st.recvNext {
		prevNext := st.recvNext
		if len(data) > 0 {
			st.appendInLocked(data)
			st.recvNext += uint64(len(data))
		}
		st.drainOOLocked()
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

	// Out-of-order segment: buffer until missing bytes arrive (zero HOL impact on sibling streams!).
	if len(data) > 0 && st.ooBytes+len(data) <= streamMaxInOO {
		if existing, ok := st.ooSegs[offset]; !ok || len(data) > len(existing.data) {
			cp := make([]byte, len(data))
			copy(cp, data)
			st.ooBytes += len(cp) - len(existing.data)
			if len(st.ooSegs) == 0 || offset < st.ooMinOff {
				st.ooMinOff = offset
			}
			st.ooSegs[offset] = rxSegment{offset: offset, data: cp, fin: fin}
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

func (st *Stream) drainOOLocked() {
	for len(st.ooSegs) > 0 {
		seg, ok := st.ooSegs[st.recvNext]
		if ok {
			delete(st.ooSegs, st.recvNext)
			st.ooBytes -= len(seg.data)
			st.appendInLocked(seg.data)
			st.recvNext += uint64(len(seg.data))
			if st.ooMinOff < st.recvNext {
				st.ooMinOff = st.recvNext
			}
			continue
		}
		// O(1) fast exit: skip linear overlap scan when no buffered segment starts before recvNext!
		if st.ooMinOff > st.recvNext {
			break
		}
		// Check for partially overlapping segment starting before recvNext and refresh ooMinOff.
		progressed := false
		minOff := ^uint64(0)
		for off, s := range st.ooSegs {
			end := off + uint64(len(s.data))
			if off <= st.recvNext {
				delete(st.ooSegs, off)
				st.ooBytes -= len(s.data)
				if end > st.recvNext {
					trim := int(st.recvNext - off)
					st.appendInLocked(s.data[trim:])
					st.recvNext = end
					progressed = true
				}
			} else if off < minOff {
				minOff = off
			}
		}
		if len(st.ooSegs) == 0 {
			st.ooMinOff = 0
		} else if minOff != ^uint64(0) {
			st.ooMinOff = minOff
		}
		if !progressed {
			break
		}
	}
}

func (st *Stream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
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
			thresh := min(uint64(256<<10), st.recvWindow/4)
			if st.consumed-st.reported >= thresh {
				// Rapidly auto-tune window from 4 MiB up to 28 MiB as active readers drain data.
				if st.consumed >= 256<<10 && st.recvWindow < streamMaxWindow {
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
		if !st.hasOut && st.outBytes > 0 {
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

// priorityScore returns the decayed recent bytes sent by this stream (lower = higher priority),
// remaining buffered outBytes, and whether localEOF has been reached (used for two-zone tail FEC!).
func (st *Stream) priorityScore(now time.Time, rtt time.Duration) (recent uint64, isSmall bool, ready bool) {
	recent, _, _, isSmall, ready = st.priorityInfo(now, rtt)
	return recent, isSmall, ready
}

func (st *Stream) priorityInfo(now time.Time, rtt time.Duration) (recent uint64, remOut int, eof bool, isSmall bool, ready bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.finQueued {
		return 0, 0, false, false, false
	}
	ready = (len(st.outChunks) > 0 && st.sendOff < st.peerMaxOff) || (len(st.outChunks) == 0 && st.localEOF)
	if !ready {
		return 0, 0, false, false, false
	}
	if rtt < 25*time.Millisecond {
		rtt = 25 * time.Millisecond
	}
	if !st.lastDecayAt.IsZero() && now.Sub(st.lastDecayAt) >= rtt {
		halves := int(now.Sub(st.lastDecayAt) / rtt)
		if halves >= 16 {
			st.recentBytes = 0
		} else if halves > 0 {
			st.recentBytes >>= halves
		}
		st.lastDecayAt = now
	}
	// A stream is truly interactive/small ONLY when its total lifetime bytes + queued output stay <= 256 KiB;
	// prevents an 8 MiB bulk upload on a 10 Mbps link from decaying into interactive fastTrack Stripe RLNC!
	isSmall = st.sendOff+uint64(st.outBytes) <= 256<<10
	return st.recentBytes, st.outBytes, st.localEOF, isSmall, true
}

// popSend pulls up to maxBytes of stream data for TX framing, respecting peer flow-control window.
func (st *Stream) popSend(maxBytes int) (offset uint64, payload []byte, fin bool, ok bool) {
	return st.popSendInto(nil, maxBytes)
}

// popSendInto copies up to maxBytes of stream data directly into dst (zero heap allocation when
// len(dst) >= maxBytes, used on the Stripe RLNC hot path!) or allocates when dst == nil.
func (st *Stream) popSendInto(dst []byte, maxBytes int) (offset uint64, payload []byte, fin bool, ok bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.finQueued {
		return 0, nil, false, false
	}
	if len(st.outChunks) == 0 {
		if st.localEOF {
			st.finQueued = true
			off := st.sendOff
			st.maybeCleanupLocked()
			return off, nil, true, true
		}
		return 0, nil, false, false
	}
	if st.sendOff >= st.peerMaxOff {
		return 0, nil, false, false
	}
	room := int(min(uint64(maxBytes), st.peerMaxOff-st.sendOff))
	if room <= 0 {
		return 0, nil, false, false
	}
	off := st.sendOff
	take := min(room, st.outBytes)
	var buf []byte
	if cap(dst) >= take {
		buf = dst[:take]
	} else {
		buf = make([]byte, take)
	}
	copied := 0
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
	st.sendOff += uint64(copied)
	st.recentBytes += uint64(copied)
	if copied > 0 && st.session != nil {
		st.session.Stats.PayloadTxBytes.Add(uint64(copied))
	}
	if st.hasOut && st.outBytes == 0 {
		st.hasOut = false
		st.session.activeOutStreams.Add(-1)
	}
	if st.outBytes < st.maxOutBuf()/2 {
		wakeChan(st.writeWake)
	}
	if len(st.outChunks) == 0 && st.localEOF {
		fin = true
		st.finQueued = true
		st.maybeCleanupLocked()
	}
	return off, buf[:copied], fin, true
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

// BridgeConn pipes a local or remote net.Conn bidirectionally onto a Rill v2 Stream.
func (st *Stream) BridgeConn(app net.Conn) error {
	errCh := make(chan error, 2)
	// App -> Stream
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
	// Stream -> App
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
				// Stream was reset/refused -> close local TCP conn immediately so
				// the App -> Stream reader unblocks instead of waiting for client timeout!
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
