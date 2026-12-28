package rill

// 以已提交的首发流帧字节为服务量，比较下一包的预计完成位置。
// 选路径前还不知道实际 MTU 和本批包数，所以只预估一个报文内的
// 连续可发量。DAPS 已经提交的片段既不重复收费，也不代表对端已收到。
type streamOffer struct {
	stream      *Stream
	finish      uint64
	joins       uint64
	interactive bool
}

func (st *Stream) offer(clock uint64, competing bool) streamOffer {
	st.mu.Lock()
	defer st.mu.Unlock()
	unsent := st.unsentBytesLocked()
	if st.closed || st.finQueued || (unsent == 0 && !st.localEOF) ||
		(unsent > 0 && st.headOff >= st.peerMaxOff) {
		st.txReady = false
		return streamOffer{}
	}
	if !st.txReady {
		st.txReady = true
		st.txEnd = clock
	}
	p := streamOffer{stream: st, interactive: st.totalSent+uint64(unsent) <= st.session.interactiveBytes}
	if !competing {
		return p
	}
	p.finish = st.txEnd
	if unsent > 0 {
		head := min(uint64(unsent), st.peerMaxOff-st.headOff, MaxWireDatagram)
		if len(st.aheadSpans) > 0 {
			next := st.aheadSpans[0]
			if gap := next.start - st.headOff; gap <= head {
				head = gap
				p.joins = next.end - next.start
			}
		}
		p.finish += head
	}
	return p
}

// txLoop 独占服务时钟。持 streamMu 读锁稳定流列表，按既有顺序再取
// 单条流的锁。选路等待和未提交报文不会推进时钟或消耗其他流的轮次。
func (s *Session) selectStream() (*Stream, bool, int) {
	s.streamMu.RLock()
	defer s.streamMu.RUnlock()
	var best streamOffer
	bulk := 0
	for _, st := range s.streamOrder {
		p := st.offer(s.streamClock, len(s.streamOrder) > 1)
		if p.stream == nil {
			continue
		}
		if !p.interactive {
			bulk++
		}
		if best.stream == nil || p.finish < best.finish ||
			(p.finish == best.finish && (p.joins > best.joins ||
				(p.joins == best.joins && p.interactive && !best.interactive))) {
			best = p
		}
	}
	return best.stream, best.interactive, bulk
}

// 每批只服务一条流。新流和解除阻塞的流从已服务到的位置加入，
// 避免无限新短流挤占一直处于可发状态的流。纯 FIN 也按帧头收费。
func (s *Session) chargeStream(st *Stream, frameBytes int) {
	if frameBytes > 0 {
		st.txEnd += uint64(frameBytes)
		s.streamClock = max(s.streamClock, st.txEnd)
	}
}
