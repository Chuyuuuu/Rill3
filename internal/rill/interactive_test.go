package rill

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestBalancedTailAcrossVarintBoundaries(t *testing.T) {
	s := NewPlainSession(context.Background(), true, 1, SessionOptions{})
	defer s.Close()
	defer s.arqTx.Close()
	for _, off := range []uint64{0, 63, 16383} {
		for _, n := range []int{1, MinSafeDatagram, MinSafeDatagram + 7, 2*MinSafeDatagram - 16} {
			st := newStream(s, 65, true)
			st.headOff = off
			in := make([]byte, n)
			for i := range in {
				in[i] = byte(i)
			}
			if _, err := st.Write(in); err != nil {
				t.Fatal(err)
			}
			if err := st.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if st.coalescePrefix(2 * n) {
				t.Fatal("should not wait for more data after EOF")
			}
			var out []byte
			for count := 1; ; count++ {
				frame, _, fin, more, ok := st.popStreamFrameInto(make([]byte, 0, MinSafeDatagram), MinSafeDatagram, 0, true)
				if !ok || count > 2 || len(frame) > MinSafeDatagram || fin == more {
					t.Fatal("incorrect final packet count or size")
				}
				if err := ParseFrames(frame, func(f Frame) error {
					if f.Offset != off+uint64(len(out)) || f.StreamID != st.id || (f.Flags&StreamFlagFIN != 0) != fin {
						t.Fatal("offset or FIN changed")
					}
					if n >= MinSafeDatagram && (len(f.Data) < n/2 || len(f.Data) > (n+1)/2) {
						t.Fatal("unbalanced final pair")
					}
					out = append(out, f.Data...)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if fin {
					break
				}
			}
			if !bytes.Equal(out, in) {
				t.Fatal("reassembled payload changed")
			}
		}
	}
}

func TestWindowUpdateWithBlockedReader(t *testing.T) {
	s := &Session{ctx: context.Background()}
	st := newStream(s, 1, true)
	defer st.onReset(errSessionClosed)
	st.onData(0, []byte{1}, false)
	if _, err := st.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, streamWindowUpdate)
	st.onData(2, b[:len(b)-2], false)
	st.onData(2, b[:len(b)-2], false)
	if len(s.ctrlQ) != 0 {
		t.Fatal("duplicate bytes grew credit")
	}
	st.onData(2, b, false)
	if st.consumed != 1 || st.recvNext != 1 || st.reported != 0 || st.peerMaxOff != streamInitWindow {
		t.Fatal("out-of-order bytes advanced the reader or changed peer credit")
	}
	if len(s.ctrlQ) != 1 || s.ctrlQ[0].kind != FrameStreamWindow || s.ctrlQ[0].offset != streamMaxWindow {
		t.Fatal("missing bounded credit while the reader is blocked")
	}
	s.ctrlQ = nil
	st.onData(2+streamWindowUpdate, b, false)
	if len(s.ctrlQ) != 0 {
		t.Fatal("continued granting credit without consumption")
	}
}

func TestProbeAfterOverload(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 80, 800, 0, now)
	g.peakDelivery = g.InitialRate
	g.short = ackSample{delivered: 50000, dropped: 150000, packets: 160,
		firstSent: now, lastSent: now.Add(50 * time.Millisecond),
		firstACK: now, lastACK: now.Add(50 * time.Millisecond)}
	if !g.resetOnOverload(now.Add(50 * time.Millisecond)) {
		t.Fatal("did not detect overload")
	}
	low := g.Rate
	// 测得的交付率略低于发包预算，有少量丢失但没有持续排队。
	a := ackSample{sent: 990000, delivered: 960000, dropped: 18000, packets: 960,
		elapsed: time.Second, firstACK: now, lastACK: now.Add(time.Second)}
	g.control(a, 0, 0.1, true)
	if g.Rate > low {
		t.Fatal("repair-only traffic grew the budget")
	}
	g.control(a, 0, 0.1, false)
	if g.Rate <= low || g.Rate > a.deliveryRate()*(1+maxProbeFraction) {
		t.Fatalf("failed to probe within delivery credit: %v", g.Rate)
	}
	g.State = CCStartup
	g.started = now
	g.sample = a
	p := NewPathCC(g.InitialRate, now)
	p.MinRTT, p.SRTT = time.Second, time.Second
	g.Tick(now.Add(time.Second/2), []*PathCC{p}, false)
	if g.Rate > g.peakDelivery*(1+maxProbeFraction) {
		t.Fatal("startup compounded two probe budgets")
	}
}

func TestWindowExcludesAccumulatedQueue(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 60, 200, 0, now)
	p := NewPathCC(g.InitialRate, now)
	p.MinRTT = 100 * time.Millisecond
	paths := []*PathCC{p}
	g.distributeToPaths(paths, p.MinRTT, p.MinRTT)
	if p.InflightCap != BatchMax*MaxWireDatagram {
		t.Fatal("unverified path received excess credit")
	}
	p.DeliveredBytes = uint64(g.InitialRate)
	g.distributeToPaths(paths, p.MinRTT, p.MinRTT)
	clean := p.InflightCap
	if clean <= BatchMax*MaxWireDatagram {
		t.Fatal("confirmed traffic did not grow the window")
	}
	g.distributeToPaths(paths, p.MinRTT, 4*p.MinRTT)
	if p.InflightCap != clean {
		t.Fatal("queue was converted to extra inflight capacity")
	}
}

func TestInteractiveWaitsForEarlierArrival(t *testing.T) {
	now := time.Now()
	f := NewPathFabric(SessionOptions{InitialMbps: 40, MaxMbps: 100}, now)
	path := func(id uint32, v6 bool, rtt, wait time.Duration) *laneState {
		cc := NewPathCC(1e6, now)
		cc.SRTT = rtt
		cc.NextSend = now.Add(wait)
		l := newLaneState(id, 0, nil, netip.AddrPort{}, v6, SocketCaps{}, cc, laneActive, now)
		f.AssignGroup(l, now)
		return l
	}
	for _, v6 := range []bool{false, true} {
		fast := path(1, v6, 60*time.Millisecond, 9*time.Millisecond)
		near := path(2, v6, 62*time.Millisecond, time.Millisecond)
		slow := path(3, !v6, 200*time.Millisecond, 0)
		lanes := []*laneState{slow, fast, near}
		l, due, _ := f.pickStreamPath(lanes, now, false, false)
		if l != nil || !due.Equal(near.cc.NextSend) {
			t.Fatal("took slower path despite earlier delivery after waiting")
		}
		l, _, _ = f.pickStreamPath(lanes, due, false, false)
		if l != near {
			t.Fatal("did not reconsider candidates at deadline")
		}
		near.cc.Inflight = near.cc.InflightCap
		fast.cc.NextSend = now.Add(slow.cc.SRTT)
		l, _, _ = f.pickStreamPath(lanes, now, false, false)
		if l != slow {
			t.Fatal("waiting past the point where the other path wins")
		}
		// 独占组时按组时钟发送，不能因为单路空闲抹去上一批的成本。
		next := now.Add(time.Millisecond)
		fast.cc.NextSend = next
		l, due, _ = f.pickStreamPath(lanes, now, true, false)
		if l != nil || !due.Equal(next) {
			t.Fatal("ignored outstanding group pacing debt")
		}
		l, _, rate := f.pickStreamPath(lanes, next, true, false)
		if l != fast || rate != f.GroupFor(fast).Rate {
			t.Fatal("could not use idle siblings' budget")
		}
	}
}

func TestRepairAckCannotClosePreviousBurst(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 50, 100, 0, now)
	g.train = ^uint16(0)
	first := SentPktMeta{Bytes: MinSafeDatagram, SentAt: now, train: g.nextTrain(now)}
	g.OnPacketSent(now)
	at := now.Add(6 * maxAckDelay)
	g.OnAckPacket(at, &first)
	for range 24 {
		g.OnPacketLost(&first)
	}
	second := SentPktMeta{Bytes: MinSafeDatagram, SentAt: at, train: g.nextTrain(at)}
	g.OnPacketSent(at)
	if g.train != 0 || second.train != g.train {
		t.Fatal("send interval did not advance across wrap")
	}
	g.OnAckPacket(at.Add(6*maxAckDelay), &second)
	g.OnPacketLost(&first)
	if g.short.packets != 1 || g.short.dropped != 0 || !g.sample.interrupted || g.sample.packets != 27 {
		t.Fatal("mixed late feedback across idle interval or lost full-round accounting")
	}
	if g.resetOnOverload(at.Add(6 * maxAckDelay)) {
		t.Fatal("burst gap mistaken for link capacity")
	}
	g.OnAckPacket(at.Add(8*maxAckDelay), &second)
	g.resetOnOverload(at.Add(8 * maxAckDelay))
	g.OnAckPacket(at.Add(9*maxAckDelay), &first)
	g.OnPacketLost(&first)
	if g.short.packets != 0 {
		t.Fatal("late feedback reopened a closed short window")
	}
}

func TestPingDoesNotRequirePathAck(t *testing.T) {
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{})
	defer s.Close()
	defer s.arqTx.Close()
	l := newLaneState(1, 0, nil, netip.AddrPort{}, false, SocketCaps{}, s.makePathCC(s.epoch), laneActive, s.epoch)
	l.plainTransport = true
	packets := 0
	l.railSend = func([]byte) error { packets++; return nil }
	s.attachLaneLocked(l, s.epoch, false)
	s.enqueueConfirmPing(l.id)
	s.sendPendingPings(s.epoch)
	s.checkPathPTO(s.epoch.Add(time.Minute))
	if packets != 1 || l.nextPktNum != 2 || l.cc.Inflight != 0 || s.Stats.PktsLost.Load() != 0 || l.consecPTO != 0 {
		t.Fatal("idle confirmation polluted loss feedback")
	}
}
func TestRetryCopyFailurePreservesOriginal(t *testing.T) {
	s := newARQSender()
	defer s.Close()
	now := time.Now()
	id, _ := s.Register([]byte("body"), false, 1, now)
	s.Feedback(nil, []LostSymEvent{{ID: id, SentAt: now}})
	at := now.Add(time.Second)
	_, first := s.Retransmit(nil, MaxPlaintext, 2, at)
	if id != first || len(s.retryCopy(nil, id, at, 0)) == 0 {
		t.Fatal("no tail retry")
	}
	later := at.Add(time.Millisecond)
	s.Feedback(nil, []LostSymEvent{{ID: id, SentAt: later}})
	if s.HasLostPending() {
		t.Fatal("local copy failure discarded an in-flight retry")
	}
	s.Feedback([]uint32{id}, nil)
	s.commitCopy(id, at, 3, later)
	s.SweepPTO(later.Add(time.Second), nil, time.Millisecond)
	if s.HasLostPending() || s.live != 0 {
		t.Fatal("late submission revived acknowledged data")
	}
}

func TestGroupPacingOnPartialWrite(t *testing.T) {
	s := NewPlainSession(context.Background(), true, 1, SessionOptions{})
	defer s.Close()
	defer s.arqTx.Close()
	now := s.epoch
	add := func(id uint32, v6 bool) *laneState {
		l := newLaneState(id, 0, nil, netip.AddrPort{}, v6, SocketCaps{}, s.makePathCC(now), laneActive, now)
		s.attachLaneLocked(l, now, false)
		return l
	}
	l, other, alt := add(1, false), add(2, false), add(3, true)
	rate := float64(MinSafeDatagram) * 1000
	pkts := make([]TxPacket, 2)
	for i := range pkts {
		pkts[i].Data = make([]byte, MinSafeDatagram)
		l.cc.recordSent(now, MinSafeDatagram)
		l.storeSent(sentSlot{meta: SentPktMeta{PktNum: l.nextPktNum, SentAt: now, Bytes: MinSafeDatagram}})
		l.nextPktNum++
	}
	l.pendingGroupRate = rate
	total := uint64(len(pkts) * MinSafeDatagram)
	l.reserveWrite(1, total)
	s.finishWrite(l, pkts, total, total, now, nil, 1, nil)
	want := now.Add(time.Millisecond)
	if !l.cc.NextSend.Equal(want) || !other.cc.NextSend.Equal(want) || alt.cc.NextSend.After(now) || l.pendingGroupRate != 0 {
		t.Fatal("group time included unsent bytes or unrelated paths")
	}
}
