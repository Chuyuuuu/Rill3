package rill

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func newAckScheduleSession(t *testing.T) (*Session, *laneState) {
	t.Helper()
	s := NewPlainSession(context.Background(), false, 1, SessionOptions{})
	t.Cleanup(s.Close)
	l := newLaneState(1, 0, nil, netip.AddrPort{}, false, SocketCaps{}, s.makePathCC(s.epoch), laneActive, s.epoch)
	l.plainTransport = true
	s.attachLaneLocked(l, s.epoch, false)
	return s, l
}

func TestAckScheduleGapEdges(t *testing.T) {
	s, l := newAckScheduleSession(t)
	now := s.epoch
	receive := func(id uint32) {
		s.processPlainDatagram(l, uint64(id), AppendSymSkip(nil, id), netip.AddrPort{}, now)
	}
	receive(1)
	if len(s.txWakeCh) != 0 {
		t.Fatal("clean packet woke sender")
	}
	receive(3)
	if due, _ := s.checkAckStatus(now, true); !due || len(s.txWakeCh) == 0 {
		t.Fatal("gap on second packet failed to wake sender")
	}
	<-s.txWakeCh
	s.appendPendingAcks(nil, MaxPlaintext, now, true)
	receive(4)
	receive(5)
	if due, at := s.checkAckStatus(now, true); due || !at.Equal(now.Add(maxAckDelay/2)) || len(s.txWakeCh) == 0 {
		t.Fatal("growing gap should use the lossy path deadline")
	}
	<-s.txWakeCh
	receive(2)
	if due, _ := s.checkAckStatus(now, false); !due || len(s.txWakeCh) == 0 {
		t.Fatal("closing the advertised gap failed to wake sender")
	}
	s.appendPendingAcks(nil, MaxPlaintext, now, false)
	for _, id := range []uint32{7, 6, 9, 8} {
		receive(id)
		if due, _ := s.checkAckStatus(now, s.arqRx.HasGap()); due {
			t.Fatal("unreported transient reorder forced a new ACK")
		}
	}
}

func TestAckScheduleSharedWake(t *testing.T) {
	for _, alarm := range []time.Duration{0, maxAckDelay / 2, maxAckDelay} {
		s, l := newAckScheduleSession(t)
		s.lossyHint.Store(true)
		s.ackIdleWake.Store(int64(alarm))
		receive := func(pn uint32) {
			s.processPlainDatagram(l, uint64(pn), AppendSymSkip(nil, pn), netip.AddrPort{}, s.epoch)
		}
		receive(1)
		if want := alarm == 0 || alarm > maxAckDelay/2; (len(s.txWakeCh) > 0) != want {
			t.Fatalf("alarm %v, unexpected first-packet wake", alarm)
		}
		if due, at := s.checkAckStatus(s.epoch, true); due || !at.Equal(s.epoch.Add(maxAckDelay/2)) {
			t.Fatal("sharing a wake changed the ACK deadline")
		}
		if len(s.txWakeCh) > 0 {
			<-s.txWakeCh
		}
		for i := 2; i <= ackPacketThreshold(true); i++ {
			receive(uint32(i))
		}
		if due, _ := s.checkAckStatus(s.epoch, true); !due || len(s.txWakeCh) == 0 {
			t.Fatal("packet threshold must wake even with a timer pending")
		}
	}
}

func TestAckScheduleFullWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, l := newAckScheduleSession(t)
		st := newStream(s, 1, true)
		s.streams[st.id], s.streamOrder = st, []*Stream{st}
		if _, err := st.Write([]byte("pending")); err != nil {
			t.Fatal(err)
		}
		l.cc.Inflight = l.cc.InflightCap
		l.recordRxPkt(1, true, s.epoch)
		var acked bool
		l.railSend = func(pkt []byte) error {
			s.cancel()
			return ParseFrames(pkt[StdPlainHdrLen:], func(f Frame) error {
				acked = acked || (f.Type == FramePathAck && f.LargestAcked == 1)
				return nil
			})
		}
		time.AfterFunc(2*maxAckDelay, s.cancel)
		s.txLoop()
		if !acked || time.Since(s.epoch) != maxAckDelay || s.arqTx.InflightCount() != 0 {
			t.Fatalf("ACK at full window: acked=%v elapsed=%v", acked, time.Since(s.epoch))
		}
	})
}
