package rill

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func scheduledStream(t *testing.T, s *Session, id uint32, size int) *Stream {
	t.Helper()
	st := s.getOrPrecreatePeerStream(id)
	if n, err := st.Write(make([]byte, size)); n != size || err != nil {
		t.Fatalf("write %d: %d %v", id, n, err)
	}
	return st
}

func TestStreamBatchService(t *testing.T) {
	s := NewPlainSession(context.Background(), true, 1, SessionOptions{})
	defer s.Close()
	a := scheduledStream(t, s, 1, 4*int(s.interactiveBytes))
	b := scheduledStream(t, s, 3, 4*int(s.interactiveBytes))
	var scratch [MaxWireDatagram]byte
	for range 60 {
		st, small, bulk := s.selectStream()
		if small || bulk != 2 || st == nil {
			t.Fatal("missing bulk stream")
		}
		if again, _, _ := s.selectStream(); again != st {
			t.Fatal("changed turn while waiting for a path")
		}
		// 故意让 a 每次能发的批次更大，以检验按字节公平。
		quota := 1
		if st == a {
			quota = 4
		}
		charge := 0
		for range quota {
			frame, _, _, more, ok := st.popStreamFrameInto(scratch[:0], MinSafeDatagram, 0, true)
			if !ok || !more {
				t.Fatal("unexpected end of backlog")
			}
			charge += len(frame)
		}
		s.chargeStream(st, charge)
		if max(a.txEnd, b.txEnd)-min(a.txEnd, b.txEnd) > 4*MinSafeDatagram {
			t.Fatalf("unequal service %d vs %d", a.txEnd, b.txEnd)
		}
	}
}

func TestStreamNewShortArrivals(t *testing.T) {
	s := NewPlainSession(context.Background(), true, 1, SessionOptions{})
	defer s.Close()
	big := scheduledStream(t, s, 1, 2*int(s.interactiveBytes))
	const piece = MinSafeDatagram / 4
	var scratch [MinSafeDatagram]byte
	for i := range MaxWireDatagram/piece + 2 {
		short := scheduledStream(t, s, uint32(3+2*i), piece)
		st, small, bulk := s.selectStream()
		if st == big && i != 0 {
			return
		}
		if st != short || !small || bulk != 1 {
			t.Fatal("did not admit short stream")
		}
		frame, _, _, more, ok := st.popStreamFrameInto(scratch[:0], MinSafeDatagram, 0, true)
		if !ok || more {
			t.Fatal("short prefix should be available without waiting for EOF")
		}
		s.chargeStream(st, len(frame))
		st.onReset(errStreamClosed)
	}
	t.Fatal("arrivals starved a continuously ready stream")
}

func TestStreamCreditAndContiguousProgress(t *testing.T) {
	s := NewPlainSession(context.Background(), true, 1, SessionOptions{})
	defer s.Close()
	a := scheduledStream(t, s, 1, 3*MaxWireDatagram)
	b := scheduledStream(t, s, 3, 3*MaxWireDatagram)
	const gap = MinSafeDatagram / 2
	var scratch [MinSafeDatagram]byte
	a.peerMaxOff = gap
	_, n, _, _, ok := b.popStreamFrameInto(scratch[:0], MinSafeDatagram, gap, true)
	if !ok || b.headOff != 0 {
		t.Fatal("did not stage future range")
	}
	if st, _, _ := s.selectStream(); st != b {
		t.Fatal("missed opportunity to join an already dispatched range")
	}
	frame, _, _, _, ok := b.popStreamFrameInto(scratch[:0], MinSafeDatagram, 0, true)
	if !ok || b.headOff != uint64(gap+n) || b.aheadBytes != 0 {
		t.Fatal("contiguous offset failed to advance")
	}
	s.chargeStream(b, len(frame))
	if st, _, _ := s.selectStream(); st != a {
		t.Fatal("ignored usable window")
	}
	frame, _, _, more, ok := a.popStreamFrameInto(scratch[:0], MinSafeDatagram, 0, true)
	if !ok || more || a.headOff != a.peerMaxOff {
		t.Fatal("window overshoot")
	}
	s.chargeStream(a, len(frame))
	if st, _, _ := s.selectStream(); st != b {
		t.Fatal("chose blocked stream")
	}
	frame, _, _, _, _ = b.popStreamFrameInto(scratch[:0], MinSafeDatagram, 0, true)
	s.chargeStream(b, len(frame))
	a.onWindow(streamInitWindow)
	s.selectStream()
	if a.txEnd != s.streamClock {
		t.Fatal("idle credit accumulated while blocked")
	}
}

func TestStreamBatchWireOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s := NewPlainSession(ctx, true, 1, SessionOptions{Lanes: 1, Stealth: StealthOff, DisableRacing: true})
	defer s.Close()
	a := scheduledStream(t, s, 1, int(s.interactiveBytes))
	b := scheduledStream(t, s, 3, int(s.interactiveBytes))
	ctrl := txItem{kind: FrameStreamWindow, streamID: b.id, offset: streamMaxWindow}
	s.queueControl(ctrl)
	charged := make(map[uint32]uint64)
	batches, windows := 0, 0
	send := func(pkts []TxPacket) error {
		var owner uint32
		for _, pkt := range pkts {
			err := ParseFrames(pkt.Data[StdPlainHdrLen:], func(outer Frame) error {
				cost := len(outer.Body)
				return ParseFrames(outer.Body, func(f Frame) error {
					switch f.Type {
					case FrameStreamWindow:
						windows++
						cost -= itemWireSize(ctrl)
					case FrameStreamData:
						if owner != 0 && owner != f.StreamID {
							t.Fatal("changed streams within one batch")
						}
						owner = f.StreamID
						charged[owner] += uint64(cost)
					}
					return nil
				})
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		if len(pkts) > 1 {
			batches++
			if batches == 2 {
				cancel()
			}
		}
		return nil
	}
	s.AddStdQUICLane(1, 1, netip.AddrPort{}, false, MinSafeDatagram, func([]byte) error { return nil }, send, nil, nil)
	s.txLoop()
	if batches != 2 || windows != 1 || len(charged) != 2 || charged[a.id] != a.txEnd || charged[b.id] != b.txEnd {
		t.Fatalf("batches %d windows %d actual %v charged %d %d", batches, windows, charged, a.txEnd, b.txEnd)
	}
}
