package rill

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestUDPSubmitPrefix(t *testing.T) {
	for _, tc := range []struct {
		n   int
		err error
	}{{3, nil}, {1, nil}, {0, syscall.EINVAL}, {1, fmt.Errorf("udp: %w", syscall.EMSGSIZE)}} {
		t.Run(fmt.Sprintf("%d-%v", tc.n, tc.err), func(t *testing.T) {
			s := NewPlainSession(context.Background(), true, 1, SessionOptions{})
			defer s.Close()
			defer s.arqTx.Close()
			now := s.epoch
			l := newLaneState(1, 0, nil, netip.AddrPort{}, false, SocketCaps{DontFragment: true}, s.makePathCC(now), laneActive, now)
			s.attachLaneLocked(l, now, false)
			s.observePeerSize(l, l.wideProbeSize)
			l.midProbeTok = 1
			var pkts [3]TxPacket
			size := l.wideProbeSize
			for i := range pkts {
				id, ok := s.arqTx.Register([]byte("body"), false, l.id, now)
				if !ok {
					t.Fatal("register")
				}
				pkts[i].Data = make([]byte, size)
				l.cc.OnPacketSent(now, size)
				l.storeSent(sentSlot{meta: SentPktMeta{PktNum: l.nextPktNum, SentAt: now, Bytes: size, SymID: id}})
				l.nextPktNum++
			}
			total := uint64(size * len(pkts))
			l.reserveWrite(1, total)
			next := l.cc.NextSend
			s.finishWrite(l, pkts[:], total, total, now, nil, tc.n, tc.err)
			want := uint64(size * tc.n)
			if s.fabric.GroupFor(l).submitted != want {
				t.Fatal("local backlog budget charged for unsubmitted suffix")
			}
			if s.Stats.UDPUnsent.Load() != uint64(len(pkts)-tc.n) {
				t.Fatal("incorrect count of packets rejected locally")
			}
			if s.Stats.WireTxBytes.Load() != want || l.txBytes.Load() != want || l.cc.SentBytes != want ||
				l.cc.Inflight != int64(want) || l.cc.NextSend != next || l.nextPktNum != 4 || l.pendingFrom != 0 {
				t.Fatal("bad accounting, pacing or packet number reuse")
			}
			for i := 0; i < len(pkts); i++ {
				if (l.getSent(uint64(i+1)) != nil) != (i < tc.n) {
					t.Fatal("incorrect sent prefix")
				}
			}
			if tc.n > 0 {
				s.processPathAcks([]Frame{{LaneID: l.id, LargestAcked: uint64(tc.n), CumAcked: uint64(tc.n)}}, now.Add(time.Second))
			}
			if l.cc.Inflight != 0 || s.Stats.PktsLost.Load() != 0 {
				t.Fatal("local send failures counted as network loss")
			}
			for i := tc.n; i < len(pkts); i++ {
				if _, id := s.arqTx.Retransmit(nil, MaxPlaintext, l.id, now.Add(time.Second)); id != uint32(i+1) {
					t.Fatalf("bad retry id %d", id)
				}
			}
			if s.arqTx.HasLostPending() {
				t.Fatal("duplicate retry")
			}
			if !errors.Is(tc.err, syscall.EMSGSIZE) {
				if int(l.mtu.Load()) != size {
					t.Fatal("MTU changed without EMSGSIZE")
				}
				return
			}
			s.observePeerSize(l, size)
			s.dispatchFrame(l, Frame{Type: FramePong, Token: 1}, now)
			if l.mtu.Load() != MinSafeDatagram || s.Stats.UDPTooLarge.Load() != uint64(len(pkts)-tc.n) {
				t.Fatal("inbound packet or stale pong raised TX MTU")
			}
			s.checkDPLPMTUD(now.Add(time.Second))
			if l.midProbeTok == 0 {
				t.Fatal("no new outbound probe")
			}
			s.dispatchFrame(l, Frame{Type: FramePong, Token: l.midProbeTok}, now.Add(time.Second))
			s.observePeerSize(l, size)
			if int(l.mtu.Load()) != l.midProbeSize {
				t.Fatal("MTU did not follow verified outbound probe")
			}
		})
	}
}
