package rill

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestARQOpenRescueKeepsInitialOffsets(t *testing.T) {
	const addr = "example.org:443"
	const limit = MinSafeDatagram - MaxWireOverhead
	for _, tc := range []struct {
		name         string
		initial      int
		wantOpenData int
	}{
		{"fits", 256, 256},
		{"split", MinSafeDatagram, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := newARQSender()
			defer tx.Close()
			s := Session{arqTx: tx}
			now := time.Now()
			payload := make([]byte, MidProbeDatagram)
			_, _ = rand.Read(payload)
			body := AppendStreamOpen(nil, 1, addr, payload[:tc.initial])
			body = AppendStreamData(body, 1, true, uint64(tc.initial), payload[tc.initial:], true)
			id, ok := tx.Register(body, true, 1, now)
			if !ok || tx.MarkPathDead(1) != 1 {
				t.Fatal("failed to queue original open")
			}
			s.rescueOversizedSymbol(id, limit)
			s.rescueOversizedSymbol(id, limit)
			if len(s.ctrlQ) != 1 || len(s.ctrlQ[0].data) != tc.wantOpenData {
				t.Fatal("open was duplicated or retained oversized initial data")
			}
			open, hasOpen, _ := s.packQueue(&s.ctrlQ, nil, limit-tx.HeaderLen())
			if !hasOpen || s.hasPureControl() || !bytes.Equal(open, AppendStreamOpen(nil, 1, addr, payload[:tc.wantOpenData])) {
				t.Fatal("open blocked the control queue")
			}
			skip, got := tx.Retransmit(nil, limit, 2, now.Add(time.Second))
			if got != id || !bytes.Equal(skip, AppendSymSkip(nil, id)) || tx.HasLostPending() {
				t.Fatal("original skip did not progress")
			}
			assembled := bytes.Clone(payload[:tc.wantOpenData])
			finished := false
			// 再次缩小空间，确保余下的初始数据和后续 FIN 可以继续推进。
			for s.hasUrgentQueue() {
				part, _, _ := s.packQueue(&s.retryQ, nil, limit/2)
				if len(part) == 0 || len(part) > limit/2 {
					t.Fatalf("stalled or oversized retry: %d bytes", len(part))
				}
				if err := ParseFrames(part, func(f Frame) error {
					if finished || f.Type != FrameStreamData || f.StreamID != 1 || f.Offset != uint64(len(assembled)) {
						t.Fatalf("invalid data after open: offset=%d want=%d", f.Offset, len(assembled))
					}
					assembled = append(assembled, f.Data...)
					finished = f.Flags&StreamFlagFIN != 0
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if !finished || !bytes.Equal(assembled, payload) {
				t.Fatal("rescue changed payload or FIN")
			}
		})
	}
}
