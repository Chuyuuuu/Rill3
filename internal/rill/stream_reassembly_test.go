package rill

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"sync"
	"testing"
)

func TestStreamReassemblyOverlapsAndFIN(t *testing.T) {
	s := &Session{ctx: context.Background()}
	st := newStream(s, 1, true)
	defer st.onReset(errSessionClosed)

	const boundary = streamChunkSize
	want := make([]byte, 2*boundary+257)
	_, _ = rand.Read(want)
	st.onData(boundary, want[boundary:], true)
	full := st.ooPages[1].chunk
	st.onData(boundary-37, want[boundary-37:boundary+63], false)
	st.onData(boundary-100, want[boundary-100:boundary-1], false)
	st.onData(boundary-100, want[boundary-100:boundary+63], false)
	net := len(want) - boundary + 100
	if st.ooBytes != net || s.Stats.PeakOOBytes.Load() != int64(net) || st.remoteFIN {
		t.Fatalf("buffered=%d peak=%d FIN=%v, want %d unique bytes", st.ooBytes, s.Stats.PeakOOBytes.Load(), st.remoteFIN, net)
	}
	st.onData(0, want[:boundary-99], false)
	st.onData(63, want[63:129], false)
	if st.ooBytes != 0 || len(st.ooPages) != 0 || !st.remoteFIN || st.recvNext != uint64(len(want)) {
		t.Fatalf("gap remained after overlapping prefix: next=%d buffered=%d FIN=%v", st.recvNext, st.ooBytes, st.remoteFIN)
	}
	if len(st.inChunks) < 2 || st.inChunks[1] != full {
		t.Fatal("whole page was copied instead of transferred")
	}
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, want) || s.Stats.PayloadRxBytes.Load() != uint64(len(want)) {
		t.Fatalf("ordered read mismatch: n=%d err=%v", len(got), err)
	}
}

func TestStreamReassemblySparseWrapAndReset(t *testing.T) {
	s := &Session{ctx: context.Background()}
	st := newStream(s, 1, true)
	defer st.onReset(errSessionClosed)
	st.recvWindow = streamMaxWindow
	st.onData(0, make([]byte, 64), false)
	if st.ooPages != nil {
		t.Fatal("ordered traffic allocated reassembly state")
	}
	// 窗口两端映射到同一页，补齐近端缺口不能清掉远端字节。
	st.onData(streamMaxInOO, []byte{7}, false)
	st.onData(65, make([]byte, 31), false)
	st.onData(64, []byte{1}, false)
	if st.recvNext != 96 || st.ooBytes != 1 {
		t.Fatalf("wrapped page corrupted: next=%d buffered=%d", st.recvNext, st.ooBytes)
	}
	const pages = streamMaxInOO / streamChunkSize
	for i := uint64(1); i < pages; i++ {
		st.onData(i*streamChunkSize, []byte{2}, false)
		p := st.ooPages[i]
		if p == nil || p.small == nil || p.chunk != nil || p.seen != nil {
			t.Fatalf("page %d retained a whole chunk for one byte", i)
		}
	}
	if st.ooBytes != pages || len(st.ooPages) != pages {
		t.Fatalf("unexpected sparse buffer: %d bytes in %d pages", st.ooBytes, len(st.ooPages))
	}
	st.onData(st.recvNext+streamMaxInOO, []byte{3}, false)
	if !st.closed || st.ooPages != nil || st.ooBytes != 0 || st.inChunks != nil {
		t.Fatal("out-of-window data did not release stream buffers")
	}
}

func TestStreamReassemblyConcurrentDelivery(t *testing.T) {
	s := &Session{ctx: context.Background()}
	st := newStream(s, 1, true)
	defer st.onReset(errSessionClosed)
	want := make([]byte, 2*streamChunkSize+63)
	_, _ = rand.Read(want)
	const size = MinSafeDatagram
	var wg sync.WaitGroup
	for lane := 0; lane < 4; lane++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for off := lane * size; off < len(want); off += 4 * size {
				end := min(len(want), off+size)
				st.onData(uint64(off), want[off:end], end == len(want))
				st.onData(uint64(off), want[off:end], end == len(want))
			}
		}()
	}
	wg.Wait()
	if !st.remoteFIN || st.ooBytes != 0 || st.recvNext != uint64(len(want)) {
		t.Fatalf("concurrent delivery stalled: next=%d buffered=%d", st.recvNext, st.ooBytes)
	}
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("concurrent delivery corrupted bytes: n=%d err=%v", len(got), err)
	}
}
