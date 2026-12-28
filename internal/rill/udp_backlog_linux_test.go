//go:build linux

package rill

import (
	"net"
	"sync"
	"testing"
	"time"
)

func TestCCBacklogOneSocketAndExpiry(t *testing.T) {
	now := time.Now()
	const rate = 1e6
	g := &GroupCC{ID: groupIDV4, horizon: 4 * maxAckDelay, LastDeliveredBps: rate / 2, submitted: 1 << 20}
	q := &socketBacklog{socket: &net.UDPConn{}}
	reads := 0
	value := int64(rate*maxAckDelay.Seconds()) + 1
	q.read = func() int64 { reads++; return value }
	lane := func(id uint32, sock *socketBacklog) *laneState {
		return &laneState{phase: laneActive, socket: sock.socket, caps: SocketCaps{outq: sock},
			cc: &PathCC{GroupID: id, PacingRate: rate / 2, Inflight: 1 << 20}}
	}
	other := &socketBacklog{socket: &net.UDPConn{}, read: func() int64 { t.Fatal("read unrelated socket"); return 0 }}
	a, b, v6 := lane(groupIDV4, q), lane(groupIDV4, q), lane(groupIDV6, other)
	s := &Session{fabric: &PathFabric{groups: map[uint32]*GroupCC{g.ID: g}}, lanes: []*laneState{a, b, v6}}
	var p txBacklog
	tick := func() {
		g.lastSent = now.Add(-1)
		p.snapshot(s, now)
		p.sample(now)
	}
	g.deliveryAt = now
	tick()
	if p.active || reads != 1 {
		t.Fatal("one spike or duplicate socket charged")
	}
	now = now.Add(maxAckDelay)
	tick()
	if !p.active || reads != 2 || !p.held(a, now).IsZero() {
		t.Fatal("missing pressure or old inflight charged twice")
	}
	g.submitted += uint64(g.LastDeliveredBps*maxAckDelay.Seconds()) - 1
	if !p.held(a, now).IsZero() {
		t.Fatal("premature hold")
	}
	g.submitted++
	var buf [3]*laneState
	got, due := p.candidates(s.lanes, buf[:0], now)
	if len(got) != 1 || got[0] != v6 || !due.Equal(now.Add(maxAckDelay)) || !p.held(a, due).IsZero() {
		t.Fatal("wrong release or unrelated family blocked")
	}
	v6.ptoBlackholes = 1
	if selected, at := p.candidates(s.lanes, buf[:0], now); len(selected) != 0 || at != due {
		t.Fatal("held path should not promote a known black hole")
	}
	v6.ptoBlackholes = 0
	q.submitted(&GroupCC{})
	q.submitted(g)
	if !p.held(a, now).IsZero() {
		t.Fatal("another writer invalidates attribution even without a delivery estimate")
	}
	now = due
	value = 0
	tick()
	if p.active {
		t.Fatal("queue drained but hold continued")
	}
	value = 1 << 20
	now = now.Add(maxAckDelay)
	tick()
	if p.active {
		t.Fatal("reused old high sample")
	}
	now = now.Add(maxAckDelay)
	value = -1
	tick()
	if p.active {
		t.Fatal("failed ioctl blocked data")
	}
	value = 1 << 20
	seen := reads
	for _, test := range []string{"stale", "no delivery", "mixed", "shared family"} {
		now = now.Add(maxAckDelay)
		switch test {
		case "no delivery":
			g.deliveryAt, g.LastDeliveredBps = now, 0
		case "mixed":
			g.LastDeliveredBps = rate / 2
			s.lanes[1] = lane(groupIDV4, other)
		case "shared family":
			s.lanes[1], s.lanes[2] = b, lane(groupIDV6, q)
		}
		tick()
		if p.active || reads != seen {
			t.Fatal("unexpected pressure sampling", test)
		}
	}
}

func TestCCBacklogSharedListener(t *testing.T) {
	var calls int
	q := &socketBacklog{read: func() int64 { calls++; return 1024 }}
	now := time.Now()
	var wg sync.WaitGroup
	for _, owner := range []*GroupCC{{}, {}} {
		wg.Go(func() {
			if q.sustained(now, owner, 1) {
				t.Error("shared backlog attributed to one session")
			}
		})
	}
	wg.Wait()
	if calls != 1 || q.high || q.owner != nil {
		t.Fatal("cross-session sampling or attribution")
	}
}

func TestCCBacklogRealSocket(t *testing.T) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := u.SyscallConn()
	if err != nil {
		u.Close()
		t.Fatal(err)
	}
	q := newSocketBacklog(u, raw)
	if n := q.read(); n != 0 {
		t.Errorf("empty socket outq=%d", n)
	}
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	if n := q.read(); n >= 0 {
		t.Fatal("closed socket unexpectedly valid")
	}
}
