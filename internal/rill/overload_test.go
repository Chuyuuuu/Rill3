package rill

import (
	"testing"
	"time"
)

func TestOverloadResetsPeakOncePerFlight(t *testing.T) {
	now := time.Now()
	for _, state := range []CCState{CCStartup, CCProbeBW, CCDrain} {
		g := NewGroupCC(1, false, false, 40, 100, 0, now)
		g.State = state
		g.peakDelivery, g.peakWire = g.Rate, g.Rate
		end := now.Add(100 * time.Millisecond)
		g.short = ackSample{delivered: 100000, dropped: 400000, packets: 500, firstACK: now, lastACK: end, firstSent: now, lastSent: end}
		if !g.resetOnOverload(end) || g.Rate >= g.InitialRate || g.Rate < 1000000 || g.State != CCDrain {
			t.Fatalf("rate=%v state=%v", g.Rate, g.State)
		}
		late := SentPktMeta{SentAt: now, Bytes: 1200}
		g.OnAckPacket(end.Add(time.Millisecond), &late)
		g.OnPacketLost(&late)
		if g.short.packets != 0 || g.sample.packets != 0 || !g.started.IsZero() {
			t.Fatal("late feedback affected a new measurement")
		}
		current := SentPktMeta{SentAt: end.Add(time.Millisecond), Bytes: 1200}
		g.OnAckPacket(end.Add(100*time.Millisecond), &current)
		if g.short.delivered != 1200 || g.sample.delivered != 1200 || g.sample.packets != 1 {
			t.Fatal("feedback from new flight discarded")
		}
	}
}

func TestOverloadIgnoresBriefGap(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 32, 128, 0, now)
	g.short = ackSample{delivered: 1200, dropped: 100 * 1200, packets: 101, firstACK: now, lastACK: now.Add(maxAckDelay / 2), firstSent: now, lastSent: now.Add(maxAckDelay)}
	if g.resetOnOverload(now.Add(maxAckDelay/2)) || g.Rate != g.InitialRate {
		t.Fatal("brief gap reset the peak")
	}
}

func TestShortFlightWithStretchedACKs(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 80, 800, 0, now)
	g.short = ackSample{delivered: 10 * 1200, dropped: 90 * 1200, packets: 100,
		firstSent: now, lastSent: now.Add(maxAckDelay / 2),
		firstACK: now.Add(maxAckDelay), lastACK: now.Add(3 * maxAckDelay)}
	g.sample = g.short
	g.started = g.short.firstACK
	p := NewPathCC(g.InitialRate, now)
	p.MinRTT, p.SRTT = 2*maxAckDelay, 2*maxAckDelay
	g.Tick(g.short.lastACK, []*PathCC{p}, true)
	if g.Rate != g.InitialRate || g.State != CCStartup || g.sample.packets != 0 || g.short.packets != 0 {
		t.Fatalf("stretched ACKs poisoned capacity or leaked into next sample: %+v", g)
	}
}

func TestPacedDatagramKeepsTrain(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 0, 80, 0, now)
	g.OnPacketSent(now)
	next := now.Add(time.Duration(float64(MaxWireDatagram) / g.Rate * float64(time.Second)))
	if g.nextTrain(next) != g.train || g.nextTrain(next.Add(2*maxAckDelay)) == g.train {
		t.Fatal("failed to distinguish serialization from idle")
	}
}
