package rill

import (
	"math"
	"testing"
	"time"
)

// 同样的发包间隔可能来自正常限速或应用断供。用逐包服务时间区分。
func TestCCPacedGapsAndIdle(t *testing.T) {
	now := time.Now()
	gap := maxAckDelay + maxAckDelay/2
	for _, active := range []bool{false, true} {
		g := NewGroupCC(1, false, false, 2, 8, 0, now)
		g.State = CCProbeBW
		p := NewPathCC(g.Rate, now)
		p.MinRTT, p.SRTT = 5*gap, 5*gap
		packets := int(g.Rate * gap.Seconds() / 1200)
		if !active {
			packets = 1
		}
		for i := 0; i <= 5; i++ {
			tx := now.Add(time.Duration(i) * gap)
			for j := 0; j < packets; j++ {
				g.OnPacketSent(tx)
				m := SentPktMeta{Bytes: 1200, SentAt: tx, train: g.train, service: g.serviceTime(1200)}
				g.OnAckPacket(tx.Add(p.SRTT), &m)
			}
		}
		if !g.sample.interrupted {
			t.Fatal("expected more than one send train")
		}
		g.Tick(now.Add(10*gap), []*PathCC{p}, false)
		if (g.Rate > g.InitialRate) != active || g.Rate > g.InitialRate*(1+maxProbeFraction) {
			t.Fatalf("active=%t rate=%v initial=%v", active, g.Rate, g.InitialRate)
		}
	}
}

func TestCCPointRejectsCompressedFeedback(t *testing.T) {
	start := time.Now()
	span := 2 * maxAckDelay
	a := ackSample{delivered: 90000, dropped: 10000, packets: 100, service: 4 * span.Seconds(),
		firstSent: start, lastSent: start.Add(span), firstACK: start, lastACK: start.Add(span)}
	x, ok := a.point(0)
	if !ok || x.wire != x.budget || x.good != float64(a.delivered)/a.service {
		t.Fatal("ACK compression exceeded the original pacing budget", x)
	}
	a.lastACK = start.Add(maxAckDelay / 2)
	if _, ok := a.point(0); ok {
		t.Fatal("accepted a single stretched send with compressed ACKs")
	}
}

func TestCCOverlappingFeedback(t *testing.T) {
	now := time.Now()
	rtt := 4 * maxAckDelay
	g := NewGroupCC(1, false, false, 80, 200, 0, now)
	p := NewPathCC(g.Rate, now)
	p.MinRTT, p.SRTT = rtt, rtt
	// 快慢两条路径的旧、新包落在同一轮 ACK 中，第二轮发送跨度
	// 比实际反馈周期长半轮。连续区间只算一次。
	b := uint64(g.Rate * rtt.Seconds())
	a := ackSample{delivered: b, packets: b / 1200, elapsed: rtt, service: rtt.Seconds(),
		firstSent: now, lastSent: now.Add(rtt), firstACK: now.Add(rtt), lastACK: now.Add(2 * rtt)}
	g.sample, g.started = a, a.firstACK
	g.Tick(a.lastACK, []*PathCC{p}, false)
	if g.sample.coveredUntil != a.lastSent {
		t.Fatal("lost the previous measurement boundary")
	}
	a.coveredUntil = g.sample.coveredUntil
	a.firstSent, a.lastSent = now.Add(rtt/2), now.Add(2*rtt)
	a.firstACK, a.lastACK = now.Add(2*rtt), now.Add(3*rtt)
	check := func(want time.Duration) {
		t.Helper()
		x, ok := a.point(0)
		if !ok || math.Abs(x.wire-float64(b)/want.Seconds()) > 1e-6 {
			t.Fatalf("expected period %v, got %+v", want, x)
		}
	}
	check(rtt)
	a.interrupted = true
	check(rtt + rtt/2)
	a.interrupted = false
	a.lastACK = a.firstACK.Add(2 * rtt)
	check(2 * rtt)
	a.service = (3 * rtt).Seconds()
	check(3 * rtt)
	g.OnPacketSent(now.Add(6 * rtt))
	if !g.sample.coveredUntil.IsZero() {
		t.Fatal("idle boundary leaked into another transfer")
	}
}

func TestCCWindowPressureCanReduce(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 100, 500, 0, now)
	g.State = CCProbeBW
	p := NewPathCC(g.Rate, now)
	p.MinRTT, p.SRTT = 80*time.Millisecond, 240*time.Millisecond
	p.queueFloor = p.SRTT - p.MinRTT
	for i := 0; i < 2; i++ {
		end := now.Add(p.SRTT)
		g.started = now
		p.queueSampled = true
		// 在途窗口先耗尽，发送跨度很短。ACK 拉长的同时测到持续前向排队。
		g.sample = ackSample{delivered: 900000, dropped: 300000, packets: 1000, service: g.serviceTime(1200000),
			firstACK: now, lastACK: end, firstSent: now, lastSent: now.Add(p.MinRTT + maxAckDelay)}
		g.Tick(end, []*PathCC{p}, false)
		if i == 0 && g.Rate != g.InitialRate {
			t.Fatal("single queue sample changed rate")
		}
		now = end
	}
	if g.State != CCDrain || g.Rate > 1200000/p.SRTT.Seconds() {
		t.Fatalf("window stall masked persistent congestion, rate=%v", g.Rate)
	}
}

func TestCCSparseFeedbackDoesNotSetCapacity(t *testing.T) {
	for _, appLimited := range []bool{true, false} {
		now := time.Now()
		g := NewGroupCC(1, false, false, 100, 500, 0, now)
		p := NewPathCC(g.Rate, now)
		p.SRTT, p.MinRTT = 100*time.Millisecond, 100*time.Millisecond
		delivered, lost := uint64(300000), uint64(200000)
		if appLimited {
			p.MinRTT = 80 * time.Millisecond
			delivered, lost = 5000, 0
		}
		for range 4 {
			end := now.Add(p.SRTT)
			p.queueSampled, p.queueFloor = true, p.SRTT-p.MinRTT
			g.started = now
			g.sample = ackSample{delivered: delivered, dropped: lost, packets: (delivered + lost) / 1250,
				service: g.serviceTime(int(delivered + lost)), interrupted: true,
				firstACK: now, lastACK: end, firstSent: now, lastSent: end}
			g.Tick(end, []*PathCC{p}, appLimited)
			if g.Rate != g.InitialRate || g.startupAdded != 0 {
				t.Fatalf("appLimited=%t sparse window changed rate to %v", appLimited, g.Rate)
			}
			now = end
		}
	}
}

func TestCCUnverifiedGrowthExpiresOnIdle(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 100, 500, 0, now)
	p := NewPathCC(g.Rate, now)
	p.SRTT, p.MinRTT = 100*time.Millisecond, 100*time.Millisecond
	g.OnPacketSent(now)
	m := SentPktMeta{Bytes: 1250, SentAt: now, train: g.train, service: g.serviceTime(1250)}
	g.OnAckPacket(now.Add(p.SRTT), &m)
	g.Tick(now.Add(p.SRTT), []*PathCC{p}, false)
	if g.Rate <= g.InitialRate {
		t.Fatal("expected provisional growth")
	}
	g.OnPacketSent(now.Add(3 * p.SRTT))
	if g.Rate != g.InitialRate || g.startupAdded != 0 {
		t.Fatal("idle retained provisional growth")
	}
}

func TestCCIdleRevokesPathBudgetBeforeSend(t *testing.T) {
	s, l := newAckScheduleSession(t)
	g := s.fabric.GroupFor(l)
	p := l.cc
	now := s.epoch
	g.lastSent = now
	g.horizon = 100 * time.Millisecond
	p.MinRTT, p.SRTT = g.horizon, g.horizon
	p.DeliveredBytes = uint64(g.InitialRate)
	s.redistributeLocked(g)
	rate, window := p.PacingRate, p.InflightCap
	g.startupAdded = g.InitialRate / 2
	g.Rate += g.startupAdded
	s.redistributeLocked(g)
	s.reclaimIdleLocked(g, now.Add(g.horizon))
	if p.PacingRate <= rate || p.InflightCap <= window {
		t.Fatal("revoked active credit")
	}
	s.reclaimIdleLocked(g, now.Add(3*g.horizon))
	if g.Rate != g.InitialRate || p.PacingRate != rate || p.InflightCap != window || g.lastSent != now {
		t.Fatalf("resume rate=%v path=%v window=%v", g.Rate, p.PacingRate, p.InflightCap)
	}
}

func TestCCStartupWindowCanUseReturnedCredit(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 80, 500, 0, now)
	p := NewPathCC(g.Rate, now)
	p.MinRTT, p.SRTT = 200*time.Millisecond, 200*time.Millisecond
	warm := int64(g.InitialRate * p.MinRTT.Seconds())
	p.DeliveredBytes = uint64(warm / 2)
	g.Rate += float64(p.DeliveredBytes) / p.MinRTT.Seconds()
	g.distributeToPaths([]*PathCC{p}, p.MinRTT, p.SRTT)
	if p.InflightCap != warm+int64(p.DeliveredBytes) {
		t.Fatalf("first-flight ACKs could not open the pacing window, got %d", p.InflightCap)
	}
	p.DeliveredBytes += uint64(warm)
	g.distributeToPaths([]*PathCC{p}, p.MinRTT, p.SRTT)
	if p.InflightCap > int64(g.Rate*(p.MinRTT+maxAckDelay).Seconds()) {
		t.Fatal("returned credit exceeded measured RTT budget")
	}
}

func TestCCStartupCountsSubmissions(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 80, 500, 0, now)
	span := 2 * maxAckDelay
	for j := 0; j < 2; j++ {
		at := now.Add(time.Duration(j) * span)
		ack := SentPktMeta{SentAt: at, Bytes: 1200}
		lost := ack
		g.OnAckPacket(at.Add(span), &ack)
		g.OnPacketLost(&lost)
		g.onLateAck(at.Add(span), &lost)
	}
	if a := g.sample; a.packets != 4 || a.sameSubmit != 2 || a.dropped != 0 || a.delivered != 4800 || a.lossResolution() != 1/math.Sqrt(2) {
		t.Fatalf("unexpected corrected submission count: %+v", a)
	}
	g.State = CCProbeBW
	g.OnPacketLost(&SentPktMeta{SentAt: now.Add(span), Bytes: 1200})
	if g.sample.sameSubmit != 2 || g.sample.packets != 5 {
		t.Fatal("startup evidence leaked into steady state")
	}
}

func TestCCEndStartupUsesPairedEvidence(t *testing.T) {
	start := time.Now()
	end := start.Add(100 * time.Millisecond)
	sample := func(delivered, lost uint64) ackSample {
		return ackSample{delivered: delivered, dropped: lost, packets: (delivered + lost) / 1000,
			firstACK: start, lastACK: end, firstSent: start, lastSent: end, elapsed: end.Sub(start)}
	}
	g := NewGroupCC(1, false, false, 80, 500, 0, start)
	g.Rate *= 2
	g.prev = sample(900000, 100000)
	g.sample = sample(1350000, 150000)
	if g.endStartup(end) {
		t.Fatal("stable loss stopped proportional delivery growth")
	}
	g.sample = sample(1200000, 300000)
	if g.endStartup(end) {
		t.Fatal("loss fluctuation overrode productive marginal delivery")
	}
	g.sample = sample(700000, 300000)
	if g.endStartup(end) {
		t.Fatal("inferred a probe result without increasing offered load")
	}
	g.sample = sample(990000, 510000)
	// 相同损失只来自少量提交时，不能提前覆盖整轮的判定。
	g.sample.sameSubmit = g.sample.packets - 9
	if g.endStartup(end) {
		t.Fatal("correlated feedback ended startup before a full round")
	}
	g.sample.sameSubmit = 0
	g.prev.sameSubmit = g.prev.packets - 9
	if g.endStartup(end) {
		t.Fatal("ignored shared submissions in the reference round")
	}
	g.prev.sameSubmit = 0
	if !g.endStartup(end) || g.State != CCDrain || g.Rate != 11000000 {
		t.Fatalf("did not back off to measured delivery at prior loss, rate %v", g.Rate)
	}
	g.OnAckPacket(end, &SentPktMeta{SentAt: start, Bytes: 1000})
	if g.sample.packets != 0 || g.short.packets != 0 {
		t.Fatal("old packet re-opened a measurement")
	}
}

func TestCCNoReturnToStalePeak(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 100, 1000, 0, now)
	g.State = CCProbeBW
	g.peakWire, g.peakDelivery = g.Rate, g.Rate
	round := func(capacity float64) {
		load := uint64(g.Rate)
		delivered := min(load, uint64(capacity))
		a := ackSample{delivered: delivered, dropped: load - delivered, packets: load / 1200, sent: load,
			service: 1, elapsed: time.Second, firstSent: now, lastSent: now.Add(time.Second), firstACK: now, lastACK: now.Add(time.Second)}
		g.control(a, 0, 1, false)
	}
	round(g.InitialRate)
	capacity := g.InitialRate * 2 / 3
	round(capacity)
	if g.Rate >= g.InitialRate {
		t.Fatal("missed capacity cut")
	}
	for i := 0; i < 8; i++ {
		round(capacity)
		if g.Rate >= g.InitialRate || g.Rate < capacity {
			t.Fatalf("abandoned measured load after cut, rate=%v", g.Rate)
		}
	}
}

func TestCCIdleDoesNotBankSendCredit(t *testing.T) {
	now := time.Now()
	p := NewPathCC(10e6, now)
	afterIdle := now.Add(2 * maxAckDelay)
	next := p.OnPacketSent(afterIdle, MinSafeDatagram)
	if !next.After(afterIdle) {
		t.Fatal("idle path borrowed previous send slots")
	}
	first := next.Sub(afterIdle)
	if got := p.OnPacketSent(next.Add(first/2), MinSafeDatagram); got != next.Add(first) {
		t.Fatal("small scheduling delay should not reset a running clock")
	}
}

func TestCCRecoveryDecisionClock(t *testing.T) {
	now := time.Now()
	g := NewGroupCC(1, false, false, 32, 200, 0, now)
	p := NewPathCC(g.Rate, now)
	p.MinRTT, p.LatestRTT, p.SRTT = 6*maxAckDelay, 8*maxAckDelay, 20*maxAckDelay
	g.Tick(now, []*PathCC{p}, false)
	if g.horizon != p.SRTT {
		t.Fatal("startup must use normal smoothed clock")
	}
	g.State = CCDrain
	g.Tick(now, []*PathCC{p}, false)
	if g.horizon != p.LatestRTT || p.SRTT != 20*maxAckDelay {
		t.Fatal("recovery should change only the group decision clock")
	}
}

func TestUDPQuantumBounds(t *testing.T) {
	for _, mtu := range []int{MinSafeDatagram, MaxWireDatagram} {
		for _, rate := range []float64{0, 1e5, 1e6, 1e8, 1e9} {
			for _, loss := range []float64{0, .03, .1, .25, .6, 1} {
				n, d := udpQuantum(rate, mtu, loss, 1<<20)
				if n < 1 || n > min(BatchMax, flowletBurstPkts) || float64(n)*loss > 1 || d < 0 || d > maxAckDelay {
					t.Fatalf("quantum=%d ahead=%v loss=%v", n, d, loss)
				}
				if rate > 0 && float64(n) > math.Max(1, math.Ceil(math.Sqrt(rate*maxAckDelay.Seconds()/float64(mtu)))) {
					t.Fatal("exceeded cycle credit")
				}
			}
		}
		if n, d := udpQuantum(1e8, mtu, 0, int64(mtu)); n != 1 || d != 0 {
			t.Fatal("batch exceeded minimum window")
		}
	}
}
