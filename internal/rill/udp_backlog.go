package rill

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// SIOCOUTQ 返回内核发送内存占用，不能把它当作网络在途量或实际丢包量。
// 每个 socket 在同一确认周期只读一次。多个组或会话同时采此 socket 时，
// 不能把积压归给其中任何一方，需重新取得连续的独占高水位证据。
type socketBacklog struct {
	socket   *net.UDPConn
	read     func() int64
	mu       sync.Mutex
	last     time.Time
	owner    *GroupCC
	high     bool
	writer   atomic.Pointer[GroupCC]
	changes  atomic.Uint64
	observed uint64
}

// 多会话共用监听套接字时，尚无带宽估计的会话也可能占用发送队列。
func (q *socketBacklog) submitted(g *GroupCC) {
	if q.writer.Load() != g && q.writer.Swap(g) != g {
		q.changes.Add(1)
	}
}

func (q *socketBacklog) sustained(now time.Time, owner *GroupCC, threshold int64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	age := now.Sub(q.last)
	if age < maxAckDelay {
		if q.owner != owner {
			q.owner, q.high = nil, false
		}
		return false
	}
	epoch := q.changes.Load()
	prev := q.observed == epoch && q.owner == owner && q.high && age < 2*maxAckDelay
	q.last, q.owner, q.observed = now, owner, epoch
	q.high = q.read() > threshold
	return prev && q.high
}

// 仅由 txLoop 使用。先在原有 stateMu 临界区内快照，再在锁外读内核。
type txBacklog struct {
	next   time.Time
	active bool
	groups [2]backlogGroup
}

type backlogGroup struct {
	cc      *GroupCC
	queue   *socketBacklog
	mixed   bool
	pace    float64
	base    uint64
	budget  uint64
	expires time.Time
	epoch   uint64
}

func (p *txBacklog) snapshot(s *Session, now time.Time) {
	prev := p.next.Add(-maxAckDelay)
	*p = txBacklog{next: now.Add(maxAckDelay)}
	for _, l := range s.lanes {
		if l.phase != laneActive || l.isTCP || l.cc == nil {
			continue
		}
		id := l.cc.GroupID
		if id != groupIDV4 && id != groupIDV6 {
			continue
		}
		x := &p.groups[id-1]
		q := l.caps.outq
		if q == nil || q.socket != l.socket || l.railSend != nil || l.railSendBatch != nil || (x.queue != nil && x.queue != q) {
			x.mixed = true
			continue
		}
		x.queue = q
		x.pace += l.cc.EffectivePacingRate()
	}
	for i := range p.groups {
		x := &p.groups[i]
		if x.queue == nil || x.mixed || x.queue == p.groups[1-i].queue {
			continue
		}
		g := s.fabric.groups[uint32(i+1)]
		if g == nil || g.lastSent.Before(prev) || now.Sub(g.lastSent) >= 2*maxAckDelay ||
			g.horizon <= 0 || g.deliveryAt.IsZero() || g.LastDeliveredBps <= 0 || g.LastDeliveredBps >= x.pace {
			continue
		}
		// 上一轮的交付估计最多沿用一轮反馈时间，并为延迟 ACK 留一个周期。
		x.expires = g.deliveryAt.Add(g.horizon + maxAckDelay)
		if !now.Before(x.expires) {
			continue
		}
		if p.next.Before(x.expires) {
			x.expires = p.next
		}
		x.cc, x.base = g, g.submitted
		x.budget = max(1, uint64(g.LastDeliveredBps*maxAckDelay.Seconds()))
	}
}

func (p *txBacklog) sample(now time.Time) {
	for i := range p.groups {
		x := &p.groups[i]
		if x.cc == nil {
			continue
		}
		x.epoch = x.queue.changes.Load()
		threshold := int64(x.pace * maxAckDelay.Seconds())
		if threshold > 0 && x.queue.sustained(now, x.cc, threshold) {
			p.active = true
		} else {
			x.budget = 0
		}
	}
}

// 在原批次边界限额，最多越过一批。已在途的数据不重复收费；补发和
// 控制帧始终可以走原有调度，提交后同样消耗本周期的增量额度。
func (p *txBacklog) held(l *laneState, now time.Time) time.Time {
	if l == nil || l.isTCP || l.cc == nil || l.caps.outq == nil {
		return time.Time{}
	}
	id := l.cc.GroupID
	if id != groupIDV4 && id != groupIDV6 {
		return time.Time{}
	}
	x := &p.groups[id-1]
	if x.budget != 0 && l.caps.outq == x.queue && x.epoch == x.queue.changes.Load() && l.socket == x.queue.socket && now.Before(x.expires) &&
		x.cc.submitted-x.base >= x.budget {
		return x.expires
	}
	return time.Time{}
}

func (p *txBacklog) candidates(lanes, buf []*laneState, now time.Time) ([]*laneState, time.Time) {
	var until time.Time
	for _, l := range lanes {
		if at := p.held(l, now); at.IsZero() {
			buf = append(buf, l)
		} else if until.IsZero() || at.Before(until) {
			until = at
		}
	}
	// 暂缓健康组时不能把它的流量转交给已知故障路径。
	if !until.IsZero() {
		n := 0
		for _, l := range buf {
			if l.cc != nil && l.ptoBlackholes == 0 && !l.cc.Quarantined {
				buf[n] = l
				n++
			}
		}
		clear(buf[n:])
		buf = buf[:n]
	}
	return buf, until
}
