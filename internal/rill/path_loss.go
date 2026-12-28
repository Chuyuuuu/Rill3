package rill

import "math"

const pathLossDecay = 0.95

// 判丢沿 oldestUnacked 单调推进。同一条路径按批次记下首个判丢包号，
// 就能在迟到时定位原始权重，不用扩展每个发送槽或重新扫描整轮报文。
type pathLossBatch struct {
	first   uint64
	end     int     // 批次结束时已计入快速估计的包数，排除 PTO
	perLoss float64 // 每一个判丢在本批次的 EWMA 增量
}

type pathLossHistory struct {
	first, pending uint64
	count, end     int
	carried        float64 // 所有未决判丢均被纠正时，之前的估计衰减至此
	// 对应路径 ACK 位图的 64 个前序包。只存含判丢的批次；
	// 更老的区间确认仍可修正慢窗，但不猜测被覆盖的快速权重。
	batches [64]pathLossBatch
}

func (h *pathLossHistory) note(pn uint64, fresh bool, prior float64) {
	if fresh {
		h.first, h.count, h.end, h.carried = pn, 0, 0, prior
	}
	if h.pending == 0 {
		h.pending = pn
	}
}

func (h *pathLossHistory) commit(decided int, weight float64) {
	h.carried *= 1 - weight
	h.end += decided
	if h.pending != 0 {
		h.batches[h.count%len(h.batches)] = pathLossBatch{
			first: h.pending, end: h.end, perLoss: weight / float64(max(1, decided)),
		}
		h.count++
		h.pending = 0
	}
}

// 扣除这个包在原判丢批次中的贡献，再按后续已结算的包数折旧。
// 当前 ACK 的新确认尚未结算，不能用已包含它们的 FastDecided。
func (h *pathLossHistory) contribution(pn uint64) float64 {
	for i := h.count - 1; i >= max(0, h.count-len(h.batches)); i-- {
		b := &h.batches[i%len(h.batches)]
		if b.first <= pn {
			return b.perLoss * math.Pow(pathLossDecay, float64(h.end-b.end))
		}
	}
	return 0
}

// 调用方已按包号去重。迟到的 ACK 不再释放在途量或增加判定数，也不更新 RTT。
// 只有同一开放窗口的暂判损失允许转记。关闭后只追加累计送达。
func (p *PathCC) onLateAck(meta *SentPktMeta) {
	p.DeliveredBytes += uint64(meta.Bytes)
	h := &p.lossHistory
	if p.winLostPkts == 0 || meta.PktNum < h.first {
		return
	}
	p.winLostPkts--
	p.winAckPkts++
	p.winAckBytes += uint64(meta.Bytes)
	if p.winLostPkts == 0 {
		p.FastLoss = h.carried
	} else {
		p.FastLoss = max(h.carried, p.FastLoss-h.contribution(meta.PktNum))
	}
}
