package rill

import (
	"math"
	"time"
)

// 一个延迟确认周期里，批量越长，提交次数越少，单次突发也越大。
// 平衡两个包数的尺度，令每批报文数和周期内批次数接近。
// 同时用路径窗口、连续调度额度和每批不超过一个预期缺口约束上限。
func udpQuantum(rate float64, mtu int, loss float64, window int64) (int, time.Duration) {
	if rate <= 0 || mtu <= 0 || window < int64(mtu) {
		return 1, 0
	}
	span := maxAckDelay.Seconds()
	count := min(float64(window), rate*span) / float64(mtu)
	batch := max(1, min(BatchMax, flowletBurstPkts, int(math.Ceil(math.Sqrt(count)))))
	if loss > 0 && loss*float64(batch) > 1 {
		batch = max(1, int(1/loss))
	}
	// 只预支本批首包之后的序列化时间，后续提交仍按实发量推进时钟。
	ahead := min(span, float64((batch-1)*mtu)/rate)
	return batch, time.Duration(ahead * float64(time.Second))
}
