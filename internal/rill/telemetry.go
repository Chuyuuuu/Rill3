package rill

import (
	"math"
	"time"
)

// LaneTelemetry describes live per-lane health and throughput metrics for UI/monitoring.
type LaneTelemetry struct {
	ID       uint32  `json:"id"`
	Family   string  `json:"family"` // "ipv4", "ipv6", or "reality-tcp"
	Phase    string  `json:"phase"`
	State    string  `json:"state"`
	SRTTMs   float64 `json:"srtt_ms"`
	MinRTTMs float64 `json:"min_rtt_ms"`
	LossPct  float64 `json:"loss_pct"`
	PaceMbps float64 `json:"pace_mbps"`
	MTU      int     `json:"mtu"`
	TxBytes  uint64  `json:"tx_bytes"`
	RxBytes  uint64  `json:"rx_bytes"`
}

// ClientTelemetry captures a thread-safe point-in-time snapshot of a Rill/3 Client session.
type ClientTelemetry struct {
	Connected     bool            `json:"connected"`
	Cover         string          `json:"cover"`
	ActiveLanes   int             `json:"active_lanes"`
	TargetLanes   int             `json:"target_lanes"`
	V4Lanes       int             `json:"v4_lanes"`
	V6Lanes       int             `json:"v6_lanes"`
	TCPLanes      int             `json:"tcp_lanes"`
	ActiveStreams int             `json:"active_streams"`
	PaceMbps      float64         `json:"pace_mbps"`
	FecPct        float64         `json:"fec_pct"`
	MinRTTMs      float64         `json:"min_rtt_ms"`
	AvgRTTMs      float64         `json:"avg_rtt_ms"`
	LossPct       float64         `json:"loss_pct"`
	WireTxBytes    uint64          `json:"wire_tx_bytes"`
	WireRxBytes    uint64          `json:"wire_rx_bytes"`
	PayloadTxBytes uint64          `json:"payload_tx_bytes"`
	PayloadRxBytes uint64          `json:"payload_rx_bytes"`
	FecRecovered   uint64          `json:"fec_recovered"`
	CodedARQTx    uint64          `json:"coded_arq_tx"`
	RacedPackets  uint64          `json:"raced_packets"`
	Retransmits   uint64          `json:"retransmits"`
	LaneRotations uint64          `json:"lane_rotations"`
	PktsAcked     uint64          `json:"pkts_acked"`
	PktsLost      uint64          `json:"pkts_lost"`
	Lanes         []LaneTelemetry `json:"lanes"`
}

func phaseLabel(p lanePhase) string {
	switch p {
	case laneJoining:
		return "joining"
	case laneActive:
		return "active"
	case laneDraining:
		return "draining"
	case laneRetired:
		return "retired"
	default:
		return "unknown"
	}
}

// Snapshot returns a thread-safe live telemetry snapshot of the active Rill/3 session.
func (c *Client) Snapshot() ClientTelemetry {
	c.mu.Lock()
	s := c.session
	targetLanes := c.Options.Lanes
	defaultCover := c.Options.Cover.String()
	c.mu.Unlock()

	out := ClientTelemetry{
		Cover:       defaultCover,
		TargetLanes: targetLanes,
	}
	if s == nil || s.ctx.Err() != nil {
		return out
	}

	out.Connected = true
	out.Cover = s.opts.Cover.String()
	out.TargetLanes = s.opts.Lanes
	out.FecPct = round1(math.Float64frombits(s.desiredFecBits.Load()) * 100)
	out.WireTxBytes = s.Stats.WireTxBytes.Load()
	out.WireRxBytes = s.Stats.WireRxBytes.Load()
	out.PayloadTxBytes = s.Stats.PayloadTxBytes.Load()
	out.PayloadRxBytes = s.Stats.PayloadRxBytes.Load()
	out.FecRecovered = s.Stats.FecRecovered.Load()
	out.CodedARQTx = s.Stats.CodedARQTx.Load()
	out.RacedPackets = s.Stats.RacedPackets.Load()
	out.Retransmits = s.Stats.Retransmits.Load()
	out.LaneRotations = s.Stats.LaneRotations.Load()
	out.PktsAcked = s.Stats.PktsAcked.Load()
	out.PktsLost = s.Stats.PktsLost.Load()

	s.streamMu.RLock()
	out.ActiveStreams = len(s.streams)
	s.streamMu.RUnlock()

	s.stateMu.Lock()
	lanes := make([]LaneTelemetry, 0, len(s.lanes))
	var sumRTTMs, sumLoss float64
	var rttCount int
	var minRTTMs float64
	for _, l := range s.lanes {
		fam := "ipv4"
		if l.isTCP {
			fam = "reality-tcp"
		} else if l.isV6 {
			fam = "ipv6"
		}
		lt := LaneTelemetry{
			ID:      l.id,
			Family:  fam,
			Phase:   phaseLabel(l.phase),
			MTU:     int(l.mtu.Load()),
			TxBytes: l.txBytes.Load(),
			RxBytes: l.rxBytes.Load(),
		}
		if l.cc != nil {
			lt.State = l.cc.State.String()
			lt.SRTTMs = round1(float64(l.cc.SRTT) / float64(time.Millisecond))
			lt.MinRTTMs = round1(float64(l.cc.MinRTT) / float64(time.Millisecond))
			lt.LossPct = round1(l.cc.LossRate * 100)
			lt.PaceMbps = round1(l.cc.EffectivePacingRate() * 8 / 1e6)
		}
		if l.phase == laneActive {
			out.ActiveLanes++
			switch fam {
			case "ipv4":
				out.V4Lanes++
			case "ipv6":
				out.V6Lanes++
			case "reality-tcp":
				out.TCPLanes++
			}
			out.PaceMbps += lt.PaceMbps
			sumLoss += lt.LossPct
			if lt.SRTTMs > 0 {
				sumRTTMs += lt.SRTTMs
				rttCount++
			}
			if lt.MinRTTMs > 0 && (minRTTMs == 0 || lt.MinRTTMs < minRTTMs) {
				minRTTMs = lt.MinRTTMs
			}
		}
		lanes = append(lanes, lt)
	}
	s.stateMu.Unlock()

	out.PaceMbps = round1(out.PaceMbps)
	out.MinRTTMs = round1(minRTTMs)
	if rttCount > 0 {
		out.AvgRTTMs = round1(sumRTTMs / float64(rttCount))
	}
	if out.ActiveLanes > 0 {
		out.LossPct = round1(sumLoss / float64(out.ActiveLanes))
	}
	out.Lanes = lanes
	return out
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
