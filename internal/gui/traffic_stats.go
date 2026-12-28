package gui

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// TrafficRange selects the aggregation window for the Traffic statistics view.
type TrafficRange uint8

const (
	TrafficRange24H TrafficRange = iota
	TrafficRangeDay
	TrafficRangeWeek
	TrafficRangeMonth
)

const (
	trafficHourlyKeyLayout = "2006-01-02T15"
	trafficDailyKeyLayout  = "2006-01-02"
	trafficHourlyKeepDays  = 35
	trafficDailyKeepDays   = 366
)

type TrafficTotals struct {
	RxBytes uint64 `json:"rx"`
	TxBytes uint64 `json:"tx"`
}

func (t TrafficTotals) Total() uint64 { return t.RxBytes + t.TxBytes }

type trafficBucket struct {
	RxBytes uint64                   `json:"rx"`
	TxBytes uint64                   `json:"tx"`
	Nodes   map[string]TrafficTotals `json:"nodes,omitempty"`
}

type trafficSnapshotFile struct {
	Version int                      `json:"version"`
	Hourly  map[string]trafficBucket `json:"hourly"`
	Daily   map[string]trafficBucket `json:"daily"`
}

// TrafficPoint is one time slot on the Traffic chart (one hour or one calendar day).
type TrafficPoint struct {
	Key        string
	AxisLabel  string
	TitleLabel string
	RxBytes    uint64
	TxBytes    uint64
	IsCurrent  bool
}

func (p TrafficPoint) Total() uint64 { return p.RxBytes + p.TxBytes }

// NodeTrafficStat summarizes one node's traffic share within a TrafficReport.
type NodeTrafficStat struct {
	Name    string
	RxBytes uint64
	TxBytes uint64
	Total   uint64
	Share   float64
}

// TrafficReport holds aggregated totals, time-series points, and per-node breakdown.
type TrafficReport struct {
	Range      TrafficRange
	RangeLabel string
	ChartTitle string
	TotalRx    uint64
	TotalTx    uint64
	TotalBytes uint64
	PeakBytes  uint64
	PeakLabel  string
	Points     []TrafficPoint
	Nodes      []NodeTrafficStat
}

type trafficStore struct {
	mu       sync.Mutex
	path     string
	hourly   map[string]trafficBucket
	daily    map[string]trafficBucket
	dirty    bool
	lastSave time.Time
}

func trafficStatsFilePath() string {
	return filepath.Join(rillConfigDir(), "traffic-stats.json")
}

func loadTrafficStore(path string) *trafficStore {
	s := &trafficStore{
		path:   path,
		hourly: make(map[string]trafficBucket),
		daily:  make(map[string]trafficBucket),
	}
	if path == "" {
		return s
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	var snap trafficSnapshotFile
	if err := json.Unmarshal(raw, &snap); err != nil {
		return s
	}
	if snap.Hourly != nil {
		s.hourly = snap.Hourly
	}
	if snap.Daily != nil {
		s.daily = snap.Daily
	}
	s.pruneLocked(time.Now())
	return s
}

func addToBucket(m map[string]trafficBucket, key, node string, rx, tx uint64) {
	b := m[key]
	b.RxBytes += rx
	b.TxBytes += tx
	if node != "" {
		if b.Nodes == nil {
			b.Nodes = make(map[string]TrafficTotals)
		}
		nt := b.Nodes[node]
		nt.RxBytes += rx
		nt.TxBytes += tx
		b.Nodes[node] = nt
	}
	m[key] = b
}

// Record accumulates rx/tx byte deltas into both hourly and daily local-time buckets.
func (s *trafficStore) Record(now time.Time, node string, rxDelta, txDelta uint64) {
	if rxDelta == 0 && txDelta == 0 {
		return
	}
	local := now.In(time.Local)
	hKey := local.Format(trafficHourlyKeyLayout)
	dKey := local.Format(trafficDailyKeyLayout)

	s.mu.Lock()
	addToBucket(s.hourly, hKey, node, rxDelta, txDelta)
	addToBucket(s.daily, dKey, node, rxDelta, txDelta)
	s.dirty = true
	s.mu.Unlock()
}

func (s *trafficStore) pruneLocked(now time.Time) {
	local := now.In(time.Local)
	hourCutoff := local.AddDate(0, 0, -trafficHourlyKeepDays).Format(trafficHourlyKeyLayout)
	for k := range s.hourly {
		if k < hourCutoff {
			delete(s.hourly, k)
		}
	}
	dayCutoff := local.AddDate(0, 0, -trafficDailyKeepDays).Format(trafficDailyKeyLayout)
	for k := range s.daily {
		if k < dayCutoff {
			delete(s.daily, k)
		}
	}
}

func (s *trafficStore) SaveIfDirtyPeriodic(now time.Time, minInterval time.Duration) error {
	s.mu.Lock()
	if !s.dirty || (!s.lastSave.IsZero() && now.Sub(s.lastSave) < minInterval) {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return s.Save(now)
}

func (s *trafficStore) SaveIfDirty(now time.Time) error {
	s.mu.Lock()
	dirty := s.dirty
	s.mu.Unlock()
	if !dirty {
		return nil
	}
	return s.Save(now)
}

func (s *trafficStore) Save(now time.Time) error {
	s.mu.Lock()
	if s.path == "" {
		s.dirty = false
		s.lastSave = now
		s.mu.Unlock()
		return nil
	}
	s.pruneLocked(now)
	snap := trafficSnapshotFile{
		Version: 1,
		Hourly:  make(map[string]trafficBucket, len(s.hourly)),
		Daily:   make(map[string]trafficBucket, len(s.daily)),
	}
	for k, v := range s.hourly {
		cp := trafficBucket{RxBytes: v.RxBytes, TxBytes: v.TxBytes}
		if len(v.Nodes) > 0 {
			cp.Nodes = make(map[string]TrafficTotals, len(v.Nodes))
			for nk, nv := range v.Nodes {
				cp.Nodes[nk] = nv
			}
		}
		snap.Hourly[k] = cp
	}
	for k, v := range s.daily {
		cp := trafficBucket{RxBytes: v.RxBytes, TxBytes: v.TxBytes}
		if len(v.Nodes) > 0 {
			cp.Nodes = make(map[string]TrafficTotals, len(v.Nodes))
			for nk, nv := range v.Nodes {
				cp.Nodes[nk] = nv
			}
		}
		snap.Daily[k] = cp
	}
	path := s.path
	s.dirty = false
	s.lastSave = now
	s.mu.Unlock()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "traffic-stats-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0600)
	// Retry atomic rename briefly to survive transient Windows Defender / Search Indexer locks.
	var renameErr error
	for attempt := 0; attempt < 4; attempt++ {
		renameErr = os.Rename(tmp, path)
		if renameErr == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return renameErr
}

func (s *trafficStore) Reset(now time.Time) error {
	s.mu.Lock()
	s.hourly = make(map[string]trafficBucket)
	s.daily = make(map[string]trafficBucket)
	s.dirty = true
	s.mu.Unlock()
	return s.Save(now)
}

var zhWeekdays = [...]string{"周日", "周一", "周二", "周三", "周四", "周五", "周六"}

// Query builds an aggregated TrafficReport for the requested window relative to now.
func (s *trafficStore) Query(now time.Time, rng TrafficRange) TrafficReport {
	local := now.In(time.Local)
	curHour := time.Date(local.Year(), local.Month(), local.Day(), local.Hour(), 0, 0, 0, local.Location())
	curDay := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, local.Location())

	s.mu.Lock()
	defer s.mu.Unlock()

	rep := TrafficReport{Range: rng}
	nodeTotals := make(map[string]TrafficTotals)
	mergeBucket := func(b trafficBucket) {
		rep.TotalRx += b.RxBytes
		rep.TotalTx += b.TxBytes
		for name, nt := range b.Nodes {
			cur := nodeTotals[name]
			cur.RxBytes += nt.RxBytes
			cur.TxBytes += nt.TxBytes
			nodeTotals[name] = cur
		}
	}

	switch rng {
	case TrafficRange24H:
		rep.RangeLabel = "近 24 小时"
		rep.ChartTitle = "24 小时流量趋势"
		rep.Points = make([]TrafficPoint, 24)
		for i := 0; i < 24; i++ {
			t := curHour.Add(time.Duration(i-23) * time.Hour)
			key := t.Format(trafficHourlyKeyLayout)
			b := s.hourly[key]
			mergeBucket(b)
			axis := t.Format("15:00")
			if i == 23 {
				axis = "现在"
			}
			title := fmt.Sprintf("%s %02d:00–%02d:59", t.Format("01-02"), t.Hour(), t.Hour())
			if t.Year() == curDay.Year() && t.YearDay() == curDay.YearDay() {
				title = fmt.Sprintf("今天 %02d:00–%02d:59", t.Hour(), t.Hour())
			}
			pt := TrafficPoint{
				Key:        key,
				AxisLabel:  axis,
				TitleLabel: title,
				RxBytes:    b.RxBytes,
				TxBytes:    b.TxBytes,
				IsCurrent:  i == 23,
			}
			rep.Points[i] = pt
			if tot := pt.Total(); tot > rep.PeakBytes {
				rep.PeakBytes = tot
				rep.PeakLabel = t.Format("15:00")
			}
		}

	case TrafficRangeDay:
		rep.RangeLabel = "今日"
		rep.ChartTitle = "今日 24 小时流量趋势"
		rep.Points = make([]TrafficPoint, 24)
		for h := 0; h < 24; h++ {
			t := curDay.Add(time.Duration(h) * time.Hour)
			key := t.Format(trafficHourlyKeyLayout)
			b := s.hourly[key]
			mergeBucket(b)
			pt := TrafficPoint{
				Key:        key,
				AxisLabel:  fmt.Sprintf("%02d:00", h),
				TitleLabel: fmt.Sprintf("今日 %02d:00–%02d:59", h, h),
				RxBytes:    b.RxBytes,
				TxBytes:    b.TxBytes,
				IsCurrent:  h == local.Hour(),
			}
			rep.Points[h] = pt
			if tot := pt.Total(); tot > rep.PeakBytes {
				rep.PeakBytes = tot
				rep.PeakLabel = pt.AxisLabel
			}
		}

	case TrafficRangeWeek:
		rep.RangeLabel = "近 7 天"
		rep.ChartTitle = "近 7 天流量趋势"
		rep.Points = make([]TrafficPoint, 7)
		for i := 0; i < 7; i++ {
			t := curDay.AddDate(0, 0, i-6)
			key := t.Format(trafficDailyKeyLayout)
			b := s.daily[key]
			mergeBucket(b)
			axis := t.Format("01-02")
			if i == 6 {
				axis = "今日"
			}
			pt := TrafficPoint{
				Key:        key,
				AxisLabel:  axis,
				TitleLabel: fmt.Sprintf("%s %s", t.Format("01月02日"), zhWeekdays[t.Weekday()]),
				RxBytes:    b.RxBytes,
				TxBytes:    b.TxBytes,
				IsCurrent:  i == 6,
			}
			rep.Points[i] = pt
			if tot := pt.Total(); tot > rep.PeakBytes {
				rep.PeakBytes = tot
				rep.PeakLabel = t.Format("01-02")
			}
		}

	case TrafficRangeMonth:
		rep.RangeLabel = "近 30 天"
		rep.ChartTitle = "近 30 天流量趋势"
		rep.Points = make([]TrafficPoint, 30)
		for i := 0; i < 30; i++ {
			t := curDay.AddDate(0, 0, i-29)
			key := t.Format(trafficDailyKeyLayout)
			b := s.daily[key]
			mergeBucket(b)
			axis := t.Format("01-02")
			if i == 29 {
				axis = "今日"
			}
			pt := TrafficPoint{
				Key:        key,
				AxisLabel:  axis,
				TitleLabel: fmt.Sprintf("%s %s", t.Format("01月02日"), zhWeekdays[t.Weekday()]),
				RxBytes:    b.RxBytes,
				TxBytes:    b.TxBytes,
				IsCurrent:  i == 29,
			}
			rep.Points[i] = pt
			if tot := pt.Total(); tot > rep.PeakBytes {
				rep.PeakBytes = tot
				rep.PeakLabel = t.Format("01-02")
			}
		}
	}

	rep.TotalBytes = rep.TotalRx + rep.TotalTx
	if len(nodeTotals) > 0 {
		nodes := make([]NodeTrafficStat, 0, len(nodeTotals))
		for name, nt := range nodeTotals {
			tot := nt.Total()
			if tot == 0 {
				continue
			}
			share := 0.0
			if rep.TotalBytes > 0 {
				share = float64(tot) / float64(rep.TotalBytes)
			}
			nodes = append(nodes, NodeTrafficStat{
				Name:    name,
				RxBytes: nt.RxBytes,
				TxBytes: nt.TxBytes,
				Total:   tot,
				Share:   share,
			})
		}
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Total != nodes[j].Total {
				return nodes[i].Total > nodes[j].Total
			}
			return nodes[i].Name < nodes[j].Name
		})
		rep.Nodes = nodes
	}
	return rep
}

// formatBytes formats byte counts cleanly using IEC units (B, KB, MB, GB, TB).
func formatBytes(b uint64) string {
	const (
		kb = 1024.0
		mb = kb * 1024.0
		gb = mb * 1024.0
		tb = gb * 1024.0
	)
	v := float64(b)
	switch {
	case b < 1024:
		return fmt.Sprintf("%d B", b)
	case v < mb:
		if v < 10*kb {
			return fmt.Sprintf("%.2f KB", v/kb)
		}
		return fmt.Sprintf("%.1f KB", v/kb)
	case v < gb:
		if v < 10*mb {
			return fmt.Sprintf("%.2f MB", v/mb)
		}
		return fmt.Sprintf("%.1f MB", v/mb)
	case v < tb:
		return fmt.Sprintf("%.2f GB", v/gb)
	default:
		return fmt.Sprintf("%.2f TB", v/tb)
	}
}

// formatBytesCompact formats chart Y-axis ticks concisely without trailing noise.
func formatBytesCompact(b uint64) string {
	if b == 0 {
		return "0 B"
	}
	const (
		kb = 1024.0
		mb = kb * 1024.0
		gb = mb * 1024.0
		tb = gb * 1024.0
	)
	trim := func(val float64, unit string) string {
		if math.Abs(val-math.Round(val)) < 0.05 || val >= 100 {
			return fmt.Sprintf("%.0f %s", math.Round(val), unit)
		}
		return fmt.Sprintf("%.1f %s", val, unit)
	}
	v := float64(b)
	switch {
	case b < 1024:
		return fmt.Sprintf("%d B", b)
	case v < mb:
		return trim(v/kb, "KB")
	case v < gb:
		return trim(v/mb, "MB")
	case v < tb:
		return trim(v/gb, "GB")
	default:
		return trim(v/tb, "TB")
	}
}

// niceByteCeiling chooses a clean 4-divisible binary-unit Y-axis ceiling >= maxBytes
// so 4-level grid ticks (25%, 50%, 75%, 100%) always land on tidy round numbers.
func niceByteCeiling(maxBytes uint64) uint64 {
	if maxBytes == 0 {
		return 1024 * 1024 // 1 MB placeholder scale -> 0 B, 256 KB, 512 KB, 768 KB, 1 MB
	}
	unit := uint64(1)
	for unit < (1<<40) && maxBytes >= unit*1024 {
		unit *= 1024
	}
	scaled := float64(maxBytes) / float64(unit)
	steps := []float64{1, 2, 4, 8, 12, 16, 20, 40, 60, 80, 100, 120, 160, 200, 240, 320, 400, 500, 600, 800, 1024}
	for _, s := range steps {
		if scaled <= s {
			return uint64(math.Ceil(s * float64(unit)))
		}
	}
	return unit * 1024
}

// formatTrafficReportText builds a clean plain-text summary suitable for clipboard export.
func formatTrafficReportText(rep TrafficReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Rill 流量统计（%s）\n", rep.RangeLabel)
	fmt.Fprintf(&sb, "总计: %s  |  下载: %s  |  上传: %s\n",
		formatBytes(rep.TotalBytes), formatBytes(rep.TotalRx), formatBytes(rep.TotalTx))
	if rep.PeakBytes > 0 {
		fmt.Fprintf(&sb, "峰值时段: %s (%s)\n", rep.PeakLabel, formatBytes(rep.PeakBytes))
	}
	if len(rep.Nodes) > 0 {
		sb.WriteString("\n节点分布:\n")
		for _, n := range rep.Nodes {
			fmt.Fprintf(&sb, "- %s: %s (↓ %s / ↑ %s, %.1f%%)\n",
				n.Name, formatBytes(n.Total), formatBytes(n.RxBytes), formatBytes(n.TxBytes), n.Share*100)
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}
