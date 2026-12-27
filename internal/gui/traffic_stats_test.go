package gui

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTrafficStoreRecordQueryPersistAndReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-stats.json")
	store := loadTrafficStore(path)

	now := time.Date(2026, 12, 27, 16, 30, 0, 0, time.Local)
	// Record traffic across today, yesterday (within 24h), 3 days ago (week), 20 days ago (month), and 400 days ago (pruned).
	store.Record(now, "hk", 100<<20, 20<<20)
	store.Record(now.Add(-2*time.Hour), "us", 50<<20, 10<<20)
	store.Record(now.Add(-20*time.Hour), "fr", 30<<20, 5<<20)
	store.Record(now.AddDate(0, 0, -3), "hk", 200<<20, 40<<20)
	store.Record(now.AddDate(0, 0, -20), "in", 300<<20, 60<<20)
	store.Record(now.AddDate(0, 0, -400), "old", 999<<20, 111<<20)

	if err := store.Save(now); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Reload from disk to verify atomic persistence and retention pruning.
	reloaded := loadTrafficStore(path)

	// 1. Rolling 24H: includes now, now-2h, now-20h -> 24 hourly buckets.
	r24 := reloaded.Query(now, TrafficRange24H)
	if len(r24.Points) != 24 {
		t.Fatalf("expected 24 points for 24H, got %d", len(r24.Points))
	}
	want24Rx := uint64((100 + 50 + 30) << 20)
	want24Tx := uint64((20 + 10 + 5) << 20)
	if r24.TotalRx != want24Rx || r24.TotalTx != want24Tx || r24.TotalBytes != want24Rx+want24Tx {
		t.Fatalf("24H totals mismatch: got rx=%d tx=%d, want rx=%d tx=%d", r24.TotalRx, r24.TotalTx, want24Rx, want24Tx)
	}
	if r24.PeakBytes != uint64(120<<20) || r24.Points[23].AxisLabel != "现在" || !r24.Points[23].IsCurrent {
		t.Fatalf("unexpected 24H peak/current slot: peak=%d last=%+v", r24.PeakBytes, r24.Points[23])
	}
	if len(r24.Nodes) != 3 || r24.Nodes[0].Name != "hk" || r24.Nodes[1].Name != "us" || r24.Nodes[2].Name != "fr" {
		t.Fatalf("unexpected 24H node ranking: %+v", r24.Nodes)
	}

	// 2. Calendar Day (today 00:00..23:00): includes now (16:00) and now-2h (14:00), excludes now-20h (yesterday 20:00).
	rDay := reloaded.Query(now, TrafficRangeDay)
	if len(rDay.Points) != 24 {
		t.Fatalf("expected 24 points for Day, got %d", len(rDay.Points))
	}
	wantDayRx := uint64((100 + 50) << 20)
	wantDayTx := uint64((20 + 10) << 20)
	if rDay.TotalRx != wantDayRx || rDay.TotalTx != wantDayTx {
		t.Fatalf("Day totals mismatch: got rx=%d tx=%d, want rx=%d tx=%d", rDay.TotalRx, rDay.TotalTx, wantDayRx, wantDayTx)
	}
	if !rDay.Points[16].IsCurrent || rDay.Points[16].RxBytes != 100<<20 {
		t.Fatalf("expected hour 16 active with 100 MiB rx, got %+v", rDay.Points[16])
	}

	// 3. Week (7 days): includes today + yesterday (-20h) + 3 days ago.
	rWeek := reloaded.Query(now, TrafficRangeWeek)
	if len(rWeek.Points) != 7 {
		t.Fatalf("expected 7 points for Week, got %d", len(rWeek.Points))
	}
	wantWeekRx := uint64((100 + 50 + 30 + 200) << 20)
	wantWeekTx := uint64((20 + 10 + 5 + 40) << 20)
	if rWeek.TotalRx != wantWeekRx || rWeek.TotalTx != wantWeekTx {
		t.Fatalf("Week totals mismatch: got rx=%d tx=%d, want rx=%d tx=%d", rWeek.TotalRx, rWeek.TotalTx, wantWeekRx, wantWeekTx)
	}
	if rWeek.Points[6].AxisLabel != "今日" {
		t.Fatalf("expected last week label 今日, got %q", rWeek.Points[6].AxisLabel)
	}

	// 4. Month (30 days): includes all recent entries except 400-day-old pruned entry.
	rMonth := reloaded.Query(now, TrafficRangeMonth)
	if len(rMonth.Points) != 30 {
		t.Fatalf("expected 30 points for Month, got %d", len(rMonth.Points))
	}
	wantMonthRx := uint64((100 + 50 + 30 + 200 + 300) << 20)
	wantMonthTx := uint64((20 + 10 + 5 + 40 + 60) << 20)
	if rMonth.TotalRx != wantMonthRx || rMonth.TotalTx != wantMonthTx {
		t.Fatalf("Month totals mismatch: got rx=%d tx=%d, want rx=%d tx=%d", rMonth.TotalRx, rMonth.TotalTx, wantMonthRx, wantMonthTx)
	}
	for _, n := range rMonth.Nodes {
		if n.Name == "old" {
			t.Fatalf("expected 400-day-old bucket to be pruned")
		}
	}

	// 5. Plain-text report export includes range label, totals, and top node.
	txt := formatTrafficReportText(r24)
	if !strings.Contains(txt, "近 24 小时") || !strings.Contains(txt, "hk:") {
		t.Fatalf("unexpected traffic report text:\n%s", txt)
	}

	// 6. Reset clears both memory and persisted file.
	if err := reloaded.Reset(now); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	afterReset := loadTrafficStore(path).Query(now, TrafficRangeMonth)
	if afterReset.TotalBytes != 0 || len(afterReset.Nodes) != 0 {
		t.Fatalf("expected zeroed stats after Reset, got %+v", afterReset)
	}
}

func TestFormatBytesAndNiceCeiling(t *testing.T) {
	cases := []struct {
		in   uint64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1536, "1.50 KB"},
		{15 * 1024, "15.0 KB"},
		{256 * 1024 * 1024, "256.0 MB"},
		{2 * 1024 * 1024 * 1024, "2.00 GB"},
	}
	for _, tc := range cases {
		if got := formatBytes(tc.in); got != tc.want {
			t.Errorf("formatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if c := niceByteCeiling(0); c != 1024*1024 {
		t.Fatalf("niceByteCeiling(0) = %d, want 1 MiB", c)
	}
	for _, v := range []uint64{700, 1200, 18 << 20, 135 << 20, 1500 << 20} {
		c := niceByteCeiling(v)
		if c < v {
			t.Fatalf("niceByteCeiling(%d) = %d < input", v, c)
		}
	}
}

func TestTrafficStoreConcurrentSaveAndQueryStress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-stats.json")
	store := loadTrafficStore(path)
	base := time.Now()

	var wg sync.WaitGroup
	// Simulate Speedtest high-frequency traffic recording + concurrent atomic saves + UI queries.
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 400; i++ {
			store.Record(base.Add(time.Duration(i)*time.Millisecond), "hk", 512<<10, 64<<10)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if err := store.Save(base.Add(time.Duration(i) * time.Second)); err != nil {
				t.Errorf("concurrent Save(%d): %v", i, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			rep := store.Query(base, TrafficRange(i%4))
			_ = formatTrafficReportText(rep)
		}
	}()
	wg.Wait()

	if err := store.Save(base.Add(time.Minute)); err != nil {
		t.Fatalf("final Save: %v", err)
	}
	got := loadTrafficStore(path).Query(base, TrafficRange24H)
	wantRx := uint64(400) * (512 << 10)
	wantTx := uint64(400) * (64 << 10)
	if got.TotalRx != wantRx || got.TotalTx != wantTx {
		t.Fatalf("persisted totals mismatch: got rx=%d tx=%d, want rx=%d tx=%d", got.TotalRx, got.TotalTx, wantRx, wantTx)
	}
}
