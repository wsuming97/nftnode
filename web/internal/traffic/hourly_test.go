package traffic

import (
	"path/filepath"
	"testing"
	"time"
)

func TestHourlyStoreRecordPersistReloadAndPrune(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_hourly.json")
	loc := time.FixedZone("CST", 8*3600)

	base := time.Date(2026, 12, 23, 10, 15, 0, 0, loc)
	s := NewHourlyStore(path)
	s.SetNowFunc(func() time.Time { return base })

	// Record traffic across two hours.
	if err := s.RecordDeltas(base, map[string]uint64{"r1": 1000, "r2": 500}); err != nil {
		t.Fatalf("RecordDeltas 1: %v", err)
	}
	if err := s.RecordDeltas(base.Add(20*time.Minute), map[string]uint64{"r1": 200}); err != nil {
		t.Fatalf("RecordDeltas 2: %v", err)
	}
	h11 := base.Add(1 * time.Hour)
	if err := s.RecordDeltas(h11, map[string]uint64{"r1": 5000}); err != nil {
		t.Fatalf("RecordDeltas 3: %v", err)
	}

	// Reload from disk into a fresh store.
	s2 := NewHourlyStore(path)
	s2.SetNowFunc(func() time.Time { return h11 })
	if err := s2.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	resp := s2.Snapshot(h11)
	if len(resp.Hours) != RetentionHours {
		t.Fatalf("expected %d hourly buckets, got %d", RetentionHours, len(resp.Hours))
	}
	if resp.TotalBytes != 6700 {
		t.Fatalf("expected total_bytes=6700, got %d", resp.TotalBytes)
	}
	if resp.Peak.Bytes != 5000 || resp.Peak.Hour != "2026-12-23T11:00:00+08:00" {
		t.Fatalf("unexpected peak: %+v", resp.Peak)
	}
	// Last element is current hour (11:00), second-to-last is 10:00.
	last := resp.Hours[23]
	prev := resp.Hours[22]
	if last.Hour != "2026-12-23T11:00:00+08:00" || last.Bytes != 5000 || last.PerRule["r1"] != 5000 {
		t.Fatalf("unexpected last bucket: %+v", last)
	}
	if prev.Hour != "2026-12-23T10:00:00+08:00" || prev.Bytes != 1700 || prev.PerRule["r1"] != 1200 || prev.PerRule["r2"] != 500 {
		t.Fatalf("unexpected prev bucket: %+v", prev)
	}
	// Empty bucket must have bytes=0 and nil per_rule.
	if resp.Hours[0].Bytes != 0 || resp.Hours[0].PerRule != nil {
		t.Fatalf("expected empty bucket at index 0, got %+v", resp.Hours[0])
	}

	// Advance 24 hours past 10:00 (to next day 10:30): 10:00 bucket from yesterday must be pruned!
	nextDay := base.Add(24 * time.Hour)
	respPruned := s2.Snapshot(nextDay)
	if respPruned.TotalBytes != 5000 {
		t.Fatalf("expected 10:00 bucket pruned, leaving 5000 bytes, got %d", respPruned.TotalBytes)
	}
}

func TestHourlyStoreCounterResetAndDeletedRuleSafe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic_hourly.json")
	loc := time.UTC
	t0 := time.Date(2026, 12, 23, 12, 0, 0, 0, loc)

	s := NewHourlyStore(path)
	s.SetNowFunc(func() time.Time { return t0 })

	// 1. Initial baseline sample: does not produce false spike.
	if err := s.RecordCounters(t0, map[string]uint64{"r1": 1000, "r2": 2000}); err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot(t0)
	if snap.TotalBytes != 0 || snap.Peak.Bytes != 0 || snap.Peak.Hour != "" {
		t.Fatalf("expected zero traffic after initial baseline, got %+v", snap)
	}

	// 2. Normal increment: r1 +300, r2 +500.
	if err := s.RecordCounters(t0.Add(time.Minute), map[string]uint64{"r1": 1300, "r2": 2500}); err != nil {
		t.Fatal(err)
	}
	if got := s.Snapshot(t0.Add(time.Minute)).TotalBytes; got != 800 {
		t.Fatalf("expected total 800, got %d", got)
	}

	// 3. Counter reset on r1 (drops from 1300 to 50) AND r2 deleted: negative delta MUST be 0!
	if err := s.RecordCounters(t0.Add(2*time.Minute), map[string]uint64{"r1": 50}); err != nil {
		t.Fatal(err)
	}
	if got := s.Snapshot(t0.Add(2 * time.Minute)).TotalBytes; got != 800 {
		t.Fatalf("counter reset/deletion altered total: got %d, want 800", got)
	}

	// 4. Subsequent growth after reset (r1: 50 -> 150) adds +100 cleanly.
	if err := s.RecordCounters(t0.Add(3*time.Minute), map[string]uint64{"r1": 150}); err != nil {
		t.Fatal(err)
	}
	snap = s.Snapshot(t0.Add(3 * time.Minute))
	if snap.TotalBytes != 900 {
		t.Fatalf("expected total 900 after recovery, got %d", snap.TotalBytes)
	}
	// Historical per_rule for deleted r2 remains preserved in the bucket.
	if snap.Hours[23].PerRule["r2"] != 500 || snap.Hours[23].PerRule["r1"] != 400 {
		t.Fatalf("unexpected per_rule: %+v", snap.Hours[23].PerRule)
	}
}
