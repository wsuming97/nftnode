package traffic

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"nftables-forward/web/internal/store"
)

const RetentionHours = 24

// HourBucket represents aggregated traffic for a single clock hour.
type HourBucket struct {
	Hour    string            `json:"hour"`
	Bytes   uint64            `json:"bytes"`
	PerRule map[string]uint64 `json:"per_rule,omitempty"`
}

// HourlyPeak holds the highest-traffic hour within the 24-hour window.
type HourlyPeak struct {
	Hour  string `json:"hour"`
	Bytes uint64 `json:"bytes"`
}

// HourlyResponse is the JSON payload returned by GET /api/traffic/hourly.
type HourlyResponse struct {
	Hours      []HourBucket `json:"hours"`
	Peak       HourlyPeak   `json:"peak"`
	TotalBytes uint64       `json:"total_bytes"`
}

type persistedFile struct {
	Buckets []HourBucket `json:"buckets"`
}

type hourEntry struct {
	bytes   uint64
	perRule map[string]uint64
}

// HourlyStore aggregates per-minute traffic counter increments into hourly buckets,
// retains the most recent 24 hours, and persists atomically to traffic_hourly.json.
type HourlyStore struct {
	mu           sync.Mutex
	filePath     string
	buckets      map[int64]*hourEntry
	prevCounters map[string]uint64
	hasBaseline  bool
	nowFn        func() time.Time
}

func NewHourlyStore(filePath string) *HourlyStore {
	return &HourlyStore{
		filePath:     filePath,
		buckets:      make(map[int64]*hourEntry),
		prevCounters: make(map[string]uint64),
		nowFn:        time.Now,
	}
}

func (s *HourlyStore) SetNowFunc(fn func() time.Time) {
	s.mu.Lock()
	s.nowFn = fn
	s.mu.Unlock()
}

func truncateToHour(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, t.Location())
}

// Load reads persisted hourly buckets from disk if the file exists.
func (s *HourlyStore) Load() error {
	if s.filePath == "" {
		return nil
	}
	dir := filepath.Dir(s.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var raw []byte
	err := store.WithFileLock(s.filePath, func() error {
		var rerr error
		raw, rerr = os.ReadFile(s.filePath)
		if os.IsNotExist(rerr) {
			raw = nil
			return nil
		}
		return rerr
	})
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}

	var doc persistedFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}

	s.buckets = make(map[int64]*hourEntry, len(doc.Buckets))
	for _, b := range doc.Buckets {
		parsed, perr := time.Parse(time.RFC3339, b.Hour)
		if perr != nil || b.Bytes == 0 {
			continue
		}
		key := truncateToHour(parsed).Unix()
		ent := s.buckets[key]
		if ent == nil {
			ent = &hourEntry{perRule: make(map[string]uint64)}
			s.buckets[key] = ent
		}
		ent.bytes += b.Bytes
		for rid, v := range b.PerRule {
			if v > 0 {
				ent.perRule[rid] += v
			}
		}
	}
	s.pruneLocked(s.nowFn())
	return nil
}

// RecordDeltas adds pre-computed per-rule byte deltas into the current hour bucket
// and atomically persists traffic_hourly.json when any positive traffic was recorded.
func (s *HourlyStore) RecordDeltas(now time.Time, perRule map[string]uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var totalAdded uint64
	key := truncateToHour(now).Unix()
	for rid, delta := range perRule {
		if delta == 0 {
			continue
		}
		ent := s.buckets[key]
		if ent == nil {
			ent = &hourEntry{perRule: make(map[string]uint64)}
			s.buckets[key] = ent
		}
		ent.bytes += delta
		if rid != "" {
			ent.perRule[rid] += delta
		}
		totalAdded += delta
	}

	pruned := s.pruneLocked(now)
	if totalAdded == 0 && !pruned {
		return nil
	}
	return s.saveLocked(now.Location())
}

// RecordCounters samples cumulative per-rule counters, safely ignoring counter resets
// (negative deltas treated as 0) and deleted rules, then records positive deltas.
func (s *HourlyStore) RecordCounters(now time.Time, counters map[string]uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	deltas := make(map[string]uint64)
	var totalAdded uint64
	for rid, cur := range counters {
		prev, existed := s.prevCounters[rid]
		var delta uint64
		if existed {
			if cur > prev {
				delta = cur - prev
			}
			// If cur <= prev (counter reset or no change), treat negative delta as 0.
		} else if s.hasBaseline {
			// Newly added rule after baseline: count its initial positive bytes.
			delta = cur
		} else {
			// First sample on startup: establish baseline without a false spike.
			delta = 0
		}
		if delta > 0 {
			deltas[rid] = delta
			totalAdded += delta
		}
	}

	// Replace baseline with current rule set so deleted rules are dropped cleanly.
	nextPrev := make(map[string]uint64, len(counters))
	for rid, cur := range counters {
		nextPrev[rid] = cur
	}
	s.prevCounters = nextPrev
	s.hasBaseline = true

	if totalAdded > 0 {
		key := truncateToHour(now).Unix()
		ent := s.buckets[key]
		if ent == nil {
			ent = &hourEntry{perRule: make(map[string]uint64)}
			s.buckets[key] = ent
		}
		for rid, d := range deltas {
			ent.bytes += d
			if rid != "" {
				ent.perRule[rid] += d
			}
		}
	}

	pruned := s.pruneLocked(now)
	if totalAdded == 0 && !pruned {
		return nil
	}
	return s.saveLocked(now.Location())
}

// Snapshot returns a fixed 24-hour slice (oldest first, last is current hour) plus peak & total.
func (s *HourlyStore) Snapshot(now time.Time) HourlyResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(now)
	return buildResponse(now, s.buckets)
}

// EmptyResponse returns a zero-filled 24-hour HourlyResponse for fallback use.
func EmptyResponse(now time.Time) HourlyResponse {
	return buildResponse(now, nil)
}

func buildResponse(now time.Time, buckets map[int64]*hourEntry) HourlyResponse {
	endHour := truncateToHour(now)
	hours := make([]HourBucket, RetentionHours)
	var peak HourlyPeak
	var total uint64

	for i := 0; i < RetentionHours; i++ {
		slotTime := endHour.Add(-time.Duration(RetentionHours-1-i) * time.Hour)
		key := slotTime.Unix()
		hourStr := slotTime.Format(time.RFC3339)

		bucket := HourBucket{
			Hour:  hourStr,
			Bytes: 0,
		}
		if buckets != nil {
			if ent, ok := buckets[key]; ok && ent.bytes > 0 {
				bucket.Bytes = ent.bytes
				if len(ent.perRule) > 0 {
					cp := make(map[string]uint64, len(ent.perRule))
					for rid, v := range ent.perRule {
						if v > 0 {
							cp[rid] = v
						}
					}
					if len(cp) > 0 {
						bucket.PerRule = cp
					}
				}
			}
		}

		hours[i] = bucket
		total += bucket.Bytes
		if bucket.Bytes > peak.Bytes {
			peak = HourlyPeak{Hour: hourStr, Bytes: bucket.Bytes}
		}
	}

	return HourlyResponse{
		Hours:      hours,
		Peak:       peak,
		TotalBytes: total,
	}
}

func (s *HourlyStore) pruneLocked(now time.Time) bool {
	cutoff := truncateToHour(now).Add(-time.Duration(RetentionHours-1) * time.Hour).Unix()
	pruned := false
	for key := range s.buckets {
		if key < cutoff {
			delete(s.buckets, key)
			pruned = true
		}
	}
	return pruned
}

func (s *HourlyStore) saveLocked(loc *time.Location) error {
	if s.filePath == "" {
		return nil
	}
	if loc == nil {
		loc = time.Local
	}
	keys := make([]int64, 0, len(s.buckets))
	for k := range s.buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	doc := persistedFile{
		Buckets: make([]HourBucket, 0, len(keys)),
	}
	for _, k := range keys {
		ent := s.buckets[k]
		if ent == nil || ent.bytes == 0 {
			continue
		}
		b := HourBucket{
			Hour:  time.Unix(k, 0).In(loc).Format(time.RFC3339),
			Bytes: ent.bytes,
		}
		if len(ent.perRule) > 0 {
			cp := make(map[string]uint64, len(ent.perRule))
			for rid, v := range ent.perRule {
				if v > 0 {
					cp[rid] = v
				}
			}
			if len(cp) > 0 {
				b.PerRule = cp
			}
		}
		doc.Buckets = append(doc.Buckets, b)
	}

	return store.WithFileLock(s.filePath, func() error {
		return store.SaveJSON(s.filePath, doc, 0600)
	})
}
