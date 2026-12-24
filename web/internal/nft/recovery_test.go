package nft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dirCounterJSON(port string, up, down uint64) []byte {
	return []byte(fmt.Sprintf(`{"nftables":[
		{"rule":{"chain":"forward","comment":"fwd_%s:up","expr":[{"counter":{"bytes":%d}}]}},
		{"rule":{"chain":"forward","comment":"fwd_%s:down","expr":[{"counter":{"bytes":%d}}]}}
	]}`, port, up, port, down))
}

func legacyCounterJSON(port string, total uint64) []byte {
	return []byte(fmt.Sprintf(`{"nftables":[
		{"rule":{"chain":"forward","comment":"fwd_%s","expr":[{"counter":{"bytes":%d}}]}}
	]}`, port, total))
}

func TestRestartCrashReloadAndCounterResetAccounting(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("v200_upgrade_legacy_counter_no_double_count", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft.conf")
		rulesPath := filepath.Join(dir, "rules.json")
		legacyRules := `[{"id":"r-old","local_port":"2222","remote_addr":"198.51.100.1","remote_port":"443","note":"legacy","used_bytes":5000,"quota_gb":10,"enabled":true,"reset_day":1,"last_reset_time":"2026-06","schema_version":2}]`
		if err := os.WriteFile(rulesPath, []byte(legacyRules), 0600); err != nil {
			t.Fatal(err)
		}

		// Kernel still holds the v2.0.0 single-counter value (5000); counter_snap.json does not exist yet.
		runner := &fakeRunner{counterJSON: legacyCounterJSON("2222", 5000)}
		mgr := NewManager(nftConf, rulesPath, runner, nil)
		mgr.SetNowFunc(func() time.Time { return baseNow })
		var hourlyTotal uint64
		mgr.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				hourlyTotal += v
			}
		})

		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		if err := mgr.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 5000 {
			t.Fatalf("v2.0.0 upgrade double-counted legacy counter: got %d, want 5000", got)
		}
		if hourlyTotal != 0 {
			t.Fatalf("v2.0.0 upgrade emitted phantom hourly traffic: got %d, want 0", hourlyTotal)
		}
		if _, err := os.Stat(filepath.Join(dir, "counter_snap.json")); err != nil {
			t.Fatalf("expected counter_snap.json created after ApplyCurrent: %v", err)
		}

		// Subsequent directional counters after upgrade accumulate normally.
		mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 900, Up: 300, Down: 600, HasDir: true},
		}, nil, false)
		s := mgr.Snapshot()[0]
		if s.UsedBytes != 5900 || s.BytesUp != 300 || s.BytesDown != 600 || hourlyTotal != 900 {
			t.Fatalf("post-upgrade directional delta mismatch: rule=%+v hourly=%d", s, hourlyTotal)
		}
	})

	t.Run("graceful_restart_flush_no_loss_no_dup", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft.conf")
		rulesPath := filepath.Join(dir, "rules.json")
		runner := &fakeRunner{}

		var hourlyTotal uint64
		hook := func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				hourlyTotal += v
			}
		}

		mgr1 := NewManager(nftConf, rulesPath, runner, nil)
		mgr1.SetNowFunc(func() time.Time { return baseNow })
		mgr1.SetTrafficDeltaHook(hook)
		if err := mgr1.Load(); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr1.AddRule(ctx, RuleInput{LocalPort: "2222", RemoteAddr: "198.51.100.2", RemotePort: "443"}); err != nil {
			t.Fatal(err)
		}

		// Periodic cycle records 1000 (up=400, down=600)
		mgr1.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1000, Up: 400, Down: 600, HasDir: true},
		}, nil, false)

		// Kernel advances to 1500 right before graceful shutdown FlushCounters
		runner.counterJSON = dirCounterJSON("2222", 600, 900)
		if err := mgr1.FlushCounters(ctx); err != nil {
			t.Fatal(err)
		}

		// Traffic continues during restart gap -> kernel reaches 1700 (up=700, down=1000)
		runner.counterJSON = dirCounterJSON("2222", 700, 1000)
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		mgr2.SetTrafficDeltaHook(hook)
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		s := mgr2.Snapshot()[0]
		if s.UsedBytes != 1700 || s.BytesUp != 700 || s.BytesDown != 1000 || hourlyTotal != 1700 {
			t.Fatalf("graceful restart mismatch: rule=%+v hourly=%d (want used=1700 up=700 down=1000 hourly=1700)", s, hourlyTotal)
		}
	})

	t.Run("crash_sigkill_recovery_no_loss_no_dup", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft.conf")
		rulesPath := filepath.Join(dir, "rules.json")
		runner := &fakeRunner{}

		var hourlyTotal uint64
		hook := func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				hourlyTotal += v
			}
		}

		mgr1 := NewManager(nftConf, rulesPath, runner, nil)
		mgr1.SetNowFunc(func() time.Time { return baseNow })
		mgr1.SetTrafficDeltaHook(hook)
		if err := mgr1.Load(); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr1.AddRule(ctx, RuleInput{LocalPort: "2222", RemoteAddr: "198.51.100.3", RemotePort: "443"}); err != nil {
			t.Fatal(err)
		}

		// Poll persists rules.json (1000) + counter_snap.json (1000)
		mgr1.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1000, Up: 250, Down: 750, HasDir: true},
		}, nil, false)

		// Simulate SIGKILL (no FlushCounters); kernel grows to 2600 (up=850, down=1750)
		runner.counterJSON = dirCounterJSON("2222", 850, 1750)
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(2 * time.Minute) })
		mgr2.SetTrafficDeltaHook(hook)
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		s := mgr2.Snapshot()[0]
		if s.UsedBytes != 2600 || s.BytesUp != 850 || s.BytesDown != 1750 || hourlyTotal != 2600 {
			t.Fatalf("crash recovery mismatch: rule=%+v hourly=%d (want used=2600 up=850 down=1750 hourly=2600)", s, hourlyTotal)
		}
	})

	t.Run("manual_pause_accounting_and_drop_rule", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft.conf")
		rulesPath := filepath.Join(dir, "rules.json")
		runner := &fakeRunner{}

		mgr := NewManager(nftConf, rulesPath, runner, nil)
		mgr.SetNowFunc(func() time.Time { return baseNow })
		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		rule, err := mgr.AddRule(ctx, RuleInput{LocalPort: "3333", RemoteAddr: "198.51.100.4", RemotePort: "443"})
		if err != nil {
			t.Fatal(err)
		}

		// Pause must sample active counters (up=300, down=700) before reloading paused_3333 drop
		runner.counterJSON = dirCounterJSON("3333", 300, 700)
		paused, err := mgr.SetRuleEnabled(ctx, rule.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		if paused.Enabled || paused.DisabledReason != "manual" {
			t.Fatalf("unexpected paused state: %+v", paused)
		}
		renderedBytes, err := os.ReadFile(nftConf)
		if err != nil {
			t.Fatal(err)
		}
		rendered := string(renderedBytes)
		if !strings.Contains(rendered, `drop comment "paused_3333"`) || strings.Contains(rendered, `fwd_3333:up`) {
			t.Fatalf("paused nft config mismatch:\n%s", rendered)
		}
		if s := mgr.Snapshot()[0]; s.UsedBytes != 1000 || s.BytesUp != 300 || s.BytesDown != 700 {
			t.Fatalf("pause did not flush traffic: %+v", s)
		}

		// No traffic while paused (drop rule has no counter)
		runner.counterJSON = []byte(`{"nftables":[]}`)
		mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{}, nil, false)
		if s := mgr.Snapshot()[0]; s.UsedBytes != 1000 {
			t.Fatalf("traffic changed during pause: %+v", s)
		}

		// Resume and accumulate new traffic up=100, down=200
		if _, err := mgr.SetRuleEnabled(ctx, rule.ID, true); err != nil {
			t.Fatal(err)
		}
		mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"3333": {Total: 300, Up: 100, Down: 200, HasDir: true},
		}, nil, false)
		s := mgr.Snapshot()[0]
		if s.UsedBytes != 1300 || s.BytesUp != 400 || s.BytesDown != 900 {
			t.Fatalf("post-resume accounting mismatch: %+v (want used=1300 up=400 down=900)", s)
		}
	})

	t.Run("reload_and_external_counter_reset_no_underflow", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft.conf")
		rulesPath := filepath.Join(dir, "rules.json")
		runner := &fakeRunner{}

		var hourlyTotal uint64
		mgr := NewManager(nftConf, rulesPath, runner, nil)
		mgr.SetNowFunc(func() time.Time { return baseNow })
		mgr.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				hourlyTotal += v
			}
		})
		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.AddRule(ctx, RuleInput{LocalPort: "4444", RemoteAddr: "198.51.100.5", RemotePort: "443"}); err != nil {
			t.Fatal(err)
		}

		mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"4444": {Total: 2000, Up: 800, Down: 1200, HasDir: true},
		}, nil, false)
		// External counter reset: cur < prev (up: 50 < 800, down: 100 < 1200)
		mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"4444": {Total: 150, Up: 50, Down: 100, HasDir: true},
		}, nil, false)

		s := mgr.Snapshot()[0]
		if s.UsedBytes != 2150 || s.BytesUp != 850 || s.BytesDown != 1300 {
			t.Fatalf("external counter reset miscomputed: %+v (want used=2150 up=850 down=1300)", s)
		}
		if hourlyTotal != 2000 {
			t.Fatalf("external counter reset emitted phantom hourly spike: got %d, want 2000", hourlyTotal)
		}

		// ApplyCurrent clears baseline and reloads cleanly
		runner.counterJSON = dirCounterJSON("4444", 50, 100)
		if err := mgr.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr.Snapshot()[0]; s.UsedBytes != 2150 || s.BytesUp != 850 || s.BytesDown != 1300 {
			t.Fatalf("ApplyCurrent altered counters unexpectedly: %+v", s)
		}
	})
}

func TestCounterPersistenceConsistencyAndFaultInjection(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)

	readSnapDoc := func(t *testing.T, dir string) CounterSnapState {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, "counter_snap.json"))
		if err != nil {
			t.Fatalf("read counter_snap.json: %v", err)
		}
		var doc CounterSnapState
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal counter_snap.json: %v", err)
		}
		return doc
	}

	readDiskRules := func(t *testing.T, path string) []ForwardRule {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read rules.json: %v", err)
		}
		var list []ForwardRule
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("unmarshal rules.json: %v", err)
		}
		return list
	}

	setupBaseline := func(t *testing.T) (dir, nftConf, rulesPath string, runner *fakeRunner, mgr *Manager, hourly *uint64) {
		t.Helper()
		dir = t.TempDir()
		nftConf = filepath.Join(dir, "nft.conf")
		rulesPath = filepath.Join(dir, "rules.json")
		runner = &fakeRunner{}
		var h uint64
		hourly = &h
		mgr = NewManager(nftConf, rulesPath, runner, nil)
		mgr.SetNowFunc(func() time.Time { return baseNow })
		mgr.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				*hourly += v
			}
		})
		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.AddRule(ctx, RuleInput{LocalPort: "2222", RemoteAddr: "198.51.100.1", RemotePort: "443"}); err != nil {
			t.Fatal(err)
		}
		// Seed committed baseline at 1000 (up=400, down=600)
		out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1000, Up: 400, Down: 600, HasDir: true},
		}, nil, false)
		if out.ApplyErr != nil {
			t.Fatalf("seed baseline failed: %v", out.ApplyErr)
		}
		return
	}

	t.Run("stepA_prepare_failure_rolls_back_and_retries_cleanly", func(t *testing.T) {
		dir, _, rulesPath, _, mgr, hourly := setupBaseline(t)
		mgr.persistStepHook = func(step string) error {
			if step == "prepare" {
				return errors.New("injected prepare disk full")
			}
			return nil
		}

		out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1500, Up: 600, Down: 900, HasDir: true},
		}, nil, false)
		if out.ApplyErr == nil {
			t.Fatal("expected prepare error surfaced in ApplyErr")
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 1000 {
			t.Fatalf("in-memory UsedBytes not rolled back: got %d, want 1000", got)
		}
		if *hourly != 1000 {
			t.Fatalf("hourly hook must NOT fire on failed prepare: got %d, want 1000", *hourly)
		}
		if got := readDiskRules(t, rulesPath)[0].UsedBytes; got != 1000 {
			t.Fatalf("disk rules.json altered on failed prepare: got %d, want 1000", got)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1000 {
			t.Fatalf("disk counter_snap.json altered on failed prepare: %+v", doc)
		}

		// Clear fault and retry next tick -> settles cleanly to 1500 with zero loss/dup
		mgr.persistStepHook = nil
		out = mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1500, Up: 600, Down: 900, HasDir: true},
		}, nil, false)
		if out.ApplyErr != nil {
			t.Fatalf("retry failed: %v", out.ApplyErr)
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 1500 || *hourly != 1500 {
			t.Fatalf("post-retry mismatch: used=%d hourly=%d (want 1500/1500)", got, *hourly)
		}
	})

	t.Run("stepB_rules_write_failure_reverts_pending_marker", func(t *testing.T) {
		dir, nftConf, rulesPath, runner, mgr, hourly := setupBaseline(t)
		mgr.persistStepHook = func(step string) error {
			if step == "rules" {
				return errors.New("injected rules write error")
			}
			return nil
		}

		out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1600, Up: 650, Down: 950, HasDir: true},
		}, nil, false)
		if out.ApplyErr == nil {
			t.Fatal("expected rules write error surfaced in ApplyErr")
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 1000 {
			t.Fatalf("in-memory UsedBytes not rolled back: got %d, want 1000", got)
		}
		if *hourly != 1000 {
			t.Fatalf("hourly hook must NOT fire on failed rules write: got %d, want 1000", *hourly)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1000 {
			t.Fatalf("pending marker was not reverted after rules write failure: %+v", doc)
		}

		// Simulate restart with kernel at 1800 -> zero loss, zero dup
		runner.counterJSON = dirCounterJSON("2222", 750, 1050)
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr2.Snapshot()[0]; s.UsedBytes != 1800 || s.BytesUp != 750 || s.BytesDown != 1050 {
			t.Fatalf("post-restart accounting mismatch: %+v (want 1800/750/1050)", s)
		}
	})

	t.Run("torn_write_roll_forward_no_double_count", func(t *testing.T) {
		dir, nftConf, rulesPath, runner, _, _ := setupBaseline(t)
		// Simulate crash AFTER step B (rules.json already updated to 1500) and BEFORE step C (counter_snap still pending)
		rules := readDiskRules(t, rulesPath)
		rules[0].UsedBytes = 1500
		rules[0].BytesUp = 600
		rules[0].BytesDown = 900
		rawRules, _ := json.MarshalIndent(rules, "", "  ")
		if err := os.WriteFile(rulesPath, rawRules, 0600); err != nil {
			t.Fatal(err)
		}
		pending := CounterSnapState{
			Version:         counterSnapVersion,
			CommitSeq:       1,
			State:           "pending",
			Counters:        map[string]RuleCounter{"2222": {Total: 1000, Up: 400, Down: 600, HasDir: true}},
			RulesTotals:     map[string]uint64{"2222": 1000},
			PendingCounters: map[string]RuleCounter{"2222": {Total: 1500, Up: 600, Down: 900, HasDir: true}},
			PendingTotals:   map[string]uint64{"2222": 1500},
		}
		rawPending, _ := json.MarshalIndent(pending, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "counter_snap.json"), rawPending, 0600); err != nil {
			t.Fatal(err)
		}

		// Kernel has advanced to 1800 (up=700, down=1100); only delta 300 should be added!
		runner.counterJSON = dirCounterJSON("2222", 700, 1100)
		var hourlyDelta uint64
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		mgr2.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				hourlyDelta += v
			}
		})
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1500 {
			t.Fatalf("Load did not roll forward pending snapshot to committed: %+v", doc)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr2.Snapshot()[0]; s.UsedBytes != 1800 || s.BytesUp != 700 || s.BytesDown != 1100 || hourlyDelta != 300 {
			t.Fatalf("roll-forward mismatch: rule=%+v hourlyDelta=%d (want used=1800 up=700 down=1100 delta=300)", s, hourlyDelta)
		}
	})

	t.Run("torn_write_roll_back_no_traffic_loss", func(t *testing.T) {
		dir, nftConf, rulesPath, runner, _, _ := setupBaseline(t)
		// Simulate crash AFTER step A (counter_snap pending=1500) and BEFORE step B (rules.json still 1000)
		pending := CounterSnapState{
			Version:         counterSnapVersion,
			CommitSeq:       1,
			State:           "pending",
			Counters:        map[string]RuleCounter{"2222": {Total: 1000, Up: 400, Down: 600, HasDir: true}},
			RulesTotals:     map[string]uint64{"2222": 1000},
			PendingCounters: map[string]RuleCounter{"2222": {Total: 1500, Up: 600, Down: 900, HasDir: true}},
			PendingTotals:   map[string]uint64{"2222": 1500},
		}
		rawPending, _ := json.MarshalIndent(pending, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "counter_snap.json"), rawPending, 0600); err != nil {
			t.Fatal(err)
		}

		// Kernel has advanced to 1800 (up=700, down=1100); full delta 800 must be added!
		runner.counterJSON = dirCounterJSON("2222", 700, 1100)
		var hourlyDelta uint64
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		mgr2.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				hourlyDelta += v
			}
		})
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1000 {
			t.Fatalf("Load did not roll back pending snapshot to committed: %+v", doc)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr2.Snapshot()[0]; s.UsedBytes != 1800 || s.BytesUp != 700 || s.BytesDown != 1100 || hourlyDelta != 800 {
			t.Fatalf("roll-back mismatch: rule=%+v hourlyDelta=%d (want used=1800 up=700 down=1100 delta=800)", s, hourlyDelta)
		}
	})

	t.Run("stepC_commit_failure_self_heals_on_restart", func(t *testing.T) {
		dir, nftConf, rulesPath, runner, mgr, hourly := setupBaseline(t)
		mgr.persistStepHook = func(step string) error {
			if step == "commit" {
				return errors.New("injected commit error")
			}
			return nil
		}

		out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1500, Up: 600, Down: 900, HasDir: true},
		}, nil, false)
		if out.ApplyErr == nil {
			t.Fatal("expected commit error surfaced in ApplyErr")
		}
		if *hourly != 1500 {
			t.Fatalf("hourly hook should keep committed rules.json delta: got %d, want 1500", *hourly)
		}
		if doc := readSnapDoc(t, dir); doc.State != "pending" {
			t.Fatalf("expected pending marker left on disk for recovery, got %+v", doc)
		}

		// Restart recovers via roll-forward to 1500 and settles kernel 1800 cleanly
		runner.counterJSON = dirCounterJSON("2222", 700, 1100)
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1500 {
			t.Fatalf("restart did not heal pending commit: %+v", doc)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr2.Snapshot()[0]; s.UsedBytes != 1800 || s.BytesUp != 700 || s.BytesDown != 1100 {
			t.Fatalf("post-heal accounting mismatch: %+v (want 1800/700/1100)", s)
		}
	})

	t.Run("backward_compat_legacy_bare_map_counter_snap", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft.conf")
		rulesPath := filepath.Join(dir, "rules.json")
		legacyRules := `[{"id":"r-leg","local_port":"2222","remote_addr":"198.51.100.1","remote_port":"443","note":"leg","used_bytes":1000,"bytes_up":400,"bytes_down":600,"quota_gb":0,"enabled":true,"schema_version":2}]`
		if err := os.WriteFile(rulesPath, []byte(legacyRules), 0600); err != nil {
			t.Fatal(err)
		}
		// Legacy bare map[string]RuleCounter format (no version/state envelope)
		legacySnap := `{"2222":{"Total":1000,"Up":400,"Down":600,"HasDir":true}}`
		if err := os.WriteFile(filepath.Join(dir, "counter_snap.json"), []byte(legacySnap), 0600); err != nil {
			t.Fatal(err)
		}

		runner := &fakeRunner{counterJSON: dirCounterJSON("2222", 500, 800)}
		mgr := NewManager(nftConf, rulesPath, runner, nil)
		mgr.SetNowFunc(func() time.Time { return baseNow })
		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		if err := mgr.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr.Snapshot()[0]; s.UsedBytes != 1300 || s.BytesUp != 500 || s.BytesDown != 800 {
			t.Fatalf("legacy bare map snap mismatch: %+v (want 1300/500/800)", s)
		}
		if doc := readSnapDoc(t, dir); doc.Version != counterSnapVersion || doc.State != "committed" {
			t.Fatalf("expected counter_snap.json upgraded to versioned committed format, got %+v", doc)
		}
	})
}

func TestFlushCountersCallbackOrderingAndFailureRollback(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)

	readSnapDoc := func(t *testing.T, dir string) CounterSnapState {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, "counter_snap.json"))
		if err != nil {
			t.Fatalf("read counter_snap.json: %v", err)
		}
		var doc CounterSnapState
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal counter_snap.json: %v", err)
		}
		return doc
	}

	readDiskRules := func(t *testing.T, path string) []ForwardRule {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read rules.json: %v", err)
		}
		var list []ForwardRule
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("unmarshal rules.json: %v", err)
		}
		return list
	}

	setup := func(t *testing.T) (dir, nftConf, rulesPath string, runner *fakeRunner, mgr *Manager, calls *int, hourly *uint64) {
		t.Helper()
		dir = t.TempDir()
		nftConf = filepath.Join(dir, "nft.conf")
		rulesPath = filepath.Join(dir, "rules.json")
		runner = &fakeRunner{}
		var c int
		var h uint64
		calls = &c
		hourly = &h
		mgr = NewManager(nftConf, rulesPath, runner, nil)
		mgr.SetNowFunc(func() time.Time { return baseNow })
		mgr.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			*calls++
			for _, v := range perRule {
				*hourly += v
			}
		})
		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.AddRule(ctx, RuleInput{LocalPort: "2222", RemoteAddr: "198.51.100.1", RemotePort: "443"}); err != nil {
			t.Fatal(err)
		}
		// Seed baseline at 1000 (up=400, down=600)
		if out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1000, Up: 400, Down: 600, HasDir: true},
		}, nil, false); out.ApplyErr != nil {
			t.Fatal(out.ApplyErr)
		}
		*calls = 0
		*hourly = 0
		return
	}

	t.Run("prepare_failure_suppresses_hourly_hook_and_rolls_back", func(t *testing.T) {
		dir, _, rulesPath, runner, mgr, calls, hourly := setup(t)
		runner.counterJSON = dirCounterJSON("2222", 600, 900)
		mgr.persistStepHook = func(step string) error {
			if step == "prepare" {
				return errors.New("injected flush prepare failure")
			}
			return nil
		}

		if err := mgr.FlushCounters(ctx); err == nil {
			t.Fatal("expected FlushCounters error on prepare failure")
		}
		if *calls != 0 || *hourly != 0 {
			t.Fatalf("hourly hook must NOT fire before durable commit: calls=%d hourly=%d", *calls, *hourly)
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 1000 {
			t.Fatalf("in-memory UsedBytes not rolled back: got %d, want 1000", got)
		}
		if got := readDiskRules(t, rulesPath)[0].UsedBytes; got != 1000 {
			t.Fatalf("disk rules.json altered on failed prepare: got %d, want 1000", got)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1000 {
			t.Fatalf("disk counter_snap.json altered on failed prepare: %+v", doc)
		}

		// Retry succeeds: hourly hook fires exactly once with delta=500
		mgr.persistStepHook = nil
		if err := mgr.FlushCounters(ctx); err != nil {
			t.Fatalf("retry FlushCounters failed: %v", err)
		}
		if *calls != 1 || *hourly != 500 || mgr.Snapshot()[0].UsedBytes != 1500 {
			t.Fatalf("retry mismatch: calls=%d hourly=%d used=%d (want 1/500/1500)", *calls, *hourly, mgr.Snapshot()[0].UsedBytes)
		}
	})

	t.Run("rules_failure_suppresses_hourly_hook_and_reverts_pending", func(t *testing.T) {
		dir, nftConf, rulesPath, runner, mgr, calls, hourly := setup(t)
		runner.counterJSON = dirCounterJSON("2222", 650, 950)
		mgr.persistStepHook = func(step string) error {
			if step == "rules" {
				return errors.New("injected flush rules write failure")
			}
			return nil
		}

		if err := mgr.FlushCounters(ctx); err == nil {
			t.Fatal("expected FlushCounters error on rules failure")
		}
		if *calls != 0 || *hourly != 0 {
			t.Fatalf("hourly hook must NOT fire when rules.json write fails: calls=%d hourly=%d", *calls, *hourly)
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 1000 {
			t.Fatalf("in-memory UsedBytes not rolled back: got %d, want 1000", got)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1000 {
			t.Fatalf("pending marker not reverted: %+v", doc)
		}

		// Restart with kernel at 1800 -> zero loss, zero dup
		runner.counterJSON = dirCounterJSON("2222", 750, 1050)
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr2.Snapshot()[0]; s.UsedBytes != 1800 || s.BytesUp != 750 || s.BytesDown != 1050 {
			t.Fatalf("restart after flush rules failure mismatch: %+v", s)
		}
	})

	t.Run("commit_failure_fires_hook_once_and_heals_on_restart", func(t *testing.T) {
		dir, nftConf, rulesPath, runner, mgr, calls, hourly := setup(t)
		runner.counterJSON = dirCounterJSON("2222", 600, 900)
		mgr.persistStepHook = func(step string) error {
			if step == "commit" {
				return errors.New("injected flush commit failure")
			}
			return nil
		}

		if err := mgr.FlushCounters(ctx); err == nil {
			t.Fatal("expected FlushCounters error on commit failure")
		}
		if *calls != 1 || *hourly != 500 {
			t.Fatalf("hourly hook should fire once when rules.json is already committed: calls=%d hourly=%d", *calls, *hourly)
		}
		if doc := readSnapDoc(t, dir); doc.State != "pending" {
			t.Fatalf("expected pending marker kept on disk: %+v", doc)
		}

		// Restart auto rolls forward to 1500 and settles kernel 1800 cleanly
		runner.counterJSON = dirCounterJSON("2222", 700, 1100)
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1500 {
			t.Fatalf("restart did not roll forward: %+v", doc)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr2.Snapshot()[0]; s.UsedBytes != 1800 || s.BytesUp != 700 || s.BytesDown != 1100 {
			t.Fatalf("post-heal mismatch: %+v", s)
		}
	})
}

func TestReconcileChangedBranchPersistenceConsistency(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 7, 3, 10, 0, 0, 0, time.UTC)
	const oneGB = 1024 * 1024 * 1024

	readSnapDoc := func(t *testing.T, dir string) CounterSnapState {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, "counter_snap.json"))
		if err != nil {
			t.Fatalf("read counter_snap.json: %v", err)
		}
		var doc CounterSnapState
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal counter_snap.json: %v", err)
		}
		return doc
	}

	readDiskRules := func(t *testing.T, path string) []ForwardRule {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read rules.json: %v", err)
		}
		var list []ForwardRule
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("unmarshal rules.json: %v", err)
		}
		return list
	}

	setup := func(t *testing.T) (dir, nftConf, rulesPath string, runner *fakeRunner, mgr *Manager, hourly *uint64) {
		t.Helper()
		dir = t.TempDir()
		nftConf = filepath.Join(dir, "nft.conf")
		rulesPath = filepath.Join(dir, "rules.json")
		runner = &fakeRunner{}
		var h uint64
		hourly = &h
		mgr = NewManager(nftConf, rulesPath, runner, nil)
		mgr.SetNowFunc(func() time.Time { return baseNow })
		mgr.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				*hourly += v
			}
		})
		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.AddRule(ctx, RuleInput{
			LocalPort: "2222", RemoteAddr: "198.51.100.1", RemotePort: "443", QuotaGB: 1,
		}); err != nil {
			t.Fatal(err)
		}
		// Seed committed baseline at 1000 (up=400, down=600)
		if out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: 1000, Up: 400, Down: 600, HasDir: true},
		}, nil, false); out.ApplyErr != nil {
			t.Fatal(out.ApplyErr)
		}
		*hourly = 0
		return
	}

	t.Run("changed_prepare_failure_rolls_back_and_skips_nft_apply", func(t *testing.T) {
		dir, _, rulesPath, runner, mgr, hourly := setup(t)
		runner.commands = nil
		mgr.persistStepHook = func(step string) error {
			if step == "prepare" {
				return errors.New("injected changed prepare error")
			}
			return nil
		}

		// Exceed 1 GB quota to trigger changed=true branch
		out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: oneGB + 5000, Up: 5000, Down: oneGB, HasDir: true},
		}, nil, false)
		if out.ApplyErr == nil {
			t.Fatal("expected ApplyErr on changed-branch prepare failure")
		}
		if len(out.QuotaAlerts) != 0 || *hourly != 0 {
			t.Fatalf("must not emit alerts/hourly on failed persist: alerts=%v hourly=%d", out.QuotaAlerts, *hourly)
		}
		for _, cmd := range runner.commands {
			if strings.HasPrefix(cmd, "nft -f ") {
				t.Fatalf("must not invoke nft -f when persist failed: %v", runner.commands)
			}
		}
		if s := mgr.Snapshot()[0]; !s.Enabled || s.UsedBytes != 1000 {
			t.Fatalf("in-memory rule not rolled back: %+v", s)
		}
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1000 {
			t.Fatalf("disk counter_snap changed unexpectedly: %+v", doc)
		}
		if r := readDiskRules(t, rulesPath)[0]; !r.Enabled || r.UsedBytes != 1000 {
			t.Fatalf("disk rules.json changed unexpectedly: %+v", r)
		}

		// Clear fault and retry -> quota cutoff succeeds and delta counted exactly once
		mgr.persistStepHook = nil
		out = mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: oneGB + 5000, Up: 5000, Down: oneGB, HasDir: true},
		}, nil, false)
		if out.ApplyErr != nil || !out.Applied || len(out.QuotaAlerts) != 1 {
			t.Fatalf("retry failed: out=%+v", out)
		}
		if s := mgr.Snapshot()[0]; s.Enabled || s.DisabledReason != "quota" || s.UsedBytes != oneGB+5000 {
			t.Fatalf("post-retry rule state mismatch: %+v", s)
		}
		if *hourly != oneGB+4000 {
			t.Fatalf("hourly delta mismatch: got %d, want %d", *hourly, oneGB+4000)
		}
	})

	t.Run("changed_crash_after_persist_before_nft_apply_no_double_count", func(t *testing.T) {
		dir, nftConf, rulesPath, runner, _, _ := setup(t)
		// Simulate rules.json + counter_snap.json already committed at oneGB+5000 before nft -f ran
		rules := readDiskRules(t, rulesPath)
		rules[0].UsedBytes = oneGB + 5000
		rules[0].BytesUp = 5000
		rules[0].BytesDown = oneGB
		rules[0].Enabled = false
		rules[0].DisabledReason = "quota"
		rawRules, _ := json.MarshalIndent(rules, "", "  ")
		if err := os.WriteFile(rulesPath, rawRules, 0600); err != nil {
			t.Fatal(err)
		}
		snap := CounterSnapState{
			Version:     counterSnapVersion,
			CommitSeq:   2,
			State:       "committed",
			Counters:    map[string]RuleCounter{"2222": {Total: oneGB + 5000, Up: 5000, Down: oneGB, HasDir: true}},
			RulesTotals: map[string]uint64{"2222": oneGB + 5000},
		}
		rawSnap, _ := json.MarshalIndent(snap, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "counter_snap.json"), rawSnap, 0600); err != nil {
			t.Fatal(err)
		}

		// Kernel continued during crash window to oneGB+8000 (delta = +3000)
		runner.counterJSON = dirCounterJSON("2222", 6000, oneGB+2000)
		var hourlyDelta uint64
		mgr2 := NewManager(nftConf, rulesPath, runner, nil)
		mgr2.SetNowFunc(func() time.Time { return baseNow.Add(time.Minute) })
		mgr2.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
			for _, v := range perRule {
				hourlyDelta += v
			}
		})
		if err := mgr2.Load(); err != nil {
			t.Fatal(err)
		}
		if err := mgr2.ApplyCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if s := mgr2.Snapshot()[0]; s.UsedBytes != oneGB+8000 || s.BytesUp != 6000 || s.BytesDown != oneGB+2000 || hourlyDelta != 3000 {
			t.Fatalf("post-crash changed-branch mismatch: rule=%+v delta=%d", s, hourlyDelta)
		}
	})

	t.Run("changed_nft_apply_failure_rolls_back_rules_and_snap", func(t *testing.T) {
		dir, _, rulesPath, runner, mgr, hourly := setup(t)
		runner.failNftLoad = true
		out := mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: oneGB + 5000, Up: 5000, Down: oneGB, HasDir: true},
		}, nil, false)
		if out.ApplyErr == nil {
			t.Fatal("expected ApplyErr when nft -f fails")
		}
		if len(out.QuotaAlerts) != 0 || *hourly != 0 {
			t.Fatalf("must not emit alerts/hourly when nft -f failed: alerts=%v hourly=%d", out.QuotaAlerts, *hourly)
		}
		if r := readDiskRules(t, rulesPath)[0]; !r.Enabled || r.UsedBytes != 1000 {
			t.Fatalf("rollback did not restore rules.json: %+v", r)
		}
		// Since rollback's backup writeAndLoadNft also fails (failNftLoad still true),
		// counter_snap.json must stay synced to prevSnap (1000) rather than jumping to oneGB+5000.
		if doc := readSnapDoc(t, dir); doc.State != "committed" || doc.Counters["2222"].Total != 1000 {
			t.Fatalf("rollback did not restore counter_snap.json to prevSnap: %+v", doc)
		}

		// Recovery tick succeeds cleanly with zero loss and zero dup
		runner.failNftLoad = false
		out = mgr.ReconcileCycleDirectional(ctx, map[string]RuleCounter{
			"2222": {Total: oneGB + 5000, Up: 5000, Down: oneGB, HasDir: true},
		}, nil, false)
		if out.ApplyErr != nil || !out.Applied || len(out.QuotaAlerts) != 1 {
			t.Fatalf("recovery tick failed: out=%+v", out)
		}
		if s := mgr.Snapshot()[0]; s.Enabled || s.DisabledReason != "quota" || s.UsedBytes != oneGB+5000 {
			t.Fatalf("recovery rule mismatch: %+v", s)
		}
		if *hourly != oneGB+4000 {
			t.Fatalf("recovery hourly mismatch: got %d, want %d", *hourly, oneGB+4000)
		}
	})
}
