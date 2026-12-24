package nft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	failNftCheck bool
	failNftLoad  bool
	counterJSON  []byte
	commands     []string
}

func (f *fakeRunner) CombinedOutput(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.commands = append(f.commands, cmd)
	if f.failNftCheck && name == "nft" && len(args) >= 1 && args[0] == "-c" {
		return []byte("mock nft syntax check failure"), errors.New("exit status 1")
	}
	if f.failNftLoad && name == "nft" && len(args) >= 1 && args[0] == "-f" {
		return []byte("mock nft apply failure"), errors.New("exit status 1")
	}
	return []byte("ok"), nil
}

func (f *fakeRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.commands = append(f.commands, cmd)
	if name == "nft" && len(args) >= 2 && args[0] == "-j" {
		return f.counterJSON, nil
	}
	return nil, errors.New("not mocked")
}

func TestRenderConfigCTMarkIsolationAndSanitization(t *testing.T) {
	rules := []ForwardRule{
		{ID: "r1\nevil", LocalPort: "10001", RemoteAddr: "1.2.3.4", RemotePort: "443", Note: "hk_1 \"bad\"\n", Enabled: true},
		// Same remote IP:port as r1 — must get a DIFFERENT ct mark to eliminate 2x double counting!
		{ID: "r2", LocalPort: "10002", RemoteAddr: "1.2.3.4", RemotePort: "443", Note: "hk_2", Enabled: true},
		{ID: "r3", LocalPort: "10003", RemoteAddr: "[2001:db8::1]", RemotePort: "8443", Note: "v6", Enabled: true},
		{ID: "r4", LocalPort: "10004", RemoteAddr: "1.2.3.4", RemotePort: "443", Note: "blocked", Enabled: false, DisabledReason: "quota"},
		{ID: "r4m", LocalPort: "10006", RemoteAddr: "1.2.3.4", RemotePort: "443", Note: "paused", Enabled: false, DisabledReason: "manual"},
		{ID: "r5", LocalPort: "10005", RemoteAddr: "bad.domain\ntcp dport 9 accept", RemotePort: "443", Enabled: true},
	}

	out := string(RenderConfig(rules))

	mark1, _ := RuleMark("10001")
	mark2, _ := RuleMark("10002")
	mark3, _ := RuleMark("10003")
	mark4, _ := RuleMark("10004")
	markPaused, _ := RuleMark("10006")

	mustContain := []string{
		fmt.Sprintf(`meta nfproto ipv4 tcp dport 10001 ct mark set %s dnat ip to 1.2.3.4:443 comment "fwd_10001:hk_1bad"`, mark1),
		fmt.Sprintf(`meta nfproto ipv4 tcp dport 10002 ct mark set %s dnat ip to 1.2.3.4:443 comment "fwd_10002:hk_2"`, mark2),
		fmt.Sprintf(`meta nfproto ipv6 tcp dport 10003 ct mark set %s dnat ip6 to [2001:db8::1]:8443 comment "fwd_10003:v6"`, mark3),
		fmt.Sprintf(`ct mark %s ct direction original counter comment "fwd_10001:up"`, mark1),
		fmt.Sprintf(`ct mark %s ct direction reply counter comment "fwd_10001:down"`, mark1),
		fmt.Sprintf(`ct mark %s ct direction original counter comment "fwd_10002:up"`, mark2),
		fmt.Sprintf(`ct mark %s ct direction reply counter comment "fwd_10002:down"`, mark2),
		fmt.Sprintf(`ct mark %s drop comment "blocked_10004"`, mark4),
		fmt.Sprintf(`ct mark %s drop comment "paused_10006"`, markPaused),
		`ct mark & 0xffff0000 == 0x00010000 masquerade`,
	}
	for _, want := range mustContain {
		if !strings.Contains(out, want) {
			t.Errorf("rendered nftables config missing:\n  %s\nfull output:\n%s", want, out)
		}
	}
	preroutingSection := ""
	if idx := strings.Index(out, "chain prerouting"); idx >= 0 {
		rest := out[idx:]
		if end := strings.Index(rest, "chain forward"); end >= 0 {
			preroutingSection = rest[:end]
		}
	}
	if strings.Contains(preroutingSection, markPaused) || strings.Contains(preroutingSection, "10006") {
		t.Errorf("manually paused rule must NOT appear in prerouting chain:\n%s", preroutingSection)
	}
	for _, forbidden := range []string{`fwd_10006:up`, `fwd_10006:down`, `blocked_10006`} {
		if strings.Contains(out, forbidden) {
			t.Errorf("manually paused rule must NOT emit %q:\n%s", forbidden, out)
		}
	}
	if strings.Contains(out, "flowtable") {
		t.Error("flowtable must never be emitted")
	}
	// Ensure tampered newline did NOT escape into an uncommented nft directive.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "tcp dport 9 accept") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			t.Errorf("comment newline injection escaped: %q", line)
		}
	}
}

func TestParseCountersUint64Precision(t *testing.T) {
	const exact uint64 = 9007199254740993 // 2^53 + 1
	raw := []byte(fmt.Sprintf(`{"nftables":[
		{"rule":{"chain":"prerouting","comment":"fwd_2222","expr":[{"counter":{"bytes":999}}]}},
		{"rule":{"chain":"forward","comment":"fwd_2222","expr":[{"counter":{"bytes":%d}}]}}
	]}`, exact))

	got := ParseCounters(raw)
	if got["2222"] != exact {
		t.Fatalf("ParseCounters precision lost: got %d, want %d", got["2222"], exact)
	}
}

func TestUpdateRuleClearsStaleDNSAndProtectsResetDayUsage(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeRunner{}
	dns := NewDNSResolver(time.Minute, time.Second, 4, func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "old.example.com":
			return []net.IPAddr{{IP: net.ParseIP("198.51.100.1")}}, nil
		case "new.example.com":
			return []net.IPAddr{{IP: net.ParseIP("198.51.100.2")}}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	})

	mgr := NewManager(filepath.Join(dir, "nft.conf"), filepath.Join(dir, "rules.json"), runner, dns)
	mgr.SetNowFunc(func() time.Time { return time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC) })
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}

	rule, err := mgr.AddRule(context.Background(), RuleInput{
		LocalPort: "2222", RemoteAddr: "old.example.com", RemotePort: "443", QuotaGB: 100,
	})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if rule.LastResolvedIP != "198.51.100.1" {
		t.Fatalf("expected initial resolved IP 198.51.100.1, got %q", rule.LastResolvedIP)
	}

	// Simulate 50GB accumulated usage.
	mgr.ReconcileCycle(context.Background(), map[string]uint64{"2222": 50 * 1024 * 1024 * 1024}, map[string]bool{rule.ID: true}, false)

	// Edit RemoteAddr to new.example.com AND newly set ResetDay=15 on April 20.
	if err := mgr.UpdateRule(context.Background(), rule.ID, RuleInput{
		LocalPort: "2222", RemoteAddr: "new.example.com", RemotePort: "443", QuotaGB: 100, ResetDay: 15,
	}); err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}

	snap := mgr.Snapshot()
	if snap[0].LastResolvedIP != "198.51.100.2" {
		t.Errorf("stale DNS cache not refreshed on RemoteAddr edit: got %q", snap[0].LastResolvedIP)
	}

	// Next polling cycle on Apr 20 must NOT wipe the 50GB usage!
	mgr.ReconcileCycle(context.Background(), map[string]uint64{}, map[string]bool{rule.ID: true}, false)
	snap = mgr.Snapshot()
	if snap[0].UsedBytes != 50*1024*1024*1024 {
		t.Errorf("existing usage wiped by newly added ResetDay: got %d", snap[0].UsedBytes)
	}
}

func TestLoadDoesNotResurrectManuallyDisabledRule(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	raw := `[{"id":"r1","local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443","used_bytes":0,"quota_gb":0,"enabled":false,"disabled_reason":"manual","schema_version":2}]`
	if err := os.WriteFile(rulesPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(filepath.Join(dir, "nft.conf"), rulesPath, &fakeRunner{}, nil)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	snap := mgr.Snapshot()
	if snap[0].Enabled {
		t.Fatal("manually disabled rule was resurrected on Load")
	}
}

func TestReconcileCycleSuppressesQuotaAlertWhenApplyFails(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeRunner{}
	mgr := NewManager(filepath.Join(dir, "nft.conf"), filepath.Join(dir, "rules.json"), runner, nil)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}

	rule, err := mgr.AddRule(context.Background(), RuleInput{
		LocalPort: "3333", RemoteAddr: "1.2.3.4", RemotePort: "443", QuotaGB: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Inject nft -f failure during quota enforcement.
	runner.failNftLoad = true
	outcome := mgr.ReconcileCycle(context.Background(), map[string]uint64{"3333": 2 * 1024 * 1024 * 1024}, map[string]bool{rule.ID: true}, false)
	if outcome.ApplyErr == nil {
		t.Fatal("expected ApplyErr on nft -f failure")
	}
	if len(outcome.QuotaAlerts) != 0 {
		t.Errorf("must NOT emit QuotaAlerts when apply failed and rolled back, got: %v", outcome.QuotaAlerts)
	}
	// Verify in-memory rule rolled back to Enabled=true.
	if !mgr.Snapshot()[0].Enabled {
		t.Error("rule should have rolled back to enabled=true")
	}
}

func TestLoadLegacyMigrationPreservesExplicitDisabledAndDefaultsMissingEnabled(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	raw := `[
		{"id":"explicit-disabled-zero","local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443","enabled":false,"used_bytes":0,"quota_gb":0},
		{"id":"missing-enabled-field","local_port":"2223","remote_addr":"1.2.3.4","remote_port":"443","used_bytes":0,"quota_gb":0},
		{"id":"explicit-disabled-quota","local_port":"2224","remote_addr":"1.2.3.4","remote_port":"443","enabled":false,"used_bytes":11811160064,"quota_gb":10},
		{"id":"explicit-enabled","local_port":"2225","remote_addr":"1.2.3.4","remote_port":"443","enabled":true,"used_bytes":0,"quota_gb":0}
	]`
	if err := os.WriteFile(rulesPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(filepath.Join(dir, "nft.conf"), rulesPath, &fakeRunner{}, nil)
	mgr.SetNowFunc(func() time.Time { return time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC) })
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	snap := mgr.Snapshot()
	if len(snap) != 4 {
		t.Fatalf("expected 4 rules, got %d", len(snap))
	}
	if snap[0].Enabled {
		t.Fatalf("legacy explicit enabled:false became true during migration")
	}
	if snap[0].DisabledReason != "manual" || snap[0].SchemaVersion != CurrentSchemaVersion {
		t.Errorf("unexpected rule[0] after migration: %+v", snap[0])
	}
	if !snap[1].Enabled || snap[1].SchemaVersion != CurrentSchemaVersion {
		t.Errorf("legacy record missing enabled field should default to enabled=true, got: %+v", snap[1])
	}
	if snap[2].Enabled || snap[2].DisabledReason != "quota" || snap[2].SchemaVersion != CurrentSchemaVersion {
		t.Errorf("legacy quota-disabled rule should stay disabled with reason=quota, got: %+v", snap[2])
	}
	if !snap[3].Enabled || snap[3].SchemaVersion != CurrentSchemaVersion {
		t.Errorf("legacy explicit enabled:true should stay enabled, got: %+v", snap[3])
	}

	// Reload and run cross-month ReconcileCycle (with ResetDay=0): manually disabled rule must remain disabled.
	mgr2 := NewManager(filepath.Join(dir, "nft.conf"), rulesPath, &fakeRunner{}, nil)
	if err := mgr2.Load(); err != nil {
		t.Fatalf("second Load: %v", err)
	}
	mgr2.ReconcileCycle(context.Background(), map[string]uint64{}, map[string]bool{}, false)
	if mgr2.Snapshot()[0].Enabled {
		t.Fatal("migrated explicit enabled:false rule resurrected on reload/reconcile")
	}
}

func TestApplyFailureAndReloadCounterStateMachine(t *testing.T) {
	counterPayload := func(bytes uint64) []byte {
		return []byte(fmt.Sprintf(`{"nftables":[{"rule":{"chain":"forward","comment":"fwd_2222","expr":[{"counter":{"packets":1,"bytes":%d}}]}}]}`, bytes))
	}

	t.Run("preflight_failure_does_not_double_count", func(t *testing.T) {
		dir := t.TempDir()
		r := &fakeRunner{failNftCheck: true, counterJSON: counterPayload(100)}
		mgr := NewManager(filepath.Join(dir, "nft.conf"), filepath.Join(dir, "rules.json"), r, nil)
		mgr.rules = []ForwardRule{{ID: "a", LocalPort: "2222", RemoteAddr: "1.2.3.4", RemotePort: "443", Enabled: true, SchemaVersion: CurrentSchemaVersion}}

		if err := mgr.ApplyCurrent(context.Background()); err == nil {
			t.Fatal("expected preflight failure")
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 100 {
			t.Fatalf("after 1st preflight failure: got %d, want 100", got)
		}
		if err := mgr.ApplyCurrent(context.Background()); err == nil {
			t.Fatal("expected preflight failure")
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 100 {
			t.Fatalf("after 2nd preflight failure with unchanged kernel counter: got %d, want 100", got)
		}
		r.counterJSON = counterPayload(140)
		if err := mgr.ApplyCurrent(context.Background()); err == nil {
			t.Fatal("expected preflight failure")
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 140 {
			t.Fatalf("after 3rd preflight failure with kernel=140: got %d, want 140", got)
		}
	})

	t.Run("apply_failure_then_retry_success_and_normal_reload", func(t *testing.T) {
		dir := t.TempDir()
		r := &fakeRunner{failNftLoad: true, counterJSON: counterPayload(100)}
		mgr := NewManager(filepath.Join(dir, "nft.conf"), filepath.Join(dir, "rules.json"), r, nil)
		mgr.rules = []ForwardRule{{ID: "a", LocalPort: "2222", RemoteAddr: "1.2.3.4", RemotePort: "443", Enabled: true, SchemaVersion: CurrentSchemaVersion}}

		if err := mgr.ApplyCurrent(context.Background()); err == nil {
			t.Fatal("expected apply failure")
		}
		first := mgr.Snapshot()[0].UsedBytes
		if err := mgr.ApplyCurrent(context.Background()); err == nil {
			t.Fatal("expected apply failure")
		}
		second := mgr.Snapshot()[0].UsedBytes
		if first != 100 || second != 100 {
			t.Fatalf("unchanged kernel counter counted again on failed apply: first=%d second=%d", first, second)
		}

		// Kernel counter grows to 150 while old table is still active; retry succeeds and reloads table (resetting kernel counter to 0).
		r.counterJSON = counterPayload(150)
		r.failNftLoad = false
		if err := mgr.ApplyCurrent(context.Background()); err != nil {
			t.Fatalf("retry ApplyCurrent failed: %v", err)
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 150 {
			t.Fatalf("after retry success: got %d, want 150", got)
		}

		// New table now counts 40 bytes from 0 -> normal reload must add 40 => 190.
		r.counterJSON = counterPayload(40)
		if err := mgr.ApplyCurrent(context.Background()); err != nil {
			t.Fatalf("normal reload failed: %v", err)
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 190 {
			t.Fatalf("after normal reload: got %d, want 190", got)
		}

		// UpdateRule port change + failed nft -f rollback must also keep old port counter snap intact.
		r.counterJSON = counterPayload(60)
		r.failNftLoad = true
		if err := mgr.UpdateRule(context.Background(), "a", RuleInput{
			LocalPort: "2229", RemoteAddr: "1.2.3.4", RemotePort: "443",
		}); err == nil {
			t.Fatal("expected UpdateRule apply failure")
		}
		// Sampled 60 -> total 250; second failed apply with same 60 must stay 250.
		if got := mgr.Snapshot()[0].UsedBytes; got != 250 {
			t.Fatalf("after failed UpdateRule rollback: got %d, want 250", got)
		}
		if err := mgr.ApplyCurrent(context.Background()); err == nil {
			t.Fatal("expected apply failure")
		}
		if got := mgr.Snapshot()[0].UsedBytes; got != 250 {
			t.Fatalf("after rollback, repeated failed ApplyCurrent double-counted: got %d, want 250", got)
		}
	})
}

func TestParseDirectionalCountersAndReconcileUpDown(t *testing.T) {
	const upExact uint64 = 9007199254740993
	const downExact uint64 = 123456789012345
	raw := []byte(fmt.Sprintf(`{"nftables":[
		{"rule":{"chain":"prerouting","comment":"fwd_2222:up","expr":[{"counter":{"bytes":999}}]}},
		{"rule":{"chain":"forward","comment":"fwd_2222:up","expr":[{"counter":{"bytes":%d}}]}},
		{"rule":{"chain":"forward","comment":"fwd_2222:down","expr":[{"counter":{"bytes":%d}}]}},
		{"rule":{"chain":"forward","comment":"fwd_2223","expr":[{"counter":{"bytes":777}}]}}
	]}`, upExact, downExact))

	dir := ParseDirectionalCounters(raw)
	if !dir["2222"].HasDir || dir["2222"].Up != upExact || dir["2222"].Down != downExact || dir["2222"].Total != upExact+downExact {
		t.Fatalf("unexpected directional counters for 2222: %+v", dir["2222"])
	}
	if dir["2223"].HasDir || dir["2223"].Total != 777 || dir["2223"].Up != 0 || dir["2223"].Down != 0 {
		t.Fatalf("unexpected legacy counters for 2223: %+v", dir["2223"])
	}
	totals := ParseCounters(raw)
	if totals["2222"] != upExact+downExact || totals["2223"] != 777 {
		t.Fatalf("ParseCounters mismatch: %+v", totals)
	}

	dirTmp := t.TempDir()
	mgr := NewManager(filepath.Join(dirTmp, "nft.conf"), filepath.Join(dirTmp, "rules.json"), &fakeRunner{}, nil)
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	mgr.SetNowFunc(func() time.Time { return now })
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	rule, err := mgr.AddRule(context.Background(), RuleInput{
		LocalPort: "2222", RemoteAddr: "1.2.3.4", RemotePort: "443", ResetDay: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	var hookCalls int
	var hookTotal uint64
	mgr.SetTrafficDeltaHook(func(_ time.Time, perRule map[string]uint64) {
		hookCalls++
		hookTotal += perRule[rule.ID]
	})

	// Tick 1: up=300, down=700 -> total=1000
	mgr.ReconcileCycleDirectional(context.Background(), map[string]RuleCounter{
		"2222": {Total: 1000, Up: 300, Down: 700, HasDir: true},
	}, nil, false)
	s := mgr.Snapshot()[0]
	if s.UsedBytes != 1000 || s.BytesUp != 300 || s.BytesDown != 700 {
		t.Fatalf("after tick 1: used=%d up=%d down=%d", s.UsedBytes, s.BytesUp, s.BytesDown)
	}
	if hookCalls != 1 || hookTotal != 1000 {
		t.Fatalf("hook after tick 1: calls=%d total=%d", hookCalls, hookTotal)
	}

	// Tick 2: external counter drop (cur < prev) -> hourly hook must treat negative delta as 0!
	mgr.ReconcileCycleDirectional(context.Background(), map[string]RuleCounter{
		"2222": {Total: 120, Up: 40, Down: 80, HasDir: true},
	}, nil, false)
	if hookCalls != 1 || hookTotal != 1000 {
		t.Fatalf("hourly hook should ignore counter reset drop, got calls=%d total=%d", hookCalls, hookTotal)
	}

	// Billing reset on May 2 clears UsedBytes, BytesUp, BytesDown.
	now = time.Date(2026, 5, 2, 0, 5, 0, 0, time.UTC)
	mgr.ReconcileCycleDirectional(context.Background(), map[string]RuleCounter{}, nil, false)
	s = mgr.Snapshot()[0]
	if s.UsedBytes != 0 || s.BytesUp != 0 || s.BytesDown != 0 {
		t.Fatalf("billing reset must zero used/up/down: %+v", s)
	}
}

func TestSetRuleEnabledManualVsQuotaAndGroup(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(filepath.Join(dir, "nft.conf"), filepath.Join(dir, "rules.json"), &fakeRunner{}, nil)
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	mgr.SetNowFunc(func() time.Time { return now })
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}

	grp := "  香港节点-01 "
	rule, err := mgr.AddRule(context.Background(), RuleInput{
		LocalPort: "4444", RemoteAddr: "1.2.3.4", RemotePort: "443", Group: &grp, QuotaGB: 1, ResetDay: 2,
	})
	if err != nil {
		t.Fatalf("AddRule with group: %v", err)
	}
	if rule.Group != "香港节点-01" {
		t.Fatalf("expected trimmed group '香港节点-01', got %q", rule.Group)
	}

	// Invalid group rejected.
	badGrp := "bad<script>"
	if _, err := mgr.AddRule(context.Background(), RuleInput{
		LocalPort: "4445", RemoteAddr: "1.2.3.4", RemotePort: "443", Group: &badGrp,
	}); err == nil {
		t.Fatal("expected invalid group rejected")
	}

	// UpdateRule with nil Group preserves existing group; empty string clears it.
	if err := mgr.UpdateRule(context.Background(), rule.ID, RuleInput{
		LocalPort: "4444", RemoteAddr: "1.2.3.4", RemotePort: "443", Note: "updated", QuotaGB: 1, ResetDay: 2,
	}); err != nil {
		t.Fatalf("UpdateRule nil group: %v", err)
	}
	if got := mgr.Snapshot()[0].Group; got != "香港节点-01" {
		t.Fatalf("UpdateRule with nil Group overwrote group: %q", got)
	}
	emptyGrp := ""
	if err := mgr.UpdateRule(context.Background(), rule.ID, RuleInput{
		LocalPort: "4444", RemoteAddr: "1.2.3.4", RemotePort: "443", Group: &emptyGrp, QuotaGB: 1, ResetDay: 2,
	}); err != nil {
		t.Fatalf("UpdateRule empty group: %v", err)
	}
	if got := mgr.Snapshot()[0].Group; got != "" {
		t.Fatalf("UpdateRule with empty Group did not clear group: %q", got)
	}

	// Manual pause sets disabled_reason=manual and does NOT get resurrected by billing reset or ResetRuleUsage.
	paused, err := mgr.SetRuleEnabled(context.Background(), rule.ID, false)
	if err != nil || paused.Enabled || paused.DisabledReason != "manual" {
		t.Fatalf("SetRuleEnabled(false) unexpected: rule=%+v err=%v", paused, err)
	}
	now = time.Date(2026, 5, 2, 1, 0, 0, 0, time.UTC)
	mgr.ReconcileCycle(context.Background(), map[string]uint64{}, nil, false)
	if mgr.Snapshot()[0].Enabled || mgr.Snapshot()[0].DisabledReason != "manual" {
		t.Fatalf("billing reset resurrected manually paused rule: %+v", mgr.Snapshot()[0])
	}
	if err := mgr.ResetRuleUsage(context.Background(), rule.ID); err != nil {
		t.Fatal(err)
	}
	if mgr.Snapshot()[0].Enabled || mgr.Snapshot()[0].DisabledReason != "manual" {
		t.Fatalf("ResetRuleUsage resurrected manually paused rule: %+v", mgr.Snapshot()[0])
	}

	// Manual re-enable succeeds when under quota.
	resumed, err := mgr.SetRuleEnabled(context.Background(), rule.ID, true)
	if err != nil || !resumed.Enabled || resumed.DisabledReason != "" {
		t.Fatalf("SetRuleEnabled(true) unexpected: rule=%+v err=%v", resumed, err)
	}

	// Exceed quota -> disabled_reason=quota; SetRuleEnabled(true) must fail with ErrQuotaExceeded!
	mgr.ReconcileCycle(context.Background(), map[string]uint64{"4444": 2 * 1024 * 1024 * 1024}, nil, false)
	if mgr.Snapshot()[0].Enabled || mgr.Snapshot()[0].DisabledReason != "quota" {
		t.Fatalf("expected quota cutoff, got %+v", mgr.Snapshot()[0])
	}
	if _, err := mgr.SetRuleEnabled(context.Background(), rule.ID, true); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded when enabling over-quota rule, got %v", err)
	}
	// ResetRuleUsage re-enables a quota-blocked rule cleanly.
	if err := mgr.ResetRuleUsage(context.Background(), rule.ID); err != nil {
		t.Fatal(err)
	}
	if !mgr.Snapshot()[0].Enabled || mgr.Snapshot()[0].DisabledReason != "" {
		t.Fatalf("ResetRuleUsage did not recover quota-blocked rule: %+v", mgr.Snapshot()[0])
	}
}

// TestHelperRenderRulesJSON is invoked by CI to cross-check Go RenderConfig output
// against nft-forward.sh on identical rules.json without violating Go's internal package rule.
func TestHelperRenderRulesJSON(t *testing.T) {
	inPath := os.Getenv("NFT_TEST_RENDER_INPUT")
	if inPath == "" {
		t.Skip("helper test: set NFT_TEST_RENDER_INPUT to execute")
	}
	raw, err := os.ReadFile(inPath)
	if err != nil {
		t.Fatalf("read %s: %v", inPath, err)
	}
	var rules []ForwardRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("unmarshal %s: %v", inPath, err)
	}
	out := RenderConfig(rules)
	if outPath := os.Getenv("NFT_TEST_RENDER_OUTPUT"); outPath != "" {
		if err := os.WriteFile(outPath, out, 0600); err != nil {
			t.Fatalf("write %s: %v", outPath, err)
		}
		return
	}
	fmt.Print(string(out))
}
