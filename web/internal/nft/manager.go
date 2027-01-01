package nft

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"nftables-forward/web/internal/store"
	"nftables-forward/web/internal/validation"
)

var (
	ErrRuleNotFound      = errors.New("规则不存在")
	ErrPortConflict      = errors.New("端口已被占用")
	ErrQuotaExceeded     = errors.New("流量已超额，请先重置流量或调高配额后再启用")
	ErrEngineUninstalled = errors.New("nftables 转发引擎已卸载，请先通过脚本菜单重新安装后再操作")
)

type RuleInput struct {
	LocalPort  string  `json:"local_port"`
	RemoteAddr string  `json:"remote_addr"`
	RemotePort string  `json:"remote_port"`
	Note       string  `json:"note"`
	Group      *string `json:"group,omitempty"`
	QuotaGB    float64 `json:"quota_gb"`
	ResetDay   int     `json:"reset_day"`
}

type CycleOutcome struct {
	QuotaAlerts       []string
	ActiveTrafficCnt  int
	ReachableCnt      int
	TotalRules        int
	Applied           bool
	ApplyErr          error
}

const counterSnapVersion = 1

// CounterSnapState persists the kernel counter baseline with a two-phase commit marker
// so rules.json and counter_snap.json recover consistently after crashes or partial writes.
type CounterSnapState struct {
	Version         int                    `json:"version"`
	CommitSeq       uint64                 `json:"commit_seq"`
	State           string                 `json:"state"` // "committed" | "pending"
	Counters        map[string]RuleCounter `json:"counters"`
	RulesTotals     map[string]uint64      `json:"rules_totals,omitempty"`
	PendingCounters map[string]RuleCounter `json:"pending_counters,omitempty"`
	PendingTotals   map[string]uint64      `json:"pending_totals,omitempty"`
}

// Manager manages nftables forwarding rules with split locks:
// - portMu (optional shared outer mutex): coordinates cross-engine port checks and writes.
// - applyMu (Mutex): serializes write/apply operations so an older generation never overwrites a newer one.
// - rulesMu (RWMutex, leaf lock): protects in-memory rules slice, lastCounterSnap, rulesGen, and dirty flag.
//   Never held across DNS network I/O, external engine checks, or `nft` subprocess execution!
type Manager struct {
	portMu          *sync.Mutex
	rulesMu         sync.RWMutex
	applyMu         sync.Mutex
	rules           []ForwardRule
	lastCounterSnap map[string]RuleCounter
	persistedSnap   map[string]RuleCounter
	persistedTotals map[string]uint64
	commitSeq       uint64
	snapLoaded      bool
	rulesGen        uint64
	appliedGen      uint64
	dirty           bool

	diskExists     bool
	diskHash       [32]byte
	diskModTime    time.Time
	diskSize       int64
	wasUninstalled bool

	configPath       string
	rulesPath        string
	runner           CommandRunner
	dns              *DNSResolver
	nowFn            func() time.Time
	onTrafficDelta   func(now time.Time, perRule map[string]uint64)
	externalPortUsed func(port string) bool
	persistStepHook  func(step string) error // test-only fault injection ("prepare"|"rules"|"commit")
}

func NewManager(configPath, rulesPath string, runner CommandRunner, dns *DNSResolver) *Manager {
	if runner == nil {
		runner = ExecRunner{}
	}
	if dns == nil {
		dns = NewDNSResolver(30*time.Second, 3*time.Second, 16, nil)
	}
	return &Manager{
		rules:           []ForwardRule{},
		lastCounterSnap: make(map[string]RuleCounter),
		persistedSnap:   make(map[string]RuleCounter),
		persistedTotals: make(map[string]uint64),
		configPath:      configPath,
		rulesPath:       rulesPath,
		runner:          runner,
		dns:             dns,
		nowFn:           time.Now,
	}
}

func (m *Manager) SetNowFunc(fn func() time.Time) {
	m.rulesMu.Lock()
	m.nowFn = fn
	m.rulesMu.Unlock()
}

// SetTrafficDeltaHook registers an optional callback invoked with per-rule positive
// byte deltas whenever counters are sampled (both periodic ticks and pre-reload flushes).
func (m *Manager) SetTrafficDeltaHook(fn func(now time.Time, perRule map[string]uint64)) {
	m.rulesMu.Lock()
	m.onTrafficDelta = fn
	m.rulesMu.Unlock()
}

// SetExternalPortChecker registers an optional cross-engine port conflict predicate (e.g. Realm listen ports).
func (m *Manager) SetExternalPortChecker(fn func(port string) bool) {
	m.rulesMu.Lock()
	m.externalPortUsed = fn
	m.rulesMu.Unlock()
}

// SetPortCoordLock attaches a shared outer mutex coordinating cross-engine port checks and writes.
func (m *Manager) SetPortCoordLock(mu *sync.Mutex) {
	m.portMu = mu
}

func (m *Manager) lockPortCoord() func() {
	if m.portMu == nil {
		return func() {}
	}
	m.portMu.Lock()
	return m.portMu.Unlock
}

// UninstalledMarkerPath returns the sentinel file path created by uninstall_nftables.
func (m *Manager) UninstalledMarkerPath() string {
	return filepath.Join(filepath.Dir(m.rulesPath), ".nft-uninstalled")
}

// IsUninstalled reports whether nftables forwarding was explicitly uninstalled via script.
func (m *Manager) IsUninstalled() bool {
	_, err := os.Stat(m.UninstalledMarkerPath())
	return err == nil
}

func (m *Manager) recordDiskStateLocked(raw []byte) {
	m.diskExists = true
	m.diskHash = sha256.Sum256(raw)
	if info, err := os.Stat(m.rulesPath); err == nil {
		m.diskModTime = info.ModTime()
		m.diskSize = info.Size()
	}
}

func (m *Manager) clearDiskStateLocked() {
	m.diskExists = false
	m.diskHash = [32]byte{}
	m.diskModTime = time.Time{}
	m.diskSize = 0
}

func normalizeLoadedRules(rawBytes []byte) ([]ForwardRule, bool, error) {
	var loaded []ForwardRule
	if err := json.Unmarshal(rawBytes, &loaded); err != nil {
		return nil, false, err
	}
	if loaded == nil {
		loaded = []ForwardRule{}
	}
	var rawFlags []struct {
		Enabled *bool `json:"enabled"`
	}
	_ = json.Unmarshal(rawBytes, &rawFlags)

	changed := false
	for i := range loaded {
		if loaded[i].SchemaVersion < CurrentSchemaVersion {
			var hasEnabled *bool
			if i < len(rawFlags) {
				hasEnabled = rawFlags[i].Enabled
			}
			// Legacy compatibility ONLY when the JSON object omitted `enabled` entirely (or null).
			if hasEnabled == nil {
				loaded[i].Enabled = true
			} else {
				loaded[i].Enabled = *hasEnabled
				if !loaded[i].Enabled && loaded[i].DisabledReason == "" {
					if loaded[i].QuotaGB > 0 && float64(loaded[i].UsedBytes) >= loaded[i].QuotaGB*1024*1024*1024 {
						loaded[i].DisabledReason = "quota"
					} else {
						loaded[i].DisabledReason = "manual"
					}
				}
			}
			loaded[i].SchemaVersion = CurrentSchemaVersion
			changed = true
		}
		if loaded[i].Enabled && loaded[i].DisabledReason != "" {
			loaded[i].DisabledReason = ""
			changed = true
		} else if !loaded[i].Enabled && loaded[i].DisabledReason == "" {
			if loaded[i].QuotaGB > 0 && float64(loaded[i].UsedBytes) >= loaded[i].QuotaGB*1024*1024*1024 {
				loaded[i].DisabledReason = "quota"
			} else {
				loaded[i].DisabledReason = "manual"
			}
			changed = true
		}
	}
	return loaded, changed, nil
}

// syncFromDiskLocked synchronizes in-memory rules and counter snapshot baseline with disk
// so external script DELETE/reinstall changes take effect immediately without resurrecting stale rules.
// Caller must hold rulesMu.Lock().
func (m *Manager) syncFromDiskLocked() error {
	uninstalled := m.IsUninstalled()
	if uninstalled {
		m.wasUninstalled = true
	}

	var rawBytes []byte
	var missing bool
	var modTime time.Time
	var size int64
	err := store.WithFileLock(m.rulesPath, func() error {
		var rerr error
		rawBytes, rerr = os.ReadFile(m.rulesPath)
		if rerr != nil {
			if os.IsNotExist(rerr) {
				missing = true
				return nil
			}
			return rerr
		}
		if info, serr := os.Stat(m.rulesPath); serr == nil {
			modTime = info.ModTime()
			size = info.Size()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if missing {
		if m.diskExists || m.wasUninstalled || uninstalled {
			m.rules = []ForwardRule{}
			m.lastCounterSnap = make(map[string]RuleCounter)
			m.persistedSnap = make(map[string]RuleCounter)
			m.persistedTotals = make(map[string]uint64)
			m.snapLoaded = false
			m.dirty = false
			m.clearDiskStateLocked()
			m.rulesGen++
		}
		if !uninstalled {
			m.wasUninstalled = false
		}
		return nil
	}

	sum := sha256.Sum256(rawBytes)
	if !m.diskExists || sum != m.diskHash || m.wasUninstalled {
		loaded, _, err := normalizeLoadedRules(rawBytes)
		if err != nil {
			return err
		}
		m.rules = loaded
		m.rulesGen++
		m.dirty = false
		m.persistedTotals = rulesTotalsMap(m.rules)
		m.diskExists = true
		m.diskHash = sum
		m.diskModTime = modTime
		m.diskSize = size
		m.loadCounterSnapLocked()
	}
	if !uninstalled {
		m.wasUninstalled = false
	}
	return nil
}

func (m *Manager) syncForRead() {
	uninstalled := m.IsUninstalled()
	info, statErr := os.Stat(m.rulesPath)

	m.rulesMu.RLock()
	needSync := false
	switch {
	case uninstalled != m.wasUninstalled:
		needSync = true
	case os.IsNotExist(statErr):
		needSync = m.diskExists
	case statErr == nil:
		needSync = !m.diskExists || info.Size() != m.diskSize || !info.ModTime().Equal(m.diskModTime)
	}
	m.rulesMu.RUnlock()

	if needSync {
		m.rulesMu.Lock()
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
	}
}

// Load reads rules.json from disk, migrating legacy unversioned records once without ever
// resurrecting intentionally disabled rules in SchemaVersion >= 2.
func (m *Manager) Load() error {
	dir := filepath.Dir(m.rulesPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("创建规则目录失败 %s: %w", dir, err)
	}

	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()

	uninstalled := m.IsUninstalled()
	if uninstalled {
		m.wasUninstalled = true
	}

	var rawBytes []byte
	var modTime time.Time
	var size int64
	err := store.WithFileLock(m.rulesPath, func() error {
		var rerr error
		rawBytes, rerr = os.ReadFile(m.rulesPath)
		if rerr != nil {
			if os.IsNotExist(rerr) {
				m.rules = []ForwardRule{}
				m.clearDiskStateLocked()
				if m.IsUninstalled() {
					return nil
				}
				return m.saveRulesFileLocked()
			}
			return rerr
		}
		if info, serr := os.Stat(m.rulesPath); serr == nil {
			modTime = info.ModTime()
			size = info.Size()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if rawBytes == nil {
		return nil
	}

	loaded, changed, err := normalizeLoadedRules(rawBytes)
	if err != nil {
		return err
	}
	m.rules = loaded
	m.rulesGen++
	m.persistedTotals = rulesTotalsMap(m.rules)
	m.diskExists = true
	m.diskHash = sha256.Sum256(rawBytes)
	m.diskModTime = modTime
	m.diskSize = size
	if !uninstalled {
		m.wasUninstalled = false
	}
	m.loadCounterSnapLocked()
	if changed && !m.IsUninstalled() {
		return m.saveRulesLocked()
	}
	return nil
}

func (m *Manager) counterSnapPath() string {
	return filepath.Join(filepath.Dir(m.rulesPath), "counter_snap.json")
}

func cloneCounterMap(src map[string]RuleCounter) map[string]RuleCounter {
	cp := make(map[string]RuleCounter, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

func rulesTotalsMap(rules []ForwardRule) map[string]uint64 {
	res := make(map[string]uint64, len(rules))
	for _, r := range rules {
		res[r.LocalPort] = r.UsedBytes
	}
	return res
}

func cloneTotalsMap(src map[string]uint64) map[string]uint64 {
	cp := make(map[string]uint64, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

func totalsEqual(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

// loadCounterSnapLocked restores the last persisted kernel counter baseline and reconciles
// any torn two-phase write ("pending" state) against the actual rules.json totals on disk.
// Backward-compatible with both missing files (v2.0.0) and legacy bare map[string]RuleCounter JSON.
func (m *Manager) loadCounterSnapLocked() {
	snapPath := m.counterSnapPath()
	var raw []byte
	err := store.WithFileLock(snapPath, func() error {
		var rerr error
		raw, rerr = os.ReadFile(snapPath)
		if os.IsNotExist(rerr) {
			raw = nil
			return nil
		}
		return rerr
	})
	if err != nil || len(raw) == 0 {
		m.lastCounterSnap = make(map[string]RuleCounter)
		m.persistedSnap = make(map[string]RuleCounter)
		m.snapLoaded = false
		return
	}

	var doc CounterSnapState
	if err := json.Unmarshal(raw, &doc); err == nil && doc.Version >= counterSnapVersion {
		baseCounters := cloneCounterMap(doc.Counters)
		m.commitSeq = doc.CommitSeq
		if doc.State == "pending" {
			actualTotals := rulesTotalsMap(m.rules)
			var recovered map[string]RuleCounter
			switch {
			case totalsEqual(actualTotals, doc.PendingTotals):
				// rules.json already reflects the pending write: roll forward to avoid double-counting.
				recovered = cloneCounterMap(doc.PendingCounters)
				m.commitSeq++
				log.Printf("[nft] 检测到未完成的流量提交 (seq=%d)，已按 rules.json 自动前滚基线", doc.CommitSeq)
			case totalsEqual(actualTotals, doc.RulesTotals):
				// rules.json still has pre-write totals: roll back to avoid losing traffic.
				recovered = baseCounters
				log.Printf("[nft] 检测到未完成的流量提交 (seq=%d)，已回滚至提交前基线", doc.CommitSeq)
			default:
				// Mixed state (e.g., external rule edit): reconcile conservatively per port.
				recovered = make(map[string]RuleCounter, len(baseCounters)+len(doc.PendingCounters))
				for port, c := range baseCounters {
					recovered[port] = c
				}
				for port, pc := range doc.PendingCounters {
					act := actualTotals[port]
					pend := doc.PendingTotals[port]
					prev := doc.RulesTotals[port]
					if act >= pend && pend > prev {
						recovered[port] = pc
					}
				}
				m.commitSeq++
				log.Printf("[nft] 检测到混合状态的流量提交 (seq=%d)，已按端口保守恢复基线", doc.CommitSeq)
			}
			m.lastCounterSnap = recovered
			m.persistedSnap = cloneCounterMap(recovered)
			m.snapLoaded = true
			if !m.IsUninstalled() {
				if serr := m.saveCommittedSnapLocked(recovered); serr != nil && !errors.Is(serr, ErrEngineUninstalled) {
					log.Printf("[nft] 恢复后重写 counter_snap.json 失败: %v", serr)
				}
			}
			return
		}
		m.lastCounterSnap = baseCounters
		m.persistedSnap = cloneCounterMap(baseCounters)
		m.snapLoaded = true
		return
	}

	// Legacy fallback: bare map[string]RuleCounter format from earlier builds.
	var legacy map[string]RuleCounter
	if err := json.Unmarshal(raw, &legacy); err != nil {
		log.Printf("[nft] 解析 counter_snap.json 失败，重置基线: %v", err)
		m.lastCounterSnap = make(map[string]RuleCounter)
		m.persistedSnap = make(map[string]RuleCounter)
		m.snapLoaded = false
		return
	}
	if legacy == nil {
		legacy = make(map[string]RuleCounter)
	}
	m.lastCounterSnap = cloneCounterMap(legacy)
	m.persistedSnap = cloneCounterMap(legacy)
	m.snapLoaded = true
}

func (m *Manager) writeCounterSnapFile(doc CounterSnapState) error {
	snapPath := m.counterSnapPath()
	return store.WithFileLock(snapPath, func() error {
		if m.IsUninstalled() {
			return ErrEngineUninstalled
		}
		return store.SaveJSON(snapPath, doc, 0600)
	})
}

func (m *Manager) saveCommittedSnapLocked(snap map[string]RuleCounter) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	next := cloneCounterMap(snap)
	totals := cloneTotalsMap(m.persistedTotals)
	if totals == nil {
		totals = rulesTotalsMap(m.rules)
	}
	doc := CounterSnapState{
		Version:     counterSnapVersion,
		CommitSeq:   m.commitSeq,
		State:       "committed",
		Counters:    next,
		RulesTotals: totals,
	}
	if err := m.writeCounterSnapFile(doc); err != nil {
		return err
	}
	m.persistedSnap = cloneCounterMap(next)
	return nil
}

// persistRulesAndSnapLocked writes rules.json and counter_snap.json using a 3-step
// prepare -> rules -> commit protocol under rulesPath's file lock.
// Returns rulesCommitted=true if rules.json was durably updated on disk (even if step C failed),
// so callers know whether to keep or roll back in-memory state.
func (m *Manager) persistRulesAndSnapLocked(nextSnap map[string]RuleCounter) (rulesCommitted bool, err error) {
	prevSnap := cloneCounterMap(m.persistedSnap)
	prevTotals := cloneTotalsMap(m.persistedTotals)
	nextSnapCopy := cloneCounterMap(nextSnap)
	nextTotals := rulesTotalsMap(m.rules)
	hook := m.persistStepHook

	lockErr := store.WithFileLock(m.rulesPath, func() error {
		if m.IsUninstalled() {
			return ErrEngineUninstalled
		}
		// Step A: record durable "pending" intent in counter_snap.json before touching rules.json.
		if hook != nil {
			if herr := hook("prepare"); herr != nil {
				return fmt.Errorf("prepare counter_snap: %w", herr)
			}
		}
		pendingDoc := CounterSnapState{
			Version:         counterSnapVersion,
			CommitSeq:       m.commitSeq,
			State:           "pending",
			Counters:        prevSnap,
			RulesTotals:     prevTotals,
			PendingCounters: nextSnapCopy,
			PendingTotals:   nextTotals,
		}
		if perr := m.writeCounterSnapFile(pendingDoc); perr != nil {
			return fmt.Errorf("写入 pending counter_snap.json 失败: %w", perr)
		}

		// Step B: atomically persist rules.json.
		if hook != nil {
			if herr := hook("rules"); herr != nil {
				// Best-effort revert of pending marker back to previous committed state.
				_ = m.writeCounterSnapFile(CounterSnapState{
					Version:     counterSnapVersion,
					CommitSeq:   m.commitSeq,
					State:       "committed",
					Counters:    prevSnap,
					RulesTotals: prevTotals,
				})
				return fmt.Errorf("write rules.json: %w", herr)
			}
		}
		if rerr := m.saveRulesFileLocked(); rerr != nil {
			_ = m.writeCounterSnapFile(CounterSnapState{
				Version:     counterSnapVersion,
				CommitSeq:   m.commitSeq,
				State:       "committed",
				Counters:    prevSnap,
				RulesTotals: prevTotals,
			})
			return fmt.Errorf("写入 rules.json 失败: %w", rerr)
		}
		rulesCommitted = true

		// Step C: finalize counter_snap.json to "committed" with incremented commit_seq.
		if hook != nil {
			if herr := hook("commit"); herr != nil {
				return fmt.Errorf("commit counter_snap: %w", herr)
			}
		}
		commitDoc := CounterSnapState{
			Version:     counterSnapVersion,
			CommitSeq:   m.commitSeq + 1,
			State:       "committed",
			Counters:    nextSnapCopy,
			RulesTotals: nextTotals,
		}
		if cerr := m.writeCounterSnapFile(commitDoc); cerr != nil {
			return fmt.Errorf("提交 counter_snap.json 失败: %w", cerr)
		}
		return nil
	})

	if lockErr != nil {
		if rulesCommitted {
			// rules.json is already durable and pending marker is on disk for next Load() roll-forward.
			m.lastCounterSnap = cloneCounterMap(nextSnapCopy)
			m.snapLoaded = true
			log.Printf("[nft] rules.json 已写入但提交 counter_snap.json 失败（重启将自动前滚）: %v", lockErr)
		}
		return rulesCommitted, lockErr
	}

	m.commitSeq++
	m.lastCounterSnap = cloneCounterMap(nextSnapCopy)
	m.persistedSnap = cloneCounterMap(nextSnapCopy)
	m.persistedTotals = cloneTotalsMap(nextTotals)
	m.snapLoaded = true
	return true, nil
}

// Snapshot returns a copy of all rules without blocking writers for long.
func (m *Manager) Snapshot() []ForwardRule {
	m.syncForRead()
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	return copyRules(m.rules)
}

func (m *Manager) Page(page, size int) ([]ForwardRule, int) {
	m.syncForRead()
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	total := len(m.rules)
	start := (page - 1) * size
	end := start + size
	if start >= total {
		start = total
	}
	if end > total {
		end = total
	}
	cp := make([]ForwardRule, end-start)
	copy(cp, m.rules[start:end])
	return cp, total
}

func (m *Manager) HasLocalPort(port string) bool {
	m.syncForRead()
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	for _, r := range m.rules {
		if validation.PortsEqual(r.LocalPort, port) {
			return true
		}
	}
	return false
}

func (m *Manager) Stats() (totalRules, activeCount, suspended int, totalUsed uint64) {
	m.syncForRead()
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	totalRules = len(m.rules)
	for _, r := range m.rules {
		totalUsed += r.UsedBytes
		if r.Enabled {
			activeCount++
		} else {
			suspended++
		}
	}
	return
}

func copyRules(src []ForwardRule) []ForwardRule {
	cp := make([]ForwardRule, len(src))
	copy(cp, src)
	return cp
}

// saveRulesLocked persists rules.json atomically under cross-process WithFileLock;
// caller must hold rulesMu.Lock() (or applyMu+rulesMu).
func (m *Manager) saveRulesLocked() error {
	return store.WithFileLock(m.rulesPath, func() error {
		return m.saveRulesFileLocked()
	})
}

func (m *Manager) saveRulesFileLocked() error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	cp := copyRules(m.rules)
	for i := range cp {
		cp[i].Reachable = nil // never persist transient probe state
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := store.AtomicWriteFile(m.rulesPath, data, 0600, false); err != nil {
		return err
	}
	m.dirty = false
	m.persistedTotals = rulesTotalsMap(m.rules)
	m.recordDiskStateLocked(data)
	return nil
}

// computeCounterDelta computes per-rule traffic deltas from consecutive kernel counter snapshots.
// For hourly history (hourlyDelta), a counter drop (cur < prev) is strictly treated as 0 so
// resets never cause underflow or phantom spikes.
func computeCounterDelta(cur, prev RuleCounter) (usedDelta, upDelta, downDelta, hourlyDelta uint64) {
	if cur.HasDir {
		var hourlyUp, hourlyDown uint64
		if cur.Up >= prev.Up {
			upDelta = cur.Up - prev.Up
			hourlyUp = upDelta
		} else {
			upDelta = cur.Up
		}
		if cur.Down >= prev.Down {
			downDelta = cur.Down - prev.Down
			hourlyDown = downDelta
		} else {
			downDelta = cur.Down
		}
		usedDelta = upDelta + downDelta
		hourlyDelta = hourlyUp + hourlyDown
		return
	}
	if cur.Total >= prev.Total {
		usedDelta = cur.Total - prev.Total
		hourlyDelta = usedDelta
	} else {
		usedDelta = cur.Total
	}
	return
}

// sampleAndMergeCounters reads current forward-chain counters and records the latest
// sampled snapshot WITHOUT clearing lastCounterSnap; the snapshot is cleared ONLY after
// writeAndLoadNft succeeds and resets kernel counters to 0.
func (m *Manager) sampleAndMergeCounters(ctx context.Context) {
	now, hourlyDeltas, hook := m.sampleAndMergeCountersDeferred(ctx)
	if hook != nil && len(hourlyDeltas) > 0 {
		hook(now, hourlyDeltas)
	}
}

// sampleAndMergeCountersDeferred reads current forward-chain counters and merges deltas into
// memory WITHOUT invoking the hourly traffic hook, allowing transactional callers (like
// FlushCounters) to fire the hook only after rules.json is durably persisted.
func (m *Manager) sampleAndMergeCountersDeferred(ctx context.Context) (time.Time, map[string]uint64, func(time.Time, map[string]uint64)) {
	if m.IsUninstalled() {
		return time.Time{}, nil, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := m.runner.Output(cctx, "nft", "-j", "list", "chain", "inet", "nft_forward", "forward")
	if err != nil {
		return time.Time{}, nil, nil
	}
	counterMap := ParseDirectionalCounters(out)
	if len(counterMap) == 0 {
		return time.Time{}, nil, nil
	}
	m.rulesMu.Lock()
	now := m.nowFn()
	hook := m.onTrafficDelta
	var hourlyDeltas map[string]uint64
	for i := range m.rules {
		lp := m.rules[i].LocalPort
		if cur, ok := counterMap[lp]; ok {
			// On first upgrade from v2.0.0 (no counter_snap.json yet), a legacy single-counter
			// value for a rule with existing UsedBytes is treated as the already-accounted baseline
			// to prevent double-counting historical kernel counters on startup reload.
			prev, hasPrev := m.lastCounterSnap[lp]
			if !m.snapLoaded && !hasPrev && !cur.HasDir && m.rules[i].UsedBytes > 0 {
				m.lastCounterSnap[lp] = cur
				continue
			}
			usedDelta, upDelta, downDelta, hourlyDelta := computeCounterDelta(cur, prev)
			if usedDelta > 0 {
				m.rules[i].UsedBytes += usedDelta
				m.rules[i].BytesUp += upDelta
				m.rules[i].BytesDown += downDelta
				m.dirty = true
			}
			if hourlyDelta > 0 && hook != nil {
				if hourlyDeltas == nil {
					hourlyDeltas = make(map[string]uint64)
				}
				hourlyDeltas[m.rules[i].ID] += hourlyDelta
			}
			m.lastCounterSnap[lp] = cur
		}
	}
	m.rulesMu.Unlock()
	return now, hourlyDeltas, hook
}

// FlushCounters samples current kernel counters, persists rules.json + counter_snap.json
// consistently via two-phase commit without reloading nftables, and invokes the hourly
// traffic hook ONLY after rules.json has been durably written.
func (m *Manager) FlushCounters(ctx context.Context) error {
	if m.IsUninstalled() {
		m.rulesMu.Lock()
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if m.IsUninstalled() {
		m.rulesMu.Lock()
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return err
	}
	backupRules := copyRules(m.rules)
	prevSnap := cloneCounterMap(m.lastCounterSnap)
	prevDirty := m.dirty
	prevSnapLoaded := m.snapLoaded
	m.rulesMu.Unlock()

	now, hourlyDeltas, hook := m.sampleAndMergeCountersDeferred(ctx)

	m.rulesMu.Lock()
	if m.IsUninstalled() {
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	if m.dirty {
		rulesCommitted, err := m.persistRulesAndSnapLocked(m.lastCounterSnap)
		if err != nil && !rulesCommitted {
			m.rules = backupRules
			m.lastCounterSnap = prevSnap
			m.dirty = prevDirty
			m.snapLoaded = prevSnapLoaded
			m.rulesMu.Unlock()
			return err
		}
		m.rulesMu.Unlock()
		if hook != nil && len(hourlyDeltas) > 0 {
			hook(now, hourlyDeltas)
		}
		return err
	}
	var err error
	if len(m.lastCounterSnap) > 0 || !m.snapLoaded {
		m.snapLoaded = true
		err = m.saveCommittedSnapLocked(m.lastCounterSnap)
	}
	m.rulesMu.Unlock()
	return err
}

// ClearCounterSnap zeroes and persists the counter baseline after the nft_forward table is deleted.
func (m *Manager) ClearCounterSnap() {
	m.rulesMu.Lock()
	empty := make(map[string]RuleCounter)
	m.lastCounterSnap = empty
	m.persistedSnap = make(map[string]RuleCounter)
	if m.IsUninstalled() {
		m.snapLoaded = false
		m.rulesMu.Unlock()
		return
	}
	m.snapLoaded = true
	if err := m.saveCommittedSnapLocked(empty); err != nil && !errors.Is(err, ErrEngineUninstalled) {
		log.Printf("[nft] 清空 counter_snap.json 失败: %v", err)
	}
	m.rulesMu.Unlock()
}

// ApplyCurrent renders the latest rules generation, validates with `nft -c -f` on a temp file,
// atomically replaces configPath, and loads via `nft -f`. Never holds rulesMu during subprocess exec.
func (m *Manager) ApplyCurrent(ctx context.Context) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.applyCurrentUnderApplyMu(ctx, true)
}

func (m *Manager) applyCurrentUnderApplyMu(ctx context.Context, sampleFirst bool) error {
	if m.IsUninstalled() {
		m.rulesMu.Lock()
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	if sampleFirst {
		m.rulesMu.Lock()
		if err := m.syncFromDiskLocked(); err != nil {
			m.rulesMu.Unlock()
			return err
		}
		m.rulesMu.Unlock()
		m.sampleAndMergeCounters(ctx)
	}

	// Resolve any enabled domain rules that have no cached IP yet OUTSIDE rulesMu.
	m.rulesMu.RLock()
	var needResolve []string
	for _, r := range m.rules {
		if !r.Enabled {
			continue
		}
		target := strings.Trim(r.RemoteAddr, "[]")
		if net.ParseIP(target) == nil && (r.LastResolvedIP == "" || net.ParseIP(r.LastResolvedIP) == nil) {
			needResolve = append(needResolve, target)
		}
	}
	m.rulesMu.RUnlock()

	if len(needResolve) > 0 {
		resMap := m.dns.ResolveBatch(ctx, needResolve, true)
		m.rulesMu.Lock()
		if m.IsUninstalled() {
			_ = m.syncFromDiskLocked()
			m.rulesMu.Unlock()
			return ErrEngineUninstalled
		}
		for i := range m.rules {
			target := strings.Trim(m.rules[i].RemoteAddr, "[]")
			if res, ok := resMap[target]; ok && res.Err == nil && res.IP != "" {
				if m.rules[i].LastResolvedIP != res.IP {
					m.rules[i].LastResolvedIP = res.IP
					m.rulesGen++
					m.dirty = true
				}
			}
		}
		if m.dirty {
			_ = m.saveRulesLocked()
		}
		m.rulesMu.Unlock()
	}

	m.rulesMu.RLock()
	snap := copyRules(m.rules)
	gen := m.rulesGen
	m.rulesMu.RUnlock()

	if err := m.writeAndLoadNft(ctx, snap); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rulesMu.Lock()
			if m.dirty && !m.IsUninstalled() {
				_ = m.saveRulesLocked()
			}
			m.rulesMu.Unlock()
		}
		return err
	}

	m.rulesMu.Lock()
	if m.IsUninstalled() {
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	if gen > m.appliedGen {
		m.appliedGen = gen
	}
	// Kernel table reload succeeded and reset kernel counters to 0.
	emptySnap := make(map[string]RuleCounter)
	if m.dirty {
		if rulesCommitted, perr := m.persistRulesAndSnapLocked(emptySnap); perr != nil && !errors.Is(perr, ErrEngineUninstalled) {
			log.Printf("[nft] 重载后持久化规则与基线失败 (rulesCommitted=%v): %v", rulesCommitted, perr)
		}
	} else if serr := m.saveCommittedSnapLocked(emptySnap); serr != nil && !errors.Is(serr, ErrEngineUninstalled) {
		log.Printf("[nft] 重载后写入 counter_snap.json 失败: %v", serr)
	}
	m.lastCounterSnap = emptySnap
	m.snapLoaded = true
	m.rulesMu.Unlock()
	return nil
}

func (m *Manager) writeAndLoadNft(ctx context.Context, snap []ForwardRule) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	content := RenderConfig(snap)
	return store.WithFileLock(m.configPath, func() error {
		if m.IsUninstalled() {
			return ErrEngineUninstalled
		}
		dir := filepath.Dir(m.configPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("创建配置目录失败 %s: %w", dir, err)
		}

		// Pre-check syntax with `nft -c -f <tmp>` before replacing live configPath.
		tmpFile, err := os.CreateTemp(dir, ".nft-check-*.nft")
		if err != nil {
			return fmt.Errorf("创建临时校验文件失败: %w", err)
		}
		tmpPath := tmpFile.Name()
		if _, err := tmpFile.Write(content); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return fmt.Errorf("写入临时配置失败: %w", err)
		}
		_ = tmpFile.Close()

		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		checkOut, checkErr := m.runner.CombinedOutput(cctx, "nft", "-c", "-f", tmpPath)
		cancel()
		_ = os.Remove(tmpPath)
		if checkErr != nil {
			return fmt.Errorf("nft 语法预检失败: %s - %w", strings.TrimSpace(string(checkOut)), checkErr)
		}

		if err := store.AtomicWriteFile(m.configPath, content, 0644, false); err != nil {
			return fmt.Errorf("写入配置失败: %w", err)
		}

		lctx, lcancel := context.WithTimeout(ctx, 10*time.Second)
		defer lcancel()
		out, err := m.runner.CombinedOutput(lctx, "nft", "-f", m.configPath)
		if err != nil {
			return fmt.Errorf("应用规则失败: %s - %w", strings.TrimSpace(string(out)), err)
		}
		return nil
	})
}

// initialLastResetTime prevents a newly configured ResetDay (when today >= effectiveDay)
// from wiping existing traffic during the current billing month.
func initialLastResetTime(now time.Time, resetDay int) string {
	if resetDay <= 0 {
		return ""
	}
	lastDay := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, now.Location()).Day()
	eff := resetDay
	if eff > lastDay {
		eff = lastDay
	}
	if now.Day() >= eff {
		return now.Format("2006-01")
	}
	return ""
}

// AddRule validates, adds, persists, and applies a single forwarding rule with rollback on failure.
// Strict lock order: portMu -> applyMu -> (externalPortUsed outside rulesMu) -> rulesMu.
func (m *Manager) AddRule(ctx context.Context, input RuleInput) (ForwardRule, error) {
	if m.IsUninstalled() {
		return ForwardRule{}, ErrEngineUninstalled
	}
	normLocal, ok := validation.NormalizePort(input.LocalPort)
	if !ok {
		return ForwardRule{}, fmt.Errorf("本机端口无效 (1-65535)")
	}
	normRemote, ok := validation.NormalizePort(input.RemotePort)
	if !ok {
		return ForwardRule{}, fmt.Errorf("目标端口无效 (1-65535)")
	}
	input.LocalPort = normLocal
	input.RemotePort = normRemote
	if !validation.ValidateAddress(input.RemoteAddr) {
		return ForwardRule{}, fmt.Errorf("目标地址无效，请输入合法的 IPv4/IPv6/域名")
	}
	if !validation.ValidateQuotaGB(input.QuotaGB) {
		return ForwardRule{}, fmt.Errorf("月配额必须为非负数值")
	}
	if !validation.ValidateResetDay(input.ResetDay) {
		return ForwardRule{}, fmt.Errorf("重置日必须在 0-31 之间")
	}
	normGroup := ""
	if input.Group != nil {
		g, ok := validation.NormalizeGroup(*input.Group)
		if !ok {
			return ForwardRule{}, fmt.Errorf("分组名称无效：最多 32 个字符，仅允许中英文、数字、空格及 - _ .")
		}
		normGroup = g
	}

	// Pre-resolve domain outside locks.
	resolvedIP := ""
	cleanTarget := strings.Trim(input.RemoteAddr, "[]")
	if net.ParseIP(cleanTarget) == nil {
		if ip, err := m.dns.Resolve(ctx, cleanTarget, true); err == nil {
			resolvedIP = ip
		}
	}

	unlockPort := m.lockPortCoord()
	defer unlockPort()

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return ForwardRule{}, fmt.Errorf("读取规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ForwardRule{}, ErrEngineUninstalled
	}
	extCheck := m.externalPortUsed
	for _, r := range m.rules {
		if validation.PortsEqual(r.LocalPort, input.LocalPort) {
			m.rulesMu.Unlock()
			return ForwardRule{}, fmt.Errorf("%w: 端口 %s 已存在", ErrPortConflict, input.LocalPort)
		}
	}
	m.rulesMu.Unlock()

	if extCheck != nil && extCheck(input.LocalPort) {
		return ForwardRule{}, fmt.Errorf("%w: 本机端口 %s 已被 Realm 转发规则占用", ErrPortConflict, input.LocalPort)
	}

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ForwardRule{}, ErrEngineUninstalled
	}
	for _, r := range m.rules {
		if validation.PortsEqual(r.LocalPort, input.LocalPort) {
			m.rulesMu.Unlock()
			return ForwardRule{}, fmt.Errorf("%w: 端口 %s 已存在", ErrPortConflict, input.LocalPort)
		}
	}
	backup := copyRules(m.rules)
	newRule := ForwardRule{
		ID:             uuid.New().String()[:8],
		LocalPort:      input.LocalPort,
		RemoteAddr:     input.RemoteAddr,
		RemotePort:     input.RemotePort,
		Note:           input.Note,
		Group:          normGroup,
		QuotaGB:        input.QuotaGB,
		ResetDay:       input.ResetDay,
		LastResetTime:  initialLastResetTime(m.nowFn(), input.ResetDay),
		LastResolvedIP: resolvedIP,
		Enabled:        true,
		SchemaVersion:  CurrentSchemaVersion,
	}
	m.rules = append(m.rules, newRule)
	m.rulesGen++
	if err := m.saveRulesLocked(); err != nil {
		m.rules = backup
		m.rulesMu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return ForwardRule{}, ErrEngineUninstalled
		}
		return ForwardRule{}, fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rollback(ctx, backup)
		}
		return ForwardRule{}, err
	}
	return newRule, nil
}

// BatchAddRules adds multiple rules in one atomic apply.
// Strict lock order: portMu -> applyMu -> (externalPortUsed outside rulesMu) -> rulesMu.
func (m *Manager) BatchAddRules(ctx context.Context, items []RuleInput) (int, []string, error) {
	if m.IsUninstalled() {
		return 0, nil, ErrEngineUninstalled
	}
	// Pre-resolve unique domains outside locks.
	var domains []string
	for _, it := range items {
		t := strings.Trim(it.RemoteAddr, "[]")
		if validation.ValidateAddress(it.RemoteAddr) && net.ParseIP(t) == nil {
			domains = append(domains, t)
		}
	}
	resolved := m.dns.ResolveBatch(ctx, domains, true)

	unlockPort := m.lockPortCoord()
	defer unlockPort()

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return 0, nil, fmt.Errorf("读取规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return 0, nil, ErrEngineUninstalled
	}
	extCheck := m.externalPortUsed
	m.rulesMu.Unlock()

	// Check external engine ports strictly OUTSIDE rulesMu to eliminate lock-order inversion deadlocks.
	extOccupied := make(map[string]bool)
	if extCheck != nil {
		for _, item := range items {
			if normLP, ok := validation.NormalizePort(item.LocalPort); ok {
				if _, seen := extOccupied[normLP]; !seen {
					extOccupied[normLP] = extCheck(normLP)
				}
			}
		}
	}

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return 0, nil, ErrEngineUninstalled
	}
	backup := copyRules(m.rules)
	added := 0
	failed := []string{}
	now := m.nowFn()

	for _, item := range items {
		normLP, ok := validation.NormalizePort(item.LocalPort)
		if !ok {
			failed = append(failed, fmt.Sprintf("端口 %s 无效", item.LocalPort))
			continue
		}
		normRP, ok := validation.NormalizePort(item.RemotePort)
		if !ok {
			failed = append(failed, fmt.Sprintf("目标端口 %s 无效", item.RemotePort))
			continue
		}
		if !validation.ValidateAddress(item.RemoteAddr) {
			failed = append(failed, fmt.Sprintf("地址 %s 无效", item.RemoteAddr))
			continue
		}
		if !validation.ValidateQuotaGB(item.QuotaGB) || !validation.ValidateResetDay(item.ResetDay) {
			failed = append(failed, fmt.Sprintf("端口 %s 配额或重置日无效", normLP))
			continue
		}
		normGroup := ""
		if item.Group != nil {
			g, ok := validation.NormalizeGroup(*item.Group)
			if !ok {
				failed = append(failed, fmt.Sprintf("端口 %s 分组名称无效", normLP))
				continue
			}
			normGroup = g
		}
		exists := false
		for _, r := range m.rules {
			if validation.PortsEqual(r.LocalPort, normLP) {
				exists = true
				break
			}
		}
		if exists {
			failed = append(failed, fmt.Sprintf("端口 %s 已存在", normLP))
			continue
		}
		if extOccupied[normLP] {
			failed = append(failed, fmt.Sprintf("端口 %s 已被 Realm 转发规则占用", normLP))
			continue
		}

		resIP := ""
		t := strings.Trim(item.RemoteAddr, "[]")
		if r, ok := resolved[t]; ok && r.Err == nil {
			resIP = r.IP
		}
		m.rules = append(m.rules, ForwardRule{
			ID:             uuid.New().String()[:8],
			LocalPort:      normLP,
			RemoteAddr:     item.RemoteAddr,
			RemotePort:     normRP,
			Note:           item.Note,
			Group:          normGroup,
			QuotaGB:        item.QuotaGB,
			ResetDay:       item.ResetDay,
			LastResetTime:  initialLastResetTime(now, item.ResetDay),
			LastResolvedIP: resIP,
			Enabled:        true,
			SchemaVersion:  CurrentSchemaVersion,
		})
		added++
	}
	if added == 0 {
		m.rulesMu.Unlock()
		return 0, failed, nil
	}
	m.rulesGen++
	if err := m.saveRulesLocked(); err != nil {
		m.rules = backup
		m.rulesMu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return 0, failed, ErrEngineUninstalled
		}
		return 0, failed, fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rollback(ctx, backup)
		}
		return 0, failed, err
	}
	return added, failed, nil
}

// UpdateRule edits an existing rule; clears LastResolvedIP when RemoteAddr changes and avoids wiping
// existing usage when ResetDay is newly configured past the current day of month.
func (m *Manager) UpdateRule(ctx context.Context, id string, input RuleInput) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	if input.LocalPort != "" {
		normLP, ok := validation.NormalizePort(input.LocalPort)
		if !ok {
			return fmt.Errorf("本机端口无效 (1-65535)")
		}
		input.LocalPort = normLP
	}
	if input.RemotePort != "" {
		normRP, ok := validation.NormalizePort(input.RemotePort)
		if !ok {
			return fmt.Errorf("目标端口无效 (1-65535)")
		}
		input.RemotePort = normRP
	}
	if input.RemoteAddr != "" && !validation.ValidateAddress(input.RemoteAddr) {
		return fmt.Errorf("目标地址无效，请输入合法的 IPv4/IPv6/域名")
	}
	if !validation.ValidateQuotaGB(input.QuotaGB) {
		return fmt.Errorf("月配额必须为非负数值")
	}
	if !validation.ValidateResetDay(input.ResetDay) {
		return fmt.Errorf("重置日必须在 0-31 之间")
	}
	var normGroup string
	if input.Group != nil {
		g, ok := validation.NormalizeGroup(*input.Group)
		if !ok {
			return fmt.Errorf("分组名称无效：最多 32 个字符，仅允许中英文、数字、空格及 - _ .")
		}
		normGroup = g
	}

	resolvedIP := ""
	cleanTarget := strings.Trim(input.RemoteAddr, "[]")
	if input.RemoteAddr != "" && net.ParseIP(cleanTarget) == nil {
		if ip, err := m.dns.Resolve(ctx, cleanTarget, false); err == nil {
			resolvedIP = ip
		}
	}

	unlockPort := m.lockPortCoord()
	defer unlockPort()

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return fmt.Errorf("读取规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	extCheck := m.externalPortUsed
	m.rulesMu.Unlock()

	if input.LocalPort != "" && extCheck != nil && extCheck(input.LocalPort) {
		return fmt.Errorf("%w: 本机端口 %s 已被 Realm 转发规则占用", ErrPortConflict, input.LocalPort)
	}

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	if input.LocalPort != "" {
		for _, r := range m.rules {
			if r.ID != id && validation.PortsEqual(r.LocalPort, input.LocalPort) {
				m.rulesMu.Unlock()
				return fmt.Errorf("%w: 本机端口 %s 已被其他规则占用", ErrPortConflict, input.LocalPort)
			}
		}
	}

	backup := copyRules(m.rules)
	found := false
	now := m.nowFn()
	for i := range m.rules {
		if m.rules[i].ID == id {
			oldPort := m.rules[i].LocalPort
			if input.LocalPort != "" && input.LocalPort != oldPort {
				m.rules[i].LocalPort = input.LocalPort
			}
			if input.RemoteAddr != "" && input.RemoteAddr != m.rules[i].RemoteAddr {
				m.rules[i].RemoteAddr = input.RemoteAddr
				// Always invalidate stale DNS cache on RemoteAddr change.
				m.rules[i].LastResolvedIP = resolvedIP
			}
			if input.RemotePort != "" {
				m.rules[i].RemotePort = input.RemotePort
			}
			m.rules[i].Note = input.Note
			if input.Group != nil {
				m.rules[i].Group = normGroup
			}
			m.rules[i].QuotaGB = input.QuotaGB

			oldResetDay := m.rules[i].ResetDay
			m.rules[i].ResetDay = input.ResetDay
			if oldResetDay == 0 && input.ResetDay > 0 && m.rules[i].LastResetTime == "" {
				// Prevent newly configured ResetDay from wiping already accumulated traffic this month.
				m.rules[i].LastResetTime = initialLastResetTime(now, input.ResetDay)
			}

			// Re-enable if quota was raised/removed and rule was disabled due to quota (not manual).
			if !m.rules[i].Enabled && m.rules[i].DisabledReason != "manual" &&
				(m.rules[i].QuotaGB == 0 || float64(m.rules[i].UsedBytes) <= m.rules[i].QuotaGB*1024*1024*1024) {
				m.rules[i].Enabled = true
				m.rules[i].DisabledReason = ""
			}
			found = true
			break
		}
	}
	if !found {
		m.rulesMu.Unlock()
		return ErrRuleNotFound
	}
	m.rulesGen++
	if err := m.saveRulesLocked(); err != nil {
		m.rules = backup
		m.rulesMu.Unlock()
		return fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rollback(ctx, backup)
		}
		return err
	}
	return nil
}

// DeleteRule removes a rule by ID and applies atomically.
func (m *Manager) DeleteRule(ctx context.Context, id string) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	unlockPort := m.lockPortCoord()
	defer unlockPort()

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return fmt.Errorf("读取规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	backup := copyRules(m.rules)
	found := false
	for i, r := range m.rules {
		if r.ID == id {
			m.rules = append(m.rules[:i], m.rules[i+1:]...)
			found = true
			break
		}
	}
	if !found {
		m.rulesMu.Unlock()
		return ErrRuleNotFound
	}
	m.rulesGen++
	if err := m.saveRulesLocked(); err != nil {
		m.rules = backup
		m.rulesMu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return ErrEngineUninstalled
		}
		return fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rollback(ctx, backup)
		}
		return err
	}
	return nil
}

// SetRuleEnabled manually enables or pauses a forwarding rule without conflicting with
// automatic quota cutoff:
// - Pausing sets Enabled=false, DisabledReason="manual", skips prerouting, and drops in
//   forward via "paused_<port>" so both new and established TCP/UDP sessions stop immediately.
// - Enabling refuses with ErrQuotaExceeded if the rule is currently over its monthly quota.
func (m *Manager) SetRuleEnabled(ctx context.Context, id string, enabled bool) (ForwardRule, error) {
	if m.IsUninstalled() {
		return ForwardRule{}, ErrEngineUninstalled
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return ForwardRule{}, fmt.Errorf("读取规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ForwardRule{}, ErrEngineUninstalled
	}
	backup := copyRules(m.rules)
	idx := -1
	for i := range m.rules {
		if m.rules[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.rulesMu.Unlock()
		return ForwardRule{}, ErrRuleNotFound
	}

	if enabled {
		r := &m.rules[idx]
		if r.QuotaGB > 0 && float64(r.UsedBytes) >= r.QuotaGB*1024*1024*1024 {
			m.rulesMu.Unlock()
			return ForwardRule{}, ErrQuotaExceeded
		}
		if r.Enabled && r.DisabledReason == "" {
			cp := *r
			m.rulesMu.Unlock()
			return cp, nil
		}
		r.Enabled = true
		r.DisabledReason = ""
	} else {
		r := &m.rules[idx]
		if !r.Enabled && r.DisabledReason == "manual" {
			cp := *r
			m.rulesMu.Unlock()
			return cp, nil
		}
		r.Enabled = false
		r.DisabledReason = "manual"
	}

	updated := m.rules[idx]
	m.rulesGen++
	if err := m.saveRulesLocked(); err != nil {
		m.rules = backup
		m.rulesMu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return ForwardRule{}, ErrEngineUninstalled
		}
		return ForwardRule{}, fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rollback(ctx, backup)
		}
		return ForwardRule{}, err
	}
	return updated, nil
}

// ResetRuleUsage zeroes a rule's UsedBytes/BytesUp/BytesDown and re-enables quota-suspended forwarding
// while respecting manual pause state and preserving other rules' counters.
func (m *Manager) ResetRuleUsage(ctx context.Context, id string) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return fmt.Errorf("读取规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	backup := copyRules(m.rules)
	found := false
	for i := range m.rules {
		if m.rules[i].ID == id {
			m.rules[i].UsedBytes = 0
			m.rules[i].BytesUp = 0
			m.rules[i].BytesDown = 0
			if m.rules[i].DisabledReason != "manual" {
				m.rules[i].Enabled = true
				m.rules[i].DisabledReason = ""
			}
			found = true
			break
		}
	}
	if !found {
		m.rulesMu.Unlock()
		return ErrRuleNotFound
	}
	m.rulesGen++
	if err := m.saveRulesLocked(); err != nil {
		m.rules = backup
		m.rulesMu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return ErrEngineUninstalled
		}
		return fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rollback(ctx, backup)
		}
		return err
	}
	return nil
}

// UpdateQuota updates QuotaGB for a single rule.
func (m *Manager) UpdateQuota(ctx context.Context, id string, quotaGB float64) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	if !validation.ValidateQuotaGB(quotaGB) {
		return fmt.Errorf("月配额必须为非负数值")
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.rulesMu.Unlock()
		return fmt.Errorf("读取规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.rulesMu.Unlock()
		return ErrEngineUninstalled
	}
	backup := copyRules(m.rules)
	found := false
	for i := range m.rules {
		if m.rules[i].ID == id {
			m.rules[i].QuotaGB = quotaGB
			if !m.rules[i].Enabled && m.rules[i].DisabledReason != "manual" &&
				(quotaGB == 0 || float64(m.rules[i].UsedBytes) <= quotaGB*1024*1024*1024) {
				m.rules[i].Enabled = true
				m.rules[i].DisabledReason = ""
			}
			found = true
			break
		}
	}
	if !found {
		m.rulesMu.Unlock()
		return ErrRuleNotFound
	}
	m.rulesGen++
	if err := m.saveRulesLocked(); err != nil {
		m.rules = backup
		m.rulesMu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return ErrEngineUninstalled
		}
		return fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		if !errors.Is(err, ErrEngineUninstalled) {
			m.rollback(ctx, backup)
		}
		return err
	}
	return nil
}

func (m *Manager) rollback(ctx context.Context, backup []ForwardRule) {
	m.rulesMu.RLock()
	prevSnap := cloneCounterMap(m.lastCounterSnap)
	m.rulesMu.RUnlock()
	m.rollbackWithSnap(ctx, backup, prevSnap)
}

func (m *Manager) rollbackWithSnap(ctx context.Context, backup []ForwardRule, prevSnap map[string]RuleCounter) {
	if m.IsUninstalled() {
		m.rulesMu.Lock()
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		return
	}
	m.rulesMu.Lock()
	if m.IsUninstalled() {
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		return
	}
	m.rules = backup
	m.rulesGen++
	if rulesCommitted, err := m.persistRulesAndSnapLocked(prevSnap); err != nil {
		if errors.Is(err, ErrEngineUninstalled) {
			_ = m.syncFromDiskLocked()
			m.rulesMu.Unlock()
			return
		}
		log.Printf("[nft] 回滚保存 rules.json 与 counter_snap.json 失败 (rulesCommitted=%v): %v", rulesCommitted, err)
	}
	m.rulesMu.Unlock()
	if m.IsUninstalled() {
		return
	}
	if err := m.writeAndLoadNft(ctx, backup); err == nil {
		m.rulesMu.Lock()
		if m.IsUninstalled() {
			_ = m.syncFromDiskLocked()
			m.rulesMu.Unlock()
			return
		}
		empty := make(map[string]RuleCounter)
		m.lastCounterSnap = empty
		m.snapLoaded = true
		if serr := m.saveCommittedSnapLocked(empty); serr != nil && !errors.Is(serr, ErrEngineUninstalled) {
			log.Printf("[nft] 回滚后写入 counter_snap.json 失败: %v", serr)
		}
		m.rulesMu.Unlock()
	}
}

// ReconcileCycle executes one polling pass using legacy total-only counter maps.
func (m *Manager) ReconcileCycle(ctx context.Context, counterMap map[string]uint64, reachMap map[string]bool, forwardBlocked bool) CycleOutcome {
	dirMap := make(map[string]RuleCounter, len(counterMap))
	for port, total := range counterMap {
		dirMap[port] = RuleCounter{Total: total}
	}
	return m.ReconcileCycleDirectional(ctx, dirMap, reachMap, forwardBlocked)
}

// ReconcileCycleDirectional executes one polling pass cleanly with optional up/down breakdown:
// 1. Reads counters & resolves all domain targets OUTSIDE rulesMu (zero reader blocking).
// 2. Applies deltas, DNS updates (re-checking rule.RemoteAddr == resolved domain), reachability,
//    billing resets, and quota checks under a short rulesMu.Lock().
// 3. Applies nftables changes under applyMu; only emits QuotaAlerts when apply succeeded!
// 4. Persists rules.json only when dirty (delta > 0 or config changed) and notifies traffic hook.
func (m *Manager) ReconcileCycleDirectional(ctx context.Context, counterMap map[string]RuleCounter, reachMap map[string]bool, forwardBlocked bool) CycleOutcome {
	if m.IsUninstalled() {
		m.rulesMu.Lock()
		_ = m.syncFromDiskLocked()
		total := len(m.rules)
		m.rulesMu.Unlock()
		return CycleOutcome{TotalRules: total, ApplyErr: ErrEngineUninstalled}
	}

	// Step 1: Collect unique domains under RLock and resolve concurrently OUTSIDE lock.
	m.rulesMu.RLock()
	domainByRuleID := make(map[string]string)
	var domains []string
	for _, r := range m.rules {
		target := strings.Trim(r.RemoteAddr, "[]")
		if net.ParseIP(target) == nil && target != "" {
			domainByRuleID[r.ID] = target
			domains = append(domains, target)
		}
	}
	m.rulesMu.RUnlock()

	dnsResults := m.dns.ResolveBatch(ctx, domains, false)

	// Step 2: Merge state under applyMu + short rulesMu.Lock().
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if m.IsUninstalled() {
		m.rulesMu.Lock()
		_ = m.syncFromDiskLocked()
		total := len(m.rules)
		m.rulesMu.Unlock()
		return CycleOutcome{TotalRules: total, ApplyErr: ErrEngineUninstalled}
	}

	m.rulesMu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		total := len(m.rules)
		m.rulesMu.Unlock()
		return CycleOutcome{TotalRules: total, ApplyErr: err}
	}
	if m.IsUninstalled() {
		total := len(m.rules)
		m.rulesMu.Unlock()
		return CycleOutcome{TotalRules: total, ApplyErr: ErrEngineUninstalled}
	}
	backup := copyRules(m.rules)
	prevSnap := cloneCounterMap(m.lastCounterSnap)
	prevDirty := m.dirty
	now := m.nowFn()
	hook := m.onTrafficDelta
	currentMonth := now.Format("2006-01")
	currentDay := now.Day()
	lastDayOfMonth := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, now.Location()).Day()

	changed := false
	outcome := CycleOutcome{TotalRules: len(m.rules)}
	var candidateAlerts []string
	var hourlyDeltas map[string]uint64

	for i := range m.rules {
		// 2a. Apply DNS update ONLY if RemoteAddr has not been edited since snapshot.
		if origDomain, ok := domainByRuleID[m.rules[i].ID]; ok {
			currTarget := strings.Trim(m.rules[i].RemoteAddr, "[]")
			if currTarget == origDomain {
				if res, ok := dnsResults[origDomain]; ok && res.Err == nil && res.IP != "" {
					if m.rules[i].LastResolvedIP != res.IP {
						log.Printf("[DNS] 域名 %s 目标 IP 发生变更: %s -> %s", m.rules[i].RemoteAddr, m.rules[i].LastResolvedIP, res.IP)
						m.rules[i].LastResolvedIP = res.IP
						changed = true
						m.dirty = true
					}
				} else if ok && res.Err != nil {
					log.Printf("[DNS] 后台定时解析域名 %s 失败（沿用缓存 %s）: %v", m.rules[i].RemoteAddr, m.rules[i].LastResolvedIP, res.Err)
				}
			}
		}

		// 2b. Traffic counter delta accumulation (total + optional up/down).
		if cur, ok := counterMap[m.rules[i].LocalPort]; ok {
			prev := m.lastCounterSnap[m.rules[i].LocalPort]
			usedDelta, upDelta, downDelta, hourlyDelta := computeCounterDelta(cur, prev)
			if usedDelta > 0 {
				m.rules[i].UsedBytes += usedDelta
				m.rules[i].BytesUp += upDelta
				m.rules[i].BytesDown += downDelta
				m.dirty = true
				outcome.ActiveTrafficCnt++
			}
			if hourlyDelta > 0 && hook != nil {
				if hourlyDeltas == nil {
					hourlyDeltas = make(map[string]uint64)
				}
				hourlyDeltas[m.rules[i].ID] += hourlyDelta
			}
		}

		// 2c. Reachability status.
		if reachable, ok := reachMap[m.rules[i].ID]; ok {
			r := reachable && !forwardBlocked
			m.rules[i].Reachable = &r
			if r {
				outcome.ReachableCnt++
			}
		}

		// 2d. Billing cycle auto-reset (with short-month clamping).
		if m.rules[i].ResetDay > 0 && m.rules[i].LastResetTime != currentMonth {
			eff := m.rules[i].ResetDay
			if eff > lastDayOfMonth {
				eff = lastDayOfMonth
			}
			if currentDay >= eff {
				m.rules[i].UsedBytes = 0
				m.rules[i].BytesUp = 0
				m.rules[i].BytesDown = 0
				if m.rules[i].DisabledReason != "manual" {
					m.rules[i].Enabled = true
					m.rules[i].DisabledReason = ""
				}
				m.rules[i].LastResetTime = currentMonth
				changed = true
				m.dirty = true
				log.Printf("规则 %s (端口 %s) 账期重置，流量已清零（重置日:%d，实际触发日:%d）",
					m.rules[i].ID, m.rules[i].LocalPort, m.rules[i].ResetDay, currentDay)
			}
		}

		// 2e. Quota enforcement.
		if m.rules[i].QuotaGB > 0 && m.rules[i].Enabled {
			if float64(m.rules[i].UsedBytes) >= m.rules[i].QuotaGB*1024*1024*1024 {
				m.rules[i].Enabled = false
				m.rules[i].DisabledReason = "quota"
				changed = true
				m.dirty = true
				log.Printf("规则 %s (端口 %s) 流量超额，已封停", m.rules[i].ID, m.rules[i].LocalPort)
				note := strings.TrimSpace(m.rules[i].Note)
				if note == "" {
					note = "无备注"
				}
				candidateAlerts = append(candidateAlerts, fmt.Sprintf(
					"端口 %s（%s）已用 %.2f GB / 配额 %.2f GB",
					m.rules[i].LocalPort, note,
					float64(m.rules[i].UsedBytes)/(1024*1024*1024), m.rules[i].QuotaGB))
			}
		}
	}

	if changed {
		m.rulesGen++
		rulesCommitted, perr := m.persistRulesAndSnapLocked(counterMap)
		if perr != nil && !rulesCommitted {
			if errors.Is(perr, ErrEngineUninstalled) {
				_ = m.syncFromDiskLocked()
				m.rulesMu.Unlock()
				outcome.ApplyErr = ErrEngineUninstalled
				return outcome
			}
			m.rules = backup
			m.dirty = prevDirty
			m.rulesGen--
			m.rulesMu.Unlock()
			outcome.ApplyErr = perr
			return outcome
		}
		m.rulesMu.Unlock()

		if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
			if errors.Is(err, ErrEngineUninstalled) {
				outcome.ApplyErr = ErrEngineUninstalled
				return outcome
			}
			log.Printf("[nft] 轮询应用规则失败，已回滚: %v", err)
			m.rollbackWithSnap(ctx, backup, prevSnap)
			outcome.ApplyErr = err
			// Do NOT emit false quota alerts or hourly deltas when apply failed and rolled back!
			return outcome
		}

		outcome.Applied = true
		outcome.QuotaAlerts = candidateAlerts
		if hook != nil && len(hourlyDeltas) > 0 {
			hook(now, hourlyDeltas)
		}
		return outcome
	}

	// Only write rules.json when dirty (delta > 0), eliminating 1,440 idle writes/day.
	// Use two-phase commit so rules.json and counter_snap.json stay consistent across crashes.
	if m.dirty {
		rulesCommitted, perr := m.persistRulesAndSnapLocked(counterMap)
		if perr != nil {
			outcome.ApplyErr = perr
			if errors.Is(perr, ErrEngineUninstalled) {
				_ = m.syncFromDiskLocked()
				m.rulesMu.Unlock()
				return outcome
			}
			if !rulesCommitted {
				// Prepare or rules write failed: roll back in-memory state and suppress hourlyDeltas.
				m.rules = backup
				m.dirty = prevDirty
				m.rulesMu.Unlock()
				return outcome
			}
			// Step C failed after rules.json was written: keep hourlyDeltas (pending marker on disk).
			m.rulesMu.Unlock()
			if hook != nil && len(hourlyDeltas) > 0 {
				hook(now, hourlyDeltas)
			}
			return outcome
		}
		m.rulesMu.Unlock()
		if hook != nil && len(hourlyDeltas) > 0 {
			hook(now, hourlyDeltas)
		}
		return outcome
	}

	if m.IsUninstalled() {
		_ = m.syncFromDiskLocked()
		m.rulesMu.Unlock()
		outcome.ApplyErr = ErrEngineUninstalled
		return outcome
	}
	m.lastCounterSnap = cloneCounterMap(counterMap)
	m.snapLoaded = true
	m.rulesMu.Unlock()

	if hook != nil && len(hourlyDeltas) > 0 {
		hook(now, hourlyDeltas)
	}
	return outcome
}
