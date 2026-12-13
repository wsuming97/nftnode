package nft

import (
	"context"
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
	ErrRuleNotFound = errors.New("规则不存在")
	ErrPortConflict = errors.New("端口已被占用")
)

type RuleInput struct {
	LocalPort  string  `json:"local_port"`
	RemoteAddr string  `json:"remote_addr"`
	RemotePort string  `json:"remote_port"`
	Note       string  `json:"note"`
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

// Manager manages nftables forwarding rules with split locks:
// - rulesMu (RWMutex): protects in-memory rules slice, lastCounterSnap, rulesGen, and dirty flag.
//   Never held across DNS network I/O or `nft` subprocess execution!
// - applyMu (Mutex): serializes write/apply operations so an older generation never overwrites a newer one.
type Manager struct {
	rulesMu         sync.RWMutex
	applyMu         sync.Mutex
	rules           []ForwardRule
	lastCounterSnap map[string]uint64
	rulesGen        uint64
	appliedGen      uint64
	dirty           bool

	configPath string
	rulesPath  string
	runner     CommandRunner
	dns        *DNSResolver
	nowFn      func() time.Time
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
		lastCounterSnap: make(map[string]uint64),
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

// Load reads rules.json from disk, migrating legacy unversioned records once without ever
// resurrecting intentionally disabled rules in SchemaVersion >= 2.
func (m *Manager) Load() error {
	dir := filepath.Dir(m.rulesPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("创建规则目录失败 %s: %w", dir, err)
	}

	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()

	var rawBytes []byte
	err := store.WithFileLock(m.rulesPath, func() error {
		var rerr error
		rawBytes, rerr = os.ReadFile(m.rulesPath)
		if rerr != nil {
			if os.IsNotExist(rerr) {
				m.rules = []ForwardRule{}
				return m.saveRulesFileLocked()
			}
			return rerr
		}
		return nil
	})
	if err != nil {
		return err
	}
	if rawBytes == nil {
		return nil
	}

	var loaded []ForwardRule
	if err := json.Unmarshal(rawBytes, &loaded); err != nil {
		return err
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
	}
	m.rules = loaded
	m.rulesGen++
	if changed {
		return m.saveRulesLocked()
	}
	return nil
}

// Snapshot returns a copy of all rules without blocking writers for long.
func (m *Manager) Snapshot() []ForwardRule {
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	return copyRules(m.rules)
}

func (m *Manager) Page(page, size int) ([]ForwardRule, int) {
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
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	for _, r := range m.rules {
		if r.LocalPort == port {
			return true
		}
	}
	return false
}

func (m *Manager) Stats() (totalRules, activeCount, suspended int, totalUsed uint64) {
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
	cp := copyRules(m.rules)
	for i := range cp {
		cp[i].Reachable = nil // never persist transient probe state
	}
	if err := store.SaveJSON(m.rulesPath, cp, 0600); err != nil {
		return err
	}
	m.dirty = false
	return nil
}

// sampleAndMergeCounters reads current forward-chain counters and records the latest
// sampled snapshot WITHOUT clearing lastCounterSnap; the snapshot is cleared ONLY after
// writeAndLoadNft succeeds and resets kernel counters to 0.
func (m *Manager) sampleAndMergeCounters(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := m.runner.Output(cctx, "nft", "-j", "list", "chain", "inet", "nft_forward", "forward")
	if err != nil {
		return
	}
	counterMap := ParseCounters(out)
	if len(counterMap) == 0 {
		return
	}
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	for i := range m.rules {
		lp := m.rules[i].LocalPort
		if cur, ok := counterMap[lp]; ok {
			prev := m.lastCounterSnap[lp]
			var delta uint64
			if cur >= prev {
				delta = cur - prev
			} else {
				delta = cur
			}
			if delta > 0 {
				m.rules[i].UsedBytes += delta
				m.dirty = true
			}
			m.lastCounterSnap[lp] = cur
		}
	}
}

// ApplyCurrent renders the latest rules generation, validates with `nft -c -f` on a temp file,
// atomically replaces configPath, and loads via `nft -f`. Never holds rulesMu during subprocess exec.
func (m *Manager) ApplyCurrent(ctx context.Context) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.applyCurrentUnderApplyMu(ctx, true)
}

func (m *Manager) applyCurrentUnderApplyMu(ctx context.Context, sampleFirst bool) error {
	if sampleFirst {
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
		m.rulesMu.Lock()
		if m.dirty {
			_ = m.saveRulesLocked()
		}
		m.rulesMu.Unlock()
		return err
	}

	m.rulesMu.Lock()
	if gen > m.appliedGen {
		m.appliedGen = gen
	}
	// Kernel table reload succeeded and reset kernel counters to 0.
	m.lastCounterSnap = make(map[string]uint64)
	if m.dirty {
		_ = m.saveRulesLocked()
	}
	m.rulesMu.Unlock()
	return nil
}

func (m *Manager) writeAndLoadNft(ctx context.Context, snap []ForwardRule) error {
	content := RenderConfig(snap)
	return store.WithFileLock(m.configPath, func() error {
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
func (m *Manager) AddRule(ctx context.Context, input RuleInput) (ForwardRule, error) {
	if !validation.ValidatePort(input.LocalPort) {
		return ForwardRule{}, fmt.Errorf("本机端口无效 (1-65535)")
	}
	if !validation.ValidatePort(input.RemotePort) {
		return ForwardRule{}, fmt.Errorf("目标端口无效 (1-65535)")
	}
	if !validation.ValidateAddress(input.RemoteAddr) {
		return ForwardRule{}, fmt.Errorf("目标地址无效，请输入合法的 IPv4/IPv6/域名")
	}
	if !validation.ValidateQuotaGB(input.QuotaGB) {
		return ForwardRule{}, fmt.Errorf("月配额必须为非负数值")
	}
	if !validation.ValidateResetDay(input.ResetDay) {
		return ForwardRule{}, fmt.Errorf("重置日必须在 0-31 之间")
	}

	// Pre-resolve domain outside locks.
	resolvedIP := ""
	cleanTarget := strings.Trim(input.RemoteAddr, "[]")
	if net.ParseIP(cleanTarget) == nil {
		if ip, err := m.dns.Resolve(ctx, cleanTarget, true); err == nil {
			resolvedIP = ip
		}
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	for _, r := range m.rules {
		if r.LocalPort == input.LocalPort {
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
		return ForwardRule{}, fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		m.rollback(ctx, backup)
		return ForwardRule{}, err
	}
	return newRule, nil
}

// BatchAddRules adds multiple rules in one atomic apply.
func (m *Manager) BatchAddRules(ctx context.Context, items []RuleInput) (int, []string, error) {
	// Pre-resolve unique domains outside locks.
	var domains []string
	for _, it := range items {
		t := strings.Trim(it.RemoteAddr, "[]")
		if validation.ValidateAddress(it.RemoteAddr) && net.ParseIP(t) == nil {
			domains = append(domains, t)
		}
	}
	resolved := m.dns.ResolveBatch(ctx, domains, true)

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	backup := copyRules(m.rules)
	added := 0
	failed := []string{}
	now := m.nowFn()

	for _, item := range items {
		if !validation.ValidatePort(item.LocalPort) {
			failed = append(failed, fmt.Sprintf("端口 %s 无效", item.LocalPort))
			continue
		}
		if !validation.ValidatePort(item.RemotePort) {
			failed = append(failed, fmt.Sprintf("目标端口 %s 无效", item.RemotePort))
			continue
		}
		if !validation.ValidateAddress(item.RemoteAddr) {
			failed = append(failed, fmt.Sprintf("地址 %s 无效", item.RemoteAddr))
			continue
		}
		if !validation.ValidateQuotaGB(item.QuotaGB) || !validation.ValidateResetDay(item.ResetDay) {
			failed = append(failed, fmt.Sprintf("端口 %s 配额或重置日无效", item.LocalPort))
			continue
		}
		exists := false
		for _, r := range m.rules {
			if r.LocalPort == item.LocalPort {
				exists = true
				break
			}
		}
		if exists {
			failed = append(failed, fmt.Sprintf("端口 %s 已存在", item.LocalPort))
			continue
		}

		resIP := ""
		t := strings.Trim(item.RemoteAddr, "[]")
		if r, ok := resolved[t]; ok && r.Err == nil {
			resIP = r.IP
		}
		m.rules = append(m.rules, ForwardRule{
			ID:             uuid.New().String()[:8],
			LocalPort:      item.LocalPort,
			RemoteAddr:     item.RemoteAddr,
			RemotePort:     item.RemotePort,
			Note:           item.Note,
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
		return 0, failed, fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		m.rollback(ctx, backup)
		return 0, failed, err
	}
	return added, failed, nil
}

// UpdateRule edits an existing rule; clears LastResolvedIP when RemoteAddr changes and avoids wiping
// existing usage when ResetDay is newly configured past the current day of month.
func (m *Manager) UpdateRule(ctx context.Context, id string, input RuleInput) error {
	if input.LocalPort != "" && !validation.ValidatePort(input.LocalPort) {
		return fmt.Errorf("本机端口无效 (1-65535)")
	}
	if input.RemotePort != "" && !validation.ValidatePort(input.RemotePort) {
		return fmt.Errorf("目标端口无效 (1-65535)")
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

	resolvedIP := ""
	cleanTarget := strings.Trim(input.RemoteAddr, "[]")
	if input.RemoteAddr != "" && net.ParseIP(cleanTarget) == nil {
		if ip, err := m.dns.Resolve(ctx, cleanTarget, false); err == nil {
			resolvedIP = ip
		}
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	if input.LocalPort != "" {
		for _, r := range m.rules {
			if r.ID != id && r.LocalPort == input.LocalPort {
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
		m.rollback(ctx, backup)
		return err
	}
	return nil
}

// DeleteRule removes a rule by ID and applies atomically.
func (m *Manager) DeleteRule(ctx context.Context, id string) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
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
		return fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		m.rollback(ctx, backup)
		return err
	}
	return nil
}

// ResetRuleUsage zeroes a rule's UsedBytes and re-enables forwarding, preserving other rules' counters.
func (m *Manager) ResetRuleUsage(ctx context.Context, id string) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
	backup := copyRules(m.rules)
	found := false
	for i := range m.rules {
		if m.rules[i].ID == id {
			m.rules[i].UsedBytes = 0
			m.rules[i].Enabled = true
			m.rules[i].DisabledReason = ""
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
		m.rollback(ctx, backup)
		return err
	}
	return nil
}

// UpdateQuota updates QuotaGB for a single rule.
func (m *Manager) UpdateQuota(ctx context.Context, id string, quotaGB float64) error {
	if !validation.ValidateQuotaGB(quotaGB) {
		return fmt.Errorf("月配额必须为非负数值")
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.sampleAndMergeCounters(ctx)

	m.rulesMu.Lock()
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
		return fmt.Errorf("保存规则失败: %w", err)
	}
	m.rulesMu.Unlock()

	if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
		m.rollback(ctx, backup)
		return err
	}
	return nil
}

func (m *Manager) rollback(ctx context.Context, backup []ForwardRule) {
	m.rulesMu.Lock()
	m.rules = backup
	m.rulesGen++
	_ = m.saveRulesLocked()
	m.rulesMu.Unlock()
	if err := m.writeAndLoadNft(ctx, backup); err == nil {
		m.rulesMu.Lock()
		m.lastCounterSnap = make(map[string]uint64)
		m.rulesMu.Unlock()
	}
}

// ReconcileCycle executes one polling pass cleanly:
// 1. Reads counters & resolves all domain targets OUTSIDE rulesMu (zero reader blocking).
// 2. Applies deltas, DNS updates (re-checking rule.RemoteAddr == resolved domain), reachability,
//    billing resets, and quota checks under a short rulesMu.Lock().
// 3. Applies nftables changes under applyMu; only emits QuotaAlerts when apply succeeded!
// 4. Persists rules.json only when dirty (delta > 0 or config changed).
func (m *Manager) ReconcileCycle(ctx context.Context, counterMap map[string]uint64, reachMap map[string]bool, forwardBlocked bool) CycleOutcome {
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

	m.rulesMu.Lock()
	backup := copyRules(m.rules)
	now := m.nowFn()
	currentMonth := now.Format("2006-01")
	currentDay := now.Day()
	lastDayOfMonth := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, now.Location()).Day()

	changed := false
	outcome := CycleOutcome{TotalRules: len(m.rules)}
	var candidateAlerts []string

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

		// 2b. Traffic counter delta accumulation.
		var delta uint64
		if cur, ok := counterMap[m.rules[i].LocalPort]; ok {
			prev := m.lastCounterSnap[m.rules[i].LocalPort]
			if cur >= prev {
				delta = cur - prev
			} else {
				delta = cur
			}
			if delta > 0 {
				m.rules[i].UsedBytes += delta
				m.dirty = true
				outcome.ActiveTrafficCnt++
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
		if err := m.saveRulesLocked(); err != nil {
			m.rules = backup
			m.rulesMu.Unlock()
			outcome.ApplyErr = err
			return outcome
		}
		m.rulesMu.Unlock()

		if err := m.applyCurrentUnderApplyMu(ctx, false); err != nil {
			log.Printf("[nft] 轮询应用规则失败，已回滚: %v", err)
			m.rollback(ctx, backup)
			outcome.ApplyErr = err
			// Do NOT emit false quota alerts when apply failed and rolled back!
			return outcome
		}

		outcome.Applied = true
		outcome.QuotaAlerts = candidateAlerts
		return outcome
	}

	// Only write rules.json when dirty (delta > 0), eliminating 1,440 idle writes/day.
	if m.dirty {
		_ = m.saveRulesLocked()
	}
	m.lastCounterSnap = counterMap
	m.rulesMu.Unlock()
	return outcome
}
