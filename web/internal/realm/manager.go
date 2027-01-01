package realm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/google/uuid"

	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/store"
	"nftables-forward/web/internal/validation"
)

var (
	ErrRuleNotFound      = errors.New("规则不存在")
	ErrPortConflict      = errors.New("端口已被占用")
	ErrEngineUninstalled = errors.New("Realm 转发引擎已卸载，请先通过脚本菜单重新安装后再操作")
)

type RealmRule struct {
	ID         string `json:"id"`
	ListenPort string `json:"listen_port"`
	Network    string `json:"network"` // "tcp+udp", "tcp", "udp"
	RemoteAddr string `json:"remote_addr"`
	RemotePort string `json:"remote_port"`
	Note       string `json:"note"`
	Enabled    bool   `json:"enabled"`
}

type realmTOMLNetwork struct {
	NoTCP  bool `toml:"no_tcp"`
	UseUDP bool `toml:"use_udp"`
}

type realmEndpointNetwork struct {
	NoTCP  *bool `toml:"no_tcp,omitempty"`
	UseUDP *bool `toml:"use_udp,omitempty"`
}

type realmEndpoint struct {
	Listen  string                `toml:"listen"`
	Remote  string                `toml:"remote"`
	Network *realmEndpointNetwork `toml:"network,omitempty"`
}

type realmTOMLDoc struct {
	Network   realmTOMLNetwork `toml:"network"`
	Endpoints []realmEndpoint  `toml:"endpoints,omitempty"`
}

// Manager manages Realm rules with its own independent mutex (never blocking nftables reads/writes).
// Lock order DAG: portMu (optional shared cross-engine coordinator) -> applyMu -> mu (leaf).
type Manager struct {
	portMu         *sync.Mutex
	mu             sync.RWMutex
	applyMu        sync.Mutex
	rules          []RealmRule
	configPath     string
	rulesPath      string
	runner         nft.CommandRunner
	diskExists     bool
	diskHash       [32]byte
	diskModTime    time.Time
	diskSize       int64
	wasUninstalled bool
}

func NewManager(configPath, rulesPath string, runner nft.CommandRunner) *Manager {
	if configPath == "" {
		configPath = "/etc/realm/config.toml"
	}
	if rulesPath == "" {
		rulesPath = "/root/.nft-forward/realm_rules.json"
	}
	if runner == nil {
		runner = nft.ExecRunner{}
	}
	return &Manager{
		rules:      []RealmRule{},
		configPath: configPath,
		rulesPath:  rulesPath,
		runner:     runner,
	}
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

// UninstalledMarkerPath returns the sentinel file path created by uninstall_realm.
func (m *Manager) UninstalledMarkerPath() string {
	return filepath.Join(filepath.Dir(m.rulesPath), ".realm-uninstalled")
}

// IsUninstalled reports whether Realm forwarding was explicitly uninstalled via script.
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

// syncFromDiskLocked refreshes in-memory rules from disk under m.mu.Lock() so external
// script DELETE/reinstall changes take effect without resurrecting stale cached rules.
func (m *Manager) syncFromDiskLocked() error {
	uninstalled := m.IsUninstalled()
	if uninstalled {
		m.wasUninstalled = true
	}

	var raw []byte
	var missing bool
	var modTime time.Time
	var size int64
	err := store.WithFileLock(m.rulesPath, func() error {
		var rerr error
		raw, rerr = os.ReadFile(m.rulesPath)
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
			m.rules = []RealmRule{}
			m.clearDiskStateLocked()
		}
		if !uninstalled {
			m.wasUninstalled = false
		}
		return nil
	}

	sum := sha256.Sum256(raw)
	if !m.diskExists || sum != m.diskHash || m.wasUninstalled {
		var loaded []RealmRule
		if err := json.Unmarshal(raw, &loaded); err != nil {
			return err
		}
		if loaded == nil {
			loaded = []RealmRule{}
		}
		m.rules = loaded
		m.diskExists = true
		m.diskHash = sum
		m.diskModTime = modTime
		m.diskSize = size
	}
	if !uninstalled {
		m.wasUninstalled = false
	}
	return nil
}

// syncForRead cheaply checks stat/uninstalled transitions before upgrading to reload disk state.
func (m *Manager) syncForRead() {
	uninstalled := m.IsUninstalled()
	info, statErr := os.Stat(m.rulesPath)

	m.mu.RLock()
	needSync := false
	switch {
	case uninstalled != m.wasUninstalled:
		needSync = true
	case os.IsNotExist(statErr):
		needSync = m.diskExists
	case statErr == nil:
		needSync = !m.diskExists || info.Size() != m.diskSize || !info.ModTime().Equal(m.diskModTime)
	}
	m.mu.RUnlock()

	if needSync {
		m.mu.Lock()
		_ = m.syncFromDiskLocked()
		m.mu.Unlock()
	}
}

// HasListenPort reports whether any Realm rule currently uses listen port (for cross-engine conflict checks).
func (m *Manager) HasListenPort(port string) bool {
	m.syncForRead()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.rules {
		if validation.PortsEqual(r.ListenPort, port) {
			return true
		}
	}
	return false
}

// Load reads realm_rules.json; if absent and legacy realm-rules.json exists in the same directory,
// transparently loads and migrates it to the unified realm_rules.json path.
func (m *Manager) Load() error {
	dir := filepath.Dir(m.rulesPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("创建 Realm 规则目录失败 %s: %w", dir, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	return store.WithFileLock(m.rulesPath, func() error {
		uninstalled := m.IsUninstalled()
		if uninstalled {
			m.wasUninstalled = true
		}
		raw, err := os.ReadFile(m.rulesPath)
		if err != nil {
			if os.IsNotExist(err) {
				if uninstalled {
					m.rules = []RealmRule{}
					m.clearDiskStateLocked()
					return nil
				}
				// Seamless migration from legacy hyphenated filename `realm-rules.json`.
				legacyPath := filepath.Join(dir, "realm-rules.json")
				if legacyPath != m.rulesPath {
					var loaded []RealmRule
					if lerr := store.LoadJSON(legacyPath, &loaded); lerr == nil {
						if loaded == nil {
							loaded = []RealmRule{}
						}
						m.rules = loaded
						log.Printf("[Realm] 已从旧路径 %s 兼容迁移 %d 条规则至 %s", legacyPath, len(loaded), m.rulesPath)
						return m.saveRulesFileLocked()
					}
				}
				m.rules = []RealmRule{}
				return m.saveRulesFileLocked()
			}
			return err
		}
		var loaded []RealmRule
		if err := json.Unmarshal(raw, &loaded); err != nil {
			return err
		}
		if loaded == nil {
			loaded = []RealmRule{}
		}
		m.rules = loaded
		m.recordDiskStateLocked(raw)
		if !uninstalled {
			m.wasUninstalled = false
		}
		return nil
	})
}

func (m *Manager) saveRulesFileLocked() error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	data, err := json.MarshalIndent(m.rules, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := store.AtomicWriteFile(m.rulesPath, data, 0600, false); err != nil {
		return err
	}
	m.recordDiskStateLocked(data)
	return nil
}

func (m *Manager) List() []RealmRule {
	m.syncForRead()
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]RealmRule, len(m.rules))
	copy(cp, m.rules)
	return cp
}

func (m *Manager) Count() int {
	m.syncForRead()
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.rules)
}

// RenderConfig produces valid TOML for realm using BurntSushi/toml.NewEncoder (zero TOML injection)
// with dual-stack/IPv6 listen support.
func RenderConfig(rules []RealmRule) ([]byte, error) {
	doc := realmTOMLDoc{
		Network: realmTOMLNetwork{
			NoTCP:  false,
			UseUDP: true,
		},
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		normListen, okL := validation.NormalizePort(r.ListenPort)
		normRemote, okR := validation.NormalizePort(r.RemotePort)
		if !okL || !okR || !validation.ValidateAddress(r.RemoteAddr) {
			continue
		}
		listenHost := "0.0.0.0"
		if validation.IsIPv6(r.RemoteAddr) {
			// On Linux with default net.ipv6.bindv6only=0, [::] handles IPv6 (and IPv4-mapped).
			listenHost = "[::]"
		}
		ep := realmEndpoint{
			Listen: fmt.Sprintf("%s:%s", listenHost, normListen),
			Remote: fmt.Sprintf("%s:%s", r.RemoteAddr, normRemote),
		}
		switch r.Network {
		case "tcp":
			f := false
			ep.Network = &realmEndpointNetwork{UseUDP: &f}
		case "udp":
			t := true
			ep.Network = &realmEndpointNetwork{NoTCP: &t}
		}
		doc.Endpoints = append(doc.Endpoints, ep)
	}

	var buf bytes.Buffer
	buf.WriteString("# Realm Configuration generated by nft-panel\n\n")
	if err := toml.NewEncoder(&buf).Encode(&doc); err != nil {
		return nil, fmt.Errorf("编码 Realm TOML 失败: %w", err)
	}
	return buf.Bytes(), nil
}

func (m *Manager) GenerateConfig() error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.mu.Unlock()
		return err
	}
	if m.IsUninstalled() {
		m.mu.Unlock()
		return ErrEngineUninstalled
	}
	snap := make([]RealmRule, len(m.rules))
	copy(snap, m.rules)
	m.mu.Unlock()

	content, err := RenderConfig(snap)
	if err != nil {
		return err
	}
	return store.WithFileLock(m.configPath, func() error {
		if m.IsUninstalled() {
			return ErrEngineUninstalled
		}
		return store.AtomicWriteFile(m.configPath, content, 0644, false)
	})
}

// AddRule validates, checks port conflicts (including externalPortCheck for nftables rules),
// persists, renders TOML, and restarts realm with timeout outside data locks.
// Strict lock order: portMu -> applyMu -> (externalPortUsed outside m.mu) -> m.mu.
func (m *Manager) AddRule(ctx context.Context, rule RealmRule, externalPortUsed func(port string) bool) (RealmRule, error) {
	if m.IsUninstalled() {
		return RealmRule{}, ErrEngineUninstalled
	}
	normListen, ok := validation.NormalizePort(rule.ListenPort)
	if !ok {
		return RealmRule{}, fmt.Errorf("监听端口无效 (1-65535)")
	}
	normRemote, ok := validation.NormalizePort(rule.RemotePort)
	if !ok {
		return RealmRule{}, fmt.Errorf("目标端口无效 (1-65535)")
	}
	if !validation.ValidateAddress(rule.RemoteAddr) {
		return RealmRule{}, fmt.Errorf("目标地址无效，请输入合法的 IPv4/IPv6/域名")
	}
	if rule.Network == "" {
		rule.Network = "tcp+udp"
	}
	if rule.Network != "tcp+udp" && rule.Network != "tcp" && rule.Network != "udp" {
		return RealmRule{}, fmt.Errorf("协议类型无效，仅支持 tcp+udp / tcp / udp")
	}

	rule.ListenPort = normListen
	rule.RemotePort = normRemote
	rule.ID = uuid.New().String()[:8]
	rule.Enabled = true

	unlockPort := m.lockPortCoord()
	defer unlockPort()

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.mu.Unlock()
		return RealmRule{}, fmt.Errorf("读取 Realm 规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.mu.Unlock()
		return RealmRule{}, ErrEngineUninstalled
	}
	for _, r := range m.rules {
		if validation.PortsEqual(r.ListenPort, rule.ListenPort) {
			m.mu.Unlock()
			return RealmRule{}, fmt.Errorf("%w: 监听端口 %s 已被其他 Realm 规则占用", ErrPortConflict, rule.ListenPort)
		}
	}
	m.mu.Unlock()

	// Cross-engine check runs strictly outside m.mu to eliminate lock-order inversion deadlocks.
	if externalPortUsed != nil && externalPortUsed(rule.ListenPort) {
		return RealmRule{}, fmt.Errorf("%w: 监听端口 %s 已被 nftables 转发规则占用", ErrPortConflict, rule.ListenPort)
	}

	m.mu.Lock()
	if m.IsUninstalled() {
		m.mu.Unlock()
		return RealmRule{}, ErrEngineUninstalled
	}
	for _, r := range m.rules {
		if validation.PortsEqual(r.ListenPort, rule.ListenPort) {
			m.mu.Unlock()
			return RealmRule{}, fmt.Errorf("%w: 监听端口 %s 已被其他 Realm 规则占用", ErrPortConflict, rule.ListenPort)
		}
	}
	backup := make([]RealmRule, len(m.rules))
	copy(backup, m.rules)
	m.rules = append(m.rules, rule)
	if err := store.WithFileLock(m.rulesPath, func() error {
		return m.saveRulesFileLocked()
	}); err != nil {
		m.rules = backup
		m.mu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return RealmRule{}, ErrEngineUninstalled
		}
		return RealmRule{}, fmt.Errorf("保存 Realm 规则失败: %w", err)
	}
	snap := make([]RealmRule, len(m.rules))
	copy(snap, m.rules)
	m.mu.Unlock()

	if err := m.applySnapshot(ctx, snap, backup); err != nil {
		return RealmRule{}, err
	}
	return rule, nil
}

func (m *Manager) DeleteRule(ctx context.Context, id string) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	unlockPort := m.lockPortCoord()
	defer unlockPort()

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	if err := m.syncFromDiskLocked(); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("读取 Realm 规则失败: %w", err)
	}
	if m.IsUninstalled() {
		m.mu.Unlock()
		return ErrEngineUninstalled
	}
	found := false
	newRules := make([]RealmRule, 0, len(m.rules))
	for _, r := range m.rules {
		if r.ID == id {
			found = true
		} else {
			newRules = append(newRules, r)
		}
	}
	if !found {
		m.mu.Unlock()
		return ErrRuleNotFound
	}
	backup := make([]RealmRule, len(m.rules))
	copy(backup, m.rules)
	m.rules = newRules
	if err := store.WithFileLock(m.rulesPath, func() error {
		return m.saveRulesFileLocked()
	}); err != nil {
		m.rules = backup
		m.mu.Unlock()
		if errors.Is(err, ErrEngineUninstalled) {
			return ErrEngineUninstalled
		}
		return fmt.Errorf("保存 Realm 规则失败: %w", err)
	}
	snap := make([]RealmRule, len(m.rules))
	copy(snap, m.rules)
	m.mu.Unlock()

	return m.applySnapshot(ctx, snap, backup)
}

func (m *Manager) applySnapshot(ctx context.Context, snap, backup []RealmRule) error {
	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	content, err := RenderConfig(snap)
	if err != nil {
		m.rollback(backup)
		return err
	}
	if err := store.WithFileLock(m.configPath, func() error {
		if m.IsUninstalled() {
			return ErrEngineUninstalled
		}
		return store.AtomicWriteFile(m.configPath, content, 0644, false)
	}); err != nil {
		if errors.Is(err, ErrEngineUninstalled) {
			m.mu.Lock()
			_ = m.syncFromDiskLocked()
			m.mu.Unlock()
			return ErrEngineUninstalled
		}
		m.rollback(backup)
		return fmt.Errorf("生成 Realm 配置失败: %w", err)
	}

	if m.IsUninstalled() {
		return ErrEngineUninstalled
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := m.runner.CombinedOutput(rctx, "systemctl", "restart", "realm")
	if err != nil {
		log.Printf("[Realm] 重启服务失败: %v (%s)", err, strings.TrimSpace(string(out)))
		return fmt.Errorf("规则已保存，但 realm 服务重启失败（是否已安装 realm？）: %w", err)
	}
	return nil
}

func (m *Manager) rollback(backup []RealmRule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.IsUninstalled() {
		_ = m.syncFromDiskLocked()
		return
	}
	m.rules = backup
	_ = store.WithFileLock(m.rulesPath, func() error {
		return m.saveRulesFileLocked()
	})
}
