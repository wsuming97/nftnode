package config

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync"

	"github.com/BurntSushi/toml"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"nftables-forward/web/internal/store"
	"nftables-forward/web/internal/validation"
)

type AuthConfig struct {
	Password     string `toml:"password,omitempty"`
	PasswordHash string `toml:"password_hash,omitempty"`
	Epoch        int64  `toml:"epoch,omitempty"`
}

type ServerConfig struct {
	Port int `toml:"port"`
}

type HTTPSConfig struct {
	Enabled  bool   `toml:"enabled"`
	CertFile string `toml:"cert_file"`
	KeyFile  string `toml:"key_file"`
}

type NftablesConfig struct {
	ConfigPath string `toml:"config_path"`
	RulesPath  string `toml:"rules_path"`
}

type RealmConfig struct {
	ConfigPath string `toml:"config_path"`
	RulesPath  string `toml:"rules_path"`
}

type SessionConfig struct {
	Secret string `toml:"secret"`
}

type MetricsConfig struct {
	Token string `toml:"token"`
}

type SecurityConfig struct {
	AllowPrivateNodes bool     `toml:"allow_private_nodes"`
	TrustedProxies    []string `toml:"trusted_proxies,omitempty"`
}

type TelegramConfig struct {
	Enabled     bool   `toml:"enabled" json:"enabled"`
	BotToken    string `toml:"bot_token" json:"bot_token"`
	ChatID      string `toml:"chat_id" json:"chat_id"`
	DailyReport bool   `toml:"daily_report" json:"daily_report"`
	ReportTime  string `toml:"report_time" json:"report_time"`
	AlertQuota  bool   `toml:"alert_quota" json:"alert_quota"`
	AlertGFW    bool   `toml:"alert_gfw" json:"alert_gfw"`
}

type NodeConf struct {
	ID    string `toml:"id" json:"id"`
	Name  string `toml:"name" json:"name"`
	URL   string `toml:"url" json:"url"`
	Token string `toml:"token" json:"-"`
}

// NodeView is the safe API representation returned to browsers (never contains plaintext Token).
type NodeView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	TokenMasked string `json:"token_masked"`
}

type PanelConfig struct {
	Auth     AuthConfig     `toml:"auth"`
	Server   ServerConfig   `toml:"server"`
	HTTPS    HTTPSConfig    `toml:"https"`
	Nftables NftablesConfig `toml:"nftables"`
	Realm    RealmConfig    `toml:"realm"`
	Telegram TelegramConfig `toml:"telegram"`
	Session  SessionConfig  `toml:"session"`
	Metrics  MetricsConfig  `toml:"metrics"`
	Security SecurityConfig `toml:"security"`
	Nodes    []NodeConf     `toml:"nodes,omitempty"`
}

// Manager serializes all reads and writes to PanelConfig and config.toml under a single RWMutex.
type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  PanelConfig
}

func GenerateRandomSecret(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Load initializes a Manager from path, copying path+".example" if absent,
// applying defaults, migrating plaintext password and missing node UUIDs.
func Load(path string) (*Manager, error) {
	m := &Manager{path: path}
	var err error
	lerr := store.WithFileLock(path, func() error {
		if _, serr := os.Stat(path); os.IsNotExist(serr) {
			examplePath := path + ".example"
			if _, eerr := os.Stat(examplePath); eerr == nil {
				data, rerr := os.ReadFile(examplePath)
				if rerr != nil {
					return fmt.Errorf("读取 %s 失败: %w", examplePath, rerr)
				}
				if werr := store.AtomicWriteFile(path, data, 0600, false); werr != nil {
					return fmt.Errorf("生成 %s 失败: %w", path, werr)
				}
				log.Printf("已从 %s 自动生成 %s，请及时修改默认密码！", examplePath, path)
			} else {
				return fmt.Errorf("配置文件 %s 不存在，也找不到 %s 模板", path, examplePath)
			}
		}

		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if _, derr := toml.Decode(string(data), &m.cfg); derr != nil {
			return derr
		}
		return nil
	})
	if lerr != nil {
		return nil, lerr
	}
	_ = err

	dirty := false
	if m.cfg.Server.Port == 0 {
		m.cfg.Server.Port = 3456
	}
	if m.cfg.Nftables.ConfigPath == "" {
		m.cfg.Nftables.ConfigPath = "/etc/nftables.d/nft-forward.nft"
	}
	if m.cfg.Nftables.RulesPath == "" {
		m.cfg.Nftables.RulesPath = "/root/.nft-forward/rules.json"
	}
	if m.cfg.Realm.ConfigPath == "" {
		m.cfg.Realm.ConfigPath = "/etc/realm/config.toml"
	}
	if m.cfg.Realm.RulesPath == "" {
		m.cfg.Realm.RulesPath = "/root/.nft-forward/realm_rules.json"
	}
	if m.cfg.Telegram.ReportTime == "" {
		m.cfg.Telegram.ReportTime = "08:00"
	}
	if m.cfg.Auth.Epoch == 0 {
		m.cfg.Auth.Epoch = 1
	}

	if m.cfg.Session.Secret == "" {
		secret, err := GenerateRandomSecret(32)
		if err != nil {
			return nil, fmt.Errorf("生成 Session Secret 失败: %w", err)
		}
		m.cfg.Session.Secret = secret
		dirty = true
		log.Println("已自动生成 Session Secret")
	}

	// Whenever plaintext password is present (even if an older password_hash exists),
	// migrate it to bcrypt, clear plaintext, and bump auth epoch.
	if m.cfg.Auth.Password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(m.cfg.Auth.Password), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("密码哈希化失败: %w", err)
		}
		m.cfg.Auth.PasswordHash = string(hash)
		m.cfg.Auth.Password = ""
		m.cfg.Auth.Epoch++
		dirty = true
		log.Println("已将明文密码迁移为 bcrypt 哈希")
	}

	if m.cfg.Metrics.Token == "" {
		token, err := GenerateRandomSecret(32)
		if err != nil {
			return nil, fmt.Errorf("生成 Metrics Token 失败: %w", err)
		}
		m.cfg.Metrics.Token = token
		dirty = true
		log.Println("已自动生成 Metrics Token")
	}

	// Assign stable UUIDs to any legacy [[nodes]] entries missing an ID.
	for i := range m.cfg.Nodes {
		if m.cfg.Nodes[i].ID == "" {
			m.cfg.Nodes[i].ID = uuid.New().String()[:8]
			dirty = true
		}
	}

	if m.cfg.Auth.PasswordHash == "" && m.cfg.Auth.Password == "" {
		log.Println("警告: 未配置任何密码，请在 config.toml 中设置 [auth] password")
	}

	if dirty {
		if err := m.saveLocked(); err != nil {
			return nil, fmt.Errorf("保存初始化配置失败: %w", err)
		}
	}
	return m, nil
}

// NewForTest creates an in-memory Manager backed by path for unit tests.
func NewForTest(path string, cfg PanelConfig) *Manager {
	if cfg.Auth.Epoch == 0 {
		cfg.Auth.Epoch = 1
	}
	return &Manager{path: path, cfg: cfg}
}

// Save writes the current config atomically under write lock.
func (m *Manager) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveLocked()
}

func (m *Manager) saveLocked() error {
	var buf bytes.Buffer
	buf.WriteString("# nftables 转发面板配置\n")
	buf.WriteString("# 警告: 请修改默认密码！首次运行后明文密码会自动迁移为 bcrypt 哈希\n\n")
	enc := toml.NewEncoder(&buf)
	if err := enc.Encode(&m.cfg); err != nil {
		return fmt.Errorf("编码 TOML 失败: %w", err)
	}
	return store.WithFileLock(m.path, func() error {
		return store.AtomicWriteFile(m.path, buf.Bytes(), 0600, false)
	})
}

// Snapshot returns a deep copy of PanelConfig.
func (m *Manager) Snapshot() PanelConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.cfg
	if len(m.cfg.Nodes) > 0 {
		cp.Nodes = append([]NodeConf(nil), m.cfg.Nodes...)
	}
	if len(m.cfg.Security.TrustedProxies) > 0 {
		cp.Security.TrustedProxies = append([]string(nil), m.cfg.Security.TrustedProxies...)
	}
	return cp
}

func (m *Manager) VerifyPassword(input string) bool {
	m.mu.RLock()
	hash := m.cfg.Auth.PasswordHash
	plain := m.cfg.Auth.Password
	m.mu.RUnlock()

	if hash != "" {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(input)) == nil
	}
	if plain != "" {
		log.Println("警告: 正在使用明文密码验证，请检查 bcrypt 哈希迁移是否成功")
		return subtle.ConstantTimeCompare([]byte(plain), []byte(input)) == 1
	}
	return false
}

// UpdatePassword verifies oldPwd, hashes newPwd, bumps Auth.Epoch (revoking all existing sessions),
// and persists config.toml atomically under lock.
func (m *Manager) UpdatePassword(oldPwd, newPwd string) (int64, error) {
	if !m.VerifyPassword(oldPwd) {
		return 0, ErrInvalidPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPwd), bcrypt.DefaultCost)
	if err != nil {
		return 0, fmt.Errorf("密码加密失败: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	prevHash := m.cfg.Auth.PasswordHash
	prevPlain := m.cfg.Auth.Password
	prevEpoch := m.cfg.Auth.Epoch

	m.cfg.Auth.PasswordHash = string(hash)
	m.cfg.Auth.Password = ""
	m.cfg.Auth.Epoch++
	if err := m.saveLocked(); err != nil {
		m.cfg.Auth.PasswordHash = prevHash
		m.cfg.Auth.Password = prevPlain
		m.cfg.Auth.Epoch = prevEpoch
		return 0, fmt.Errorf("保存配置失败: %w", err)
	}
	return m.cfg.Auth.Epoch, nil
}

var (
	ErrInvalidPassword = fmt.Errorf("当前密码错误")
	ErrNodeNotFound    = fmt.Errorf("节点不存在")
)

func (m *Manager) AuthEpoch() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Auth.Epoch
}

func (m *Manager) MetricsToken() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Metrics.Token
}

func (m *Manager) AllowPrivateNodes() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Security.AllowPrivateNodes
}

func (m *Manager) TelegramSnapshot() TelegramConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Telegram
}

// UpdateTelegram updates Telegram settings (preserving masked/empty BotToken) and persists atomically.
func (m *Manager) UpdateTelegram(incoming TelegramConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.cfg.Telegram
	incoming.BotToken = validation.ResolveBotToken(incoming.BotToken, m.cfg.Telegram.BotToken)
	m.cfg.Telegram = incoming
	if err := m.saveLocked(); err != nil {
		m.cfg.Telegram = prev
		return err
	}
	return nil
}

func (m *Manager) NodesSnapshot() []NodeConf {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]NodeConf, len(m.cfg.Nodes))
	copy(cp, m.cfg.Nodes)
	return cp
}

func (m *Manager) ListNodesMasked() []NodeView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	views := make([]NodeView, len(m.cfg.Nodes))
	for i, n := range m.cfg.Nodes {
		views[i] = NodeView{
			ID:          n.ID,
			Name:        n.Name,
			URL:         n.URL,
			TokenMasked: validation.MaskNodeToken(n.Token),
		}
	}
	return views
}

func (m *Manager) AddNode(name, rawURL, token string) (NodeConf, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cleanURL, err := validation.ValidateNodeURL(rawURL, m.cfg.Security.AllowPrivateNodes)
	if err != nil {
		return NodeConf{}, err
	}
	node := NodeConf{
		ID:    uuid.New().String()[:8],
		Name:  name,
		URL:   cleanURL,
		Token: token,
	}
	prev := append([]NodeConf(nil), m.cfg.Nodes...)
	m.cfg.Nodes = append(m.cfg.Nodes, node)
	if err := m.saveLocked(); err != nil {
		m.cfg.Nodes = prev
		return NodeConf{}, err
	}
	return node, nil
}

// GetNode finds a node by stable ID (preferred) or legacy numeric index.
func (m *Manager) GetNode(idOrIdx string) (NodeConf, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, n := range m.cfg.Nodes {
		if n.ID == idOrIdx {
			return n, true
		}
	}
	if idx, err := strconv.Atoi(idOrIdx); err == nil && idx >= 0 && idx < len(m.cfg.Nodes) {
		return m.cfg.Nodes[idx], true
	}
	return NodeConf{}, false
}

// DeleteNode deletes a node by stable ID (preferred) or legacy numeric index.
func (m *Manager) DeleteNode(idOrIdx string) (NodeConf, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pos := -1
	for i, n := range m.cfg.Nodes {
		if n.ID == idOrIdx {
			pos = i
			break
		}
	}
	if pos == -1 {
		if idx, err := strconv.Atoi(idOrIdx); err == nil && idx >= 0 && idx < len(m.cfg.Nodes) {
			pos = idx
		}
	}
	if pos < 0 || pos >= len(m.cfg.Nodes) {
		return NodeConf{}, ErrNodeNotFound
	}
	removed := m.cfg.Nodes[pos]
	prev := append([]NodeConf(nil), m.cfg.Nodes...)
	m.cfg.Nodes = append(m.cfg.Nodes[:pos], m.cfg.Nodes[pos+1:]...)
	if err := m.saveLocked(); err != nil {
		m.cfg.Nodes = prev
		return NodeConf{}, err
	}
	return removed, nil
}
