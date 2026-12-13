package node

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"nftables-forward/web/internal/config"
	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/validation"
)

type NodeSnapshot struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	URL      string            `json:"url"`
	Online   bool              `json:"online"`
	LastSeen time.Time         `json:"last_seen"`
	Hostname string            `json:"hostname"`
	Rules    []nft.ForwardRule `json:"rules"`
}

// Master handles multi-node metrics polling (with bounded concurrency) and SSRF-safe request proxying.
type Master struct {
	cfgMgr        *config.Manager
	pollClient    *http.Client
	proxyClient   *http.Client
	concurrency   int
	mu            sync.RWMutex
	cache         []NodeSnapshot
}

func NewMaster(cfgMgr *config.Manager, transport http.RoundTripper) *Master {
	if transport == nil {
		transport = NewSharedTransport(cfgMgr.AllowPrivateNodes)
	}
	return &Master{
		cfgMgr:      cfgMgr,
		pollClient:  NewNoRedirectClient(transport, 5*time.Second),
		proxyClient: NewNoRedirectClient(transport, 30*time.Second),
		concurrency: 16,
		cache:       []NodeSnapshot{},
	}
}

func (m *Master) Snapshot() []NodeSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]NodeSnapshot, len(m.cache))
	copy(cp, m.cache)
	return cp
}

func (m *Master) FetchMetrics(ctx context.Context, n config.NodeConf) NodeSnapshot {
	snap := NodeSnapshot{
		ID:       n.ID,
		Name:     n.Name,
		URL:      n.URL,
		Hostname: n.URL,
		Online:   false,
		LastSeen: time.Now(),
	}
	cleanURL, err := validation.ValidateNodeURL(n.URL, m.cfgMgr.AllowPrivateNodes())
	if err != nil {
		return snap
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cleanURL+"/api/metrics", nil)
	if err != nil {
		return snap
	}
	req.Header.Set("Authorization", "Bearer "+n.Token)

	resp, err := m.pollClient.Do(req)
	if err != nil {
		return snap
	}
	defer DrainAndClose(resp.Body)

	if resp.StatusCode == http.StatusOK {
		raw, err := ReadLimited(resp.Body, MaxUpstreamResponseBytes)
		if err == nil && json.Unmarshal(raw, &snap) == nil {
			snap.Online = true
			snap.ID = n.ID
			snap.Name = n.Name
			snap.URL = n.URL
			snap.LastSeen = time.Now()
		}
	}
	return snap
}

// PollOnce refreshes snapshots for all configured nodes using a bounded worker semaphore.
func (m *Master) PollOnce(ctx context.Context) {
	nodeList := m.cfgMgr.NodesSnapshot()
	if len(nodeList) == 0 {
		m.mu.Lock()
		m.cache = []NodeSnapshot{}
		m.mu.Unlock()
		return
	}

	snapshots := make([]NodeSnapshot, len(nodeList))
	var wg sync.WaitGroup
	sem := make(chan struct{}, m.concurrency)

	for i, n := range nodeList {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, conf config.NodeConf) {
			defer wg.Done()
			defer func() { <-sem }()
			snapshots[idx] = m.FetchMetrics(ctx, conf)
		}(i, n)
	}
	wg.Wait()

	m.mu.Lock()
	m.cache = snapshots
	m.mu.Unlock()
}

func (m *Master) StartPoller(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	go func() {
		m.PollOnce(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.PollOnce(ctx)
			}
		}
	}()
}

// ProxyToNode forwards a JSON request to a managed node with SSRF protection, no redirects,
// and a strict 2 MiB upstream response cap.
func (m *Master) ProxyToNode(ctx context.Context, target config.NodeConf, method, apiPath string, body []byte) (int, map[string]any, error) {
	cleanURL, err := validation.ValidateNodeURL(target.URL, m.cfgMgr.AllowPrivateNodes())
	if err != nil {
		return http.StatusBadRequest, nil, fmt.Errorf("节点地址被安全策略拒绝: %w", err)
	}

	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, cleanURL+apiPath, reader)
	if err != nil {
		return http.StatusInternalServerError, nil, fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+target.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := m.proxyClient.Do(req)
	if err != nil {
		return http.StatusBadGateway, nil, fmt.Errorf("连接被控端失败: %w", err)
	}
	defer DrainAndClose(resp.Body)

	respBody, err := ReadLimited(resp.Body, MaxUpstreamResponseBytes)
	if err != nil {
		return http.StatusBadGateway, nil, fmt.Errorf("读取被控端响应失败: %w", err)
	}
	var result map[string]any
	if err := json.Unmarshal(respBody, &result); err != nil {
		result = map[string]any{"raw_response": string(respBody)}
	}
	return resp.StatusCode, result, nil
}
