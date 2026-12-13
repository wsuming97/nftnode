package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"nftables-forward/web/internal/validation"
)

const MaxUpstreamResponseBytes = 2 << 20 // 2 MiB hard cap against malicious/broken upstream OOM

var ErrRedirectBlocked = errors.New("禁止上游 HTTP 重定向")

// NewSharedTransport returns a tuned HTTP transport with connection pooling and safe Dialer checks.
func NewSharedTransport(allowPrivateFn func() bool) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			allowPrivate := allowPrivateFn != nil && allowPrivateFn()
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("无法解析主机 %s", host)
			}
			var lastErr error
			for _, ip := range ips {
				if !allowPrivate && validation.IsPrivateOrReservedIP(ip.IP) {
					return nil, fmt.Errorf("SSRF 防护: 拒绝连接到私网/回环/链路本地 IP %s", ip.IP.String())
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// NewNoRedirectClient builds an http.Client sharing transport and blocking all HTTP redirects.
func NewNoRedirectClient(transport http.RoundTripper, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}

// DrainAndClose drains a small tail from body so HTTP/1.1 keep-alive connections can be reused.
func DrainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	_ = body.Close()
}

// ReadLimited reads at most limit bytes from r.
func ReadLimited(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}

// PublicIPCache resolves and caches this server's public IP over HTTPS using pure Go net/http
// (eliminating synchronous `curl ip.sb` subprocess forks and validating net.ParseIP).
type PublicIPCache struct {
	mu        sync.RWMutex
	ip        string
	expiresAt time.Time
	ttl       time.Duration
	client    *http.Client
	endpoints []string
}

func NewPublicIPCache(ttl time.Duration) *PublicIPCache {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &PublicIPCache{
		ttl: ttl,
		client: &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return ErrRedirectBlocked
			},
		},
		endpoints: []string{
			"https://api.ipify.org",
			"https://api64.ipify.org",
			"https://icanhazip.com",
		},
	}
}

func (p *PublicIPCache) Get(ctx context.Context) string {
	p.mu.RLock()
	if p.ip != "" && time.Now().Before(p.expiresAt) {
		ip := p.ip
		p.mu.RUnlock()
		return ip
	}
	p.mu.RUnlock()

	for _, ep := range p.endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "nft-panel/2.0")
		resp, err := p.client.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		DrainAndClose(resp.Body)
		if resp.StatusCode != http.StatusOK {
			continue
		}
		cand := strings.TrimSpace(string(raw))
		if parsed := net.ParseIP(cand); parsed != nil {
			clean := parsed.String()
			p.mu.Lock()
			p.ip = clean
			p.expiresAt = time.Now().Add(p.ttl)
			p.mu.Unlock()
			return clean
		}
	}

	p.mu.RLock()
	stale := p.ip
	p.mu.RUnlock()
	return stale
}

func (p *PublicIPCache) SetForTest(ip string) {
	p.mu.Lock()
	p.ip = ip
	p.expiresAt = time.Now().Add(time.Hour)
	p.mu.Unlock()
}
