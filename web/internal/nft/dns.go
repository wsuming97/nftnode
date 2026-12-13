package nft

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

type dnsCacheEntry struct {
	ip        string
	expiresAt time.Time
}

type ResolveResult struct {
	IP  string
	Err error
}

// LookupFunc matches net.DefaultResolver.LookupIPAddr for easy unit testing.
type LookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// DNSResolver resolves domain targets concurrently outside global locks with bounded concurrency
// and a short TTL cache to prevent DNS storms.
type DNSResolver struct {
	mu          sync.RWMutex
	cache       map[string]dnsCacheEntry
	ttl         time.Duration
	timeout     time.Duration
	concurrency int
	lookup      LookupFunc
}

func NewDNSResolver(ttl, timeout time.Duration, concurrency int, lookup LookupFunc) *DNSResolver {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if concurrency <= 0 {
		concurrency = 16
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return &DNSResolver{
		cache:       make(map[string]dnsCacheEntry),
		ttl:         ttl,
		timeout:     timeout,
		concurrency: concurrency,
		lookup:      lookup,
	}
}

// Resolve resolves a single hostname with optional cache usage.
func (d *DNSResolver) Resolve(ctx context.Context, host string, useCache bool) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if useCache {
		d.mu.RLock()
		e, ok := d.cache[host]
		d.mu.RUnlock()
		if ok && time.Now().Before(e.expiresAt) {
			return e.ip, nil
		}
	}

	rctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	ips, err := d.lookup(rctx, host)
	if err != nil {
		return "", err
	}
	var v4, v6 []string
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			v4 = append(v4, ip.IP.String())
		} else if ip.IP != nil {
			v6 = append(v6, ip.IP.String())
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)

	var chosen string
	if len(v4) > 0 {
		chosen = v4[0]
	} else if len(v6) > 0 {
		chosen = v6[0]
	} else {
		return "", fmt.Errorf("域名 %s 无可用 A/AAAA 记录", host)
	}

	d.mu.Lock()
	d.cache[host] = dnsCacheEntry{ip: chosen, expiresAt: time.Now().Add(d.ttl)}
	d.mu.Unlock()
	return chosen, nil
}

// ResolveBatch resolves a deduplicated list of domains concurrently with bounded semaphore.
func (d *DNSResolver) ResolveBatch(ctx context.Context, domains []string, useCache bool) map[string]ResolveResult {
	uniq := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, h := range domains {
		if h == "" {
			continue
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			uniq = append(uniq, h)
		}
	}
	out := make(map[string]ResolveResult, len(uniq))
	if len(uniq) == 0 {
		return out
	}

	var outMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, d.concurrency)

	for _, host := range uniq {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			ip, err := d.Resolve(ctx, h, useCache)
			outMu.Lock()
			out[h] = ResolveResult{IP: ip, Err: err}
			outMu.Unlock()
		}(host)
	}
	wg.Wait()
	return out
}
