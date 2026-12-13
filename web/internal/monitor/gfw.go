package monitor

import (
	"context"
	"net"
	"sync"
	"time"
)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// GFWDetector checks bidirectional China mainland connectivity with dual-stack support
// (IPv4 + IPv6 endpoints across port 443 and 53 to avoid outbound-TCP/53 false positives)
// and consecutive-failure hysteresis to prevent single transient jitter alerts.
type GFWDetector struct {
	mu              sync.RWMutex
	blocked         bool
	consecBlocked   int
	consecClear     int
	failThreshold   int
	recoverThreshold int
	dial            DialFunc
	cnV4            []string
	intlV4          []string
	cnV6            []string
	intlV6          []string
}

func NewGFWDetector(dial DialFunc) *GFWDetector {
	if dial == nil {
		d := &net.Dialer{Timeout: 4 * time.Second}
		dial = d.DialContext
	}
	return &GFWDetector{
		failThreshold:    2,
		recoverThreshold: 1,
		dial:             dial,
		cnV4: []string{
			"223.5.5.5:443",    // AliDNS HTTPS/DoH
			"223.5.5.5:53",     // AliDNS TCP
			"119.29.29.29:53",  // DNSPod TCP
			"180.76.76.76:53",  // Baidu DNS TCP
		},
		intlV4: []string{
			"1.1.1.1:443",
			"8.8.8.8:53",
		},
		cnV6: []string{
			"[2400:3200::1]:443", // AliDNS IPv6 HTTPS
			"[2400:3200::1]:53",  // AliDNS IPv6 TCP
			"[2402:4e00::]:53",   // DNSPod IPv6 TCP
		},
		intlV6: []string{
			"[2606:4700:4700::1111]:443",
			"[2001:4860:4860::8888]:53",
		},
	}
}

func (g *GFWDetector) IsBlocked() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.blocked
}

// ProbeFamily tests one address family (IPv4 or IPv6): returns (intlOK, cnAllFailed).
func (g *GFWDetector) probeFamily(ctx context.Context, cnList, intlList []string) (intlOK bool, cnAllFailed bool) {
	type res struct {
		china bool
		ok    bool
	}
	total := len(cnList) + len(intlList)
	if total == 0 {
		return false, false
	}
	ch := make(chan res, total)

	probe := func(addr string, china bool) {
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		conn, err := g.dial(pctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			ch <- res{china: china, ok: true}
		} else {
			ch <- res{china: china, ok: false}
		}
	}

	for _, ep := range cnList {
		go probe(ep, true)
	}
	for _, ep := range intlList {
		go probe(ep, false)
	}

	cnFail, intlSuccess := 0, 0
	for i := 0; i < total; i++ {
		r := <-ch
		if r.china && !r.ok {
			cnFail++
		}
		if !r.china && r.ok {
			intlSuccess++
		}
	}
	return intlSuccess > 0, cnFail == len(cnList)
}

// ProbeOnce runs a dual-stack probe and applies hysteresis. Returns (currentBlocked, stateChanged).
func (g *GFWDetector) ProbeOnce(ctx context.Context) (bool, bool) {
	v4IntlOK, v4CNFail := g.probeFamily(ctx, g.cnV4, g.intlV4)
	rawBlocked := false
	if v4IntlOK {
		rawBlocked = v4CNFail
	} else {
		// IPv6-only fallback when IPv4 outbound is absent.
		v6IntlOK, v6CNFail := g.probeFamily(ctx, g.cnV6, g.intlV6)
		if v6IntlOK {
			rawBlocked = v6CNFail
		}
	}

	return g.recordSample(rawBlocked)
}

func (g *GFWDetector) recordSample(rawBlocked bool) (bool, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if rawBlocked {
		g.consecBlocked++
		g.consecClear = 0
		if !g.blocked && g.consecBlocked >= g.failThreshold {
			g.blocked = true
			return true, true
		}
	} else {
		g.consecClear++
		g.consecBlocked = 0
		if g.blocked && g.consecClear >= g.recoverThreshold {
			g.blocked = false
			return false, true
		}
	}
	return g.blocked, false
}
