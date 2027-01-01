package monitor

import (
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"nftables-forward/web/internal/config"
	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/notify"
)

// Scheduler orchestrates periodic traffic accounting, bounded TCP reachability probing,
// lock-free DNS refresh, quota enforcement, and hybrid GFW detection.
type Scheduler struct {
	nftMgr           *nft.Manager
	cfgMgr           *config.Manager
	tg               *notify.Telegram
	gfw              *GFWDetector
	runner           nft.CommandRunner
	probeConcurrency int
	gfwIntervalTicks int
	gfwTickCount     int
	prevActiveRules  int
}

func NewScheduler(nftMgr *nft.Manager, cfgMgr *config.Manager, tg *notify.Telegram, gfw *GFWDetector, runner nft.CommandRunner) *Scheduler {
	if runner == nil {
		runner = nft.ExecRunner{}
	}
	return &Scheduler{
		nftMgr:           nftMgr,
		cfgMgr:           cfgMgr,
		tg:               tg,
		gfw:              gfw,
		runner:           runner,
		probeConcurrency: 32,
		gfwIntervalTicks: 5,
	}
}

func (s *Scheduler) checkForwardBlocked(ctx context.Context) bool {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	out, err := s.runner.Output(cctx, "iptables", "-L", "FORWARD", "-n")
	cancel()
	if err != nil {
		return false
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) == 0 || !strings.Contains(lines[0], "policy DROP") {
		return false
	}
	cctx2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
	_, err = s.runner.CombinedOutput(cctx2, "iptables", "-C", "FORWARD", "-m", "conntrack", "--ctstate", "DNAT", "-j", "ACCEPT")
	cancel2()
	return err != nil
}

func (s *Scheduler) probeTargets(ctx context.Context, rules []nft.ForwardRule) map[string]bool {
	reachMap := make(map[string]bool, len(rules))
	if len(rules) == 0 {
		return reachMap
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, s.probeConcurrency)
	dialer := &net.Dialer{Timeout: 3 * time.Second}

	for _, r := range rules {
		wg.Add(1)
		sem <- struct{}{}
		go func(id, addr, port string) {
			defer wg.Done()
			defer func() { <-sem }()
			clean := strings.Trim(addr, "[]")
			pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			conn, err := dialer.DialContext(pctx, "tcp", net.JoinHostPort(clean, port))
			cancel()
			ok := err == nil
			if ok {
				_ = conn.Close()
			}
			mu.Lock()
			reachMap[id] = ok
			mu.Unlock()
		}(r.ID, r.RemoteAddr, r.RemotePort)
	}
	wg.Wait()
	return reachMap
}

func (s *Scheduler) RunOnce(ctx context.Context) {
	if s.nftMgr != nil && s.nftMgr.IsUninstalled() {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	// Query ONLY chain forward (reduces JSON payload & allocation by >30% vs full table).
	out, err := s.runner.Output(cctx, "nft", "-j", "list", "chain", "inet", "nft_forward", "forward")
	cancel()
	if err != nil {
		return
	}

	forwardBlocked := s.checkForwardBlocked(ctx)
	snap := s.nftMgr.Snapshot()
	reachMap := s.probeTargets(ctx, snap)
	counterMap := nft.ParseDirectionalCounters(out)

	outcome := s.nftMgr.ReconcileCycleDirectional(ctx, counterMap, reachMap, forwardBlocked)

	if outcome.ApplyErr == nil && len(outcome.QuotaAlerts) > 0 && s.cfgMgr.TelegramSnapshot().AlertQuota {
		s.tg.Enqueue(notify.FormatQuotaAlert(outcome.QuotaAlerts))
	}

	// Hybrid GFW detection: every 5 ticks (5 min) or immediate on sudden traffic drop.
	s.gfwTickCount++
	shouldCheck := s.gfwTickCount >= s.gfwIntervalTicks
	if !shouldCheck && s.prevActiveRules >= 3 && outcome.ActiveTrafficCnt == 0 &&
		outcome.ReachableCnt > 0 && outcome.TotalRules > 0 {
		shouldCheck = true
		log.Printf("[GFW] 流量异常触发探测：上轮 %d 条规则有流量，本轮全部归零（目标可达 %d 条）",
			s.prevActiveRules, outcome.ReachableCnt)
	}
	s.prevActiveRules = outcome.ActiveTrafficCnt

	if shouldCheck {
		s.gfwTickCount = 0
		blocked, changed := s.gfw.ProbeOnce(ctx)
		if changed {
			if blocked {
				log.Println("[GFW] ⚠️ 检测到服务器 IP 可能被墙（连续探测确认）")
			} else {
				log.Println("[GFW] ✓ 服务器 IP 国内连通性已恢复")
			}
			if s.cfgMgr.TelegramSnapshot().AlertGFW {
				if blocked {
					s.tg.Enqueue("<b>GFW 封锁告警</b>\n\n检测到服务器 IP 可能被墙：国内探针端点连续超时，国际端点正常。\n所有中转链路可能已中断，请及时更换 IP。")
				} else {
					s.tg.Enqueue("<b>GFW 封锁解除</b>\n\n服务器 IP 国内连通性已恢复，中转链路恢复正常。")
				}
			}
		}
	}
}

func (s *Scheduler) Start(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	go func() {
		s.RunOnce(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RunOnce(ctx)
			}
		}
	}()
}
