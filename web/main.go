package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"nftables-forward/web/internal/auth"
	"nftables-forward/web/internal/config"
	"nftables-forward/web/internal/httpapi"
	"nftables-forward/web/internal/monitor"
	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/node"
	"nftables-forward/web/internal/notify"
	"nftables-forward/web/internal/realm"
	"nftables-forward/web/internal/sysstat"
	"nftables-forward/web/internal/traffic"
	"nftables-forward/web/internal/validation"
)

// Version can be overridden at build time via -ldflags "-X main.Version=vX.Y.Z".
var Version = "dev"

func resolvePanelVersion() string {
	if Version != "" && Version != "dev" {
		return Version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

//go:embed templates/*
var templatesFS embed.FS

//go:embed static/*
var staticFS embed.FS

const defaultConfigPath = "./config.toml"

func startupApplyEngines(ctx context.Context, nftMgr *nft.Manager, realmMgr *realm.Manager) {
	// 共享端口协调锁 + 双向监听端口冲突校验（严格外层锁序，杜绝死锁与并发重复占用）
	portMu := &sync.Mutex{}
	nftMgr.SetPortCoordLock(portMu)
	realmMgr.SetPortCoordLock(portMu)
	nftMgr.SetExternalPortChecker(realmMgr.HasListenPort)

	if realmMgr.IsUninstalled() {
		log.Printf("[Realm] 检测到 Realm 已卸载标记 (.realm-uninstalled)，启动时跳过生成配置（保留规则数据）")
	} else if realmMgr.Count() > 0 {
		if err := realmMgr.GenerateConfig(); err != nil {
			log.Printf("启动时生成 Realm 配置失败: %v", err)
		} else {
			log.Printf("启动时已加载 %d 条 Realm 规则", realmMgr.Count())
		}
	}

	if nftMgr.IsUninstalled() {
		log.Printf("[nft] 检测到 nftables 已卸载标记 (.nft-uninstalled)，启动时跳过自动应用规则（保留规则数据）")
	} else if err := nftMgr.ApplyCurrent(ctx); err != nil {
		log.Printf("启动时应用规则失败（可能首次安装未配置）: %v", err)
	} else {
		total, _, _, _ := nftMgr.Stats()
		log.Printf("启动时已重新应用 %d 条规则", total)
	}
}

func buildHTTPSRedirectHandler(httpsPort int) http.Handler {
	portStr := strconv.Itoa(httpsPort)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		host, ok := validation.ValidateSafeHost(req.Host)
		if !ok {
			http.Error(w, "Invalid Host header", http.StatusBadRequest)
			return
		}
		target := fmt.Sprintf("https://%s%s", net.JoinHostPort(host, portStr), req.URL.RequestURI())
		http.Redirect(w, req, target, http.StatusMovedPermanently)
	})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfgMgr, err := config.Load(defaultConfigPath)
	if err != nil {
		log.Fatalf("无法加载面板配置: %v", err)
	}
	snap := cfgMgr.Snapshot()

	runner := nft.ExecRunner{}
	dnsResolver := nft.NewDNSResolver(30*time.Second, 3*time.Second, 16, nil)
	nftMgr := nft.NewManager(snap.Nftables.ConfigPath, snap.Nftables.RulesPath, runner, dnsResolver)
	if err := nftMgr.Load(); err != nil {
		log.Fatalf("无法加载转发规则: %v", err)
	}

	hourlyPath := filepath.Join(filepath.Dir(snap.Nftables.RulesPath), "traffic_hourly.json")
	trafficStore := traffic.NewHourlyStore(hourlyPath)
	if err := trafficStore.Load(); err != nil {
		log.Printf("加载逐小时流量历史失败（将从空历史开始）: %v", err)
	}
	nftMgr.SetTrafficDeltaHook(func(now time.Time, perRule map[string]uint64) {
		if err := trafficStore.RecordDeltas(now, perRule); err != nil {
			log.Printf("保存逐小时流量历史失败: %v", err)
		}
	})
	sysCollector := sysstat.NewCollector()

	realmMgr := realm.NewManager(snap.Realm.ConfigPath, snap.Realm.RulesPath, runner)
	if err := realmMgr.Load(); err != nil {
		log.Printf("加载 Realm 规则失败: %v", err)
	}

	startupApplyEngines(ctx, nftMgr, realmMgr)

	sharedTransport := node.NewSharedTransport(cfgMgr.AllowPrivateNodes)
	tg := notify.NewTelegram(cfgMgr.TelegramSnapshot, &http.Client{Timeout: 8 * time.Second})
	tg.Start(ctx)

	gfw := monitor.NewGFWDetector(nil)
	scheduler := monitor.NewScheduler(nftMgr, cfgMgr, tg, gfw, runner)
	scheduler.Start(ctx, 60*time.Second)

	master := node.NewMaster(cfgMgr, sharedTransport)
	master.StartPoller(ctx, 60*time.Second)

	tg.StartDailyReport(ctx, nftMgr.Stats, realmMgr.Count, gfw.IsBlocked)

	loginRL := auth.NewRateLimiter(5, 15*time.Minute)
	loginRL.StartCleanup(ctx, 5*time.Minute)
	metricsRL := auth.NewRateLimiter(20, 15*time.Minute)
	metricsRL.StartCleanup(ctx, 5*time.Minute)

	gin.SetMode(gin.ReleaseMode)
	srvAPI := &httpapi.Server{
		CfgMgr:      cfgMgr,
		NftMgr:      nftMgr,
		RealmMgr:    realmMgr,
		Master:      master,
		Applier:     node.NewRemoteConfigApplier(runner),
		TG:          tg,
		GFW:         gfw,
		Traffic:     trafficStore,
		SysStat:     sysCollector,
		Version:     resolvePanelVersion(),
		PublicIP:    node.NewPublicIPCache(10 * time.Minute),
		Runner:      runner,
		LoginRL:     loginRL,
		MetricsRL:   metricsRL,
		TemplatesFS: templatesFS,
		StaticFS:    staticFS,
	}
	router, err := srvAPI.BuildRouter()
	if err != nil {
		log.Fatalf("初始化路由失败: %v", err)
	}

	port := snap.Server.Port
	if port == 0 {
		port = 3456
	}

	mainSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var redirectSrv *http.Server
	useHTTPS := snap.HTTPS.Enabled && snap.HTTPS.CertFile != "" && snap.HTTPS.KeyFile != ""
	if useHTTPS {
		httpPort := port + 1
		redirectSrv = &http.Server{
			Addr:              fmt.Sprintf(":%d", httpPort),
			Handler:           buildHTTPSRedirectHandler(port),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			log.Printf("HTTP→HTTPS 重定向: :%d → :%d", httpPort, port)
			if err := redirectSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("HTTP 重定向服务退出: %v", err)
			}
		}()
	} else if snap.HTTPS.Enabled {
		log.Println("警告: HTTPS 已启用但证书未配置，回退 HTTP")
	}

	go func() {
		<-ctx.Done()
		log.Println("收到退出信号，正在优雅关闭 HTTP 服务...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = mainSrv.Shutdown(shutCtx)
		if redirectSrv != nil {
			_ = redirectSrv.Shutdown(shutCtx)
		}
		if err := nftMgr.FlushCounters(shutCtx); err != nil && !errors.Is(err, nft.ErrEngineUninstalled) {
			log.Printf("退出前结算流量失败: %v", err)
		}
	}()

	if useHTTPS {
		log.Printf("面板运行在 HTTPS :%d", port)
		if err := mainSrv.ListenAndServeTLS(snap.HTTPS.CertFile, snap.HTTPS.KeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTPS 启动失败: %v", err)
		}
	} else {
		log.Printf("面板运行在 HTTP :%d", port)
		if err := mainSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP 启动失败: %v", err)
		}
	}
}
