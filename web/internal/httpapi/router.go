package httpapi

import (
	"context"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"

	"nftables-forward/web/internal/auth"
	"nftables-forward/web/internal/config"
	"nftables-forward/web/internal/monitor"
	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/node"
	"nftables-forward/web/internal/notify"
	"nftables-forward/web/internal/realm"
	"nftables-forward/web/internal/sysstat"
	"nftables-forward/web/internal/traffic"
)

type Server struct {
	CfgMgr      *config.Manager
	NftMgr      *nft.Manager
	RealmMgr    *realm.Manager
	Master      *node.Master
	Applier     *node.RemoteConfigApplier
	TG          *notify.Telegram
	GFW         *monitor.GFWDetector
	Traffic     *traffic.HourlyStore
	SysStat     *sysstat.Collector
	Version     string
	PublicIP    *node.PublicIPCache
	Runner      nft.CommandRunner
	LoginRL     *auth.RateLimiter
	MetricsRL   *auth.RateLimiter
	TemplatesFS fs.FS
	StaticFS    fs.FS

	XrayConfigPath string
	XrayClientPath string
	SSConfigPath   string
	XrayBinPath    string

	statusMu        sync.Mutex
	statusCached    string
	statusExpiresAt time.Time
}

func (s *Server) initDefaults() {
	if s.Runner == nil {
		s.Runner = nft.ExecRunner{}
	}
	if s.LoginRL == nil {
		s.LoginRL = auth.NewRateLimiter(5, 15*time.Minute)
	}
	if s.MetricsRL == nil {
		s.MetricsRL = auth.NewRateLimiter(20, 15*time.Minute)
	}
	if s.XrayConfigPath == "" {
		s.XrayConfigPath = node.DefaultXrayConfigPath
	}
	if s.XrayClientPath == "" {
		s.XrayClientPath = node.DefaultXrayClientPath
	}
	if s.SSConfigPath == "" {
		s.SSConfigPath = node.DefaultSSConfigPath
	}
	if s.XrayBinPath == "" {
		s.XrayBinPath = "/usr/local/bin/xray"
	}
	if s.SysStat == nil {
		s.SysStat = sysstat.NewCollector()
	}
	if s.Version == "" {
		s.Version = "dev"
	}
}

// BuildRouter constructs the configured Gin engine with strict TrustedProxies, security headers,
// hardened cookie sessions, CSRF protection, and modular handlers.
func (s *Server) BuildRouter() (*gin.Engine, error) {
	s.initDefaults()

	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	snap := s.CfgMgr.Snapshot()
	// CRITICAL: Do NOT trust arbitrary X-Forwarded-For headers by default.
	if len(snap.Security.TrustedProxies) > 0 {
		if err := r.SetTrustedProxies(snap.Security.TrustedProxies); err != nil {
			return nil, fmt.Errorf("配置 trusted_proxies 失败: %w", err)
		}
	} else {
		if err := r.SetTrustedProxies(nil); err != nil {
			return nil, err
		}
	}

	// Basic security headers on all responses.
	r.Use(func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "same-origin")
		if snap.HTTPS.Enabled {
			c.Header("Strict-Transport-Security", "max-age=31536000")
		}
		c.Next()
	})

	store := cookie.NewStore([]byte(snap.Session.Secret))
	store.Options(auth.SessionOptions(snap.HTTPS.Enabled))
	r.Use(sessions.Sessions("nft_session", store))

	// Static files & templates (optional when invoked in pure-API unit tests).
	if s.StaticFS != nil {
		if sub, err := fs.Sub(s.StaticFS, "static"); err == nil {
			r.StaticFS("/static", http.FS(sub))
		}
	}
	if s.TemplatesFS != nil {
		tmpl, err := template.ParseFS(s.TemplatesFS, "templates/*.html")
		if err != nil {
			return nil, fmt.Errorf("无法加载模板: %w", err)
		}
		r.SetHTMLTemplate(tmpl)
	}

	// --- Managed-node Bearer Token APIs (no browser session / CSRF) ---
	metricsGroup := r.Group("/api")
	metricsGroup.Use(auth.MetricsAuthMiddleware(s.CfgMgr.MetricsToken, s.MetricsRL))
	{
		metricsGroup.GET("/metrics", s.handleMetrics)
		metricsGroup.GET("/node/current-config", s.handleNodeCurrentConfig)
		metricsGroup.POST("/node/update-xray", s.handleNodeUpdateXray)
		metricsGroup.POST("/node/update-ss", s.handleNodeUpdateSS)
	}

	// --- Login routes ---
	r.GET("/login", auth.EnsureCSRFCookie(snap.HTTPS.Enabled), s.handleLoginPage)
	r.POST("/login", s.handleLoginSubmit)

	// --- Authenticated browser routes (Session + AuthEpoch + CSRF) ---
	web := r.Group("/")
	web.Use(auth.AuthRequired(s.CfgMgr.AuthEpoch))
	web.Use(auth.CSRFMiddleware(snap.HTTPS.Enabled))
	{
		web.GET("/", func(c *gin.Context) {
			c.HTML(http.StatusOK, "index.html", nil)
		})
		web.POST("/logout", s.handleLogout)
		web.PUT("/api/password", s.handleChangePassword)

		// nftables forwarding rules
		web.GET("/api/rules", s.handleListRules)
		web.POST("/api/rules", s.handleAddRule)
		web.POST("/api/rules/batch", s.handleBatchAddRules)
		web.PUT("/api/rules/:id", s.handleUpdateRule)
		web.DELETE("/api/rules/:id", s.handleDeleteRule)
		web.POST("/api/rules/:id/reset", s.handleResetRule)
		web.PUT("/api/rules/:id/quota", s.handleUpdateQuota)
		web.PUT("/api/rules/:id/enabled", s.handleSetRuleEnabled)

		// Hourly traffic history & local system stats
		web.GET("/api/traffic/hourly", s.handleTrafficHourly)
		web.GET("/api/system/stats", s.handleSystemStats)

		// nftables service control
		web.POST("/api/service/start", s.handleServiceStart)
		web.POST("/api/service/stop", s.handleServiceStop)
		web.POST("/api/service/restart", s.handleServiceRestart)
		web.GET("/api/service/status", s.handleServiceStatus)

		// Local & managed multi-node APIs
		web.GET("/api/nodes", s.handleLocalNodes)
		web.GET("/api/nodes/overview", s.handleNodesOverview)
		web.GET("/api/nodes/manage", s.handleNodesManageList)
		web.POST("/api/nodes/manage", s.handleNodesManageAdd)
		web.DELETE("/api/nodes/manage/:id", s.handleNodesManageDelete)
		web.GET("/api/remote-node/config", s.handleRemoteNodeConfig)
		web.POST("/api/remote-node/update", s.handleRemoteNodeUpdate)

		// Realm rules
		web.GET("/api/realm/rules", s.handleListRealmRules)
		web.POST("/api/realm/rules", s.handleAddRealmRule)
		web.DELETE("/api/realm/rules/:id", s.handleDeleteRealmRule)

		// Telegram config & test
		web.GET("/api/tg/config", s.handleGetTGConfig)
		web.POST("/api/tg/config", s.handleSaveTGConfig)
		web.POST("/api/tg/test", s.handleTestTG)
	}

	return r, nil
}

func (s *Server) handleLoginPage(c *gin.Context) {
	session := sessions.Default(c)
	epoch := s.CfgMgr.AuthEpoch()
	if session.Get("user") != nil {
		if v, ok := session.Get("auth_epoch").(int64); ok && v == epoch {
			c.Redirect(http.StatusFound, "/")
			return
		}
	}
	c.HTML(http.StatusOK, "login.html", nil)
}

func (s *Server) handleLoginSubmit(c *gin.Context) {
	clientIP := c.ClientIP()
	if locked, remaining := s.LoginRL.IsLocked(clientIP); locked {
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error": fmt.Sprintf("登录失败次数过多，请 %d 分钟后重试", int(remaining.Minutes())+1),
		})
		return
	}

	var loginData struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&loginData); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效请求"})
		return
	}
	if !s.CfgMgr.VerifyPassword(loginData.Password) {
		s.LoginRL.RecordFailure(clientIP)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "密码错误"})
		return
	}

	s.LoginRL.Clear(clientIP)
	snap := s.CfgMgr.Snapshot()
	session := sessions.Default(c)
	session.Set("user", true)
	session.Set("auth_epoch", snap.Auth.Epoch)
	session.Options(auth.SessionOptions(snap.HTTPS.Enabled))
	if err := session.Save(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Session 保存失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "登录成功"})
}

func (s *Server) handleLogout(c *gin.Context) {
	session := sessions.Default(c)
	session.Clear()
	_ = session.Save()
	c.JSON(http.StatusOK, gin.H{"message": "登出成功"})
}

func (s *Server) handleChangePassword(c *gin.Context) {
	var input struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效请求"})
		return
	}
	if input.OldPassword == "" || input.NewPassword == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "旧密码和新密码不能为空"})
		return
	}
	if len(input.NewPassword) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "新密码至少 8 个字符"})
		return
	}

	newEpoch, err := s.CfgMgr.UpdatePassword(input.OldPassword, input.NewPassword)
	if err != nil {
		if err == config.ErrInvalidPassword {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "当前密码错误"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Keep the current browser session valid while immediately revoking all other sessions.
	snap := s.CfgMgr.Snapshot()
	session := sessions.Default(c)
	session.Set("user", true)
	session.Set("auth_epoch", newEpoch)
	session.Options(auth.SessionOptions(snap.HTTPS.Enabled))
	_ = session.Save()

	log.Printf("密码已修改，旧会话已全部失效 (来自 IP: %s)", c.ClientIP())
	c.JSON(http.StatusOK, gin.H{"message": "密码修改成功"})
}

func (s *Server) cachedServiceStatus(ctx context.Context) string {
	if s.NftMgr != nil && s.NftMgr.IsUninstalled() {
		return "已卸载"
	}
	s.statusMu.Lock()
	if s.statusCached != "" && time.Now().Before(s.statusExpiresAt) {
		st := s.statusCached
		s.statusMu.Unlock()
		return st
	}
	s.statusMu.Unlock()

	// Check project's isolated inet nft_forward table directly so host nftables.service
	// activity never misreports a stopped/removed project forward table as running.
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, err := s.Runner.Output(cctx, "nft", "list", "table", "inet", "nft_forward")
	cancel()

	st := "已停止"
	if err == nil {
		st = "运行中"
	}

	s.statusMu.Lock()
	s.statusCached = st
	s.statusExpiresAt = time.Now().Add(5 * time.Second)
	s.statusMu.Unlock()
	return st
}

func (s *Server) invalidateStatusCache() {
	s.statusMu.Lock()
	s.statusCached = ""
	s.statusExpiresAt = time.Time{}
	s.statusMu.Unlock()
}

func (s *Server) handleServiceStart(c *gin.Context) {
	if s.NftMgr != nil && s.NftMgr.IsUninstalled() {
		c.JSON(http.StatusConflict, gin.H{"error": nft.ErrEngineUninstalled.Error()})
		return
	}
	if err := s.NftMgr.ApplyCurrent(c.Request.Context()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.invalidateStatusCache()
	c.JSON(http.StatusOK, gin.H{"message": "nftables 已启动"})
}

func (s *Server) handleServiceStop(c *gin.Context) {
	if s.NftMgr != nil && s.NftMgr.IsUninstalled() {
		c.JSON(http.StatusConflict, gin.H{"error": nft.ErrEngineUninstalled.Error()})
		return
	}
	_ = s.NftMgr.FlushCounters(c.Request.Context())
	cctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	// Check whether our isolated table exists first; NEVER fall back to `systemctl stop nftables`
	// because that flushes host firewall tables (Docker/WireGuard/etc.).
	if _, listErr := s.Runner.Output(cctx, "nft", "list", "table", "inet", "nft_forward"); listErr == nil {
		if _, err := s.Runner.CombinedOutput(cctx, "nft", "delete", "table", "inet", "nft_forward"); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "停止失败"})
			return
		}
	}
	s.NftMgr.ClearCounterSnap()
	s.invalidateStatusCache()
	c.JSON(http.StatusOK, gin.H{"message": "nftables 已停止"})
}

func (s *Server) handleServiceRestart(c *gin.Context) {
	if s.NftMgr != nil && s.NftMgr.IsUninstalled() {
		c.JSON(http.StatusConflict, gin.H{"error": nft.ErrEngineUninstalled.Error()})
		return
	}
	// Single atomic apply via nft -f — eliminates the destructive double reload via `systemctl restart nftables`.
	if err := s.NftMgr.ApplyCurrent(c.Request.Context()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.invalidateStatusCache()
	c.JSON(http.StatusOK, gin.H{"message": "nftables 已重启"})
}

func (s *Server) handleServiceStatus(c *gin.Context) {
	status := s.cachedServiceStatus(c.Request.Context())
	isGFW := false
	if s.GFW != nil {
		isGFW = s.GFW.IsBlocked()
	}
	c.JSON(http.StatusOK, gin.H{"status": status, "gfw_blocked": isGFW})
}
