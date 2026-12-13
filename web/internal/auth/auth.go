package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

const (
	CSRFCookieName = "nft_csrf"
	CSRFHeaderName = "X-CSRF-Token"
)

type attemptEntry struct {
	count     int
	lastSeen  time.Time
	lockUntil time.Time
}

// RateLimiter tracks per-IP failed attempts with TTL expiration and a hard entry cap to prevent OOM.
type RateLimiter struct {
	mu           sync.Mutex
	entries      map[string]*attemptEntry
	maxAttempts  int
	lockDuration time.Duration
	maxEntries   int
}

func NewRateLimiter(maxAttempts int, lockDuration time.Duration) *RateLimiter {
	return &RateLimiter{
		entries:      make(map[string]*attemptEntry),
		maxAttempts:  maxAttempts,
		lockDuration: lockDuration,
		maxEntries:   10000,
	}
}

func (rl *RateLimiter) IsLocked(key string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	e, ok := rl.entries[key]
	if !ok {
		return false, 0
	}
	now := time.Now()
	if !e.lockUntil.IsZero() {
		if now.Before(e.lockUntil) {
			return true, time.Until(e.lockUntil)
		}
		delete(rl.entries, key)
		return false, 0
	}
	if now.Sub(e.lastSeen) > rl.lockDuration {
		delete(rl.entries, key)
	}
	return false, 0
}

func (rl *RateLimiter) RecordFailure(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	if len(rl.entries) >= rl.maxEntries {
		rl.evictLocked(now)
	}
	e, ok := rl.entries[key]
	if !ok {
		e = &attemptEntry{}
		rl.entries[key] = e
	}
	e.count++
	e.lastSeen = now
	if e.count >= rl.maxAttempts {
		e.lockUntil = now.Add(rl.lockDuration)
		log.Printf("IP %s 连续失败 %d 次，已锁定 %v", key, rl.maxAttempts, rl.lockDuration)
	}
}

func (rl *RateLimiter) Clear(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.entries, key)
}

func (rl *RateLimiter) Len() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.entries)
}

// Cleanup removes expired entries and stale sub-threshold attempts.
func (rl *RateLimiter) Cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.evictLocked(time.Now())
}

func (rl *RateLimiter) evictLocked(now time.Time) {
	for k, e := range rl.entries {
		if !e.lockUntil.IsZero() && !now.Before(e.lockUntil) {
			delete(rl.entries, k)
		} else if e.lockUntil.IsZero() && now.Sub(e.lastSeen) > rl.lockDuration {
			delete(rl.entries, k)
		}
	}
	// If still over cap (e.g. active flood), drop oldest unlocked entries first, then oldest overall.
	if len(rl.entries) >= rl.maxEntries {
		for k, e := range rl.entries {
			if e.lockUntil.IsZero() {
				delete(rl.entries, k)
				if len(rl.entries) < rl.maxEntries/2 {
					return
				}
			}
		}
		for k := range rl.entries {
			delete(rl.entries, k)
			if len(rl.entries) < rl.maxEntries/2 {
				return
			}
		}
	}
}

func (rl *RateLimiter) StartCleanup(ctx context.Context, interval time.Duration) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rl.Cleanup()
			}
		}
	}()
}

// SessionOptions returns hardened cookie session options.
func SessionOptions(httpsEnabled bool) sessions.Options {
	return sessions.Options{
		HttpOnly: true,
		Secure:   httpsEnabled,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600 * 4,
		Path:     "/",
	}
}

// ConstantTimeBearer compares Authorization header against "Bearer <token>" in constant time.
func ConstantTimeBearer(authHeader, token string) bool {
	if token == "" {
		return false
	}
	expected := "Bearer " + token
	return subtle.ConstantTimeCompare([]byte(authHeader), []byte(expected)) == 1
}

// MetricsAuthMiddleware authenticates managed-node API requests with constant-time Bearer token
// comparison and per-IP failure rate limiting.
func MetricsAuthMiddleware(tokenFn func() string, rl *RateLimiter) gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()
		if rl != nil {
			if locked, _ := rl.IsLocked(ip); locked {
				c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "Too Many Requests"})
				return
			}
		}
		if !ConstantTimeBearer(c.GetHeader("Authorization"), tokenFn()) {
			if rl != nil {
				rl.RecordFailure(ip)
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}
		if rl != nil {
			rl.Clear(ip)
		}
		c.Next()
	}
}

// AuthRequired verifies the session user and current auth epoch (revoking sessions after password change).
// API paths receive 401 JSON; browser navigation paths redirect 302 to /login.
func AuthRequired(epochFn func() int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		session := sessions.Default(c)
		user := session.Get("user")
		epoch := session.Get("auth_epoch")
		validEpoch := false
		switch v := epoch.(type) {
		case int64:
			validEpoch = (v == epochFn())
		case int:
			validEpoch = (int64(v) == epochFn())
		}

		if user == nil || !validEpoch {
			if strings.HasPrefix(c.Request.URL.Path, "/api/") ||
				strings.Contains(c.GetHeader("Accept"), "application/json") {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
				return
			}
			c.Redirect(http.StatusFound, "/login")
			c.Abort()
			return
		}
		c.Next()
	}
}

func generateCSRFToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

func setCSRFCookie(c *gin.Context, token string, httpsEnabled bool) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   3600 * 4,
		HttpOnly: false, // readable by same-origin JS for double-submit header
		Secure:   httpsEnabled,
		SameSite: http.SameSiteLaxMode,
	})
}

// EnsureCSRFCookie ensures a CSRF cookie exists on safe GET requests (e.g. "/" and "/login").
func EnsureCSRFCookie(httpsEnabled bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
			if tok, err := c.Cookie(CSRFCookieName); err != nil || len(tok) < 32 {
				if newTok := generateCSRFToken(); newTok != "" {
					setCSRFCookie(c, newTok, httpsEnabled)
				}
			}
		}
		c.Next()
	}
}

// CSRFMiddleware enforces same-origin Origin/Referer checks plus double-submit CSRF token
// matching on all state-changing browser API requests.
func CSRFMiddleware(httpsEnabled bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			if tok, err := c.Cookie(CSRFCookieName); err != nil || len(tok) < 32 {
				if newTok := generateCSRFToken(); newTok != "" {
					setCSRFCookie(c, newTok, httpsEnabled)
				}
			}
			c.Next()
			return
		}

		// 1. Origin / Referer same-host verification when provided by browser.
		if origin := c.GetHeader("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(u.Host, c.Request.Host) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "CSRF 校验失败: Origin 不匹配"})
				return
			}
		} else if ref := c.GetHeader("Referer"); ref != "" {
			u, err := url.Parse(ref)
			if err != nil || !strings.EqualFold(u.Host, c.Request.Host) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "CSRF 校验失败: Referer 不匹配"})
				return
			}
		}

		// 2. Double-submit cookie <-> X-CSRF-Token header check.
		cookieTok, err := c.Cookie(CSRFCookieName)
		headerTok := c.GetHeader(CSRFHeaderName)
		if err != nil || cookieTok == "" || headerTok == "" ||
			subtle.ConstantTimeCompare([]byte(cookieTok), []byte(headerTok)) != 1 {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "CSRF 校验失败，请刷新页面重试"})
			return
		}

		c.Next()
	}
}
