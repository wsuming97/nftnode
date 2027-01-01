package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"nftables-forward/web/internal/auth"
	"nftables-forward/web/internal/config"
	"nftables-forward/web/internal/monitor"
	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/node"
	"nftables-forward/web/internal/notify"
	"nftables-forward/web/internal/realm"
	"nftables-forward/web/internal/store"
	"nftables-forward/web/internal/sysstat"
	"nftables-forward/web/internal/traffic"
)

type noopRunner struct{}

func (noopRunner) CombinedOutput(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return []byte("ok"), nil
}
func (noopRunner) Output(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return []byte(`{"nftables":[]}`), nil
}

func newTestServer(t *testing.T, httpsEnabled bool) (*gin.Engine, *Server, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()

	hash, err := bcrypt.GenerateFromPassword([]byte("AdminPass123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.PanelConfig
	cfg.Auth.PasswordHash = string(hash)
	cfg.Auth.Epoch = 1
	cfg.Server.Port = 3456
	cfg.HTTPS.Enabled = httpsEnabled
	cfg.Session.Secret = "0123456789abcdef0123456789abcdef"
	cfg.Metrics.Token = "metrics-secret-token-xyz"
	cfg.Nftables.ConfigPath = filepath.Join(dir, "nft.conf")
	cfg.Nftables.RulesPath = filepath.Join(dir, "rules.json")
	cfg.Realm.ConfigPath = filepath.Join(dir, "realm.toml")
	cfg.Realm.RulesPath = filepath.Join(dir, "realm_rules.json")

	cfgMgr := config.NewForTest(filepath.Join(dir, "config.toml"), cfg)
	if err := cfgMgr.Save(); err != nil {
		t.Fatal(err)
	}

	runner := noopRunner{}
	nftMgr := nft.NewManager(cfg.Nftables.ConfigPath, cfg.Nftables.RulesPath, runner, nil)
	_ = nftMgr.Load()
	trafficStore := traffic.NewHourlyStore(filepath.Join(dir, "traffic_hourly.json"))
	nftMgr.SetTrafficDeltaHook(func(now time.Time, perRule map[string]uint64) {
		_ = trafficStore.RecordDeltas(now, perRule)
	})
	realmMgr := realm.NewManager(cfg.Realm.ConfigPath, cfg.Realm.RulesPath, runner)
	_ = realmMgr.Load()
	portMu := &sync.Mutex{}
	nftMgr.SetPortCoordLock(portMu)
	realmMgr.SetPortCoordLock(portMu)
	nftMgr.SetExternalPortChecker(realmMgr.HasListenPort)

	applier := node.NewRemoteConfigApplier(runner)
	applier.SetProbeDelaysForTest([]time.Duration{time.Millisecond})

	srv := &Server{
		CfgMgr:         cfgMgr,
		NftMgr:         nftMgr,
		RealmMgr:       realmMgr,
		Master:         node.NewMaster(cfgMgr, http.DefaultTransport),
		Applier:        applier,
		TG:             notify.NewTelegram(cfgMgr.TelegramSnapshot, nil),
		GFW:            monitor.NewGFWDetector(nil),
		Traffic:        trafficStore,
		SysStat:        sysstat.NewCollector(),
		Version:        "v-test",
		PublicIP:       node.NewPublicIPCache(time.Minute),
		Runner:         runner,
		XrayConfigPath: filepath.Join(dir, "xray.json"),
		XrayClientPath: filepath.Join(dir, "reclient.json"),
		SSConfigPath:   filepath.Join(dir, "ss.json"),
		XrayBinPath:    "xray",
	}
	r, err := srv.BuildRouter()
	if err != nil {
		t.Fatalf("BuildRouter: %v", err)
	}
	return r, srv, dir
}

func loginAndGetCookies(t *testing.T, r *gin.Engine, pwd string) (sessionCookie, csrfCookie string) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(fmt.Sprintf(`{"password":%q}`, pwd)))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.50:12345"
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "nft_session" {
			sessionCookie = c.Name + "=" + c.Value
		}
	}

	// Perform authenticated GET /api/rules to receive nft_csrf cookie.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/rules", nil)
	req2.Header.Set("Cookie", sessionCookie)
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("GET /api/rules failed: %d %s", w2.Code, w2.Body.String())
	}
	for _, c := range w2.Result().Cookies() {
		if c.Name == auth.CSRFCookieName {
			csrfCookie = c.Value
		}
	}
	if sessionCookie == "" || csrfCookie == "" {
		t.Fatalf("missing cookies: session=%q csrf=%q", sessionCookie, csrfCookie)
	}
	return sessionCookie, csrfCookie
}

func TestSecurityAuthCSRFRateLimitAndSessionRevocation(t *testing.T) {
	r, _, _ := newTestServer(t, true)

	// 1. Unauthenticated /api/rules must return 401 JSON (NOT 302 HTML).
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/rules", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 JSON on unauthenticated /api/rules, got %d", w.Code)
	}

	// 2. X-Forwarded-For spoofing must NOT bypass login rate limiter (SetTrustedProxies(nil)).
	var got429 bool
	for i := 1; i <= 6; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"password":"wrong"}`))
		req.RemoteAddr = "198.51.100.9:55555"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
		r.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
		}
	}
	if !got429 {
		t.Fatal("X-Forwarded-For bypassed login rate limiter")
	}

	// 3. Login verifies HttpOnly + SameSite=Lax + Secure when HTTPS enabled.
	recLogin := httptest.NewRecorder()
	reqLogin := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"password":"AdminPass123"}`))
	reqLogin.RemoteAddr = "198.51.100.50:12345"
	r.ServeHTTP(recLogin, reqLogin)
	scHeader := recLogin.Header().Get("Set-Cookie")
	if !strings.Contains(scHeader, "HttpOnly") || !strings.Contains(scHeader, "SameSite=Lax") || !strings.Contains(scHeader, "Secure") {
		t.Errorf("Set-Cookie missing security flags: %s", scHeader)
	}

	sessA, csrfA := loginAndGetCookies(t, r, "AdminPass123")
	sessB, _ := loginAndGetCookies(t, r, "AdminPass123")

	// 4. CSRF blocks POST /api/rules without X-CSRF-Token (including text/plain) and foreign Origin.
	recNoCSRF := httptest.NewRecorder()
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443"}`))
	reqNoCSRF.Header.Set("Content-Type", "text/plain")
	reqNoCSRF.Header.Set("Cookie", sessA+"; "+auth.CSRFCookieName+"="+csrfA)
	r.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Errorf("expected 403 without X-CSRF-Token, got %d", recNoCSRF.Code)
	}

	recForeign := httptest.NewRecorder()
	reqForeign := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443"}`))
	reqForeign.Host = "panel.example.com"
	reqForeign.Header.Set("Origin", "https://evil.example")
	reqForeign.Header.Set("Cookie", sessA+"; "+auth.CSRFCookieName+"="+csrfA)
	reqForeign.Header.Set(auth.CSRFHeaderName, csrfA)
	r.ServeHTTP(recForeign, reqForeign)
	if recForeign.Code != http.StatusForbidden {
		t.Errorf("expected 403 on cross-origin Origin header, got %d", recForeign.Code)
	}

	// Valid CSRF token succeeds.
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443"}`))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Cookie", sessA+"; "+auth.CSRFCookieName+"="+csrfA)
	reqOK.Header.Set(auth.CSRFHeaderName, csrfA)
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("expected 201 with valid CSRF, got %d %s", recOK.Code, recOK.Body.String())
	}

	// 5. Password change enforces >= 8 chars and immediately invalidates other session (sessB).
	recShort := httptest.NewRecorder()
	reqShort := httptest.NewRequest(http.MethodPut, "/api/password", strings.NewReader(`{"old_password":"AdminPass123","new_password":"short"}`))
	reqShort.Header.Set("Cookie", sessA+"; "+auth.CSRFCookieName+"="+csrfA)
	reqShort.Header.Set(auth.CSRFHeaderName, csrfA)
	r.ServeHTTP(recShort, reqShort)
	if recShort.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for <8 char password, got %d", recShort.Code)
	}

	recPwd := httptest.NewRecorder()
	reqPwd := httptest.NewRequest(http.MethodPut, "/api/password", strings.NewReader(`{"old_password":"AdminPass123","new_password":"NewStrongPass99"}`))
	reqPwd.Header.Set("Cookie", sessA+"; "+auth.CSRFCookieName+"="+csrfA)
	reqPwd.Header.Set(auth.CSRFHeaderName, csrfA)
	r.ServeHTTP(recPwd, reqPwd)
	if recPwd.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", recPwd.Code, recPwd.Body.String())
	}

	// Old session B must immediately receive 401!
	recRevoked := httptest.NewRecorder()
	reqRevoked := httptest.NewRequest(http.MethodGet, "/api/rules", nil)
	reqRevoked.Header.Set("Cookie", sessB)
	r.ServeHTTP(recRevoked, reqRevoked)
	if recRevoked.Code != http.StatusUnauthorized {
		t.Errorf("old session was NOT revoked after password change: got %d", recRevoked.Code)
	}
}

func TestNodesManageSSRFMaskingUUIDAndRemoteUpdateValidation(t *testing.T) {
	r, srv, _ := newTestServer(t, false)
	sess, csrf := loginAndGetCookies(t, r, "AdminPass123")

	// 1. SSRF private URL rejected by default.
	recSSRF := httptest.NewRecorder()
	reqSSRF := httptest.NewRequest(http.MethodPost, "/api/nodes/manage", strings.NewReader(`{"name":"meta","url":"http://169.254.169.254","token":"tok123456789"}`))
	reqSSRF.Header.Set("Cookie", sess+"; "+auth.CSRFCookieName+"="+csrf)
	reqSSRF.Header.Set(auth.CSRFHeaderName, csrf)
	r.ServeHTTP(recSSRF, reqSSRF)
	if recSSRF.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for metadata SSRF URL, got %d %s", recSSRF.Code, recSSRF.Body.String())
	}

	// 2. Add two public nodes, verify plaintext token is NEVER returned in GET /api/nodes/manage.
	addNode := func(name, url, tok string) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/nodes/manage", strings.NewReader(fmt.Sprintf(`{"name":%q,"url":%q,"token":%q}`, name, url, tok)))
		req.Header.Set("Cookie", sess+"; "+auth.CSRFCookieName+"="+csrf)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("add node failed: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Node struct {
				ID string `json:"id"`
			} `json:"node"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Node.ID
	}

	idA := addNode("node-A", "https://198.51.100.1:3456", "SUPER_SECRET_TOKEN_A")
	idB := addNode("node-B", "https://198.51.100.2:3456", "SUPER_SECRET_TOKEN_B")

	recList := httptest.NewRecorder()
	reqList := httptest.NewRequest(http.MethodGet, "/api/nodes/manage", nil)
	reqList.Header.Set("Cookie", sess)
	r.ServeHTTP(recList, reqList)
	if strings.Contains(recList.Body.String(), "SUPER_SECRET_TOKEN") {
		t.Fatalf("GET /api/nodes/manage leaked plaintext token: %s", recList.Body.String())
	}

	// Delete node-A by UUID; node-B remains addressable by idB without index shift TOCTOU!
	recDel := httptest.NewRecorder()
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/nodes/manage/"+idA, nil)
	reqDel.Header.Set("Cookie", sess+"; "+auth.CSRFCookieName+"="+csrf)
	reqDel.Header.Set(auth.CSRFHeaderName, csrf)
	r.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("delete node-A failed: %d", recDel.Code)
	}
	gotB, ok := srv.CfgMgr.GetNode(idB)
	if !ok || gotB.Name != "node-B" {
		t.Fatalf("node-B lookup by UUID failed after deleting node-A: ok=%v got=%+v", ok, gotB)
	}

	// 3. /api/node/update-xray accepts IPv6 dest & rejects bad spider_x; /api/node/update-ss rejects invalid SS-2022 key.
	_ = os.WriteFile(srv.XrayConfigPath, []byte(`{"inbounds":[{"port":443,"settings":{"clients":[{"id":"uuid-1","flow":"xtls-rprx-vision"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"shortIds":["88"]}}}]}`), 0600)
	_ = os.WriteFile(srv.SSConfigPath, []byte(`{"server":"::","server_port":8388,"password":"old","method":"aes-128-gcm"}`), 0600)

	recXray := httptest.NewRecorder()
	reqXray := httptest.NewRequest(http.MethodPost, "/api/node/update-xray", strings.NewReader(`{"dest":"[2001:db8::1]:443","spider_x":"/valid"}`))
	reqXray.Header.Set("Authorization", "Bearer metrics-secret-token-xyz")
	r.ServeHTTP(recXray, reqXray)
	if recXray.Code != http.StatusOK {
		t.Errorf("expected IPv6 dest accepted, got %d %s", recXray.Code, recXray.Body.String())
	}

	recSSBad := httptest.NewRecorder()
	reqSSBad := httptest.NewRequest(http.MethodPost, "/api/node/update-ss", strings.NewReader(`{"method":"2022-blake3-aes-128-gcm","password":"too-short-not-base64"}`))
	reqSSBad.Header.Set("Authorization", "Bearer metrics-secret-token-xyz")
	r.ServeHTTP(recSSBad, reqSSBad)
	if recSSBad.Code != http.StatusBadRequest {
		t.Errorf("expected 400 on invalid SS-2022 key, got %d %s", recSSBad.Code, recSSBad.Body.String())
	}
}

func TestHelperExternalConfigWriter(t *testing.T) {
	cfgPath := os.Getenv("NFT_TEST_XRAY_CFG")
	readyPath := os.Getenv("NFT_TEST_XRAY_READY")
	if cfgPath == "" || readyPath == "" {
		return
	}
	err := store.WithFileLock(cfgPath, func() error {
		if err := os.WriteFile(readyPath, []byte("locked"), 0600); err != nil {
			return err
		}
		time.Sleep(250 * time.Millisecond)
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			return err
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		inbounds := doc["inbounds"].([]any)
		ib := inbounds[0].(map[string]any)
		ss := ib["streamSettings"].(map[string]any)
		rs := ss["realitySettings"].(map[string]any)
		rs["shortIds"] = []string{"beef"}
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		return store.AtomicWriteFile(cfgPath, out, 0600, false)
	})
	if err != nil {
		t.Fatalf("external writer failed: %v", err)
	}
}

func TestHandleNodeUpdateXrayDoesNotOverwriteConcurrentExternalUpdate(t *testing.T) {
	r, srv, dir := newTestServer(t, true)
	initCfg := `{
  "inbounds": [{
    "port": 443,
    "settings": {"clients": [{"id": "uuid-1", "flow": "xtls-rprx-vision"}]},
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {"dest": "initial.example:443", "serverNames": ["initial.example"], "shortIds": ["aaaa"]}
    }
  }]
}`
	if err := os.WriteFile(srv.XrayConfigPath, []byte(initCfg), 0600); err != nil {
		t.Fatal(err)
	}

	readyPath := filepath.Join(dir, "writer.ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperExternalConfigWriter$")
	cmd.Env = append(os.Environ(),
		"NFT_TEST_XRAY_CFG="+srv.XrayConfigPath,
		"NFT_TEST_XRAY_READY="+readyPath,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start external writer: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(readyPath); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("external writer never acquired lock")
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/node/update-xray", strings.NewReader(`{"port":8443}`))
	req.Header.Set("Authorization", "Bearer metrics-secret-token-xyz")
	r.ServeHTTP(rec, req)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("external writer exited with error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/node/update-xray failed: %d %s", rec.Code, rec.Body.String())
	}

	finalRaw, err := os.ReadFile(srv.XrayConfigPath)
	if err != nil {
		t.Fatalf("read final config: %v", err)
	}
	var finalDoc map[string]any
	if err := json.Unmarshal(finalRaw, &finalDoc); err != nil {
		t.Fatal(err)
	}
	ib := finalDoc["inbounds"].([]any)[0].(map[string]any)
	if port, _ := ib["port"].(float64); int(port) != 8443 {
		t.Fatalf("expected port=8443, got %v", ib["port"])
	}
	sids := ib["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["shortIds"].([]any)
	if len(sids) != 1 || sids[0] != "beef" {
		t.Fatalf("concurrent external update lost! expected shortIds=[\"beef\"], got %v", sids)
	}
}

func TestRuleEnabledHourlyTrafficSystemStatsAndGroupAPI(t *testing.T) {
	r, srv, dir := newTestServer(t, false)

	// 1. New endpoints must require session auth (401 JSON).
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/traffic/hourly"},
		{http.MethodGet, "/api/system/stats"},
		{http.MethodPut, "/api/rules/nonexistent/enabled"},
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without auth: got %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	sess, csrf := loginAndGetCookies(t, r, "AdminPass123")
	authedReq := func(method, path, body string, withCSRF bool) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		var reader *strings.Reader
		if body != "" {
			reader = strings.NewReader(body)
		} else {
			reader = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Content-Type", "application/json")
		if withCSRF {
			req.Header.Set("Cookie", sess+"; "+auth.CSRFCookieName+"="+csrf)
			req.Header.Set(auth.CSRFHeaderName, csrf)
		} else {
			req.Header.Set("Cookie", sess+"; "+auth.CSRFCookieName+"="+csrf)
		}
		r.ServeHTTP(rec, req)
		return rec
	}

	// 2. PUT /api/rules/:id/enabled requires CSRF token.
	if rec := authedReq(http.MethodPut, "/api/rules/abc/enabled", `{"enabled":false}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("PUT /enabled without CSRF: got %d, want 403", rec.Code)
	}

	// 3. Create rule with group; invalid group returns 400.
	if rec := authedReq(http.MethodPost, "/api/rules", `{"local_port":"5001","remote_addr":"1.2.3.4","remote_port":"443","group":"bad<tag>"}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid group: got %d, want 400", rec.Code)
	}
	recAdd := authedReq(http.MethodPost, "/api/rules", `{"local_port":"5001","remote_addr":"1.2.3.4","remote_port":"443","group":"香港中转","quota_gb":1}`, true)
	if recAdd.Code != http.StatusCreated {
		t.Fatalf("add rule failed: %d %s", recAdd.Code, recAdd.Body.String())
	}
	var created nft.ForwardRule
	if err := json.Unmarshal(recAdd.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Group != "香港中转" || !created.Enabled || created.DisabledReason != "" {
		t.Fatalf("unexpected created rule: %+v", created)
	}

	// 4. PUT /api/rules/:id/enabled validation, 404, pause, resume, 409 quota conflict.
	if rec := authedReq(http.MethodPut, "/api/rules/"+created.ID+"/enabled", `{}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing enabled field: got %d, want 400", rec.Code)
	}
	if rec := authedReq(http.MethodPut, "/api/rules/does-not-exist/enabled", `{"enabled":false}`, true); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown rule id: got %d, want 404", rec.Code)
	}
	recPause := authedReq(http.MethodPut, "/api/rules/"+created.ID+"/enabled", `{"enabled":false}`, true)
	if recPause.Code != http.StatusOK {
		t.Fatalf("pause failed: %d %s", recPause.Code, recPause.Body.String())
	}
	var toggleResp struct {
		Rule nft.ForwardRule `json:"rule"`
	}
	_ = json.Unmarshal(recPause.Body.Bytes(), &toggleResp)
	if toggleResp.Rule.Enabled || toggleResp.Rule.DisabledReason != "manual" {
		t.Fatalf("expected paused manual rule, got %+v", toggleResp.Rule)
	}

	recResume := authedReq(http.MethodPut, "/api/rules/"+created.ID+"/enabled", `{"enabled":true}`, true)
	if recResume.Code != http.StatusOK {
		t.Fatalf("resume failed: %d %s", recResume.Code, recResume.Body.String())
	}

	// Trigger directional traffic & quota overflow via ReconcileCycleDirectional.
	srv.NftMgr.ReconcileCycleDirectional(context.Background(), map[string]nft.RuleCounter{
		"5001": {Total: 2 * 1024 * 1024 * 1024, Up: 500 * 1024 * 1024, Down: 1548 * 1024 * 1024, HasDir: true},
	}, nil, false)

	// Enabling over-quota rule must return 409 Conflict.
	if rec := authedReq(http.MethodPut, "/api/rules/"+created.ID+"/enabled", `{"enabled":true}`, true); rec.Code != http.StatusConflict {
		t.Fatalf("enabling over-quota rule: got %d %s, want 409", rec.Code, rec.Body.String())
	}

	// GET /api/rules must expose enabled, disabled_reason, group, bytes_up, bytes_down.
	recList := authedReq(http.MethodGet, "/api/rules", "", false)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /api/rules: %d", recList.Code)
	}
	var listBody map[string]any
	_ = json.Unmarshal(recList.Body.Bytes(), &listBody)
	rulesArr := listBody["rules"].([]any)
	r0 := rulesArr[0].(map[string]any)
	for _, field := range []string{"enabled", "disabled_reason", "group", "bytes_up", "bytes_down", "used_bytes"} {
		if _, ok := r0[field]; !ok {
			t.Errorf("GET /api/rules missing field %q in %v", field, r0)
		}
	}
	if r0["disabled_reason"] != "quota" {
		t.Errorf("expected disabled_reason=quota, got %v", r0["disabled_reason"])
	}

	// 5. GET /api/traffic/hourly returns 24 hours + peak + total_bytes and persists traffic_hourly.json.
	recHourly := authedReq(http.MethodGet, "/api/traffic/hourly", "", false)
	if recHourly.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/hourly: %d %s", recHourly.Code, recHourly.Body.String())
	}
	var hourly traffic.HourlyResponse
	if err := json.Unmarshal(recHourly.Body.Bytes(), &hourly); err != nil {
		t.Fatal(err)
	}
	if len(hourly.Hours) != 24 {
		t.Fatalf("expected 24 hourly buckets, got %d", len(hourly.Hours))
	}
	wantBytes := uint64(500*1024*1024 + 1548*1024*1024)
	if hourly.TotalBytes != wantBytes || hourly.Peak.Bytes != wantBytes {
		t.Fatalf("unexpected hourly totals: total=%d peak=%+v want=%d", hourly.TotalBytes, hourly.Peak, wantBytes)
	}
	if _, err := os.Stat(filepath.Join(dir, "traffic_hourly.json")); err != nil {
		t.Fatalf("traffic_hourly.json was not persisted: %v", err)
	}

	// 6. GET /api/system/stats returns valid structure & version & nftables status.
	recStats := authedReq(http.MethodGet, "/api/system/stats", "", false)
	if recStats.Code != http.StatusOK {
		t.Fatalf("GET /api/system/stats: %d %s", recStats.Code, recStats.Body.String())
	}
	var st sysstat.SystemStats
	if err := json.Unmarshal(recStats.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Version != "v-test" || st.OS == "" || st.Nftables.Status != "运行中" || !st.Nftables.Running {
		t.Fatalf("unexpected system stats: %+v", st)
	}
}
