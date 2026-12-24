package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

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
)

type stubRunner struct{}

func (stubRunner) CombinedOutput(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return []byte("ok"), nil
}
func (stubRunner) Output(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return []byte(`{"nftables":[]}`), nil
}

func TestUpgradeV200ToV210Compatibility(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()

	const oldPassword = "OldV200Password!"
	hashBytes, err := bcrypt.GenerateFromPassword([]byte(oldPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.toml")
	nftConf := filepath.Join(dir, "nft-forward.nft")
	rulesPath := filepath.Join(dir, "rules.json")
	realmConf := filepath.Join(dir, "realm.toml")
	realmRulesPath := filepath.Join(dir, "realm_rules.json")

	// Realistic v2.0.0 config.toml
	v200Config := fmt.Sprintf(`[auth]
password_hash = %q
epoch = 3

[server]
port = 13456

[https]
enabled = false
cert_file = ""
key_file = ""

[nftables]
config_path = %q
rules_path = %q

[realm]
config_path = %q
rules_path = %q

[telegram]
enabled = true
bot_token = "7123456789:AAHk9xYzRealLegacyToken"
chat_id = "-100987654321"
daily_report = true
report_time = "09:15"
alert_quota = true
alert_gfw = true

[session]
secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[metrics]
token = "legacy-metrics-token-123456"

[[nodes]]
id = "node-hk-01"
name = "香港节点"
url = "https://203.0.113.10:3456"
token = "hk-node-secret-token"
`, string(hashBytes), nftConf, rulesPath, realmConf, realmRulesPath)
	if err := os.WriteFile(cfgPath, []byte(v200Config), 0600); err != nil {
		t.Fatal(err)
	}

	// Realistic v2.0.0 rules.json (missing group, bytes_up, bytes_down; one disabled rule missing disabled_reason)
	v200Rules := `[
		{"id":"r-active","local_port":"2222","remote_addr":"198.51.100.1","remote_port":"443","note":"hist-active","used_bytes":123456789,"quota_gb":50,"enabled":true,"reset_day":10,"last_reset_time":"2026-12","schema_version":2},
		{"id":"r-quota","local_port":"2223","remote_addr":"198.51.100.2","remote_port":"443","note":"over-quota","used_bytes":2147483648,"quota_gb":1,"enabled":false,"disabled_reason":"quota","reset_day":1,"last_reset_time":"2026-12","schema_version":2},
		{"id":"r-legacy-dis","local_port":"2224","remote_addr":"198.51.100.3","remote_port":"8443","note":"no-reason","used_bytes":1000,"quota_gb":10,"enabled":false,"reset_day":0,"last_reset_time":"","schema_version":1},
		{"id":"r-domain","local_port":"2225","remote_addr":"ddns.example.com","remote_port":"443","note":"ddns","used_bytes":4096,"quota_gb":0,"enabled":true,"reset_day":0,"last_reset_time":"","last_resolved_ip":"203.0.113.55","schema_version":2}
	]`
	if err := os.WriteFile(rulesPath, []byte(v200Rules), 0600); err != nil {
		t.Fatal(err)
	}

	v200Realm := `[
		{"id":"rm-1","listen":"0.0.0.0:14444","remote":"198.51.100.8:443","protocol":"tcp+udp","note":"legacy-realm"}
	]`
	if err := os.WriteFile(realmRulesPath, []byte(v200Realm), 0600); err != nil {
		t.Fatal(err)
	}

	// Boot v2.1.0 components against v2.0.0 data
	cfgMgr, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	snap := cfgMgr.Snapshot()
	if snap.Auth.Epoch != 3 {
		t.Fatalf("expected auth.epoch preserved as 3, got %d", snap.Auth.Epoch)
	}

	runner := stubRunner{}
	nftMgr := nft.NewManager(snap.Nftables.ConfigPath, snap.Nftables.RulesPath, runner, nil)
	if err := nftMgr.Load(); err != nil {
		t.Fatalf("nftMgr.Load: %v", err)
	}
	realmMgr := realm.NewManager(snap.Realm.ConfigPath, snap.Realm.RulesPath, runner)
	if err := realmMgr.Load(); err != nil {
		t.Fatalf("realmMgr.Load: %v", err)
	}
	hourlyStore := traffic.NewHourlyStore(filepath.Join(dir, "traffic_hourly.json"))
	if err := hourlyStore.Load(); err != nil {
		t.Fatalf("hourlyStore.Load: %v", err)
	}

	srv := &httpapi.Server{
		CfgMgr:    cfgMgr,
		NftMgr:    nftMgr,
		RealmMgr:  realmMgr,
		Master:    node.NewMaster(cfgMgr, node.NewSharedTransport(cfgMgr.AllowPrivateNodes)),
		TG:        notify.NewTelegram(cfgMgr.TelegramSnapshot, nil),
		GFW:       monitor.NewGFWDetector(nil),
		Traffic:   hourlyStore,
		SysStat:   sysstat.NewCollector(),
		Version:   "v2.1.0",
		Runner:    runner,
		LoginRL:   auth.NewRateLimiter(5, time.Minute),
		MetricsRL: auth.NewRateLimiter(20, time.Minute),
	}
	router, err := srv.BuildRouter()
	if err != nil {
		t.Fatalf("BuildRouter: %v", err)
	}

	// 1. Login with legacy v2.0.0 password
	loginReq := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"password":"`+oldPassword+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	router.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login with v2.0.0 password failed: code=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()

	doGET := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: code=%d body=%s", path, rec.Code, rec.Body.String())
		}
		return rec
	}

	// 2. Telegram config inherited & bot_token masked
	var tgResp struct {
		Enabled     bool   `json:"enabled"`
		BotToken    string `json:"bot_token"`
		ChatID      string `json:"chat_id"`
		DailyReport bool   `json:"daily_report"`
		ReportTime  string `json:"report_time"`
		AlertQuota  bool   `json:"alert_quota"`
		AlertGFW    bool   `json:"alert_gfw"`
	}
	if err := json.Unmarshal(doGET("/api/tg/config").Body.Bytes(), &tgResp); err != nil {
		t.Fatal(err)
	}
	if !tgResp.Enabled || tgResp.ChatID != "-100987654321" || tgResp.ReportTime != "09:15" ||
		!tgResp.DailyReport || !tgResp.AlertQuota || !tgResp.AlertGFW {
		t.Fatalf("TG config not inherited: %+v", tgResp)
	}
	if tgResp.BotToken == "" || strings.Contains(tgResp.BotToken, "AAHk9xYz") {
		t.Fatalf("TG bot_token not properly masked: %q", tgResp.BotToken)
	}

	// 3. Realm rules inherited
	var realmResp struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(doGET("/api/realm/rules").Body.Bytes(), &realmResp); err != nil {
		t.Fatal(err)
	}
	if len(realmResp.Rules) != 1 || realmResp.Rules[0]["id"] != "rm-1" {
		t.Fatalf("Realm rules not inherited: %+v", realmResp)
	}

	// 4. Managed nodes inherited
	var nodesResp struct {
		Nodes []config.NodeView `json:"nodes"`
	}
	if err := json.Unmarshal(doGET("/api/nodes/manage").Body.Bytes(), &nodesResp); err != nil {
		t.Fatal(err)
	}
	if len(nodesResp.Nodes) != 1 || nodesResp.Nodes[0].ID != "node-hk-01" || nodesResp.Nodes[0].Name != "香港节点" {
		t.Fatalf("Managed nodes not inherited: %+v", nodesResp)
	}

	// 5. Rules inherited with backward-compatible v2.1.0 fields
	var rulesResp struct {
		Rules []nft.ForwardRule `json:"rules"`
		Total int               `json:"total"`
	}
	if err := json.Unmarshal(doGET("/api/rules").Body.Bytes(), &rulesResp); err != nil {
		t.Fatal(err)
	}
	if rulesResp.Total != 4 || len(rulesResp.Rules) != 4 {
		t.Fatalf("expected 4 inherited rules, got total=%d len=%d", rulesResp.Total, len(rulesResp.Rules))
	}
	byID := make(map[string]nft.ForwardRule, 4)
	for _, r := range rulesResp.Rules {
		byID[r.ID] = r
	}
	if r := byID["r-active"]; r.UsedBytes != 123456789 || r.QuotaGB != 50 || r.ResetDay != 10 ||
		r.LastResetTime != "2026-12" || !r.Enabled || r.DisabledReason != "" ||
		r.Group != "" || r.BytesUp != 0 || r.BytesDown != 0 {
		t.Fatalf("r-active mismatch: %+v", r)
	}
	if r := byID["r-quota"]; r.Enabled || r.DisabledReason != "quota" || r.UsedBytes != 2147483648 {
		t.Fatalf("r-quota mismatch: %+v", r)
	}
	if r := byID["r-legacy-dis"]; r.Enabled || r.DisabledReason != "manual" || r.SchemaVersion != nft.CurrentSchemaVersion {
		t.Fatalf("r-legacy-dis mismatch: %+v", r)
	}
	if r := byID["r-domain"]; r.LastResolvedIP != "203.0.113.55" || !r.Enabled {
		t.Fatalf("r-domain mismatch: %+v", r)
	}

	// 6. Hourly traffic endpoint returns valid 24-hour empty response
	var hourlyResp traffic.HourlyResponse
	if err := json.Unmarshal(doGET("/api/traffic/hourly").Body.Bytes(), &hourlyResp); err != nil {
		t.Fatal(err)
	}
	if len(hourlyResp.Hours) != 24 || hourlyResp.TotalBytes != 0 {
		t.Fatalf("unexpected hourly fallback response: len=%d total=%d", len(hourlyResp.Hours), hourlyResp.TotalBytes)
	}

	// 7. System stats returns version v2.1.0 without error on any OS
	var sysResp struct {
		Version  string `json:"version"`
		Nftables struct {
			Status string `json:"status"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(doGET("/api/system/stats").Body.Bytes(), &sysResp); err != nil {
		t.Fatal(err)
	}
	if sysResp.Version != "v2.1.0" || sysResp.Nftables.Status == "" {
		t.Fatalf("unexpected system stats response: %+v", sysResp)
	}
}
