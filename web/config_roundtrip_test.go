package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"nftables-forward/web/internal/config"
	"nftables-forward/web/internal/realm"
	"nftables-forward/web/internal/validation"
)

// 验证 config.Manager.Save 写出的 TOML 能被完整读回，重点覆盖 [realm] / [telegram] / [security] / [[nodes]] 段
func TestPanelConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")

	var cfg config.PanelConfig
	cfg.Auth.PasswordHash = "$2a$10$abcdefg"
	cfg.Auth.Epoch = 2
	cfg.Server.Port = 3456
	cfg.Nftables.ConfigPath = "/etc/nftables.d/nft-forward.nft"
	cfg.Nftables.RulesPath = "/root/.nft-forward/rules.json"
	cfg.Realm.ConfigPath = "/etc/realm/config.toml"
	cfg.Realm.RulesPath = "/root/.nft-forward/realm_rules.json"
	cfg.Session.Secret = "deadbeef"
	cfg.Metrics.Token = "tok123"
	cfg.Security.AllowPrivateNodes = true
	cfg.Telegram = config.TelegramConfig{
		Enabled:     true,
		BotToken:    "123456:AAsomeTokenValue",
		ChatID:      "-1001234567890",
		DailyReport: true,
		ReportTime:  "09:30",
		AlertQuota:  true,
		AlertGFW:    true,
	}
	cfg.Nodes = []config.NodeConf{{ID: "node0001", Name: "tokyo", URL: "https://1.2.3.4:3456", Token: "nodetok"}}

	mgr := config.NewForTest(cfgPath, cfg)
	if err := mgr.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	var got config.PanelConfig
	if _, err := toml.Decode(string(data), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if got.Telegram != cfg.Telegram {
		t.Errorf("telegram round-trip mismatch:\n got  %+v\n want %+v", got.Telegram, cfg.Telegram)
	}
	if got.Realm.ConfigPath != cfg.Realm.ConfigPath || got.Realm.RulesPath != cfg.Realm.RulesPath {
		t.Errorf("realm round-trip mismatch: got %+v want %+v", got.Realm, cfg.Realm)
	}
	if len(got.Nodes) != 1 || got.Nodes[0].Name != "tokyo" || got.Nodes[0].ID != "node0001" {
		t.Errorf("nodes lost: %+v", got.Nodes)
	}
	if got.Auth.PasswordHash != cfg.Auth.PasswordHash || got.Metrics.Token != "tok123" || !got.Security.AllowPrivateNodes {
		t.Errorf("existing sections regressed: %+v", got)
	}
}

// 回归测试：GET 下发掩码 → 前端原样提交 → 真实 Token 必须保留
func TestBotTokenMaskRoundTrip(t *testing.T) {
	const real = "7123456789:AAHk9xYzExampleRealTokenValue"

	masked := validation.MaskBotToken(real)
	if masked == real {
		t.Fatalf("token 未被掩码: %q", masked)
	}
	if strings.Contains(masked, "AAHk9x") {
		t.Errorf("掩码泄露了 Token 主体: %q", masked)
	}

	cases := []struct {
		name     string
		incoming string
		want     string
	}{
		{"提交掩码视为未修改", masked, real},
		{"空值视为未修改", "", real},
		{"新 Token 正常写入", "9876543210:BBNewTokenValue", "9876543210:BBNewTokenValue"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validation.ResolveBotToken(tc.incoming, real); got != tc.want {
				t.Errorf("ResolveBotToken(%q, real) = %q, want %q", tc.incoming, got, tc.want)
			}
		})
	}

	if got := validation.ResolveBotToken("111111:FirstToken", ""); got != "111111:FirstToken" {
		t.Errorf("首次配置写入失败: %q", got)
	}
}

// 远程配置修改的输入校验：挡住会导致节点重启失败的非法值
func TestRemoteConfigValidators(t *testing.T) {
	shortIDs := map[string]bool{
		"88":                true,
		"0123456789abcdef":  true,
		"":                  false,
		"8":                 false,
		"xyz":               false,
		"0123456789abcdef0": false,
	}
	for in, want := range shortIDs {
		if got := validation.ValidateShortID(in); got != want {
			t.Errorf("ValidateShortID(%q) = %v, want %v", in, got, want)
		}
	}

	if !validation.ValidFingerprints["chrome"] || !validation.ValidFingerprints["firefox"] {
		t.Error("常见指纹应在白名单内")
	}
	if validation.ValidFingerprints["nonsense"] || validation.ValidFingerprints[""] {
		t.Error("非法指纹不应通过")
	}

	if !validation.ValidSSMethods["aes-128-gcm"] || !validation.ValidSSMethods["2022-blake3-aes-256-gcm"] {
		t.Error("常见 SS 加密应在白名单内")
	}
	if validation.ValidSSMethods["rc4-md5"] || validation.ValidSSMethods[""] {
		t.Error("不支持的 SS 加密不应通过")
	}
}

// 验证 Realm 规则能落盘并读回（含 realm_rules.json 路径）
func TestRealmRulesPersistence(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "realm_rules.json")
	cfgPath := filepath.Join(dir, "realm.toml")

	if err := os.WriteFile(rulesPath, []byte(`[{"id":"abc12345","listen_port":"8080","network":"tcp","remote_addr":"1.2.3.4","remote_port":"443","note":"test","enabled":true}]`), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := realm.NewManager(cfgPath, rulesPath, nil)
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := mgr.List()
	if len(got) != 1 || got[0].ListenPort != "8080" || !got[0].Enabled {
		t.Fatalf("realm rules did not survive round-trip: %+v", got)
	}
}

// 验证 HTTP -> HTTPS 重定向对 IPv6 Host 正确加方括号并拒绝非法 Host 注入
func TestHTTPSRedirectIPv6AndHostGuard(t *testing.T) {
	h := buildHTTPSRedirectHandler(3456)

	req := httptest.NewRequest(http.MethodGet, "http://[2001:db8::1]:3457/api/rules?page=2", nil)
	req.Host = "[2001:db8::1]:3457"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("want 301, got %d", rec.Code)
	}
	wantLoc := "https://[2001:db8::1]:3456/api/rules?page=2"
	if got := rec.Header().Get("Location"); got != wantLoc {
		t.Errorf("IPv6 redirect Location = %q, want %q", got, wantLoc)
	}

	// Host header injection attempt must be rejected.
	badReq := httptest.NewRequest(http.MethodGet, "http://evil/path", nil)
	badReq.Host = "good.com@evil.com/x"
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 on malformed Host header, got %d", badRec.Code)
	}
}
