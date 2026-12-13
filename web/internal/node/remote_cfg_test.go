package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nftables-forward/web/internal/config"
)

type mockCmdRunner struct {
	failRestartOnAttempt int
	failProbeOnAttempt   int
	restartCalls         int
	probeCalls           int
}

func (m *mockCmdRunner) CombinedOutput(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) >= 1 {
		if args[0] == "restart" {
			m.restartCalls++
			if m.failRestartOnAttempt > 0 && m.restartCalls == m.failRestartOnAttempt {
				return []byte("restart error"), errors.New("exit 1")
			}
		}
		if args[0] == "is-active" {
			m.probeCalls++
			if m.failProbeOnAttempt > 0 && m.probeCalls == m.failProbeOnAttempt {
				return []byte("inactive"), errors.New("exit 3")
			}
		}
	}
	return []byte("ok"), nil
}

func (m *mockCmdRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return m.CombinedOutput(ctx, name, args...)
}

func TestApplyServiceConfigRollbackOnRestartAndValidationFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	orig := []byte(`{"version":"old"}`)
	if err := os.WriteFile(cfgPath, orig, 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Validation failure must leave live file untouched.
	runner := &mockCmdRunner{}
	applier := NewRemoteConfigApplier(runner)
	applier.SetProbeDelaysForTest([]time.Duration{time.Millisecond, time.Millisecond})
	applier.Lock()
	err := applier.ApplyServiceConfig(context.Background(), cfgPath, []byte(`{"version":"bad"}`), "xray", func(_ context.Context, _ string) error {
		return errors.New("invalid syntax")
	})
	applier.Unlock()
	if err == nil || !strings.Contains(err.Error(), "配置校验未通过") {
		t.Fatalf("expected validation error, got %v", err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != string(orig) {
		t.Fatalf("live file mutated on validation failure: %s", got)
	}

	// 2. Restart failure on new config must rollback live file to orig and restart successfully.
	runner2 := &mockCmdRunner{failRestartOnAttempt: 1}
	applier2 := NewRemoteConfigApplier(runner2)
	applier2.SetProbeDelaysForTest([]time.Duration{time.Millisecond, time.Millisecond})
	applier2.Lock()
	err = applier2.ApplyServiceConfig(context.Background(), cfgPath, []byte(`{"version":"new"}`), "xray", nil)
	applier2.Unlock()
	if err == nil || !strings.Contains(err.Error(), "已回滚到原配置") {
		t.Fatalf("expected rollback message, got %v", err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != string(orig) {
		t.Fatalf("live file not rolled back: %s", got)
	}
	if _, err := os.Stat(cfgPath + ".bak"); err != nil {
		t.Errorf("expected .bak file to exist: %v", err)
	}
}

func TestUpdateXrayClientLinkPreservesKeysBracketsIPv6AndEscapesSpiderX(t *testing.T) {
	dir := t.TempDir()
	srvPath := filepath.Join(dir, "config.json")
	cliPath := filepath.Join(dir, "reclient.json")

	srvCfg := `{
		"inbounds": [{
			"port": 8443,
			"settings": {"clients": [{"id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision"}]},
			"streamSettings": {
				"network": "tcp",
				"security": "reality",
				"realitySettings": {"dest": "[2001:db8::1]:443", "serverNames": ["example.com"], "shortIds": ["aabb"]}
			}
		}]
	}`
	cliCfg := `{
		"配置参数": {
			"代理模式": "vless",
			"传输协议": "tcp",
			"底层传输": "reality",
			"公钥": "MyPublicKeyValue12345",
			"地址": "2001:db8::99"
		},
		"连接链接": "old"
	}`
	_ = os.WriteFile(srvPath, []byte(srvCfg), 0600)
	_ = os.WriteFile(cliPath, []byte(cliCfg), 0600)

	if err := UpdateXrayClientLink(context.Background(), srvPath, cliPath, "firefox", "/path?x=1&security=none", nil); err != nil {
		t.Fatalf("UpdateXrayClientLink: %v", err)
	}

	raw, err := os.ReadFile(cliPath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	link, _ := got["连接链接"].(string)
	if !strings.Contains(link, "@[2001:db8::99]:8443?") {
		t.Errorf("IPv6 host not bracketed in link: %s", link)
	}
	if strings.Contains(link, "&security=none") {
		t.Errorf("spiderX was NOT URL-encoded (injected raw query param): %s", link)
	}
	if !strings.Contains(link, "pbk=MyPublicKeyValue12345") || !strings.Contains(link, "fp=firefox") {
		t.Errorf("missing pbk or fp in link: %s", link)
	}
	params := got["配置参数"].(map[string]any)
	if params["代理模式"] != "vless" || params["底层传输"] != "reality" {
		t.Errorf("existing reality.sh keys were wiped: %+v", params)
	}
}

func TestProxyToNodeBlocksRedirectAndCapsResponseSize(t *testing.T) {
	// 1. Redirecting upstream must be blocked.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirSrv.Close()

	// 2. Oversized upstream response (>2 MiB) must be capped cleanly.
	hugeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("A"), MaxUpstreamResponseBytes+1024*512))
	}))
	defer hugeSrv.Close()

	var cfg config.PanelConfig
	cfg.Security.AllowPrivateNodes = true // allow httptest 127.0.0.1 for redirect/size tests
	cfgMgr := config.NewForTest(filepath.Join(t.TempDir(), "c.toml"), cfg)
	master := NewMaster(cfgMgr, http.DefaultTransport)

	_, _, err := master.ProxyToNode(context.Background(), config.NodeConf{URL: redirSrv.URL, Token: "tok"}, http.MethodGet, "/api/node/current-config", nil)
	if err == nil || !strings.Contains(err.Error(), ErrRedirectBlocked.Error()) {
		t.Errorf("expected redirect to be blocked, got err=%v", err)
	}

	status, res, err := master.ProxyToNode(context.Background(), config.NodeConf{URL: hugeSrv.URL, Token: "tok"}, http.MethodGet, "/api/node/current-config", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("unexpected error on huge response: status=%d err=%v", status, err)
	}
	rawResp, _ := res["raw_response"].(string)
	if int64(len(rawResp)) > MaxUpstreamResponseBytes {
		t.Errorf("response exceeded cap: len=%d cap=%d", len(rawResp), MaxUpstreamResponseBytes)
	}
}
