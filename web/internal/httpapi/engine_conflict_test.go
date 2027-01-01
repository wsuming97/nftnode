package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nftables-forward/web/internal/auth"
	"nftables-forward/web/internal/monitor"
	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/realm"
)

type trackingRunner struct {
	mu          sync.Mutex
	cmds        []string
	tableExists bool
}

func (r *trackingRunner) CombinedOutput(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, name+" "+strings.Join(args, " "))
	r.mu.Unlock()
	return []byte("ok"), nil
}

func (r *trackingRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	r.mu.Lock()
	r.cmds = append(r.cmds, line)
	exists := r.tableExists
	r.mu.Unlock()
	if name == "nft" && len(args) >= 4 && args[0] == "list" && args[1] == "table" && !exists {
		return nil, errors.New("No such file or directory")
	}
	return []byte(`{"nftables":[]}`), nil
}

func (r *trackingRunner) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]string, len(r.cmds))
	copy(cp, r.cmds)
	return cp
}

func authedReq(method, target, body, sess, csrf string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", sess+"; "+auth.CSRFCookieName+"="+csrf)
	req.Header.Set(auth.CSRFHeaderName, csrf)
	return req
}

func TestBidirectionalCrossEnginePortConflict(t *testing.T) {
	r, _, _ := newTestServer(t, false)
	sess, csrf := loginAndGetCookies(t, r, "AdminPass123")

	// 1. Add Realm rule on port 8080
	w := httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodPost, "/api/realm/rules",
		`{"listen_port":"8080","network":"tcp+udp","remote_addr":"1.2.3.4","remote_port":"443","note":"realm-8080"}`, sess, csrf))
	if w.Code != http.StatusOK {
		t.Fatalf("add realm rule failed: %d %s", w.Code, w.Body.String())
	}

	// 2. Adding nft rule on 8080 must return 409
	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodPost, "/api/rules",
		`{"local_port":"8080","remote_addr":"5.6.7.8","remote_port":"443"}`, sess, csrf))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Realm") {
		t.Fatalf("expected 409 Realm conflict on nft add, got %d %s", w.Code, w.Body.String())
	}

	// 3. Batch add nft rule with 8080 (conflict) and 8081 (ok)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodPost, "/api/rules/batch",
		`{"rules":[{"local_port":"8080","remote_addr":"5.6.7.8","remote_port":"443"},{"local_port":"8081","remote_addr":"5.6.7.8","remote_port":"443"}]}`, sess, csrf))
	if w.Code != http.StatusOK {
		t.Fatalf("batch add failed: %d %s", w.Code, w.Body.String())
	}
	var batchResp struct {
		Added  int      `json:"added"`
		Failed []string `json:"failed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if batchResp.Added != 1 || len(batchResp.Failed) != 1 || !strings.Contains(batchResp.Failed[0], "Realm") {
		t.Fatalf("unexpected batch response: %+v", batchResp)
	}

	// 4. List nft rule ID for 8081, then try updating it to 8080 -> must return 409
	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodGet, "/api/rules", "", sess, csrf))
	var listResp struct {
		Rules []struct {
			ID        string `json:"id"`
			LocalPort string `json:"local_port"`
		} `json:"rules"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &listResp)
	if len(listResp.Rules) != 1 {
		t.Fatalf("expected 1 nft rule, got %d", len(listResp.Rules))
	}
	nftID := listResp.Rules[0].ID

	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodPut, "/api/rules/"+nftID,
		`{"local_port":"8080","remote_addr":"5.6.7.8","remote_port":"443"}`, sess, csrf))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Realm") {
		t.Fatalf("expected 409 Realm conflict on nft update, got %d %s", w.Code, w.Body.String())
	}

	// 5. Reverse direction: adding Realm rule on nft's port 8081 must return 409
	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodPost, "/api/realm/rules",
		`{"listen_port":"8081","network":"tcp","remote_addr":"1.2.3.4","remote_port":"443"}`, sess, csrf))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "nftables") {
		t.Fatalf("expected 409 nftables conflict on realm add, got %d %s", w.Code, w.Body.String())
	}
}

func TestUninstalledEngineGuardsAndServiceStopSafety(t *testing.T) {
	r, srv, dir := newTestServer(t, false)
	tr := &trackingRunner{tableExists: false}
	srv.Runner = tr
	sess, csrf := loginAndGetCookies(t, r, "AdminPass123")

	// 1. Even if host nftables.service is active, missing inet nft_forward table must report "已停止"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodGet, "/api/service/status", "", sess, csrf))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"已停止"`) {
		t.Fatalf("expected 已停止 when table absent, got %d %s", w.Code, w.Body.String())
	}

	// 2. Stopping when table is absent must NOT fall back to systemctl stop nftables
	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodPost, "/api/service/stop", "", sess, csrf))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on stop when table absent, got %d %s", w.Code, w.Body.String())
	}
	for _, cmd := range tr.snapshot() {
		if strings.Contains(cmd, "systemctl stop nftables") {
			t.Fatalf("forbidden fallback executed: %s", cmd)
		}
	}

	// 3. Mark nftables uninstalled -> status must report "已卸载", write/service ops return 409
	if err := os.WriteFile(filepath.Join(dir, ".nft-uninstalled"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodGet, "/api/service/status", "", sess, csrf))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"已卸载"`) {
		t.Fatalf("expected 已卸载 status, got %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/rules", `{"local_port":"9001","remote_addr":"1.2.3.4","remote_port":"443"}`},
		{http.MethodPost, "/api/rules/batch", `{"rules":[{"local_port":"9002","remote_addr":"1.2.3.4","remote_port":"443"}]}`},
		{http.MethodPost, "/api/service/start", ""},
		{http.MethodPost, "/api/service/stop", ""},
		{http.MethodPost, "/api/service/restart", ""},
	} {
		w = httptest.NewRecorder()
		r.ServeHTTP(w, authedReq(tc.method, tc.path, tc.body, sess, csrf))
		if w.Code != http.StatusConflict {
			t.Fatalf("expected 409 for %s %s while nft uninstalled, got %d %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// 4. Mark Realm uninstalled -> Realm write ops return 409
	if err := os.WriteFile(filepath.Join(dir, ".realm-uninstalled"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, authedReq(http.MethodPost, "/api/realm/rules",
		`{"listen_port":"9003","network":"tcp","remote_addr":"1.2.3.4","remote_port":"443"}`, sess, csrf))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for realm add while uninstalled, got %d %s", w.Code, w.Body.String())
	}
}

func TestConcurrentCrossEngineNoDeadlockAndPortNormalization(t *testing.T) {
	dir := t.TempDir()
	runner := &trackingRunner{tableExists: true}
	nftMgr := nft.NewManager(filepath.Join(dir, "nft.conf"), filepath.Join(dir, "rules.json"), runner, nil)
	realmMgr := realm.NewManager(filepath.Join(dir, "realm.toml"), filepath.Join(dir, "realm_rules.json"), runner)
	if err := nftMgr.Load(); err != nil {
		t.Fatal(err)
	}
	if err := realmMgr.Load(); err != nil {
		t.Fatal(err)
	}
	portMu := &sync.Mutex{}
	nftMgr.SetPortCoordLock(portMu)
	realmMgr.SetPortCoordLock(portMu)
	nftMgr.SetExternalPortChecker(realmMgr.HasListenPort)

	// 1. Reject "+8080" on both engines.
	if _, err := nftMgr.AddRule(context.Background(), nft.RuleInput{LocalPort: "+8080", RemoteAddr: "1.2.3.4", RemotePort: "443"}); err == nil {
		t.Fatal("expected nft to reject +8080")
	}
	if _, err := realmMgr.AddRule(context.Background(), realm.RealmRule{ListenPort: "+8080", RemoteAddr: "1.2.3.4", RemotePort: "443"}, nftMgr.HasLocalPort); err == nil {
		t.Fatal("expected realm to reject +8080")
	}

	// 2. Concurrent race on the same port using "8080" and "08080" across Add/BatchAdd/Realm Add.
	done := make(chan struct{})
	var wg sync.WaitGroup
	ctx := context.Background()

	// Pre-create one nft rule on 8099 to exercise concurrent UpdateRule too.
	updRule, err := nftMgr.AddRule(ctx, nft.RuleInput{LocalPort: "8099", RemoteAddr: "1.2.3.4", RemotePort: "443"})
	if err != nil {
		t.Fatalf("seed update rule: %v", err)
	}

	for i := 0; i < 6; i++ {
		i := i
		wg.Add(4)
		go func() {
			defer wg.Done()
			port := "8080"
			if i%2 == 1 {
				port = "08080"
			}
			_, _, _ = nftMgr.BatchAddRules(ctx, []nft.RuleInput{
				{LocalPort: port, RemoteAddr: "1.2.3.4", RemotePort: "443"},
				{LocalPort: fmt.Sprintf("81%02d", i), RemoteAddr: "1.2.3.4", RemotePort: "443"},
			})
		}()
		go func() {
			defer wg.Done()
			port := "08080"
			if i%2 == 1 {
				port = "8080"
			}
			_, _ = realmMgr.AddRule(ctx, realm.RealmRule{
				ListenPort: port,
				Network:    "tcp",
				RemoteAddr: "5.6.7.8",
				RemotePort: "443",
			}, nftMgr.HasLocalPort)
		}()
		go func() {
			defer wg.Done()
			_, _ = nftMgr.AddRule(ctx, nft.RuleInput{
				LocalPort:  fmt.Sprintf("082%02d", i),
				RemoteAddr: "1.2.3.4",
				RemotePort: "443",
			})
		}()
		go func() {
			defer wg.Done()
			_ = nftMgr.UpdateRule(ctx, updRule.ID, nft.RuleInput{
				LocalPort:  "08080",
				RemoteAddr: "1.2.3.4",
				RemotePort: "443",
			})
		}()
	}

	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("DEADLOCK detected in concurrent cross-engine Add/BatchAdd/Update/Realm Add")
	}

	// Count actual winners for port 8080 across both engines: MUST be <= 1 (actually == 1).
	total8080 := 0
	for _, nr := range nftMgr.Snapshot() {
		if nr.LocalPort == "8080" {
			total8080++
		}
		if strings.HasPrefix(nr.LocalPort, "0") {
			t.Fatalf("expected normalized port without leading zero, got %q", nr.LocalPort)
		}
	}
	for _, rr := range realmMgr.List() {
		if rr.ListenPort == "8080" {
			total8080++
		}
		if strings.HasPrefix(rr.ListenPort, "0") {
			t.Fatalf("expected normalized realm port without leading zero, got %q", rr.ListenPort)
		}
	}
	if total8080 != 1 {
		t.Fatalf("expected exactly 1 owner of port 8080 across both engines, got %d (nft=%v realm=%v)", total8080, nftMgr.Snapshot(), realmMgr.List())
	}
}

type failingApplyRunner struct {
	mu   sync.Mutex
	cmds []string
}

func (r *failingApplyRunner) CombinedOutput(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, name+" "+strings.Join(args, " "))
	r.mu.Unlock()
	if name == "nft" && len(args) >= 2 && args[0] == "-f" {
		return []byte("apply fail"), errors.New("exit status 1")
	}
	return []byte("ok"), nil
}

func (r *failingApplyRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, name+" "+strings.Join(args, " "))
	r.mu.Unlock()
	if name == "nft" && len(args) >= 3 && args[0] == "-j" {
		return []byte(`{"nftables":[{"rule":{"family":"inet","table":"nft_forward","chain":"forward","comment":"fwd_8080:up","expr":[{"counter":{"bytes":5000}}]}}]}`), nil
	}
	return []byte(`{"nftables":[]}`), nil
}

func TestRunningPanelUninstallDeleteAndPreserveLifecycles(t *testing.T) {
	t.Run("nft DELETE while panel runs never resurrects old rules", func(t *testing.T) {
		r, srv, dir := newTestServer(t, false)
		sess, csrf := loginAndGetCookies(t, r, "AdminPass123")
		nftRules := filepath.Join(dir, "rules.json")
		nftConf := filepath.Join(dir, "nft.conf")
		snapPath := filepath.Join(dir, "counter_snap.json")
		nftFlag := filepath.Join(dir, ".nft-uninstalled")

		// Seed two rules [A, B]
		for _, p := range []string{"8080", "8081"} {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, authedReq(http.MethodPost, "/api/rules",
				fmt.Sprintf(`{"local_port":%q,"remote_addr":"1.2.3.4","remote_port":"443","note":"old-%s"}`, p, p), sess, csrf))
			if w.Code != http.StatusCreated {
				t.Fatalf("seed rule %s failed: %d %s", p, w.Code, w.Body.String())
			}
		}

		// Simulate uninstall_nftables with DELETE while panel stays running
		if err := os.WriteFile(nftFlag, []byte("uninstalled\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(nftConf)
		_ = os.Remove(nftRules)
		_ = os.Remove(snapPath)

		// Exercise FlushCounters, ReconcileCycleDirectional, ApplyCurrent, ClearCounterSnap, Scheduler.RunOnce
		if err := srv.NftMgr.FlushCounters(context.Background()); !errors.Is(err, nft.ErrEngineUninstalled) {
			t.Fatalf("expected FlushCounters ErrEngineUninstalled, got %v", err)
		}
		out := srv.NftMgr.ReconcileCycleDirectional(context.Background(), map[string]nft.RuleCounter{"8080": {Total: 999999}}, nil, false)
		if !errors.Is(out.ApplyErr, nft.ErrEngineUninstalled) {
			t.Fatalf("expected ReconcileCycleDirectional ErrEngineUninstalled, got %v", out.ApplyErr)
		}
		if err := srv.NftMgr.ApplyCurrent(context.Background()); !errors.Is(err, nft.ErrEngineUninstalled) {
			t.Fatalf("expected ApplyCurrent ErrEngineUninstalled, got %v", err)
		}
		srv.NftMgr.ClearCounterSnap()
		sched := monitor.NewScheduler(srv.NftMgr, srv.CfgMgr, srv.TG, srv.GFW, srv.Runner)
		sched.RunOnce(context.Background())

		// No files resurrected
		for _, p := range []string{nftRules, snapPath, nftConf} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("expected %s to stay absent while uninstalled, err=%v", p, err)
			}
		}

		// GET /api/rules must reflect deleted state (empty)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, authedReq(http.MethodGet, "/api/rules", "", sess, csrf))
		if !strings.Contains(w.Body.String(), `"total":0`) {
			t.Fatalf("expected total:0 after DELETE, got %s", w.Body.String())
		}

		// Simulate reinstall (remove marker, initialize empty rules.json)
		_ = os.Remove(nftFlag)
		if err := os.WriteFile(nftRules, []byte("[]\n"), 0600); err != nil {
			t.Fatal(err)
		}

		// Add new rule C -> must NOT resurrect old A/B
		w = httptest.NewRecorder()
		r.ServeHTTP(w, authedReq(http.MethodPost, "/api/rules",
			`{"local_port":"9090","remote_addr":"5.6.7.8","remote_port":"443","note":"new-C"}`, sess, csrf))
		if w.Code != http.StatusCreated {
			t.Fatalf("add C failed: %d %s", w.Code, w.Body.String())
		}

		rawRules, err := os.ReadFile(nftRules)
		if err != nil {
			t.Fatal(err)
		}
		rawConf, err := os.ReadFile(nftConf)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawRules), "8080") || strings.Contains(string(rawRules), "8081") || !strings.Contains(string(rawRules), "9090") {
			t.Fatalf("old rules resurrected in rules.json: %s", string(rawRules))
		}
		if strings.Contains(string(rawConf), "fwd_8080") || strings.Contains(string(rawConf), "fwd_8081") || !strings.Contains(string(rawConf), "fwd_9090") {
			t.Fatalf("old rules resurrected in nft.conf: %s", string(rawConf))
		}
	})

	t.Run("nft preserve rules while panel runs restores intact on reinstall", func(t *testing.T) {
		r, srv, dir := newTestServer(t, false)
		sess, csrf := loginAndGetCookies(t, r, "AdminPass123")
		nftFlag := filepath.Join(dir, ".nft-uninstalled")
		nftConf := filepath.Join(dir, "nft.conf")

		w := httptest.NewRecorder()
		r.ServeHTTP(w, authedReq(http.MethodPost, "/api/rules",
			`{"local_port":"8088","remote_addr":"1.2.3.4","remote_port":"443","note":"keep"}`, sess, csrf))
		if w.Code != http.StatusCreated {
			t.Fatalf("seed rule failed: %d %s", w.Code, w.Body.String())
		}

		// Uninstall preserving rules.json
		if err := os.WriteFile(nftFlag, []byte("uninstalled\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(nftConf)
		if err := srv.NftMgr.ApplyCurrent(context.Background()); !errors.Is(err, nft.ErrEngineUninstalled) {
			t.Fatalf("expected ErrEngineUninstalled while uninstalled")
		}
		if _, err := os.Stat(nftConf); !os.IsNotExist(err) {
			t.Fatalf("nft.conf should stay absent while uninstalled")
		}

		// Reinstall -> preserved rule 8088 still present and re-applied
		_ = os.Remove(nftFlag)
		if err := srv.NftMgr.ApplyCurrent(context.Background()); err != nil {
			t.Fatalf("reapply after reinstall failed: %v", err)
		}
		rawConf, err := os.ReadFile(nftConf)
		if err != nil || !strings.Contains(string(rawConf), "fwd_8088") {
			t.Fatalf("expected preserved rule 8088 in nft.conf, err=%v content=%s", err, string(rawConf))
		}
	})

	t.Run("realm DELETE while panel runs never resurrects old rules", func(t *testing.T) {
		r, srv, dir := newTestServer(t, false)
		sess, csrf := loginAndGetCookies(t, r, "AdminPass123")
		realmRules := filepath.Join(dir, "realm_rules.json")
		realmConf := filepath.Join(dir, "realm.toml")
		realmFlag := filepath.Join(dir, ".realm-uninstalled")

		w := httptest.NewRecorder()
		r.ServeHTTP(w, authedReq(http.MethodPost, "/api/realm/rules",
			`{"listen_port":"7070","network":"tcp","remote_addr":"1.2.3.4","remote_port":"443","note":"old-r1"}`, sess, csrf))
		if w.Code != http.StatusOK {
			t.Fatalf("seed realm rule failed: %d %s", w.Code, w.Body.String())
		}

		// Uninstall Realm with DELETE
		if err := os.WriteFile(realmFlag, []byte("uninstalled\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(realmConf)
		_ = os.Remove(realmRules)

		if err := srv.RealmMgr.GenerateConfig(); !errors.Is(err, realm.ErrEngineUninstalled) {
			t.Fatalf("expected ErrEngineUninstalled from GenerateConfig, got %v", err)
		}
		if len(srv.RealmMgr.List()) != 0 {
			t.Fatalf("expected empty realm list after DELETE, got %+v", srv.RealmMgr.List())
		}
		if _, err := os.Stat(realmConf); !os.IsNotExist(err) {
			t.Fatalf("expected realm.toml absent while uninstalled")
		}

		// Reinstall and add R2 -> R1 must NOT reappear
		_ = os.Remove(realmFlag)
		w = httptest.NewRecorder()
		r.ServeHTTP(w, authedReq(http.MethodPost, "/api/realm/rules",
			`{"listen_port":"7071","network":"udp","remote_addr":"5.6.7.8","remote_port":"443","note":"new-r2"}`, sess, csrf))
		if w.Code != http.StatusOK {
			t.Fatalf("add r2 failed: %d %s", w.Code, w.Body.String())
		}
		raw, err := os.ReadFile(realmRules)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "7070") || !strings.Contains(string(raw), "7071") {
			t.Fatalf("old realm rule resurrected: %s", string(raw))
		}
	})

	t.Run("nft rollback respects uninstall marker", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft.conf")
		nftRules := filepath.Join(dir, "rules.json")
		snapPath := filepath.Join(dir, "counter_snap.json")
		nftFlag := filepath.Join(dir, ".nft-uninstalled")
		fr := &failingApplyRunner{}
		mgr := nft.NewManager(nftConf, nftRules, fr, nil)
		if err := mgr.Load(); err != nil {
			t.Fatal(err)
		}
		// Remove files and mark uninstalled directly, then verify AddRule does not write back
		if err := os.WriteFile(nftFlag, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(nftRules)
		_ = os.Remove(snapPath)
		if _, err := mgr.AddRule(context.Background(), nft.RuleInput{LocalPort: "8888", RemoteAddr: "1.2.3.4", RemotePort: "443"}); !errors.Is(err, nft.ErrEngineUninstalled) {
			t.Fatalf("expected ErrEngineUninstalled, got %v", err)
		}
		for _, p := range []string{nftRules, snapPath, nftConf} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("expected %s absent after uninstalled AddRule failure", p)
			}
		}
	})
}
