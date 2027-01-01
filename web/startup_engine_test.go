package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/realm"
)

type recordingRunner struct {
	mu   sync.Mutex
	cmds []string
}

func (r *recordingRunner) record(name string, args ...string) {
	r.mu.Lock()
	r.cmds = append(r.cmds, name+" "+strings.Join(args, " "))
	r.mu.Unlock()
}

func (r *recordingRunner) CombinedOutput(_ context.Context, name string, args ...string) ([]byte, error) {
	r.record(name, args...)
	return []byte("ok"), nil
}

func (r *recordingRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	r.record(name, args...)
	return []byte(`{"nftables":[]}`), nil
}

func TestStartupApplyEnginesRespectsUninstalledMarkers(t *testing.T) {
	t.Run("nft uninstalled skips apply and keeps realm", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft-forward.nft")
		nftRules := filepath.Join(dir, "rules.json")
		realmConf := filepath.Join(dir, "realm.toml")
		realmRules := filepath.Join(dir, "realm_rules.json")

		if err := os.WriteFile(filepath.Join(dir, ".nft-uninstalled"), []byte("uninstalled\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nftRules, []byte(`[{"id":"n1","local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443","enabled":true,"schema_version":2}]`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realmRules, []byte(`[{"id":"r1","listen_port":"3333","network":"tcp","remote_addr":"1.2.3.4","remote_port":"443","enabled":true}]`), 0600); err != nil {
			t.Fatal(err)
		}

		runner := &recordingRunner{}
		nftMgr := nft.NewManager(nftConf, nftRules, runner, nil)
		realmMgr := realm.NewManager(realmConf, realmRules, runner)
		if err := nftMgr.Load(); err != nil {
			t.Fatalf("nft Load: %v", err)
		}
		if err := realmMgr.Load(); err != nil {
			t.Fatalf("realm Load: %v", err)
		}

		startupApplyEngines(context.Background(), nftMgr, realmMgr)

		if _, err := os.Stat(nftConf); !os.IsNotExist(err) {
			t.Fatalf("expected nft config NOT to be recreated while uninstalled, got err=%v", err)
		}
		if len(runner.cmds) != 0 {
			t.Fatalf("expected no nft commands while uninstalled, got: %v", runner.cmds)
		}
		if _, err := os.Stat(realmConf); err != nil {
			t.Fatalf("expected realm config to be generated when only nft is uninstalled: %v", err)
		}
		// Cross-engine check is wired
		if _, err := nftMgr.AddRule(context.Background(), nft.RuleInput{LocalPort: "3333", RemoteAddr: "5.6.7.8", RemotePort: "443"}); err == nil {
			t.Fatal("expected nft AddRule to fail when uninstalled")
		}
	})

	t.Run("realm uninstalled skips config generation and keeps nft", func(t *testing.T) {
		dir := t.TempDir()
		nftConf := filepath.Join(dir, "nft-forward.nft")
		nftRules := filepath.Join(dir, "rules.json")
		realmConf := filepath.Join(dir, "realm.toml")
		realmRules := filepath.Join(dir, "realm_rules.json")

		if err := os.WriteFile(filepath.Join(dir, ".realm-uninstalled"), []byte("uninstalled\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nftRules, []byte(`[{"id":"n1","local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443","enabled":true,"schema_version":2}]`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realmRules, []byte(`[{"id":"r1","listen_port":"3333","network":"tcp","remote_addr":"1.2.3.4","remote_port":"443","enabled":true}]`), 0600); err != nil {
			t.Fatal(err)
		}

		runner := &recordingRunner{}
		nftMgr := nft.NewManager(nftConf, nftRules, runner, nil)
		realmMgr := realm.NewManager(realmConf, realmRules, runner)
		if err := nftMgr.Load(); err != nil {
			t.Fatalf("nft Load: %v", err)
		}
		if err := realmMgr.Load(); err != nil {
			t.Fatalf("realm Load: %v", err)
		}

		startupApplyEngines(context.Background(), nftMgr, realmMgr)

		if _, err := os.Stat(realmConf); !os.IsNotExist(err) {
			t.Fatalf("expected realm config NOT to be recreated while uninstalled, got err=%v", err)
		}
		if _, err := os.Stat(nftConf); err != nil {
			t.Fatalf("expected nft config to be generated when only realm is uninstalled: %v", err)
		}
		if len(runner.cmds) == 0 {
			t.Fatal("expected nft apply commands to run when nft is still installed")
		}
	})

	t.Run("missing rules files are not recreated while uninstalled", func(t *testing.T) {
		dir := t.TempDir()
		nftRules := filepath.Join(dir, "rules.json")
		realmRules := filepath.Join(dir, "realm_rules.json")
		if err := os.WriteFile(filepath.Join(dir, ".nft-uninstalled"), []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".realm-uninstalled"), []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		runner := &recordingRunner{}
		nftMgr := nft.NewManager(filepath.Join(dir, "nft.conf"), nftRules, runner, nil)
		realmMgr := realm.NewManager(filepath.Join(dir, "realm.toml"), realmRules, runner)
		if err := nftMgr.Load(); err != nil {
			t.Fatalf("nft Load: %v", err)
		}
		if err := realmMgr.Load(); err != nil {
			t.Fatalf("realm Load: %v", err)
		}
		startupApplyEngines(context.Background(), nftMgr, realmMgr)
		if _, err := os.Stat(nftRules); !os.IsNotExist(err) {
			t.Fatalf("expected rules.json not to be recreated when nft uninstalled")
		}
		if _, err := os.Stat(realmRules); !os.IsNotExist(err) {
			t.Fatalf("expected realm_rules.json not to be recreated when realm uninstalled")
		}
	})
}
