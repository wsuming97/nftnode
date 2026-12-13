package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentConfigMutationsNoLostUpdate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")

	raw := `[auth]
password = "oldpassword123"
[server]
port = 3456
[security]
allow_private_nodes = true
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	mgr, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var wg sync.WaitGroup
	// Concurrent node additions + Telegram updates + password verifications.
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			if _, err := mgr.AddNode(fmt.Sprintf("node-%d", n), fmt.Sprintf("https://198.51.100.%d:3456", n+1), fmt.Sprintf("secret-token-%d", n)); err != nil {
				t.Errorf("AddNode %d: %v", n, err)
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			_ = mgr.VerifyPassword("oldpassword123")
			if err := mgr.UpdateTelegram(TelegramConfig{
				Enabled:    true,
				BotToken:   "123456:RealBotTokenValue",
				ChatID:     fmt.Sprintf("-100%d", n),
				ReportTime: "09:00",
			}); err != nil {
				t.Errorf("UpdateTelegram %d: %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	// Reload from disk and verify ALL 10 nodes and TG config survived intact.
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	snap := reloaded.Snapshot()
	if len(snap.Nodes) != 10 {
		t.Fatalf("expected 10 persisted nodes, got %d", len(snap.Nodes))
	}
	if !snap.Telegram.Enabled || snap.Telegram.BotToken != "123456:RealBotTokenValue" {
		t.Fatalf("telegram config lost on disk: %+v", snap.Telegram)
	}

	// Verify ListNodesMasked never leaks plaintext token.
	views := reloaded.ListNodesMasked()
	for _, v := range views {
		if strings.Contains(v.TokenMasked, "secret-token") {
			t.Errorf("masked token leaked secret: %q", v.TokenMasked)
		}
		if v.ID == "" {
			t.Error("node missing stable UUID ID")
		}
	}
}

func TestLoadMigratesPlaintextEvenWhenHashExistsAndAssignsNodeIDs(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")

	raw := `[auth]
password = "newresetpassword"
password_hash = "$2a$10$stalehashvalue00000000000000000000000000000000000000000"
epoch = 1

[[nodes]]
name = "legacy-node"
url = "https://198.51.100.5:3456"
token = "legacy-secret-token"
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	mgr, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !mgr.VerifyPassword("newresetpassword") {
		t.Fatal("new plaintext password was not migrated when old password_hash existed")
	}
	if mgr.AuthEpoch() <= 1 {
		t.Errorf("expected AuthEpoch to bump on password migration, got %d", mgr.AuthEpoch())
	}
	if snap := mgr.Snapshot(); snap.Auth.Password != "" {
		t.Error("plaintext password was not cleared after migration")
	} else if len(snap.Nodes) != 1 || snap.Nodes[0].ID == "" {
		t.Errorf("legacy node did not get auto UUID: %+v", snap.Nodes)
	}
}
