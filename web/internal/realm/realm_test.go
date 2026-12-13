package realm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestLegacyRealmRulesMigrationAndTOMLRender(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "realm-rules.json")
	newPath := filepath.Join(dir, "realm_rules.json")
	cfgPath := filepath.Join(dir, "realm.toml")

	legacyJSON := `[
		{"id":"r1","listen_port":"8080","network":"tcp","remote_addr":"1.2.3.4","remote_port":"443","note":"v4","enabled":true},
		{"id":"r2","listen_port":"8081","network":"udp","remote_addr":"[2001:db8::1]","remote_port":"443","note":"v6","enabled":true}
	]`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(cfgPath, newPath, nil)
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load migration failed: %v", err)
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Fatalf("expected migrated file %s to exist: %v", newPath, err)
	}
	rules := mgr.List()
	if len(rules) != 2 {
		t.Fatalf("expected 2 migrated rules, got %d", len(rules))
	}

	rendered, err := RenderConfig(rules)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	var parsed realmTOMLDoc
	if _, err := toml.Decode(string(rendered), &parsed); err != nil {
		t.Fatalf("generated Realm TOML invalid: %v\n%s", err, rendered)
	}
	if len(parsed.Endpoints) != 2 {
		t.Fatalf("expected 2 endpoints, got %d", len(parsed.Endpoints))
	}
	if parsed.Endpoints[0].Listen != "0.0.0.0:8080" || parsed.Endpoints[1].Listen != "[::]:8081" {
		t.Errorf("unexpected listen addresses: %+v", parsed.Endpoints)
	}
	if !strings.Contains(string(rendered), "use_udp = false") || !strings.Contains(string(rendered), "no_tcp = true") {
		t.Errorf("missing tcp/udp network overrides:\n%s", rendered)
	}
}
