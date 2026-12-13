package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nftables-forward/web/internal/config"
)

func TestTelegramSendSyncHTMLModeAndErrorHandling(t *testing.T) {
	var received map[string]string
	statusToReturn := http.StatusOK

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&received)
		w.WriteHeader(statusToReturn)
		if statusToReturn != http.StatusOK {
			_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request"}`))
		} else {
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	cfg := config.TelegramConfig{Enabled: true, BotToken: "123:ABC", ChatID: "-1001"}
	tg := NewTelegram(func() config.TelegramConfig { return cfg }, srv.Client())
	tg.SetAPIBase(srv.URL)

	// HTML escaping handles underscores and HTML tags safely without triggering Markdown 400.
	msg := FormatQuotaAlert([]string{"端口 2222（hk_node_1 <test>）已用 10.00 GB"})
	if err := tg.SendSync(context.Background(), msg); err != nil {
		t.Fatalf("SendSync failed: %v", err)
	}
	if received["parse_mode"] != "HTML" {
		t.Errorf("expected parse_mode=HTML, got %q", received["parse_mode"])
	}
	if !strings.Contains(received["text"], "hk_node_1 &lt;test&gt;") {
		t.Errorf("HTML escaping missing: %q", received["text"])
	}

	// HTTP 400 from Telegram API must return an error synchronously (no silent 200!).
	statusToReturn = http.StatusBadRequest
	if err := tg.SendSync(context.Background(), "test"); err == nil {
		t.Error("expected error on Telegram HTTP 400")
	}

	// Disabled config must return error synchronously.
	cfg.Enabled = false
	if err := tg.SendSync(context.Background(), "test"); err == nil {
		t.Error("expected error when Telegram is disabled")
	}
}
