package auth

import (
	"testing"
	"time"
)

func TestRateLimiterEvictionAndConstantTimeBearer(t *testing.T) {
	rl := NewRateLimiter(3, 50*time.Millisecond)
	rl.maxEntries = 10

	// Trigger lockout for key1.
	for i := 0; i < 3; i++ {
		rl.RecordFailure("198.51.100.1")
	}
	if locked, _ := rl.IsLocked("198.51.100.1"); !locked {
		t.Fatal("expected key1 locked after 3 failures")
	}

	// Sub-threshold failures flood must stay bounded by maxEntries.
	for i := 0; i < 25; i++ {
		rl.RecordFailure("203.0.113." + string(rune('a'+i)))
	}
	if rl.Len() > rl.maxEntries {
		t.Fatalf("rate limiter leaked beyond cap: len=%d cap=%d", rl.Len(), rl.maxEntries)
	}

	// Wait for TTL expiry and run Cleanup -> 0 entries remain.
	time.Sleep(70 * time.Millisecond)
	rl.Cleanup()
	if rl.Len() != 0 {
		t.Fatalf("expected 0 entries after TTL cleanup, got %d", rl.Len())
	}

	if !ConstantTimeBearer("Bearer secret123", "secret123") {
		t.Error("expected matching Bearer token accepted")
	}
	if ConstantTimeBearer("Bearer wrong", "secret123") || ConstantTimeBearer("Bearer ", "") {
		t.Error("expected mismatched/empty Bearer token rejected")
	}
}
