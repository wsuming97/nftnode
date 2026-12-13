package monitor

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

type dummyConn struct{ net.Conn }

func (dummyConn) Close() error { return nil }

func TestGFWDetectorHysteresisAndIPv6Fallback(t *testing.T) {
	// Simulate IPv6-only host where IPv4 fails completely, IPv6 intl succeeds, IPv6 CN fails.
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		if !strings.HasPrefix(addr, "[") {
			return nil, errors.New("no ipv4 route")
		}
		if strings.HasPrefix(addr, "[2606:") || strings.HasPrefix(addr, "[2001:") {
			return dummyConn{}, nil
		}
		return nil, errors.New("cn timeout")
	}

	g := NewGFWDetector(dial)

	// First failed sample must NOT flip blocked (hysteresis threshold = 2).
	blocked, changed := g.ProbeOnce(context.Background())
	if blocked || changed {
		t.Fatalf("single transient failure should not flip blocked: blocked=%v changed=%v", blocked, changed)
	}

	// Second consecutive failed sample flips blocked=true, changed=true.
	blocked, changed = g.ProbeOnce(context.Background())
	if !blocked || !changed {
		t.Fatalf("second consecutive failure should confirm blocked: blocked=%v changed=%v", blocked, changed)
	}
}
