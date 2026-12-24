package nft

import (
	"context"
	"os/exec"
)

const CurrentSchemaVersion = 2

// ForwardRule represents a single port-forwarding rule managed by nftables.
type ForwardRule struct {
	ID             string  `json:"id"`
	LocalPort      string  `json:"local_port"`
	RemoteAddr     string  `json:"remote_addr"`
	RemotePort     string  `json:"remote_port"`
	Note           string  `json:"note"`
	Group          string  `json:"group"`
	UsedBytes      uint64  `json:"used_bytes"`
	BytesUp        uint64  `json:"bytes_up"`
	BytesDown      uint64  `json:"bytes_down"`
	QuotaGB        float64 `json:"quota_gb"`
	Enabled        bool    `json:"enabled"`
	DisabledReason string  `json:"disabled_reason"` // "" | "manual" | "quota"
	ResetDay       int     `json:"reset_day"`       // 1-31, 0 = disabled
	LastResetTime  string  `json:"last_reset_time"` // "2026-04"
	Reachable      *bool   `json:"reachable,omitempty"`
	LastResolvedIP string  `json:"last_resolved_ip,omitempty"`
	SchemaVersion  int     `json:"schema_version,omitempty"`
}

// CommandRunner abstracts external command execution for deterministic offline unit tests.
type CommandRunner interface {
	CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error)
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (ExecRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}
