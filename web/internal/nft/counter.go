package nft

import (
	"encoding/json"
	"strings"
)

type nftRuleList struct {
	Nftables []struct {
		Rule *struct {
			Chain   string `json:"chain"`
			Comment string `json:"comment"`
			Expr    []struct {
				Counter *struct {
					Bytes uint64 `json:"bytes"`
				} `json:"counter"`
			} `json:"expr"`
		} `json:"rule"`
	} `json:"nftables"`
}

// RuleCounter holds parsed byte counters for a single forwarding rule's local port.
// When directional rules ("fwd_<port>:up" / "fwd_<port>:down") are present, HasDir is true
// and Total equals Up + Down. For legacy single-counter rules ("fwd_<port>"), HasDir is false.
type RuleCounter struct {
	Total  uint64
	Up     uint64
	Down   uint64
	HasDir bool
}

// ParseDirectionalCounters extracts per-local-port total and directional (original=up, reply=down)
// byte counts from `nft -j list chain inet nft_forward forward` using exact uint64 precision.
func ParseDirectionalCounters(out []byte) map[string]RuleCounter {
	counterMap := make(map[string]RuleCounter)
	if len(out) == 0 {
		return counterMap
	}
	var data nftRuleList
	if err := json.Unmarshal(out, &data); err != nil {
		return counterMap
	}
	for i := range data.Nftables {
		r := data.Nftables[i].Rule
		if r == nil || r.Chain != "forward" || !strings.HasPrefix(r.Comment, "fwd_") {
			continue
		}
		rest := strings.TrimPrefix(r.Comment, "fwd_")
		localPort := rest
		suffix := ""
		if idx := strings.IndexByte(rest, ':'); idx >= 0 {
			localPort = rest[:idx]
			suffix = rest[idx+1:]
		}
		var bytes uint64
		for j := range r.Expr {
			if r.Expr[j].Counter != nil {
				bytes += r.Expr[j].Counter.Bytes
			}
		}
		rc := counterMap[localPort]
		rc.Total += bytes
		switch suffix {
		case "up":
			rc.Up += bytes
			rc.HasDir = true
		case "down":
			rc.Down += bytes
			rc.HasDir = true
		}
		counterMap[localPort] = rc
	}
	return counterMap
}

// ParseCounters extracts per-local-port total byte counts from `nft -j list chain inet nft_forward forward`
// (or full table JSON) using typed structs with exact uint64 precision (no float64 truncation).
func ParseCounters(out []byte) map[string]uint64 {
	dirMap := ParseDirectionalCounters(out)
	counterMap := make(map[string]uint64, len(dirMap))
	for port, rc := range dirMap {
		counterMap[port] = rc.Total
	}
	return counterMap
}
