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

// ParseCounters extracts per-local-port byte counts from `nft -j list chain inet nft_forward forward`
// (or full table JSON) using typed structs with exact uint64 precision (no float64 truncation).
func ParseCounters(out []byte) map[string]uint64 {
	counterMap := make(map[string]uint64)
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
		localPort := strings.TrimPrefix(r.Comment, "fwd_")
		// Strip optional ":note" suffix if present in forward comments.
		if idx := strings.IndexByte(localPort, ':'); idx >= 0 {
			localPort = localPort[:idx]
		}
		for j := range r.Expr {
			if r.Expr[j].Counter != nil {
				counterMap[localPort] += r.Expr[j].Counter.Bytes
			}
		}
	}
	return counterMap
}
