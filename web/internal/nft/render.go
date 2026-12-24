package nft

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"

	"nftables-forward/web/internal/validation"
)

const (
	// MarkBase occupies the upper 16 bits (0x00010000) to namespace nft_forward flows
	// and isolate masquerade from Docker/WireGuard DNAT traffic.
	MarkBase = 0x00010000
	MarkMask = 0xffff0000
)

// RuleMark computes the deterministic 32-bit hex ct mark for a local port (1..65535).
func RuleMark(localPort string) (string, error) {
	p, err := strconv.Atoi(localPort)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid local port %q", localPort)
	}
	return fmt.Sprintf("0x%08x", MarkBase+p), nil
}

// BuildRuleComment builds a sanitized nftables comment string ("fwd_<port>" or "fwd_<port>:<note>"),
// truncated to stay well below nftables' 128-byte comment limit.
func BuildRuleComment(prefix, lport, note string) string {
	safePrefix := validation.SanitizeForNft(prefix)
	safePort := validation.SanitizeForNft(lport)
	safeNote := validation.SanitizeForNft(note)
	if safeNote == "" {
		return fmt.Sprintf("%s_%s", safePrefix, safePort)
	}
	if len(safeNote) > 60 {
		safeNote = safeNote[:60]
	}
	return fmt.Sprintf("%s_%s:%s", safePrefix, safePort, safeNote)
}

// RenderConfig generates the complete nftables table definition for the provided rules snapshot.
// Rules must already have LastResolvedIP populated for domain targets (no network I/O occurs here).
func RenderConfig(rules []ForwardRule) []byte {
	var buf bytes.Buffer

	buf.WriteString("#!/usr/sbin/nft -f\n\n")
	buf.WriteString("table inet nft_forward\n")
	buf.WriteString("delete table inet nft_forward\n\n")
	buf.WriteString("table inet nft_forward {\n\n")

	// 1. prerouting chain: DNAT with meta nfproto guard + deterministic ct mark tagging.
	buf.WriteString("    chain prerouting {\n")
	buf.WriteString("        type nat hook prerouting priority -100; policy accept;\n\n")

	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled {
			continue
		}

		safeID := validation.SanitizeForNft(rule.ID)
		lport := validation.SanitizeForNft(rule.LocalPort)
		rport := validation.SanitizeForNft(rule.RemotePort)
		mark, err := RuleMark(lport)
		if err != nil || !validation.ValidatePort(rport) {
			continue
		}

		targetIP := strings.Trim(rule.RemoteAddr, "[]")
		if net.ParseIP(targetIP) == nil {
			if rule.LastResolvedIP != "" && net.ParseIP(rule.LastResolvedIP) != nil {
				targetIP = rule.LastResolvedIP
			} else {
				safeAddr := validation.SanitizeForNft(rule.RemoteAddr)
				fmt.Fprintf(&buf, "        # Rule %s (跳过: 域名 %s 尚未解析成功)\n\n", safeID, safeAddr)
				continue
			}
		}

		addr := validation.SanitizeForNft(targetIP)
		safeNote := validation.SanitizeForNft(rule.Note)
		noteComment := ""
		if safeNote != "" {
			noteComment = fmt.Sprintf(" (%s)", safeNote)
		}
		nftComment := BuildRuleComment("fwd", lport, rule.Note)

		fmt.Fprintf(&buf, "        # Rule %s%s\n", safeID, noteComment)
		if validation.IsIPv6(targetIP) {
			fmt.Fprintf(&buf, "        meta nfproto ipv6 tcp dport %s ct mark set %s dnat ip6 to [%s]:%s comment \"%s\"\n", lport, mark, addr, rport, nftComment)
			fmt.Fprintf(&buf, "        meta nfproto ipv6 udp dport %s ct mark set %s dnat ip6 to [%s]:%s comment \"%s\"\n", lport, mark, addr, rport, nftComment)
		} else {
			fmt.Fprintf(&buf, "        meta nfproto ipv4 tcp dport %s ct mark set %s dnat ip to %s:%s comment \"%s\"\n", lport, mark, addr, rport, nftComment)
			fmt.Fprintf(&buf, "        meta nfproto ipv4 udp dport %s ct mark set %s dnat ip to %s:%s comment \"%s\"\n", lport, mark, addr, rport, nftComment)
		}
		buf.WriteString("\n")
	}

	buf.WriteString("    }\n\n")

	// 2. forward chain: ct mark + ct direction based accounting (original=up, reply=down)
	// plus drop for both quota-blocked ("blocked_<port>") and manually paused ("paused_<port>") rules.
	// Manual pause skips prerouting (blocks new connections) AND drops in forward (immediately cuts
	// established TCP/UDP conntrack sessions so traffic cannot leak past policy accept).
	// Never use flowtable offload here because flowtable bypasses the forward hook and breaks accounting/blocking.
	buf.WriteString("    chain forward {\n")
	buf.WriteString("        type filter hook forward priority 0; policy accept;\n\n")

	for i := range rules {
		rule := &rules[i]
		lport := validation.SanitizeForNft(rule.LocalPort)
		mark, err := RuleMark(lport)
		if err != nil {
			continue
		}

		if !rule.Enabled {
			if rule.DisabledReason == "manual" {
				fmt.Fprintf(&buf, "        ct mark %s drop comment \"paused_%s\"\n", mark, lport)
			} else {
				fmt.Fprintf(&buf, "        ct mark %s drop comment \"blocked_%s\"\n", mark, lport)
			}
			continue
		}

		targetIP := strings.Trim(rule.RemoteAddr, "[]")
		if net.ParseIP(targetIP) == nil && (rule.LastResolvedIP == "" || net.ParseIP(rule.LastResolvedIP) == nil) {
			continue
		}
		fmt.Fprintf(&buf, "        ct mark %s ct direction original counter comment \"fwd_%s:up\"\n", mark, lport)
		fmt.Fprintf(&buf, "        ct mark %s ct direction reply counter comment \"fwd_%s:down\"\n", mark, lport)
	}

	buf.WriteString("    }\n\n")

	// 3. postrouting chain: masquerade ONLY flows tagged by nft_forward (upper 16 bits == 0x0001).
	// Leaves Docker, WireGuard, and other host DNAT flows untouched.
	buf.WriteString("    chain postrouting {\n")
	buf.WriteString("        type nat hook postrouting priority 100; policy accept;\n")
	fmt.Fprintf(&buf, "        ct mark & 0x%08x == 0x%08x masquerade\n", MarkMask, MarkBase)
	buf.WriteString("    }\n")
	buf.WriteString("}\n")

	return buf.Bytes()
}
