package validation

import (
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ReIPv4    = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
	ReDomain  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$`)
	ReNftSafe = regexp.MustCompile(`[^a-zA-Z0-9\.\:\[\]\-\_]`)
	ReShortID = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// ValidFingerprints is the whitelist of uTLS client fingerprints supported by Xray.
var ValidFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true, "ios": true,
	"android": true, "edge": true, "360": true, "qq": true,
	"random": true, "randomized": true,
}

// ValidSSMethods is the whitelist of shadowsocks-rust cipher methods.
var ValidSSMethods = map[string]bool{
	"aes-128-gcm": true, "aes-256-gcm": true,
	"chacha20-ietf-poly1305":        true,
	"2022-blake3-aes-128-gcm":       true,
	"2022-blake3-aes-256-gcm":       true,
	"2022-blake3-chacha20-poly1305": true,
	"plain":                         true, "none": true,
}

// NormalizePort strictly accepts ASCII decimal digits only (no +, -, whitespace),
// verifies 1..65535, and returns the canonical decimal string without leading zeros.
func NormalizePort(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return "", false
	}
	return strconv.Itoa(p), true
}

func ValidatePort(s string) bool {
	_, ok := NormalizePort(s)
	return ok
}

// PortsEqual compares two port strings numerically when both are valid decimal ports.
func PortsEqual(a, b string) bool {
	na, oka := NormalizePort(a)
	nb, okb := NormalizePort(b)
	if oka && okb {
		return na == nb
	}
	return a == b
}

func ValidatePortInt(p int) bool {
	return p >= 1 && p <= 65535
}

func ValidateAddress(addr string) bool {
	if addr == "" {
		return false
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		inner := addr[1 : len(addr)-1]
		ip := net.ParseIP(inner)
		return ip != nil && ip.To4() == nil
	}
	if ReIPv4.MatchString(addr) {
		ip := net.ParseIP(addr)
		return ip != nil && ip.To4() != nil
	}
	if ReDomain.MatchString(addr) && len(addr) <= 253 {
		return true
	}
	return false
}

func IsIPv6(addr string) bool {
	clean := strings.Trim(addr, "[]")
	ip := net.ParseIP(clean)
	return ip != nil && ip.To4() == nil
}

// SanitizeForNft strips all characters unsafe for nftables identifiers/comments.
func SanitizeForNft(s string) string {
	return ReNftSafe.ReplaceAllString(s, "")
}

// ValidateShortID checks Reality shortId: even-length hex, 2..16 chars.
func ValidateShortID(s string) bool {
	return ReShortID.MatchString(s) && len(s) <= 16 && len(s)%2 == 0
}

// ValidateDest validates Xray Reality dest in host:port format (supports IPv4, [IPv6]:port, domain:port).
func ValidateDest(dest string) bool {
	if dest == "" {
		return false
	}
	host, port, err := net.SplitHostPort(dest)
	if err != nil {
		return false
	}
	if !ValidatePort(port) {
		return false
	}
	// net.SplitHostPort strips brackets from IPv6 literals.
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	return ReDomain.MatchString(host) && len(host) <= 253
}

// ValidateSpiderX validates Reality client spiderX path (must start with '/', no whitespace/control chars).
func ValidateSpiderX(spx string) bool {
	if spx == "" {
		return true
	}
	if len(spx) > 256 || !strings.HasPrefix(spx, "/") {
		return false
	}
	for _, r := range spx {
		if r <= 0x20 || r == 0x7f || r == '"' || r == '\'' || r == '<' || r == '>' {
			return false
		}
	}
	return true
}

func ValidateQuotaGB(q float64) bool {
	return !math.IsNaN(q) && !math.IsInf(q, 0) && q >= 0
}

func ValidateResetDay(d int) bool {
	return d >= 0 && d <= 31
}

// NormalizeGroup trims surrounding whitespace and validates a rule group label:
// empty is allowed; otherwise <=32 runes consisting only of letters (including CJK),
// digits, ASCII space, '-', '_', and '.'.
func NormalizeGroup(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", true
	}
	if utf8.RuneCountInString(trimmed) > 32 {
		return "", false
	}
	for _, r := range trimmed {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '-' || r == '_' || r == '.' {
			continue
		}
		return "", false
	}
	return trimmed, true
}

// ValidateSS2022Key verifies Shadowsocks 2022 PSK length (16 bytes for aes-128, 32 bytes for aes-256/chacha20).
func ValidateSS2022Key(method, password string) error {
	var wantLen int
	switch method {
	case "2022-blake3-aes-128-gcm":
		wantLen = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		wantLen = 32
	default:
		return nil
	}
	if password == "" {
		return fmt.Errorf("%s 必须提供 %d 字节的 Base64 密钥", method, wantLen)
	}
	// SS-2022 supports colon-separated keys (server:user); verify each segment.
	parts := strings.Split(password, ":")
	for _, p := range parts {
		raw, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(raw) != wantLen {
			return fmt.Errorf("%s 密码必须为 %d 字节标准 Base64 编码密钥", method, wantLen)
		}
	}
	return nil
}

// IsPrivateOrReservedIP reports whether ip is loopback, private, link-local, multicast, or unspecified.
func IsPrivateOrReservedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// Benchmark / documentation / metadata ranges covered by link-local (169.254/16) above.
		if ip4[0] == 0 {
			return true
		}
	}
	return false
}

// ValidateNodeURL validates a managed node base URL and guards against SSRF when allowPrivate is false.
func ValidateNodeURL(rawURL string, allowPrivate bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("无效 URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("仅允许 http 或 https 协议")
	}
	if u.User != nil {
		return "", fmt.Errorf("URL 不允许包含用户名或密码")
	}
	if u.Host == "" {
		return "", fmt.Errorf("URL 缺少主机名")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("节点地址不应包含查询参数或片段")
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("无效主机名")
	}
	if !allowPrivate {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") {
			return "", fmt.Errorf("禁止使用回环或本地地址（如需内网节点请在 config.toml 开启 [security] allow_private_nodes = true）")
		}
		if ip := net.ParseIP(host); ip != nil {
			if IsPrivateOrReservedIP(ip) {
				return "", fmt.Errorf("禁止使用私网/回环/链路本地 IP 地址（如需内网节点请在 config.toml 开启 [security] allow_private_nodes = true）")
			}
		}
	}
	if port := u.Port(); port != "" && !ValidatePort(port) {
		return "", fmt.Errorf("端口无效: %s", port)
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/"), nil
}

// MaskBotToken masks a Telegram bot token while keeping a stable prefix for round-trip detection.
func MaskBotToken(token string) string {
	if len(token) <= 6 {
		return token
	}
	return token[:6] + ":****"
}

// ResolveBotToken keeps current when incoming is empty or equals the masked form.
func ResolveBotToken(incoming, current string) string {
	if incoming == "" || incoming == MaskBotToken(current) {
		return current
	}
	return incoming
}

// MaskNodeToken masks a managed node's metrics token for UI display.
func MaskNodeToken(token string) string {
	if token == "" {
		return ""
	}
	if len(token) <= 8 {
		return "****"
	}
	return token[:4] + "****" + token[len(token)-4:]
}

// ValidateSafeHost checks that an HTTP Host header contains no CR/LF/whitespace/path characters.
func ValidateSafeHost(host string) (string, bool) {
	if host == "" || len(host) > 255 {
		return "", false
	}
	if strings.ContainsAny(host, " \t\r\n/@\\?#") {
		return "", false
	}
	h := host
	if splitH, _, err := net.SplitHostPort(host); err == nil {
		h = splitH
	} else {
		h = strings.Trim(host, "[]")
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), true
	}
	if ReDomain.MatchString(h) {
		return h, true
	}
	return "", false
}
