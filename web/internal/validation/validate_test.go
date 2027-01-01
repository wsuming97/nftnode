package validation

import (
	"encoding/base64"
	"math"
	"testing"
)

func TestValidateDest(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"www.microsoft.com:443", true},
		{"1.2.3.4:443", true},
		{"[2001:db8::1]:443", true},
		{"www.microsoft.com:notaport", false},
		{"www.microsoft.com:443;evil", false},
		{"www.microsoft.com:0", false},
		{"www.microsoft.com:70000", false},
		{"www.microsoft.com", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := ValidateDest(tc.in); got != tc.want {
			t.Errorf("ValidateDest(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestValidateSpiderX(t *testing.T) {
	if !ValidateSpiderX("") || !ValidateSpiderX("/") || !ValidateSpiderX("/api/v1?x=1") {
		t.Error("valid spiderX rejected")
	}
	for _, bad := range []string{"no-leading-slash", "/bad space", "/bad\nline", "/bad\"quote", "/bad<tag>"} {
		if ValidateSpiderX(bad) {
			t.Errorf("expected ValidateSpiderX(%q) = false", bad)
		}
	}
}

func TestValidateSS2022Key(t *testing.T) {
	key16 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	key32 := base64.StdEncoding.EncodeToString(make([]byte, 32))

	if err := ValidateSS2022Key("2022-blake3-aes-128-gcm", key16); err != nil {
		t.Errorf("expected 16B key valid: %v", err)
	}
	if err := ValidateSS2022Key("2022-blake3-aes-128-gcm", key16+":"+key16); err != nil {
		t.Errorf("expected multi-user 16B key valid: %v", err)
	}
	if err := ValidateSS2022Key("2022-blake3-aes-128-gcm", "not-base64"); err == nil {
		t.Error("expected invalid base64 rejected")
	}
	if err := ValidateSS2022Key("2022-blake3-aes-256-gcm", key16); err == nil {
		t.Error("expected 16B key rejected for aes-256-gcm")
	}
	if err := ValidateSS2022Key("2022-blake3-aes-256-gcm", key32); err != nil {
		t.Errorf("expected 32B key valid: %v", err)
	}
	if err := ValidateSS2022Key("aes-128-gcm", "any-passphrase"); err != nil {
		t.Errorf("non-2022 method should accept arbitrary passphrase: %v", err)
	}
}

func TestValidateNodeURLSSRF(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:3456",
		"http://[::1]:3456",
		"http://169.254.169.254",
		"http://10.0.0.5:3456",
		"http://192.168.1.1:3456",
		"http://localhost:3456",
		"file:///etc/passwd",
		"http://user:pass@1.2.3.4:3456",
		"https://1.2.3.4:3456/?a=1",
	}
	for _, u := range blocked {
		if _, err := ValidateNodeURL(u, false); err == nil {
			t.Errorf("expected ValidateNodeURL(%q, false) to fail", u)
		}
	}

	got, err := ValidateNodeURL("https://198.51.100.10:3456/", false)
	if err != nil || got != "https://198.51.100.10:3456" {
		t.Errorf("public URL failed: got=%q err=%v", got, err)
	}
	if _, err := ValidateNodeURL("http://10.0.0.5:3456", true); err != nil {
		t.Errorf("allowPrivate=true should accept RFC1918 IP: %v", err)
	}
}

func TestQuotaResetAndSanitize(t *testing.T) {
	if !ValidateQuotaGB(0) || !ValidateQuotaGB(100.5) {
		t.Error("valid quotas rejected")
	}
	if ValidateQuotaGB(-1) || ValidateQuotaGB(math.NaN()) || ValidateQuotaGB(math.Inf(1)) {
		t.Error("invalid quotas accepted")
	}
	if !ValidateResetDay(0) || !ValidateResetDay(31) || ValidateResetDay(-1) || ValidateResetDay(32) {
		t.Error("reset day bounds broken")
	}
	if got := SanitizeForNft("abc\ntcp dport 99 accept\""); got != "abctcpdport99accept" {
		t.Errorf("SanitizeForNft leaked unsafe chars: %q", got)
	}
}

func TestNormalizeGroup(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"  香港节点-01 ", "香港节点-01"},
		{"US_East.v2 Prod", "US_East.v2 Prod"},
		{"一二三四五六七八九十一二三四五六七八九十一二三四五六七八九十一二", "一二三四五六七八九十一二三四五六七八九十一二三四五六七八九十一二"}, // 32 runes
	}
	for _, tc := range valid {
		got, ok := NormalizeGroup(tc.in)
		if !ok || got != tc.want {
			t.Errorf("NormalizeGroup(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	invalid := []string{
		"一二三四五六七八九十一二三四五六七八九十一二三四五六七八九十一二三", // 33 runes
		"a12345678901234567890123456789012", // 33 ASCII chars
		"<script>alert(1)</script>",
		"group/sub",
		"group\nline",
		"group\ttab",
		`group"quote`,
		"group;drop",
	}
	for _, in := range invalid {
		if got, ok := NormalizeGroup(in); ok {
			t.Errorf("NormalizeGroup(%q) unexpectedly succeeded with %q", in, got)
		}
	}
}

func TestNormalizePortAndPortsEqual(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"1", "1"},
		{"80", "80"},
		{"8080", "8080"},
		{"08080", "8080"},
		{"000443", "443"},
		{"65535", "65535"},
	}
	for _, tc := range valid {
		got, ok := NormalizePort(tc.in)
		if !ok || got != tc.want {
			t.Errorf("NormalizePort(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
		if !ValidatePort(tc.in) {
			t.Errorf("ValidatePort(%q) = false, want true", tc.in)
		}
	}
	invalid := []string{"", "0", "000", "65536", "-1", "+8080", " 8080", "8080 ", "80a", "12.3"}
	for _, in := range invalid {
		if got, ok := NormalizePort(in); ok {
			t.Errorf("NormalizePort(%q) unexpectedly succeeded with %q", in, got)
		}
		if ValidatePort(in) {
			t.Errorf("ValidatePort(%q) unexpectedly returned true", in)
		}
	}
	if !PortsEqual("8080", "08080") {
		t.Error("expected PortsEqual(8080, 08080) = true")
	}
	if PortsEqual("8080", "8081") {
		t.Error("expected PortsEqual(8080, 8081) = false")
	}
	if PortsEqual("8080", "+8080") {
		t.Error("expected PortsEqual(8080, +8080) = false")
	}
}
