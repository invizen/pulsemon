package main

import (
	"strings"
	"testing"
)

// TestValidTargetPunycodeTLDAndTrailingDot pins the targetRe widening
// (nits-core): IDN punycode TLDs (xn--...) and the absolute-FQDN trailing
// dot are accepted; the rejections the old regex enforced stay intact.
//
// Inputs that mis-parsed BEFORE the fix (rejected, should be accepted):
// "example.xn--p1ai", "xn--bcher-kva.xn--p1ai", "example.com.",
// "sub.example.xn--p1ai.". Overlong TLD mis-parse the OTHER way (accepted,
// should be rejected): "a." + 64 letters.
func TestValidTargetPunycodeTLDAndTrailingDot(t *testing.T) {
	tld63 := strings.Repeat("a", 63)
	puny63 := "xn--" + strings.Repeat("a", 59) // 4+59 = 63, the label cap
	cases := []struct {
		target string
		want   bool
	}{
		// --- newly accepted (the mis-parsing shapes) ---
		{"example.xn--p1ai", true},
		{"xn--bcher-kva.xn--p1ai", true},
		{"EXAMPLE.XN--P1AI", true},
		{"example.com.", true},
		{"sub.example.xn--p1ai.", true},
		{"router.local.", true},
		{"a." + puny63, true},
		{"a." + tld63, true},
		// --- unchanged acceptances (positive controls) ---
		{"example.com", true},
		{"xn--bcher-kva.example", true}, // punycode in a NON-TLD label always worked
		{"nas.home.lab", true},
		// --- rejections that must survive the widening ---
		{"example.com..", false},                    // double trailing dot
		{"example..com", false},                     // empty label
		{".example.com", false},                     // leading dot
		{".", false},                                // bare dot
		{"..", false},                               // empty labels
		{"nas.", false},                             // trailing dot on a single label stays rejected
		{"-a.example.com", false},                   // label edge hyphen
		{"a-.example.com", false},                   // label edge hyphen
		{"a." + strings.Repeat("a", 64), false},     // overlong alphabetic TLD (was accepted)
		{"a.xn--" + strings.Repeat("a", 60), false}, // overlong punycode TLD (64)
		{"a." + strings.Repeat("b", 64) + ".com", false},
		{"example.xn--", false},                    // empty punycode body
		{"example.xn---a", false},                  // body must start alnum
		{"example.xn--a-", false},                  // body must end alnum
		{"example.xn--a_b", false},                 // underscore
		{"example.123", false},                     // numeric TLD
		{"example.c0m", false},                     // digit inside a non-xn-- TLD
		{"example.com./", false},                   // junk after the dot
		{"example.com. ", false},                   // whitespace
		{"1.2.3.4.", false},                        // trailing-dot IPv4 is not a valid target
		{"example.com.:80", false},                 // port is not part of the target
		{strings.Repeat("a.", 127) + "com", false}, // >253 total (length cap still applies)
	}
	for _, tc := range cases {
		if got := validTarget(tc.target); got != tc.want {
			t.Errorf("validTarget(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}
