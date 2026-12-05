package main

// M5 regression pins (Gemini review v1.2.8): cloud metadata endpoints
// inside the CGNAT/ULA ranges bypassed the SSRF blocklist.
//
//   - 100.100.100.200 (Alibaba IMDS) sits inside 100.64.0.0/10, the ONE
//     blockedSubnets entry PULSEMON_ALLOW_CGNAT exempts — under the
//     Tailscale opt-out the metadata service rode straight into an alert
//     delivery.
//   - fd00:ec2::254 (AWS EC2 IPv6 IMDS) sits inside the deliberately
//     allowed ULA fc00::/7.
//   - 64:ff9b:1::/48 (RFC 8215 local-use NAT64): its embedded IPv4 sits
//     in a placement embeddedIPv4 does not decode, so the existing
//     64:ff9b::/96 entry never saw it.
//   - fec0::/10 (RFC 3513 site-local): dead address space, not covered
//     by any Go range check.
//
// Plus the save-path gate order: validateWebhookURL ran the plaintext
// (isPrivateOrAllowedCGNAT) gate BEFORE checkWebhookIP, so an http://
// target resolving to a blocked address answered "must be an https://
// URL ..." — actionable advice for a target refused outright — hiding the
// accurate "blocked address" reason. The IP-literal path always had the
// blocklist first; the hostname path now agrees.
//
// The pins carry positive controls so they cannot pass for the wrong
// reason: the hard entries must stay SURGICAL (tailnet nodes, ULA relays,
// addresses adjacent to the IMDS pairs, and public GUA space stay
// allowed), the plaintext gate must survive the reorder, and the SMTP
// path must inherit the new entries through checkWebhookIP.

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestM5MetadataEndpointsHardBlocked(t *testing.T) {
	// The opt-out is the defect's precondition: the Alibaba IMDS address
	// is only reachable because 100.64.0.0/10 is the one entry the opt-out
	// exempts. Every case below must be refused WITH the opt-out on.
	setAllowCGNAT(t, true)
	blocked := []struct{ name, addr string }{
		{"alibaba-imds", "100.100.100.200"},
		{"alibaba-imds-v4-mapped", "::ffff:100.100.100.200"},
		{"aws-imds-ipv6", "fd00:ec2::254"},
		{"rfc8215-local-nat64", "64:ff9b:1::1"},
		{"site-local", "fec0::1"},
	}
	for _, c := range blocked {
		t.Run(c.name, func(t *testing.T) {
			ip := net.ParseIP(c.addr)
			if ip == nil {
				t.Fatalf("bad test address %q", c.addr)
			}
			err := checkWebhookIP(ip, c.name)
			if err == nil || !strings.Contains(err.Error(), "reserved") {
				t.Errorf("checkWebhookIP(%s) under PULSEMON_ALLOW_CGNAT = %v, want a blocklist refusal", c.addr, err)
			}
		})
	}
	// Positive controls: the hard entries must NOT become blanket blocks.
	// Under the same opt-out these stay allowed — a tailnet node, an
	// address adjacent to each IMDS pair (proving /32 and /128 precision),
	// a ULA relay (the fc00::/7 allowance stands), and public GUA space.
	allowed := []string{
		"100.64.0.1",      // tailnet node — the opt-out's whole point
		"100.100.100.101", // adjacent to the Alibaba IMDS /32
		"fd00:ec2::253",   // adjacent to the AWS IMDS /128
		"fd12:3456::1",    // ULA LAN relay
		"2606:4700::1111", // public GUA
	}
	for _, addr := range allowed {
		t.Run("allow-"+strings.ReplaceAll(addr, ":", "-"), func(t *testing.T) {
			ip := net.ParseIP(addr)
			if ip == nil {
				t.Fatalf("bad test address %q", addr)
			}
			if err := checkWebhookIP(ip, addr); err != nil {
				t.Errorf("checkWebhookIP(%s) = %v, want allowed (the M5 hard entries must stay surgical)", addr, err)
			}
		})
	}
}

func TestM5SavePathBlockedBeforePlaintextGate(t *testing.T) {
	withFakeResolver(t, map[string][]net.IP{
		"metadata.example": {net.ParseIP("169.254.169.254")}, // link-local: blocked, NOT private
		"public.example":   {net.ParseIP("2606:4700::1111")}, // public: not private, not blocked
		"lan.example":      {net.ParseIP("192.168.1.10")},    // private: cleartext allowed
		"imds.example":     {net.ParseIP("100.100.100.200")}, // Alibaba IMDS
	})

	// The order pin: http:// to a BLOCKED address must answer the real
	// reason. On the old order the plaintext gate ran first and answered
	// "must be an https:// URL ..." (link-local is not private) — the
	// accurate refusal stayed hidden.
	err := validateWebhookURL(context.Background(), "http://metadata.example/hook")
	if err == nil || !strings.Contains(err.Error(), "blocked address") {
		t.Errorf(`validateWebhookURL(context.Background(), "http://metadata.example/hook") = %v, want the "blocked address" refusal (blocklist before the plaintext gate)`, err)
	}
	// Sanity: https to the same blocked address — same accurate reason in
	// both orders (the blocklist pass is scheme-independent).
	if err := validateWebhookURL(context.Background(), "https://metadata.example/hook"); err == nil || !strings.Contains(err.Error(), "blocked address") {
		t.Errorf(`validateWebhookURL(context.Background(), "https://metadata.example/hook") = %v, want the "blocked address" refusal`, err)
	}
	// Control: the plaintext gate survives the reorder — a public target
	// over http still gets the https advice.
	if err := validateWebhookURL(context.Background(), "http://public.example/hook"); err == nil || !strings.Contains(err.Error(), "must be an https") {
		t.Errorf(`validateWebhookURL(context.Background(), "http://public.example/hook") = %v, want the plaintext-gate refusal`, err)
	}
	// Control: a private LAN relay over http still saves.
	if err := validateWebhookURL(context.Background(), "http://lan.example/hook"); err != nil {
		t.Errorf(`validateWebhookURL(context.Background(), "http://lan.example/hook") = %v, want allowed (private LAN relay)`, err)
	}
	// The new hard entry at the save path, under the opt-out: the metadata
	// host must be refused even when CGNAT is allowed (old shape: saved
	// clean, then delivered the alert body to the IMDS at dial time).
	setAllowCGNAT(t, true)
	if err := validateWebhookURL(context.Background(), "https://imds.example/hook"); err == nil {
		t.Error("https://imds.example (100.100.100.200) saved under PULSEMON_ALLOW_CGNAT — the hard entry must not ride the opt-out")
	}
}

func TestM5SMTPHostRejectsMetadataUnderOptOut(t *testing.T) {
	// The SMTP host validator shares checkWebhookIP, so it must inherit
	// the new hard entries — a tailnet-exempted install must not be able
	// to point the mail relay at the Alibaba IMDS address.
	withFakeResolver(t, map[string][]net.IP{
		"imds.example": {net.ParseIP("100.100.100.200")},
	})
	setAllowCGNAT(t, true)
	if err := validateSMTPHost(context.Background(), "imds.example"); err == nil {
		t.Error("validateSMTPHost accepted the Alibaba IMDS address under the CGNAT opt-out — the SMTP path must inherit the webhook blocklist hard entries")
	}
	// Control: a tailnet-adjacent mail relay still validates under the
	// opt-out (the hard entry is a /32, not a range block).
	withFakeResolver(t, map[string][]net.IP{
		"mail.tail.example": {net.ParseIP("100.100.100.101")},
	})
	if err := validateSMTPHost(context.Background(), "mail.tail.example"); err != nil {
		t.Errorf("validateSMTPHost refused the tailnet relay: %v", err)
	}
}
