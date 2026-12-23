package main

// Regression pin for external-review batch 3, MIN-1
// (docs/DECISIONS.md -> dns-target-bound-underscore-labels): the dns
// display Target carries the same bound the probed targets do, and TXT
// owner labels keep their underscores.

import (
	"strings"
	"testing"
)

func TestSensorSpecDNSTargetBound(t *testing.T) {
	// Oversized dns target rejected (was unbounded; echoed on every poll).
	big := sensorSpec{Name: "d", Target: strings.Repeat("a", 254), Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "A"}
	big.applyDefaults()
	if err := big.validate(); err == nil {
		t.Error("oversized dns target (254 chars): want validation error, got nil")
	}

	// Control-char dns target rejected.
	ctrl := sensorSpec{Name: "d", Target: "example.com\x00evil", Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "A"}
	ctrl.applyDefaults()
	if err := ctrl.validate(); err == nil {
		t.Error("control-char dns target: want validation error, got nil")
	}

	// A normal dns target still validates (the bound must not over-reject).
	okSpec := sensorSpec{Name: "d", Target: "mydns", Type: "dns",
		DNSServer: "192.168.1.7", DNSName: "example.com", DNSType: "A"}
	okSpec.applyDefaults()
	if err := okSpec.validate(); err != nil {
		t.Errorf("normal dns target should validate: %v", err)
	}

	// Underscores accepted so standard TXT owner names are monitorable.
	if !validDNSName("_dmarc.example.com") {
		t.Error("validDNSName must accept _dmarc.example.com (RFC 4343 TXT owner)")
	}
	if !validDNSName("_acme-challenge.example.com") {
		t.Error("validDNSName must accept _acme-challenge.example.com")
	}
	// Regressions: plain name valid; leading/trailing hyphen rejected
	// (underscores are allowed anywhere in a label - _dmarc needs it).
	if !validDNSName("example.com") {
		t.Error("validDNSName regression: plain name rejected")
	}
	if validDNSName("-bad.example.com") {
		t.Error("validDNSName regression: leading-hyphen label accepted")
	}
	if validDNSName("bad-.example.com") {
		t.Error("validDNSName regression: trailing-hyphen label accepted")
	}
}
