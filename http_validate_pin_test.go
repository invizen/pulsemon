package main

import (
	"strings"
	"testing"
)

// --- m14: strict URL/TCP port + host validation + Type allowlist ---

func TestValidURLRejectsDotHost(t *testing.T) {
	if validURL("http://.") {
		t.Error("validURL(http://.) must be false")
	}
}

func TestValidURLRejectsOutOfRangePort(t *testing.T) {
	if validURL("http://example.com:99999") {
		t.Error("validURL with port 99999 must be false")
	}
	if validURL("http://example.com:notaport") {
		t.Error("validURL with port 'notaport' must be false")
	}
	if validURL("http://example.com:0") {
		t.Error("validURL with port 0 must be false")
	}
	if !validURL("http://example.com:65535") {
		t.Error("validURL with port 65535 must be true")
	}
}

func TestValidTCPTargetRejectsAtoiForms(t *testing.T) {
	for _, s := range []string{"127.0.0.1:+80", "127.0.0.1:0080", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:99999"} {
		if validTCPTarget(s) {
			t.Errorf("validTCPTarget(%q) must be false", s)
		}
	}
	if !validTCPTarget("127.0.0.1:80") {
		t.Error("validTCPTarget(127.0.0.1:80) must be true")
	}
}

func TestValidateCrossFieldRejectsUnknownType(t *testing.T) {
	s := &sensorSpec{Type: "bogus", Target: "127.0.0.1", IntervalS: 60, TimeoutMS: 1000, DownAfter: 2}
	err := s.validateCrossField()
	if err == nil {
		t.Fatal("validateCrossField with unknown Type must error")
	}
	if !strings.Contains(err.Error(), "unknown sensor type") {
		t.Errorf("error %v should mention unknown sensor type", err)
	}
}

func TestValidateCrossFieldRejectsEmptyType(t *testing.T) {
	s := &sensorSpec{Type: "", Target: "127.0.0.1", IntervalS: 60, TimeoutMS: 1000, DownAfter: 2}
	err := s.validateCrossField()
	if err == nil {
		t.Fatal("validateCrossField with empty Type must error")
	}
}
