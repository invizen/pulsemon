package main

// Batch-7 m28: runUpdate treated unknown -* flags as version pins
// (`pulsemon update --restarts` became version "v--restarts"), and
// validVersionToken accepted "v--foo" (only v[0]=='v' + a charset).
// Unknown flags and a second distinct positional are now rejected, and
// the token must carry a digit right after the v.
// History: docs/DECISIONS.md -> m-batch-20261214-m28-flagtoken.

import (
	"testing"
)

func TestM28ValidVersionToken(t *testing.T) {
	if validVersionToken("v--restarts") {
		t.Error(`validVersionToken("v--restarts") = true — the flag-as-version shape the finding named`)
	}
	if validVersionToken("v-rc1") {
		t.Error(`validVersionToken("v-rc1") = true — a non-digit after the v is not a version`)
	}
	if !validVersionToken("v1.2.3") {
		t.Error("validVersionToken(v1.2.3) = false — plain semver must stay valid")
	}
	if !validVersionToken("v1.2.3-rc.1") {
		t.Error("validVersionToken(v1.2.3-rc.1) = false — pre-release suffixes must stay valid")
	}
}

func TestM28RejectsUnknownFlagsAndDoublePins(t *testing.T) {
	// Both paths return BEFORE any update machinery runs (arg loop only).
	if rc := runUpdate([]string{"--restarts"}); rc != 1 {
		t.Errorf("runUpdate(--restarts) = %d, want 1 — an unknown flag must be rejected, not treated as a version pin (m28)", rc)
	}
	if rc := runUpdate([]string{"1.2.3", "2.0.0"}); rc != 1 {
		t.Errorf("runUpdate(1.2.3 2.0.0) = %d, want 1 — two distinct version pins are ambiguous (m28)", rc)
	}
}