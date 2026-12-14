package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// Review n3: three throttle/middleware nits — parseTrustedProxies used
// net.ParseIP (rejecting bracketed IPv6), recordUserFail tallied fails
// against EXPIRED knownGood entries, and checkSameOrigin computed
// requestScheme three times per mutating request.
// History: docs/DECISIONS.md -> n-batch-20261214-n3-throttle-nits

func TestN3TrustedProxiesBracketedIPv6(t *testing.T) {
	got := parseTrustedProxies("127.0.0.1, [::1]")
	if len(got) != 2 {
		t.Fatalf("parseTrustedProxies: got %d networks, want 2 (bracketed IPv6 is a legal entry): %v", len(got), got)
	}
}

func TestN3RecordUserFailRespectsTTL(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "n3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := NewAuthState(db)
	a.ensureThrottleMaps()
	k := knownGoodKey("admin", "10.1.1.5")

	// EXPIRED entry: fails must NOT tally against it (the sweep owns it).
	a.loginThrottle.knownGood[k] = time.Now().Add(-2 * knownGoodTTL)
	a.recordUserFail("admin", "10.1.1.5")
	if n := a.loginThrottle.knownGoodFails[k]; n != 0 {
		t.Errorf("recordUserFail tallied %d fails against an EXPIRED knownGood entry, want 0 (n3)", n)
	}

	// LIVE entry (positive control): fails tally as before.
	a.loginThrottle.knownGood[k] = time.Now()
	a.recordUserFail("admin", "10.1.1.5")
	if n := a.loginThrottle.knownGoodFails[k]; n != 1 {
		t.Errorf("recordUserFail tallied %d fails against a LIVE entry, want 1", n)
	}
}

func TestN3RequestSchemeBoundOnce(t *testing.T) {
	src := readSource(t, "api_middleware.go")
	if !strings.Contains(src, "scheme := s.requestScheme(r)") {
		t.Fatal("checkSameOrigin no longer binds the scheme once (n3)")
	}
	if n := strings.Count(src, "s.requestScheme(r)"); n != 1 {
		t.Errorf("api_middleware.go calls requestScheme %d times, want exactly 1 (the binding) — the three compares must share one value (n3)", n)
	}
}