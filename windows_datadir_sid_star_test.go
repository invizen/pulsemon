package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestEnsureDataDirUserGrantCarriesStarPrefix pins the icacls user grant in
// ensureDataDir (main_windows.go, //go:build windows). This source-shape pin
// carries the gate-side teeth on the Linux box, where the windows file never
// compiles; the runtime pin TestEnsureDataDirSidGrants (same grant, exact
// strings) runs on the Windows QA box.
//
// icacls interprets a bare S-1-5-... as a domain\account NAME to resolve;
// only the * prefix forces SID interpretation. The M5 fix (12b03b0) converted
// both grants to SIDs but left the user grant bare — real icacls rejects it,
// the hardening fails closed, and every portable Windows run breaks. Both
// grants must start with *S-1-5-.
//
// History: docs/DECISIONS.md → windows-icacls-user-sid-star
func TestEnsureDataDirUserGrantCarriesStarPrefix(t *testing.T) {
	src, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatalf("read main_windows.go: %v", err)
	}
	s := string(src)
	// Positive: the user grant is built with the * SID prefix.
	if !strings.Contains(s, `"*"+userSID+":`) {
		t.Error(`ensureDataDir's user grant must carry the icacls * SID prefix (the "*"+userSID grant form) — a bare SID is resolved as a domain\\account name and icacls rejects it`)
	}
	// Negative: the bare-SID grant form is gone from the call site
	// (line-anchored so a comment mentioning the variable cannot satisfy it).
	if regexp.MustCompile(`(?m)^\s*userSID\+":`).MatchString(s) {
		t.Error("ensureDataDir must not pass a bare userSID grant to icacls (no * prefix = name resolution, not a SID)")
	}
}
