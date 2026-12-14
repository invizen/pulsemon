package main

import (
	"strings"
	"testing"
)

// m22: maybeRealert checks pw.alertGates(c) BEFORE persisting the
// alert_state stamp — an out-of-scope sensor must not write SQLite
// every realert_min, and a fresh stamp must not delay its first
// in-scope re-alert.
// History: docs/DECISIONS.md -> m-batch-20261214-m22-gate-before-stamp.
func TestM22GateBeforeStamp(t *testing.T) {
	src := readSource(t, "alerts_state.go")
	i := strings.Index(src, "func (pw *ProbeWorker) maybeRealert")
	if i < 0 {
		t.Fatal("maybeRealert not found")
	}
	rest := src[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j+1]
	}
	gi := strings.Index(rest, "if !pw.alertGates(c) {")
	si := strings.LastIndex(rest, "pw.setAlertState(ctx, c.id, status, now)")
	if gi < 0 {
		t.Fatal("alertGates check missing from maybeRealert")
	}
	if si < 0 {
		t.Fatal("setAlertState call missing from maybeRealert")
	}
	if gi > si {
		t.Fatal("alertGates check does not precede the main stamp in maybeRealert")
	}
}
