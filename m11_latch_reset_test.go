package main

import (
	"strings"
	"testing"
)

// m11: the empty-fleet log latch resets when no window is active — a
// later empty-fleet window logs its own stand-by line instead of
// inheriting this window's silence.
// History: docs/DECISIONS.md -> m-batch-20261214-m11-latch-reset.
func TestM11LatchResetShape(t *testing.T) {
	src := readSource(t, "maint_sched.go")
	// Scope to schedReconcile's body: schedEnter has its own (legitimate)
	// latch reset, so a whole-file containment check cannot tell.
	i := strings.Index(src, "func (s *Server) schedReconcile")
	if i < 0 {
		t.Fatal("schedReconcile not found")
	}
	rest := src[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j+1]
	}
	if !strings.Contains(rest, "s.schedNoSensorsLogged = false") {
		t.Fatal("schedReconcile never resets the empty-fleet log latch")
	}
}
