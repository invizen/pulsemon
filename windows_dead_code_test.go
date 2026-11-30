package main

import (
	"strings"
	"testing"
)

// TestServiceBinPathDeadCodeRemoved pins the dead-code removal: the
// serviceBinPathFn var in update_windows.go had ZERO callers — dead code
// carrying a real panic risk (a zero-length registry ImagePath makes
// buf empty, and &buf[0] then indexes out of bounds; the 1 MiB array
// cast makes the same assumption). Removal is the fix; this pin keeps
// it removed.
//
// Absence pin: the token must not appear ANYWHERE in the file, including
// comments — the file itself carries no mention of the old symbol.
func TestServiceBinPathDeadCodeRemoved(t *testing.T) {
	src := readSource(t, "update_windows.go")
	if strings.Contains(src, "serviceBinPath") {
		t.Fatal("update_windows.go must not reference the removed dead-code registry reader (zero callers; &buf[0] panics on a zero-length ImagePath)")
	}
}
