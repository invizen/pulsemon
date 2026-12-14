package main

// Batch-7 m31: the update-check singleflight fetched with
// context.Background() — a shutdown could not cancel an in-flight
// release fetch. The closure now threads the server-lifetime shutdownCtx
// (nil-guarded for directly-constructed test servers).
// History: docs/DECISIONS.md -> m-batch-20261214-m31-checkctx.

import (
	"strings"
	"testing"
)

func TestM31CheckUpdateUsesShutdownCtx(t *testing.T) {
	src := readSource(t, "update_check.go")
	if !strings.Contains(src, "sctx := s.shutdownCtx") {
		t.Error("the update-check flight no longer derives its context from s.shutdownCtx (m31)")
	}
	if strings.Contains(src, "fetchRelease(context.Background()") {
		t.Error("the update-check flight fetches with context.Background() again — shutdown cannot cancel it (m31)")
	}
	if !strings.Contains(src, "fetchRelease(sctx") {
		t.Error("fetchRelease no longer receives the shutdown-derived context (m31)")
	}
}