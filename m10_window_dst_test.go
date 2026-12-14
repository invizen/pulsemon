package main

import (
	"testing"
	"time"

	"pulsemon/internal/store"
)

// m10: DST correctness — a window whose wall-clock minutes are skipped on
// a spring-forward night still fires (time.Date normalizes forward), and
// a window straddling the fall-back night fires exactly ONCE (elapsed
// arithmetic; the old wall-clock mod re-fired it).
// History: docs/DECISIONS.md -> m-batch-20261214-m10-dst-elapsed.
func TestM10WindowDst(t *testing.T) {
	chi, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Skipf("no tzdata: %v", err)
	}

	// Spring-forward 2026-03-08 (US): 02:00 -> 03:00, so local 02:30 does
	// not exist. Go's time.Date normalizes it (empirically to 01:30 CST —
	// whatever the direction, the window must FIRE somewhere that day,
	// not be skipped as the old wall-clock arithmetic did).
	daily230 := store.MaintWindow{Repeat: "daily", StartMin: 150, DurMin: 15}
	start := time.Date(2026, 3, 8, 2, 30, 0, 0, chi) // same call windowActiveAt makes
	if !windowActiveAt(daily230, start.Add(5*time.Minute)) {
		t.Fatalf("spring-forward window skipped: normalized start %v not covered", start)
	}
	if windowActiveAt(daily230, start.Add(20*time.Minute)) {
		t.Fatal("spring-forward window covers beyond its duration")
	}

	// Fall-back 2026-11-01 (US): 02:00 CDT -> 01:00 CST, so local 01:30
	// occurs twice. Window 01:30 + 60min elapsed covers the FIRST
	// occurrence only; the second 01:30 (CST) is outside. The old
	// wall-clock mod re-fired there.
	daily130 := store.MaintWindow{Repeat: "daily", StartMin: 90, DurMin: 60}
	first := time.Date(2026, 11, 1, 1, 30, 0, 0, chi)
	if !windowActiveAt(daily130, first.Add(30*time.Minute)) {
		t.Fatal("first fall-back occurrence not covered")
	}
	if windowActiveAt(daily130, first.Add(time.Hour)) {
		t.Fatal("fall-back window fired twice (second 01:30 covered)")
	}
}
