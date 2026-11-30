package main

import (
	"context"
	"path/filepath"
	"pulsemon/internal/store"
	"strings"
	"testing"
	"time"
)

// TestParseTSForRealert locks the alert-state timestamp parser. It must accept
// BOTH the new RFC3339Nano writer output (fractional seconds) and the integer-
// second rows that older versions already stored in alert_state.last_ts.
// Re-alert timing keys off this parse (maybeRealert), so a layout mismatch
// would silently reset the re-alert timer on every probe tick for existing
// sensors. Verified against the real stdlib: time.Parse under the RFC3339Nano
// layout accepts a fractional string AND an integer-second string, so one
// layout covers both. This test locks that compatibility so a future layout
// change can't quietly break either side.
func TestParseTSForRealert(t *testing.T) {
	cases := []struct {
		name string
		ts   string
		want time.Time
	}{
		{"nano", "2026-10-04T18:07:27.123456789Z", time.Date(2026, 10, 4, 18, 7, 27, 123456789, time.UTC)},
		{"nano-short", "2026-10-04T18:07:27.9Z", time.Date(2026, 10, 4, 18, 7, 27, 900000000, time.UTC)},
		{"integer-legacy", "2026-10-04T18:07:27Z", time.Date(2026, 10, 4, 18, 7, 27, 0, time.UTC)},
	}
	for _, c := range cases {
		got, err := parseTSForRealert(c.ts)
		if err != nil {
			t.Errorf("%s: parse %q = error %v, want OK", c.name, c.ts, err)
			continue
		}
		if !got.Equal(c.want) {
			t.Errorf("%s: parse %q = %v, want %v", c.name, c.ts, got, c.want)
		}
	}
}

// TestTimestampWritersAreUniform locks the format-standardization change: every
// writer-side timestamp this app produces must be RFC3339Nano UTC, and every
// value the re-alert parser accepts must round-trip through that format. This
// is the guarantee that makes the string-sorted columns (probes.ts, events.ts)
// and the parsed column (alert_state.last_ts) all share one layout, so a
// future ORDER BY on any of them is well-defined.
//
// It checks store.Now() (the single writer helper) produces an RFC3339Nano value
// that (a) has a 'T' separator and 'Z' suffix, (b) parses back to the same
// instant under RFC3339Nano, and (c) matches what setAlertState would store.
func TestTimestampWritersAreUniform(t *testing.T) {
	// store.Now() is the single source for new writer timestamps.
	s := store.Now()
	if !strings.Contains(s, "T") || !strings.HasSuffix(s, "Z") {
		t.Fatalf("store.Now() = %q, want an RFC3339 (T-separated, Z-suffixed) value", s)
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("store.Now() %q does not parse under RFC3339Nano: %v", s, err)
	}
	// Round-trip: the writer layout is FIXED width (store.TSLayout), so formatting
	// the parsed instant with it must give back the identical string - even
	// when the nanoseconds end in zeros, where time.RFC3339Nano would trim
	// them (the order-breaking behaviour a variable-width layout would
	// produce).
	if got := parsed.UTC().Format(store.TSLayout); got != s {
		t.Errorf("store.Now() round-trip: %q -> %q, want unchanged", s, got)
	}
	if len(s) != len(store.TSLayout) {
		t.Errorf("store.Now() = %q has width %d, want fixed %d", s, len(s), len(store.TSLayout))
	}
	// Deterministic trailing-zero instant (store.Now() only hits this ~1 run in 10).
	zero := time.Date(2026, 10, 15, 19, 2, 38, 130000000, time.UTC)
	if got := store.FormatTS(zero); got != "2026-10-15T19:02:38.130000000Z" {
		t.Errorf("store.FormatTS(trailing zeros) = %q, want all 9 fractional digits kept", got)
	}

	// The re-alert parser must accept store.Now()'s output (the new writer format).
	if _, err := parseTSForRealert(s); err != nil {
		t.Errorf("parseTSForRealert(store.Now()) = %v, want OK (new writer output must be parseable)", err)
	}

	// setAlertState stores via the same format: write a known instant to a real
	// DB and confirm it round-trips through parseTSForRealert.
	db, err := store.NewStore(filepath.Join(t.TempDir(), "ts.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES ('a','a','127.0.0.1',15,1000,25,4,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	pw := NewProbeWorker(db)
	fixed := time.Date(2026, 10, 4, 18, 7, 27, 123456789, time.UTC)
	pw.setAlertState(context.Background(), "a", "error", fixed)
	var stored string
	if err := db.QueryRow("SELECT last_ts FROM alert_state WHERE sensor_id = 'a'").Scan(&stored); err != nil {
		t.Fatalf("read last_ts: %v", err)
	}
	back, err := parseTSForRealert(stored)
	if err != nil {
		t.Fatalf("parse stored last_ts %q: %v", stored, err)
	}
	if !back.Equal(fixed) {
		t.Errorf("setAlertState stored %q, parsed back to %v, want %v", stored, back, fixed)
	}
}
