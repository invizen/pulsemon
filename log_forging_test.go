package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"strings"
	"testing"
)

// TestDeleteRestoreLogIsSafe pins the log-safety contract: the DELETE handler's
// restore-state failure log would format the raw request-derived id
// (r.PathValue — a percent-encoded CRLF in the URL decodes to a real
// newline) straight into log.Printf: CR/LF forges a fake log entry, other
// control characters corrupt terminals and shippers. The id must go
// through logSafe (the log is a sink of its own — SQL is parameterized
// everywhere, but the log was not).
//
// The pin fires the exact cited line deterministically: a sensor row
// seeded with a CRLF-bearing id, a cascade seam that closes the store
// mid-delete so the compensating restore UPDATE fails ("database is
// closed"), and the standard logger captured (non-parallel test — the
// global logger is package-wide).
func TestDeleteRestoreLogIsSafe(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "n1-del.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const forgedID = "evil\r\nFORGED-LOG-ENTRY"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, 'n1', '10.0.0.1', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`, forgedID); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	// The cascade closes the store, so the compensating restore UPDATE
	// fails and its log line fires.
	orig := deleteRowsBatched
	deleteRowsBatched = func(_ context.Context, db *store.Store, _ string, _ string, _ []any) (int64, error) {
		_ = db.Close()
		return 0, errors.New("injected cascade failure")
	}
	defer func() { deleteRowsBatched = orig }()

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/evil%0D%0AFORGED-LOG-ENTRY", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("delete with a failing cascade: %d, want 500 (the restore-failure log must fire)", w.Code)
	}
	logged := buf.String()
	if !strings.Contains(logged, "restore state failed") {
		t.Fatalf("the restore-failure log line never fired; captured:\n%s", logged)
	}
	if !strings.Contains(logged, "FORGED-LOG-ENTRY") {
		t.Fatalf("the id was not logged at all; captured:\n%s", logged)
	}
	if strings.Contains(logged, "\nFORGED-LOG-ENTRY") {
		t.Fatalf("a forged log line was written (raw CRLF id reached the logger):\n%s", logged)
	}
}

// TestLogForgingSitesWrapped pins the other n1 sites by source shape
// (line-anchored, the n5.2 precedent): every request-derived value that
// reaches a log line goes through logSafe. The behavioral pin above
// covers the delete-restore line end to end; these lines are only
// reachable through corrupt-row / TLS-upload paths that are heavier to
// drive, so the wrapped form itself is the pin.
func TestLogForgingSitesWrapped(t *testing.T) {
	checks := []struct {
		file string
		line string
	}{
		{"api_sensors.go", `log.Printf("API: skipping corrupt probe row for %s: %v", logSafe(id), err)`},
		{"api_sensors.go", `log.Printf("API: skipping corrupt clone name row for %s: %v", logSafe(id), err)`},
		{"api_sensors.go", `log.Printf("API: created sensor %s (%s) [%s] [paused]", logSafe(spec.Name), logSafe(id), spec.Type)`},
		{"api_sensors.go", `log.Printf("API: cleared history for %s (%d probes, %d events)", logSafe(name), probes, events)`},
		{"tls_settings.go", `logSafe(parsed.Subject.CommonName), parsed.NotAfter.Format("2006-01-02"), countPEMBlocks(certFile))`},
	}
	for _, c := range checks {
		b, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), c.line) {
			t.Errorf("%s: missing wrapped log line %q — a raw request-derived value in the log forges entries", c.file, c.line)
		}
	}
}
