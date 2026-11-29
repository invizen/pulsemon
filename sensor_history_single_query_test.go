package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// TestSensorHistorySingleExistenceQuery pins n3 (v1.2.3 batch):
// handleSensorHistory used to run SELECT COUNT(*) and THEN SELECT sk — a
// TOCTOU gap: a sensor deleted between the two reads (a concurrent DELETE
// cascade finishing) made the second query return sql.ErrNoRows, which
// fell into the 500 arm. The single lookup maps ErrNoRows to 404 like
// every other existence check. A behavioral race pin would be flaky (the
// gap is microseconds and needs no seam), so the query SHAPE is the pin
// (the n5.2 source-shape precedent) plus the 404 contract behaviorally.
func TestSensorHistorySingleExistenceQuery(t *testing.T) {
	b, err := os.ReadFile("api_sensors.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	// Scope the check to the handler body (other handlers legitimately
	// keep COUNT(*) existence checks).
	start := strings.Index(src, "func (s *Server) handleSensorHistory")
	if start < 0 {
		t.Fatal("handleSensorHistory not found in api_sensors.go")
	}
	rest := src[start+len("func (s *Server) handleSensorHistory"):]
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		t.Fatal("could not find the end of handleSensorHistory")
	}
	body := rest[:end]
	if strings.Contains(body, "SELECT COUNT(*)") {
		t.Error("handleSensorHistory still carries a COUNT(*) existence pre-check — the TOCTOU gap (row vanishing between COUNT and SELECT sk → sql.ErrNoRows → 500) is back")
	}
	if !strings.Contains(body, "sql.ErrNoRows") {
		t.Error("the single sk lookup does not handle sql.ErrNoRows — a missing sensor would 500, not 404")
	}
}

// TestSensorHistoryMissingSensor404 pins the behavioral contract: a
// history GET for an id with no sensor row is a 404 (the ErrNoRows arm),
// and a seeded sensor still 200s — so the pin cannot pass on a handler
// that simply always 404s.
func TestSensorHistoryMissingSensor404(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	req := httptest.NewRequest(http.MethodGet, "/api/sensors/nope/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("history for a missing sensor: %d, want 404 (a missing row is not a 500)", w.Code)
	}

	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('h1', 'h1', '10.0.0.1', 5, 1000, 25, 1, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/sensors/h1/history", nil)
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("history for a seeded sensor: %d, want 200 (the single lookup must not 404 a live row)", w.Code)
	}
}
