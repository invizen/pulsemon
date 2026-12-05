package main

// m13 pins: the four sensor endpoints that looked sensors up by id alone
// must treat a mid-delete ('deleting') sensor as gone (404) — a
// mid-delete sensor must not be cloneable, serve shrinking history, or
// take clearHistory writes racing the cascade. Plus the DELETE handler's
// existence read + 'deleting' claim must commit together (BEGIN
// IMMEDIATE) so a concurrent PATCH cannot slip between them and strand a
// stale curState for the compensating restore.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestHistoryRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13h", "m13h")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13h'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m13h/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET history on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
}

func TestClearHistoryRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13ch", "m13ch")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13ch'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/sensors/m13ch/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE history on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
	// The cascade owns the rows — a refused clear must not touch them.
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'm13ch')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 50 {
		t.Errorf("probe rows after a refused clear = %d, want 50 (the cascade owns the rows)", n)
	}
}

func TestCloneRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13c", "m13c")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13c'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/sensors/m13c/clone", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("POST clone on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("sensor rows after a refused clone = %d, want 1 (no clone of a mid-delete row)", n)
	}
}

func TestGraphRejectsDeletingSensor(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13g", "m13g")
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'm13g'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m13g/graph?range=1h", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET graph on a deleting sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
}

// TestActiveSensorEndpointsStillServe is the over-suppression control: an
// ACTIVE sensor must still get history, graph, and a clone — the deleting
// filter must not bleed into normal operation.
func TestActiveSensorEndpointsStillServe(t *testing.T) {
	db, _, srv := seedSensorWithHistory(t, "m13ok", "m13ok")

	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m13ok/history", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET history on an active sensor: %d, want 200, body %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/sensors/m13ok/graph?range=1h", nil)
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET graph on an active sensor: %d, want 200, body %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/sensors/m13ok/clone", nil)
	w = httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code >= 400 {
		t.Fatalf("POST clone on an active sensor: %d, want success, body %s", w.Code, w.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sensors`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("sensor rows after a successful clone = %d, want 2", n)
	}
}

// TestDeleteClaimInImmediateTx pins the atomicity of the DELETE handler's
// existence read + 'deleting' claim: both must run inside ONE
// ImmediateTx, so a concurrent PATCH cannot slip between them and leave
// curState stale for the compensating restore (a paused sensor would be
// restored as 'active' if the cascade then failed). The race window is
// microseconds, so the query SHAPE is the pin (the source-shape
// precedent).
func TestDeleteClaimInImmediateTx(t *testing.T) {
	b, err := os.ReadFile("api_sensors.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "func (s *Server) handleSensorByID")
	if start < 0 {
		t.Fatal("handleSensorByID not found in api_sensors.go")
	}
	rest := src[start:]
	fnEnd := strings.Index(rest, "\nfunc ")
	if fnEnd < 0 {
		t.Fatal("could not find the end of handleSensorByID")
	}
	body := rest[:fnEnd]
	delIdx := strings.Index(body, "case http.MethodDelete:")
	if delIdx < 0 {
		t.Fatal("DELETE case not found in handleSensorByID")
	}
	// Scope to the DELETE case: the PATCH case above carries its own
	// ImmediateTx and must not satisfy this pin.
	tail := body[delIdx:]
	txIdx := strings.Index(tail, "s.db.ImmediateTx")
	selIdx := strings.Index(tail, "SELECT 1, state, sk")
	claimIdx := strings.Index(tail, "UPDATE sensors SET state = 'deleting'")
	if txIdx < 0 {
		t.Error("the delete existence read + claim no longer run inside an ImmediateTx — a concurrent PATCH can slip between them and strand a stale curState for the compensating restore")
		return
	}
	if selIdx < 0 || claimIdx < 0 {
		t.Fatal("could not locate the existence read or the claim inside the DELETE case")
	}
	if selIdx < txIdx || claimIdx < txIdx {
		t.Error("the existence read and the 'deleting' claim are not both inside the ImmediateTx — the claim/restore window is open again")
	}
}
