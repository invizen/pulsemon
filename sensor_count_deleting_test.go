package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// nits-api item 2 pin: cachedSensorCount (the healthz sensor count behind the
// 2s cache) counted EVERY row, including the in-flight 'deleting' rows that
// fetchSensors hides — healthz over-reported by exactly the sensors
// mid-deletion, so the healthz count and the dashboard's fleet view disagreed
// for as long as the cache held the stale number.
func TestCachedSensorCountExcludesDeletingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "count.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	seed := func(id, state string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '10.0.0.1', 5, 1000, 25, 1, 5, ?, 'up', '2026-01-01T00:00:00Z')`, id, id, state); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("s1", "active")
	seed("s2", "active")

	srv := NewServer(db, NewProbeWorker(db))
	count := func() int {
		t.Helper()
		// Expire the 2s cache (the house pattern: tests rewind the stamp
		// directly) so every call re-queries.
		srv.sensorCountMu.Lock()
		srv.sensorCountAt = time.Time{}
		srv.sensorCountMu.Unlock()
		n, err := srv.cachedSensorCount(context.Background())
		if err != nil {
			t.Fatalf("cachedSensorCount: %v", err)
		}
		return n
	}

	if n := count(); n != 2 {
		t.Fatalf("baseline: count = %d, want 2", n)
	}
	// The DELETE handler's claim shape: state='deleting' marks a row the
	// cascade owns; fetchSensors hides it (state <> 'deleting').
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 's2'`); err != nil {
		t.Fatalf("mark deleting: %v", err)
	}
	if n := count(); n != 1 {
		t.Fatalf("count with one sensor mid-deletion = %d, want 1 (the healthz count must match fetchSensors' visibility, not the raw row count)", n)
	}
	// Positive control: 'paused' is a live state — those sensors COUNT (the
	// filter is specific to 'deleting', not "exclude non-active").
	seed("s3", "paused")
	if n := count(); n != 2 {
		t.Fatalf("count with one deleting + one paused = %d, want 2 (paused sensors are live)", n)
	}

	// The consumer agrees: healthz's "sensors" field carries the filtered
	// count, not the raw row count.
	req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	rr := httptest.NewRecorder()
	srv.handleHealthz(rr, req)
	body, _ := io.ReadAll(rr.Result().Body)
	var hz map[string]any
	if err := json.Unmarshal(body, &hz); err != nil {
		t.Fatalf("decode healthz %q: %v", body, err)
	}
	if hz["sensors"] != float64(2) {
		t.Errorf("healthz sensors = %v, want 2 (the deleting row is hidden)", hz["sensors"])
	}
}
