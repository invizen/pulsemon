package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pulsemon/internal/store"
	"testing"
	"time"
)

// TestGraphTimeWindowRegression locks the epoch-based window fix for the
// inspector's 1h/24h graphs. Before the fix the filter was
// `ts >= datetime('now', ?)` — a STRING comparison of the stored RFC3339
// timestamp ('2026-10-04T20:47:28.5Z') against datetime's space-separated
// output ('2026-10-04 18:47:28'). For probes on the same calendar day the
// comparison reaches position 10 where 'T' (0x54) > ' ' (0x20), so EVERY
// same-day probe sorts after the cutoff — the "1h" graph silently returned
// the entire same-day history, ignoring the hour entirely.
//
// The test inserts probes at known offsets and asserts the API totals equal
// the count computed with real epoch arithmetic in Go (deterministic, no
// magic constants). A correct implementation always matches; the broken
// string filter over-counts the 1h window whenever the out-of-window probe
// shares the same calendar day as now (most of the day).
func TestGraphTimeWindowRegression(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "graph.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	id := "graph-sensor"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 15, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Two probes at distinct ages, both comfortably within 24h.
	offsets := []time.Duration{
		20 * time.Minute,  // inside the 1h window
		100 * time.Minute, // outside the 1h window, inside 24h
	}
	now := time.Now().UTC()
	within1h, within24h := 0, 0
	for i, off := range offsets {
		ts := now.Add(-off)
		if now.Sub(ts) <= time.Hour {
			within1h++
		}
		if now.Sub(ts) <= 24*time.Hour {
			within24h++
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')",
			id, ts.UnixMilli(), float64(10+i)); err != nil {
			t.Fatalf("insert probe: %v", err)
		}
	}
	if within1h != 1 || within24h != 2 {
		t.Fatalf("test setup: expected within1h=1 within24h=2, got %d/%d", within1h, within24h)
	}

	// Warm the stats cache: the graph is served from the in-memory series,
	// so the probe history must be loaded before the request.
	pw := NewProbeWorker(db)
	pw.warmStats(context.Background())
	srv := NewServer(db, pw)
	mux := srv.Mux()

	graphTotal := func(rng string) (int, float64) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/sensors/"+id+"/graph?range="+rng, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("graph %s: status %d, body %s", rng, w.Code, w.Body.String())
		}
		var g map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil {
			t.Fatalf("graph %s parse: %v", rng, err)
		}
		total, _ := toInt(g["total"])
		uptime, _ := g["uptime_pct"].(float64)
		return total, uptime
	}

	total1h, up1h := graphTotal("1h")
	if total1h != within1h {
		t.Errorf("graph 1h total = %d, want %d (broken string-comparison filter over-counts same-day rows)", total1h, within1h)
	}
	if up1h != 100 {
		t.Errorf("graph 1h uptime = %v, want 100 (no losses)", up1h)
	}

	total24, _ := graphTotal("24h")
	if total24 != within24h {
		t.Errorf("graph 24h total = %d, want %d (both probes are within 24h — guards against over-filtering)", total24, within24h)
	}
}

// TestGraphExcludesManualRows locks the graph contract: "Pulse Now"
// rows (manual = 1) are diagnostic clicks, not
// scheduled samples — they must not appear in the graph's bucket totals,
// loss counts, or uptime, so a lost pulse on a healthy sensor draws no loss
// bucket. The card's in-memory aggregates (computeSensorStats) skip manual
// rows; the graph is the DB-side twin and must agree.
func TestGraphExcludesManualRows(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "graph-manual.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	id := "graph-manual"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 15, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	now := time.Now().UTC()
	// Two SCHEDULED probes inside the 1h window: one good, one lost.
	for _, row := range []struct {
		age time.Duration
		rtt any
	}{
		{10 * time.Minute, 10.0},
		{20 * time.Minute, nil}, // scheduled loss
	} {
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1', 0)",
			id, now.Add(-row.age).UnixMilli(), row.rtt); err != nil {
			t.Fatalf("insert scheduled probe: %v", err)
		}
	}
	// One LOST manual pulse 5 minutes ago — inside the 1h window, and the
	// the scenario: a diagnostic click on an otherwise healthy sensor.
	if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip, manual) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1', 1)",
		id, now.Add(-5*time.Minute).UnixMilli(), nil); err != nil {
		t.Fatalf("insert manual pulse: %v", err)
	}

	// Warm the stats cache: the graph is served from the
	// in-memory series, so the probe history must be loaded first.
	pw := NewProbeWorker(db)
	pw.warmStats(context.Background())
	srv := NewServer(db, pw)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/sensors/"+id+"/graph?range=1h", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("graph 1h: status %d, body %s", w.Code, w.Body.String())
	}
	var g map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil {
		t.Fatalf("graph 1h parse: %v", err)
	}
	total, _ := toInt(g["total"])
	if total != 2 {
		t.Errorf("graph total = %d, want 2 (manual pulse must be excluded; without the filter it is 3)", total)
	}
	lostTotal, _ := toInt(g["lost_total"])
	if lostTotal != 1 {
		t.Errorf("graph lost_total = %d, want 1 (the scheduled loss; the manual loss is excluded)", lostTotal)
	}
	uptime, _ := g["uptime_pct"].(float64)
	if uptime != 50 {
		t.Errorf("graph uptime = %v, want 50 (1 of 2 scheduled probes lost)", uptime)
	}
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	}
	return 0, false
}

// TestWorkerGraphMethodParity: ProbeWorker.Graph returns exactly what
// graphPoints computes under the same anchor, nil for an unknown sensor,
// and is the only lock-taking door into the series for handlers.
func TestWorkerGraphMethodParity(t *testing.T) {
	pw := NewProbeWorker(nil)
	pw.mu.Lock()
	pw.sensors["g"] = &ProbeState{id: "g"} // live state: recordProbe requires it
	pw.mu.Unlock()
	now := time.Now().Unix()
	for i := 0; i < 10; i++ {
		pw.recordProbe("g", probeEntry{ts: now - int64(10-i)*60, rtt: 2.0})
	}
	for _, tc := range []struct{ bucket, rng int }{{60, 3600}, {900, 86400}} {
		pw.statsMu.RLock()
		ser := pw.statsCache["g"]
		want := ser.graphPoints(tc.bucket, tc.rng, now)
		pw.statsMu.RUnlock()
		got := pw.Graph("g", tc.bucket, tc.rng)
		if len(got) != len(want) {
			t.Fatalf("bucket=%d: Graph returned %d points, graphPoints %d", tc.bucket, len(got), len(want))
		}
		for i := range want {
			fv := func(p *float64) float64 {
				if p == nil {
					return -1
				}
				return *p
			}
			if got[i].T != want[i].T || got[i].Total != want[i].Total ||
				got[i].Lost != want[i].Lost || got[i].LossPct != want[i].LossPct ||
				fv(got[i].Avg) != fv(want[i].Avg) || fv(got[i].Max) != fv(want[i].Max) {
				t.Fatalf("bucket=%d point %d: Graph %+v != graphPoints %+v", tc.bucket, i, got[i], want[i])
			}
		}
	}
	if pw.Graph("missing", 60, 3600) != nil {
		t.Fatal("Graph(unknown sensor) must be nil (handler maps nil -> empty graph)")
	}
}
