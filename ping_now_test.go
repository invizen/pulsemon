package main

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pulsemon/internal/store"
	"testing"
	"time"
)

// TestPingNowCancelledRecordsNothing pins the cancelled-pulse contract:
// PingNow probes on the REQUEST ctx, so a browser that closes the tab
// mid-pulse leaves the outcome a pure cancellation artifact. A PingNow
// without the post-probe ctx guard (unlike doProbe) would record
// a phantom manual LOSS row in the inspector tail for every abandoned pulse.
// the probe seam is stubbed so the probe "fails instantly" exactly
// as a cancelled ctx makes it.
func TestPingNowCancelledRecordsNothing(t *testing.T) {
	db := fcDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('pcancel','pcancel','192.0.2.1',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	t.Cleanup(func() { pw.probe = orig })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pw.PingNow(ctx, "pcancel"); err == nil {
		t.Fatal("PingNow on a cancelled ctx = nil error, want a cancellation error")
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "pcancel").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("probe rows recorded after a cancelled pulse = %d, want 0", n)
	}
}

// TestEchoNowProbeRowCount drives the real handler against a live worker and
// asserts the sample is recorded: the probes row count increases by one, the
// row is a lost probe (rtt_ms NULL), and the sensor status is unchanged.
func TestEchoNowProbeRowCount(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo3.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	// down_after=1: a single lost probe WOULD error the sensor if PingNow
	// derived status. It must not.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echotest','echotest','192.0.2.1',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	var captured *time.Duration
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		captured = &timeout
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	defer func() { pw.probe = orig }()

	count := func() int {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echotest").Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	if got := count(); got != 0 {
		t.Fatalf("pre-ping probe rows = %d, want 0", got)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/sensors/echotest/ping", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ping handler: %d, want 200, body %s", w.Code, w.Body.String())
	}

	// Recorded: exactly one probe row, and it's a lost probe (rtt_ms NULL).
	if got := count(); got != 1 {
		t.Fatalf("post-ping probe rows = %d, want 1 (Echo Now must record its sample)", got)
	}
	var rtt sql.NullFloat64
	if err := db.QueryRow("SELECT rtt_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echotest").Scan(&rtt); err != nil {
		t.Fatalf("read rtt_ms: %v", err)
	}
	if rtt.Valid {
		t.Errorf("recorded rtt_ms = %v, want NULL (the echo was a lost probe)", rtt.Float64)
	}

	// NOT status-driven: a single lost probe with down_after=1 would have
	// flipped the sensor to "error" if PingNow derived status. It must stay up.
	var status string
	if err := db.QueryRow("SELECT status FROM sensors WHERE id = ?", "echotest").Scan(&status); err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status != "up" {
		t.Errorf("status after echo = %q, want up (a manual probe must not flip status)", status)
	}

	// The sensor's configured timeout (8000ms), not a fixed 1s: the pulse
	// is the same probe the sensor runs on schedule, so a slow-but-healthy
	// target answers it (a fixed 1s timeout would lose every slow probe).
	if captured == nil {
		t.Fatal("pingNow was never called")
	}
	if *captured != 8000*time.Millisecond {
		t.Errorf("pulse timeout = %v, want 8s (the sensor's configured timeout)", *captured)
	}
}

// TestPingNowZeroedTimeoutFallsBack locks the legacy-row fallback: a sensor
// whose timeout_ms is zeroed (pre-validation rows; the API now enforces
// 100-30000) gets the pingNowTimeout fallback, not a zero-duration
// (instant) timeout that would lose every probe.
func TestPingNowZeroedTimeoutFallsBack(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echoz.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echoz','echoz','192.0.2.1',15,0,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)

	var captured *time.Duration
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		captured = &timeout
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	defer func() { pw.probe = orig }()

	if _, err := pw.PingNow(context.Background(), "echoz"); err != nil {
		t.Fatalf("PingNow: %v", err)
	}
	if captured == nil {
		t.Fatal("probe was never called")
	}
	if *captured != pingNowTimeout {
		t.Errorf("pulse timeout = %v, want %v (the legacy fallback for a zeroed timeout_ms)", *captured, pingNowTimeout)
	}
}

// TestEchoNowUnknownSensorReturns404 locks the unknown-sensor path: PingNow's
// target lookup fails with sql.ErrNoRows, which the handler must map to 404
// (not 500), and it must not record anything.
func TestEchoNowUnknownSensorReturns404(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo4.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	req := httptest.NewRequest(http.MethodPost, "/api/sensors/nope/ping", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("ping on unknown sensor: %d, want 404, body %s", w.Code, w.Body.String())
	}
}

// TestEchoNowCooldownThrottles locks the cooldown contract: a second manual pulse within
// pulseNowCooldown is refused with 429 and NOT recorded, so an unthrottled
// loop of "Pulse Now" clicks can't starve the probe queue.
func TestEchoNowCooldownThrottles(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo5.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echocd','echocd','192.0.2.1',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	defer func() { pw.probe = orig }()

	// First pulse: 200.
	req := httptest.NewRequest(http.MethodPost, "/api/sensors/echocd/ping", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("first pulse: %d, want 200, body %s", w.Code, w.Body.String())
	}

	// Immediate second pulse: within the 2s cooldown → 429.
	req2 := httptest.NewRequest(http.MethodPost, "/api/sensors/echocd/ping", nil)
	w2 := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("second pulse (within cooldown): %d, want 429, body %s", w2.Code, w2.Body.String())
	}

	// Only ONE probe row recorded — the throttled pulse must not record.
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echocd").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("probe rows = %d, want 1 (the throttled pulse must not record)", n)
	}
}

// TestPingNowCacheUsesPostProbeTimestamp locks the post-probe timestamp contract: the
// stats-cache entry for a manual pulse must carry the SAME post-probe
// instant as the DB row (the lockstep doProbe maintains), not the pre-probe
// cooldown timestamp. The stubbed probe sleeps >1s, so the pre- and
// post-probe instants ALWAYS land in different Unix seconds — with the old
// code (now.Unix(), captured before the probe) this assertion fails
// deterministically. The stale instant broke probeSeries's oldest-first
// ordering (a scheduled probe completing mid-pulse appended before an
// older entry) and could put the cached entry in a different 1-minute
// sparkline bucket than the SQLite row.
func TestPingNowCacheUsesPostProbeTimestamp(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "echo6.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('echots','echots','http://127.0.0.1:1/',15,8000,25,1,3,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	pw.mu.Lock()
	pw.sensors["echots"] = &ProbeState{id: "echots"} // live state: recordProbe requires it
	pw.mu.Unlock()

	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		time.Sleep(1200 * time.Millisecond) // >1s: pre/post-probe instants are always different Unix seconds
		return probeOutcome{lost: true}
	}
	defer func() { pw.probe = orig }()

	if _, err := pw.PingNow(context.Background(), "echots"); err != nil {
		t.Fatalf("PingNow: %v", err)
	}

	// The DB row's ts_ms (post-probe instant, epoch-ms).
	var tsMS int64
	if err := db.QueryRow("SELECT ts_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = ?)", "echots").Scan(&tsMS); err != nil {
		t.Fatalf("read ts_ms: %v", err)
	}
	dbTs := time.UnixMilli(tsMS)

	// The stats-cache entry's ts — must be the SAME instant.
	pw.statsMu.Lock()
	s := pw.statsCache["echots"]
	var snap []probeEntry
	if s == nil {
		pw.statsMu.Unlock()
		t.Fatal("no stats-cache entry recorded for the manual pulse")
	}
	snap = s.snapshot()
	pw.statsMu.Unlock()
	last := snap[len(snap)-1]

	if last.ts != dbTs.Unix() {
		t.Errorf("cache entry ts = %d, want %d (the DB row's post-probe instant; the pre-probe timestamp breaks oldest-first ordering and 1-minute bucketing)", last.ts, dbTs.Unix())
	}
}

// TestPingNowSlowHTTPTargetReadsUp is the behavioral half of the F5 fix.
// TestEchoNowProbeRowCount pins the timeout VALUE passed to the probe (8s, the
// sensor's configured timeout, not the old fixed 1s); this test proves the
// OUTCOME: a real HTTP target that answers in 1.5s — longer than the OLD
// hard-coded 1s pingNowTimeout, well within the sensor's 8s timeout — reads as
// UP on a pulse, not a false loss. It drives the REAL probe path (no
// probe-seam stub): PingNow -> runProbe -> probeHTTP with the sensor's 8s
// timeout. On the pre-F5 fixed-1s code this 1.5s target timed out and read as
// lost, so a slow-but-healthy endpoint showed a spurious loss on every pulse.
func TestPingNowSlowHTTPTargetReadsUp(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	db, err := store.NewStore(filepath.Join(t.TempDir(), "slow.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('slow','slow',?, 'http', 15, 8000, 25, 1, 3, 'active','up',?)`,
		slow.URL, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	pw := NewProbeWorker(db)
	o, err := pw.PingNow(context.Background(), "slow")
	if err != nil {
		t.Fatalf("PingNow: %v", err)
	}
	if o.lost {
		t.Fatalf("slow (1.5s) target read as LOST — the pulse must run the sensor's timeout (8s), not a fixed 1s (F5)")
	}
	if o.rttMs < 1000 {
		t.Errorf("pulse rtt = %.0fms, want >= 1000ms (the server sleeps 1.5s before responding)", o.rttMs)
	}
	// The recorded row carries a valid rtt (not NULL = not a loss).
	var rtt sql.NullFloat64
	if err := db.QueryRow("SELECT rtt_ms FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id = 'slow')").Scan(&rtt); err != nil {
		t.Fatalf("read rtt_ms: %v", err)
	}
	if !rtt.Valid {
		t.Fatal("recorded rtt_ms is NULL — the slow target was recorded as a loss")
	}
}
