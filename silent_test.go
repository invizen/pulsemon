package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pulsemon/internal/store"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSilentPurposeRoundTrip(t *testing.T) {
	db := newMaintTestDB(t, nil)
	insertTestWindow(t, db, store.MaintWindow{Label: "m", Repeat: "daily", StartMin: 300, DurMin: 45, Enabled: true})
	insertTestWindow(t, db, store.MaintWindow{Label: "s", Repeat: "daily", StartMin: 300, DurMin: 45, Enabled: true, Purpose: store.PurposeSilent})

	wins, err := db.ListMaintWindows(context.Background())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(wins) != 2 {
		t.Fatalf("list = %d windows, want 2", len(wins))
	}
	byLabel := map[string]string{}
	for _, w := range wins {
		byLabel[w.Label] = w.Purpose
	}
	if byLabel["m"] != store.PurposeMaintenance {
		t.Fatalf("omitted purpose = %q, want maintenance (legacy default)", byLabel["m"])
	}
	if byLabel["s"] != store.PurposeSilent {
		t.Fatalf("silent purpose = %q, want silent", byLabel["s"])
	}
	if !store.ValidPurpose(store.PurposeMaintenance) || !store.ValidPurpose(store.PurposeSilent) {
		t.Fatal("ValidPurpose rejects a known purpose")
	}
	if store.ValidPurpose("bogus") || store.ValidPurpose("") {
		t.Fatal("ValidPurpose accepts an unknown purpose")
	}
}

// TestSilentReconcileFlagOnly pins the scheduler leg: a silent window sets
// silent_active at its start and clears it at its end, and NEVER touches
// the maintenance mode/source or pauses any sensor — probes keep running
// (the whole point of the feature).
func TestSilentReconcileFlagOnly(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 23, 0, 0, 0, time.Local)
	// 23:00 + 8h — wraps past midnight; windowActiveAt owns the math.
	insertTestWindow(t, db, store.MaintWindow{Label: "sleep", Repeat: "daily", StartMin: 23 * 60, DurMin: 8 * 60, Enabled: true, Purpose: store.PurposeSilent})

	srv.schedReconcile(ctx, now) // window start
	if db.GetSetting("silent_active") != "1" {
		t.Fatal("silent_active not set at silent-window start")
	}
	if db.GetSetting("maintenance_mode") == "1" {
		t.Fatal("silent window entered maintenance mode")
	}
	if db.GetSetting(maintSourceSetting) != "" {
		t.Fatalf("silent window stamped a source: %q", db.GetSetting(maintSourceSetting))
	}
	assertStates(t, db, map[string]string{"a1": "active"}) // probes keep running

	srv.schedReconcile(ctx, now.Add(6*time.Hour)) // mid-window: idempotent
	if db.GetSetting("silent_active") != "1" {
		t.Fatal("silent_active flipped mid-window")
	}

	srv.schedReconcile(ctx, now.Add(8*time.Hour+time.Minute)) // 07:01, past the end
	if db.GetSetting("silent_active") != "" {
		t.Fatalf("silent_active not cleared at window end: %q", db.GetSetting("silent_active"))
	}
}

// TestSilentMaintenanceNoCrossContamination pins the purpose split in
// schedReconcile: a MAINTENANCE window must never set silent_active (and
// the maintenance path must keep working with silent windows present —
// covered by the flag-only test above in the other direction).
func TestSilentMaintenanceNoCrossContamination(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Label: "nightly", Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})

	srv.schedReconcile(context.Background(), now)
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("maintenance window did not enter maintenance mode")
	}
	if db.GetSetting("silent_active") == "1" {
		t.Fatal("maintenance window set silent_active")
	}
}

// TestSilentMutesDelivery pins the gate end-to-end at the delivery layer:
// with silent_active set, an error retry fires NO delivery; clearing the
// flag and reloading makes the same retry deliver (the positive control —
// it proves the gate, not the transport, caused the silence).
func TestSilentMutesDelivery(t *testing.T) {
	withPlainTransport(t, func() {
		withRecoveryRetryDelay(t, 50*time.Millisecond, func() {
			pw, db, getBodies, cleanup := newStormTestWorker(t)
			defer cleanup()
			insertStormSensor(t, db, "s1")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("silent_active", "1"); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()
			if pw.alertSettings().silent != true {
				t.Fatal("snapshot did not load silent_active")
			}
			if pw.alertsEnabled() {
				t.Fatal("alertsEnabled true while silent_active set")
			}

			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(time.Second)
			if n := len(getBodies()); n != 0 {
				t.Fatalf("deliveries during silent time = %d, want 0", n)
			}

			// Positive control: same retry, silent cleared -> delivers.
			if err := db.SetSetting("silent_active", ""); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()
			if !pw.alertsEnabled() {
				t.Fatal("alertsEnabled false after silent cleared")
			}
			pw.scheduleErrorRetry("s1", "s1", "127.0.0.1", "up", "error", 1.0)
			time.Sleep(400 * time.Millisecond)
			pw.DrainAlerts(time.Second)
			if n := len(getBodies()); n == 0 {
				t.Fatal("no delivery after silent cleared — gate never released")
			}
		})
	})
}

// TestSilentAPIPurpose pins the API leg: POST with purpose "silent" stores
// a silent window; an omitted purpose defaults to maintenance; an unknown
// purpose is rejected.
func TestSilentAPIPurpose(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := NewServer(db, NewProbeWorker(db))

	rr := maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows",
		`{"label":"sleep","repeat":"daily","start_min":300,"dur_min":45,"purpose":"silent"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST silent = %d, want 201: %s", rr.Code, rr.Body.String())
	}
	rr = maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows",
		`{"label":"legacy","repeat":"daily","start_min":300,"dur_min":45}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST default = %d, want 201: %s", rr.Code, rr.Body.String())
	}
	rr = maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows",
		`{"label":"bogus","repeat":"daily","start_min":300,"dur_min":45,"purpose":"bogus"}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("POST bogus purpose = %d, want 400: %s", rr.Code, rr.Body.String())
	}

	rr = maintWinReq(t, srv, http.MethodGet, "/api/maintenance-windows", "")
	var list struct {
		Windows []store.MaintWindow `json:"windows"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	purposes := map[string]string{}
	for _, w := range list.Windows {
		purposes[w.Label] = w.Purpose
	}
	if purposes["sleep"] != store.PurposeSilent {
		t.Fatalf("sleep purpose = %q, want silent", purposes["sleep"])
	}
	if purposes["legacy"] != store.PurposeMaintenance {
		t.Fatalf("legacy purpose = %q, want maintenance", purposes["legacy"])
	}
	if _, ok := purposes["bogus"]; ok {
		t.Fatal("bogus-purpose window was stored despite the 400")
	}
}

// TestSchedReconcileSilentSnapshotWedge: the reconcile early-return
// compares BOTH the DB state and the live snapshot. A transient reload
// failure after the write leaves the snapshot wrong while the DB says
// "done" — the DB-only comparison wedges: every later tick sees
// cur == want and never retries, and alerts stay muted for the rest of
// the window.
func TestSchedReconcileSilentSnapshotWedge(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := NewServer(db, NewProbeWorker(db))
	ctx := context.Background()
	// The wedge shape: the DB says the window is closed, the snapshot
	// still says silent — a failed reload after the write is exactly
	// this, and no reload happens in between.
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	srv.probeWorker.reloadAlertSettings()
	if !srv.probeWorker.alertSettings().silent {
		t.Fatal("fixture: snapshot must start silent")
	}
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	// No reload: the snapshot stays silent.
	srv.schedReconcileSilent(ctx, nil, map[string]string{silentActiveSetting: ""})
	if srv.probeWorker.alertSettings().silent {
		t.Fatal("snapshot still silent after reconcile — the early return trusted the DB alone and wedged")
	}
	// Second tick: DB and snapshot agree — the common path, no-op.
	srv.schedReconcileSilent(ctx, nil, map[string]string{silentActiveSetting: ""})
	if srv.probeWorker.alertSettings().silent {
		t.Fatal("snapshot flipped on the agreement tick")
	}
}

// ---- consolidated from silent_reconcile_mute_test.go ----
func TestSchedReconcileSilentDefersReplayWhenAlertsMuted(t *testing.T) {
	db := newMaintTestDB(t, nil)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	srv := NewServer(db, pw)
	fcSensor(t, db, "sr-mute", "mute-replay", "active")

	// DND ended (silent_active="") + maintenance ON -> alertsEnabled false.
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.alertsEnabled() {
		t.Fatal("fixture: alerts must be muted (maintenance on)")
	}
	pw.markSilentSuppressed("sr-mute")
	if !pw.hasSilentSuppressed() {
		t.Fatal("fixture: mark must be owed")
	}

	reloads := 0
	pw.reloadObs = func() { reloads++ }
	// Agreement tick: cur==want=="" (no active window), marks owed, muted.
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})

	if reloads != 0 {
		t.Fatalf("muted agreement tick with owed marks reloaded %d times, want 0 (defer, do not loop write+reload)", reloads)
	}
	if !pw.hasSilentSuppressed() {
		t.Fatal("muted agreement tick drained the replay marks; they must be retained for a deliverable tick")
	}
}

// ---- consolidated from silent_recovered_test.go ----
// silent_recovered_test.go — pins for MAJ-5: a recovery inside a DND
// window for an outage that had ALREADY alerted before the window opened
// owes one "recovered" card at the exit edge — the chat must not say
// "error" for a healthy host indefinitely (the README's promise). The
// inverse (a swallowed outage owes nothing) stays pinned by
// TestSilentSuppressedReplayRecoveredGetsNothing in silent_replay_test.go.
// History: docs/DECISIONS.md → silent-recovered-replay
func TestSilentRecoveredReplayDeliversOneCard(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "srr1", "dnd-prewindow", "active")
		var hits atomic.Int32
		var body atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			var p map[string]any
			json.NewDecoder(r.Body).Decode(&p)
			body.Store(p["content"])
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()

		// The sensor errored and its outage alert went out BEFORE the
		// window (alert_state stamped; the derived row the replay reads).
		pw.setAlertState(ctx, "srr1", "error", time.Now().UTC())
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srr1'`); err != nil {
			t.Fatal(err)
		}

		// The window opens.
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()

		// The sensor recovers inside the window — doProbe's mark path:
		// shouldMarkSilentRecovered gates the shape, markSilentRecovered
		// records it (no-op only when the outage was swallowed).
		c := sensorConfig{id: "srr1", name: "dnd-prewindow", target: "10.0.0.1"}
		if !pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
			t.Fatal("pre-window outage recovery must be marked for replay")
		}
		pw.markSilentRecovered("srr1")
		if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'srr1'`); err != nil {
			t.Fatal(err)
		}

		// The window ends: the exit edge replays.
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 recovered card", got)
		}
		content, _ := body.Load().(string)
		if !strings.Contains(content, "dnd-prewindow") || !strings.Contains(content, "recovered") {
			t.Fatalf("replayed card missing recovery content:\n%s", content)
		}
	})
}

// TestSilentRecoveredMarkGating: the mark fires only for the alertable
// recovery shapes inside a silent window — blind, non-up, maintenance-era
// and out-of-scope sensors owe nothing.
func TestSilentRecoveredMarkGating(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	c := sensorConfig{id: "srg1", name: "gate-rec", target: "10.0.0.1", tags: []string{"web"}}
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	ctx := context.Background()
	if !pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("in-scope error→up recovery inside DND must be marked")
	}
	// Maintenance era: probes are paused; nothing owed.
	if err := db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("maintenance-era recovery must not be marked")
	}
	if err := db.SetSetting("maintenance_mode", "0"); err != nil {
		t.Fatal(err)
	}
	// Out of routing scope.
	if err := db.SetSetting("alert_scope", "sensors"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `["other"]`); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("out-of-scope recovery must not be marked")
	}
	// Positive control.
	if err := db.SetSetting("alert_filter", `["srg1"]`); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if !pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("in-scope filter must mark again")
	}
	// Non-owed shapes: never marked.
	if pw.shouldMarkSilentRecovered(ctx, c, "up", "up", false) ||
		pw.shouldMarkSilentRecovered(ctx, c, "error", "error", false) ||
		pw.shouldMarkSilentRecovered(ctx, c, "error", "up", true) {
		t.Fatal("non-up / blind shapes must not mark")
	}
}

// TestMarkSilentRecoveredNoOpWhenSuppressed: the narrowing — a recovery
// whose outage transition was swallowed owes nothing (nobody was told
// about the outage); an unsuppressed id marks.
func TestMarkSilentRecoveredNoOpWhenSuppressed(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	pw.markSilentSuppressed("x1")
	pw.markSilentRecovered("x1")
	pw.alertMemMu.Lock()
	_, ok := pw.silentRecovered["x1"]
	pw.alertMemMu.Unlock()
	if ok {
		t.Fatal("swallowed outage must not owe a recovery card (markSilentRecovered no-op)")
	}
	pw.markSilentRecovered("x2")
	pw.alertMemMu.Lock()
	ok = pw.silentRecovered["x2"]
	pw.alertMemMu.Unlock()
	if !ok {
		t.Fatal("pre-window outage recovery must mark")
	}
}

// ---- consolidated from silent_replay_retry_test.go ----
func TestSilentReplayRetryKeepsMarksWhileSilent(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	fcSensor(t, db, "sr-silent", "silent-replay", "active")
	if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sr-silent'`); err != nil {
		t.Fatal(err)
	}
	pw.markSilentSuppressed("sr-silent")
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if !pw.alertSettings().silent {
		t.Fatal("fixture: silent snapshot must be active")
	}
	pw.replaySilentSuppressed(context.Background())
	if !pw.hasSilentSuppressed() {
		t.Fatal("silent replay drained marks while the silent gate still rejects delivery")
	}
}

// TestSchedReconcileSilentRetriesMarksAfterReadFailure proves that an
// agreement tick does not strand marks after a transient sensor read error.
// The first pass must attempt replay (and fail closed); the repaired pass must
// drain the recovered sensor's mark without needing a provider.
func TestSchedReconcileSilentRetriesMarksAfterReadFailure(t *testing.T) {
	db := newMaintTestDB(t, nil)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	srv := NewServer(db, pw)
	fcSensor(t, db, "sr-retry", "retry-replay", "active")
	pw.markSilentSuppressed("sr-retry")
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	reloads := 0
	pw.reloadObs = func() { reloads++ }
	if _, err := db.Exec(`DROP TABLE sensors`); err != nil {
		t.Fatal(err)
	}
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})
	if reloads != 1 {
		t.Fatalf("agreement tick with owed marks reloaded %d times, want 1 (replay retry attempted)", reloads)
	}
	if !pw.hasSilentSuppressed() {
		t.Fatal("failed sensor read drained the replay marks")
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	fcSensor(t, db, "sr-retry", "retry-replay", "active")
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})
	if pw.hasSilentSuppressed() {
		t.Fatal("successful retry did not drain the recovered sensor's mark")
	}
}

// TestSchedReconcileSilentNilWorker pins the nil-receiver panic: a server
// without a probe worker must leave the derived setting alone, not dereference
// the worker after writing it.
func TestSchedReconcileSilentNilWorker(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := &Server{db: db}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("nil probeWorker panicked: %v", r)
		}
	}()
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: "1"})
}

// TestSchedReconcileSilentDefersReplayOnReloadFailure isolates the scheduler's
// post-reload guard. Dropping the settings table makes reloadAlertSettings
// keep its last good silent snapshot; the reconcile must defer rather than
// announce a successful exit or call replay into that stale gate.
func TestSchedReconcileSilentDefersReplayOnReloadFailure(t *testing.T) {
	db := newMaintTestDB(t, nil)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	srv := NewServer(db, pw)
	fcSensor(t, db, "sr-reload", "reload-replay", "active")
	pw.markSilentSuppressed("sr-reload")
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	reloads := 0
	pw.reloadObs = func() {
		reloads++
		if reloads == 1 {
			if _, err := db.Exec(`DROP TABLE settings`); err != nil {
				t.Errorf("drop settings for reload failure: %v", err)
			}
		}
	}
	var logs bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(oldLog)
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: "1"})
	pw.reloadObs = nil
	if !strings.Contains(logs.String(), "reconcile deferred") || strings.Contains(logs.String(), "alerts resumed") {
		t.Fatalf("failed reload did not defer cleanly; logs:\n%s", logs.String())
	}
	if !pw.hasSilentSuppressed() {
		t.Fatal("failed reload drained replay marks")
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	srv.schedReconcileSilent(context.Background(), nil, map[string]string{silentActiveSetting: ""})
	if pw.hasSilentSuppressed() {
		t.Fatal("clean retry did not replay the recovered sensor's mark")
	}
}

// TestSilentReplayQueryCountConstant pins the batched fire-time reads. Paused
// sensors make the old per-sensor alertRetryMayFire path issue two point
// queries per mark but never reach alert writes; the fixed path uses constant
// batch reads and skips them from SensorStatesFor.
func TestSilentReplayQueryCountConstant(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "silent-count.db")
	realDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer realDB.Close()
	sqlDB := sql.OpenDB(countingConnector{d: realDB.Driver(), dsn: dsn})
	defer sqlDB.Close()
	db := store.NewStoreForTest(sqlDB, sqlDB)
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	const n = 40
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("srq%d", i)
		fcSensor(t, db, id, id, "paused")
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed(id)
	}
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	// The tag batch is scope-gated (external review): run under "tags" so
	// all five batch reads are exercised and the floor stays meaningful.
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	atomic.StoreInt64(&stormQueryCount, 0)
	pw.replaySilentSuppressed(context.Background())
	got := atomic.LoadInt64(&stormQueryCount)
	if got < 5 || got > 20 {
		t.Fatalf("silent replay queries = %d, want a constant 5-20 (batched), not O(marks)", got)
	}
	src := readSource(t, "alerts_state.go")
	for _, needle := range []string{"SensorStatesFor(ctx, ids)", "SensorTagsFor(ctx, ids)"} {
		if !strings.Contains(src, needle) {
			t.Fatalf("replay must use caller-context batch read %q", needle)
		}
	}
	if strings.Contains(src, `alertRetryMayFire(id, "error")`) {
		t.Fatal("replay still calls the per-sensor alertRetryMayFire path")
	}
}

// ---- consolidated from silent_replay_test.go ----
// silent_replay_test.go — pins for the two 2026-12-16 MAJOR findings.
// MAJOR-1: a DND (silent) window must POSTPONE outage alerts, not cancel
// them — with realert_min=0 there is no cadence to fall back on, so the
// window-exit edge replays the swallowed transitions. MAJOR-2: the window
// API tells the UI which zone the wall-clock times are in.
func TestSilentSuppressedReplayDeliversOneAlert(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "sr1", "dnd-casualty", "active")
		var hits atomic.Int32
		var body atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			var p map[string]any
			json.NewDecoder(r.Body).Decode(&p)
			body.Store(p["content"])
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()

		// The window opens: delivery mutes.
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if pw.alertsEnabled() {
			t.Fatal("setup: DND must mute delivery")
		}

		// The sensor errors inside the window — exactly what doProbe's
		// swallow path does: stamp alert_state AND the derived sensors
		// row (the replay reads the latter), then mark it suppressed.
		pw.setAlertState(ctx, "sr1", "error", time.Now().UTC())
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sr1'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("sr1")

		// The window ends: schedReconcileSilent's exit edge reloads and
		// replays.
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 replayed outage alert", got)
		}
		content, _ := body.Load().(string)
		if !strings.Contains(content, "dnd-casualty") || !strings.Contains(content, "pulsemon: error") {
			t.Fatalf("replayed card missing outage content:\n%s", content)
		}
	})
}

// TestSilentSuppressedReplayRecoveredGetsNothing pins the inverse: a
// sensor that recovered during the window owes nothing — the lone
// "recovered" card for an outage nobody was told about is the confusion
// the fix exists to prevent.
func TestSilentSuppressedReplayRecoveredGetsNothing(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "sr2", "dnd-recovered", "active") // status stays 'up'
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()

		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		// Error transition swallowed by DND...
		pw.setAlertState(ctx, "sr2", "error", time.Now().UTC())
		pw.markSilentSuppressed("sr2")
		// ...but the sensor recovered before the window ended.
		if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'sr2'`); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 0 {
			t.Fatalf("provider hits = %d, want 0 (recovered during the window)", got)
		}
	})
}

// TestSilentSuppressedReplayDrains pins that the marks drain on replay:
// a flapping window (exit edge fires twice) must not re-offer the same
// outage.
func TestSilentSuppressedReplayDrains(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "sr3", "dnd-flap", "active")
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sr3'`); err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()

		pw.markSilentSuppressed("sr3")
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)
		pw.replaySilentSuppressed(ctx) // second exit edge: nothing owed
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want 1 (marks must drain)", got)
		}
	})
}

// TestMaintWindowsServerTz pins MAJOR-2's UI honesty: the windows feed
// carries the server's zone so the wall-clock inputs can say which zone
// they are in (the scratch image is UTC without embedded tzdata + TZ).
func TestMaintWindowsServerTz(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	resp, err := http.Get(httpSrv.URL + "/api/maintenance-windows")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r struct {
		Windows  []any  `json:"windows"`
		ServerTz string `json:"server_tz"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	if r.ServerTz == "" {
		t.Fatal("windows feed missing server_tz")
	}
	// The format is "<abbrev> (UTC<±hh:mm>)" — the UI prints it verbatim.
	if !strings.Contains(r.ServerTz, "(UTC") {
		t.Fatalf("server_tz = %q, want a (UTC±hh:mm) suffix", r.ServerTz)
	}
}

// TestSilentMarkGating: the mark fires only when the silent window was
// the ONLY gate that swallowed the transition — maintenance-era errors
// and out-of-scope sensors owe no replay (replaying them would deliver
// alerts the operator's own gates excluded).
func TestSilentMarkGating(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	c := sensorConfig{id: "sg1", name: "gate-one", target: "10.0.0.1", tags: []string{"web"}}
	// Silent window on, in scope (default "all"), maintenance off: owed.
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if !pw.shouldMarkSilentSuppressed(c, "up", "error", false) {
		t.Fatal("silent-swallowed in-scope error must be marked for replay")
	}
	// Maintenance era: not owed.
	if err := db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.shouldMarkSilentSuppressed(c, "up", "error", false) {
		t.Fatal("maintenance-era error must not be marked")
	}
	if err := db.SetSetting("maintenance_mode", "0"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	// Out of routing scope: not owed.
	if err := db.SetSetting("alert_scope", "sensors"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `["other"]`); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.shouldMarkSilentSuppressed(c, "up", "error", false) {
		t.Fatal("out-of-scope error must not be marked")
	}
	// Positive control: in scope again.
	if err := db.SetSetting("alert_filter", `["sg1"]`); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if !pw.shouldMarkSilentSuppressed(c, "up", "error", false) {
		t.Fatal("in-scope filter must mark again")
	}
	// Non-owed shapes: never marked.
	if pw.shouldMarkSilentSuppressed(c, "up", "warning", false) ||
		pw.shouldMarkSilentSuppressed(c, "up", "error", true) ||
		pw.shouldMarkSilentSuppressed(c, "error", "error", false) {
		t.Fatal("non-error / blind / non-alertable shapes must not mark")
	}
}

// TestSilentReplayPausedSensorSuppressed: a sensor paused between window
// and replay gets nothing — the unified fire-time gate owns this, same
// as the retry paths.
func TestSilentReplayPausedSensorSuppressed(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "srp", "paused-at-replay", "active")
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srp'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("srp")
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET state = 'paused' WHERE id = 'srp'`); err != nil {
			t.Fatal(err)
		}
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)
		if got := hits.Load(); got != 0 {
			t.Fatalf("provider hits = %d, want 0 (paused sensor replayed an alert)", got)
		}
	})
}

// TestSilentReplayStampsAlertState: the replay stamps alert_state BEFORE
// sending — an unstamped replay leaves the row at the pre-outage stamp,
// and the next tick's interval check reads "elapsed" and double-alerts
// one tick after the replay card.
func TestSilentReplayStampsAlertState(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "srs", "stamp-one", "active")
		srv, _ := statusServer(t, 200)
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srs'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("srs")
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		// No pre-stamp: the mark is the only trace of the swallowed error.
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)
		pw.alertMemMu.Lock()
		e, ok := pw.alertMem["srs"]
		pw.alertMemMu.Unlock()
		if !ok || e.status != "error" || time.Since(e.ts) > time.Minute {
			t.Fatalf("alertMem after replay = (%+v, %v), want a fresh error stamp", e, ok)
		}
		var status string
		if err := db.QueryRow(`SELECT status FROM alert_state WHERE sensor_id = 'srs'`).Scan(&status); err != nil {
			t.Fatalf("durable alert_state row: %v", err)
		}
		if status != "error" {
			t.Fatalf("durable status = %q, want error", status)
		}
	})
}

// TestSilentReplayRetriesTransientFailure: a transient provider failure
// during replay gets one delayed re-offer (the live error path's
// scheduleErrorRetry) — the outcome is no longer discarded.
func TestSilentReplayRetriesTransientFailure(t *testing.T) {
	withPlainTransport(t, func() {
		// noRetrySleep kills the IN-BAND postJSON retries: the second
		// hit can then ONLY come from the outer scheduleErrorRetry, so
		// the pin discriminates the outcome handling (a withRecovery-
		// RetryDelay-only setup lets the 2s/10s in-band retries fake
		// the second hit on the unpatched code too).
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "srr", "retry-one", "active")
		srv, hits := statusServer(t, 500) // transient: retryable
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srr'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("srr")
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		// Poll past the outer retry delay.
		deadline := time.Now().Add(2 * time.Second)
		for hits.Load() < 2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		pw.DrainAlerts(3 * time.Second)
		if got := hits.Load(); got != 2 {
			t.Fatalf("provider hits = %d, want 2 (replay + one transient retry)", got)
		}
	})
}
