package main

// Pins for scheduled silent time (Alerts modal, window purpose "silent"):
// the reconciler sets the DERIVED silent_active flag; probes, status
// transitions, and event logging keep running; only alert DELIVERY mutes
// (the alert-settings snapshot reads silent_active, alertsEnabled gates).
// Sabotage targets: the purpose split in schedReconcile, the silent_active
// write in schedReconcileSilent, the snapshot load, the alertsEnabled line.
// History: docs/DECISIONS.md -> feature-20261215-silent-time.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// TestSilentPurposeRoundTrip pins the store leg: the purpose discriminator
// round-trips through insert/list, an omitted purpose defaults to
// "maintenance" (the historical shape), and ValidPurpose accepts exactly
// the two known values.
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
