// silent_replay_test.go — pins for the two 2026-12-16 MAJOR findings.
// MAJOR-1: a DND (silent) window must POSTPONE outage alerts, not cancel
// them — with realert_min=0 there is no cadence to fall back on, so the
// window-exit edge replays the swallowed transitions. MAJOR-2: the window
// API tells the UI which zone the wall-clock times are in.
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestSilentSuppressedReplayDeliversOneAlert pins the MAJOR-1 fix: with
// realert_min=0, a sensor that errors inside a DND window and is STILL
// down when the window ends gets exactly one outage alert at the exit
// edge. Without the replay this was the permanent-swallow bug: the
// transition was stamped (alert_state=error), the silent gate ate the
// card, and maybeRealert's realertMin()==0 early return left no path.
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
