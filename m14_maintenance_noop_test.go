package main

// m14 pins: (1) a no-op PUT /api/settings carrying
// {"maintenance_mode": false} while maintenance is already OFF must NOT
// run the leave path — ResetAlertStates would push every down sensor's
// re-alert timer a full realert_min cycle forward; a REAL on→off
// transition must still reset. (2) SMTP from/to must be clearable: an
// empty value skips save-time validation like port and tls_mode, and the
// in-tx writer persists the empty string.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

func m14PutSettings(t *testing.T, mux *http.ServeMux, body string) int {
	t.Helper()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
	return rr.Code
}

// m14SeedDownSensor seeds one active sensor in error plus an alert_state
// row with a fixed old last_ts, so a ResetAlertStates call is visible as a
// changed timestamp.
func m14SeedDownSensor(t *testing.T, db *store.Store, id string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 60, 1000, 25, 3, 3, 'active', 'error', ?)`,
		id, id, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor %s: %v", id, err)
	}
	if _, err := db.Exec(`INSERT INTO alert_state (sensor_id, status, last_ts) VALUES (?, 'error', '2026-01-01T00:00:00Z')`, id); err != nil {
		t.Fatalf("insert alert_state %s: %v", id, err)
	}
}

func m14LastTS(t *testing.T, db *store.Store, id string) string {
	t.Helper()
	var ts string
	if err := db.QueryRow(`SELECT last_ts FROM alert_state WHERE sensor_id = ?`, id).Scan(&ts); err != nil {
		t.Fatalf("read last_ts %s: %v", id, err)
	}
	return ts
}

// TestNoOpMaintenanceOffPutKeepsAlertState pins the m14 defect: maintenance
// already OFF + PUT {"maintenance_mode": false} (the GET-modify-PUT of
// unrelated settings) must not run the leave path. Pre-fix, the unguarded
// else branch called ResetAlertStates, pushing every down sensor's
// re-alert timer a full realert_min cycle forward.
func TestNoOpMaintenanceOffPutKeepsAlertState(t *testing.T) {
	db := newTestDB(t)
	m14SeedDownSensor(t, db, "m14a")
	srv := NewServer(db, NewProbeWorker(db))

	if code := m14PutSettings(t, srv.Mux(), `{"maintenance_mode":false}`); code != http.StatusOK {
		t.Fatalf("no-op maintenance-off PUT => %d, want 200", code)
	}
	if ts := m14LastTS(t, db, "m14a"); ts != "2026-01-01T00:00:00Z" {
		t.Fatalf("alert_state.last_ts = %q after a no-op PUT, want the seeded value untouched (a GET-modify-PUT of unrelated settings must not reset re-alert timers)", ts)
	}
}

// TestMaintenanceOffTransitionStillResetsAlertState is the over-suppression
// control: a REAL on→off transition must still run the leave path (reset +
// resume), so the !maintAlreadyOn guard cannot swallow the transition.
func TestMaintenanceOffTransitionStillResetsAlertState(t *testing.T) {
	db := newTestDB(t)
	m14SeedDownSensor(t, db, "m14b")
	srv := NewServer(db, NewProbeWorker(db))

	if code := m14PutSettings(t, srv.Mux(), `{"maintenance_mode":true}`); code != http.StatusOK {
		t.Fatalf("enter PUT => %d, want 200", code)
	}
	tsAfterEnter := m14LastTS(t, db, "m14b")
	if tsAfterEnter == "2026-01-01T00:00:00Z" {
		t.Fatal("enter did not reset alert_state — the control is broken")
	}

	// Stamp a clock-independent sentinel instead of diffing the leave
	// reset against tsAfterEnter: the leave path writes time.Now(), and
	// on a platform whose wall clock does not advance between two rapid
	// resets (the Windows runner's coarse system-time tick — in run
	// 48612317535 both resets formatted to the IDENTICAL stamp while the
	// CI log shows "maintenance mode off (1 sensors resumed)", i.e. the
	// leave path DID run) a string diff cannot see the reset. A
	// past-dated sentinel is visible at ANY clock granularity: if the
	// !maintAlreadyOn guard skips the leave path, last_ts stays the
	// sentinel and this fails.
	const sentinel = "2020-01-01T00:00:00Z"
	if _, err := db.Exec(`UPDATE alert_state SET last_ts = ? WHERE sensor_id = 'm14b'`, sentinel); err != nil {
		t.Fatalf("stamp sentinel: %v", err)
	}

	if code := m14PutSettings(t, srv.Mux(), `{"maintenance_mode":false}`); code != http.StatusOK {
		t.Fatalf("leave PUT => %d, want 200", code)
	}
	if ts := m14LastTS(t, db, "m14b"); ts == sentinel {
		t.Fatal("the off transition did not reset alert_state — the !maintAlreadyOn guard must not skip a REAL transition")
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'm14b'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "active" {
		t.Fatalf("sensor state after leave = %q, want active (the snapshot set must resume)", state)
	}
}

// TestSmtpFromToCanBeCleared pins the API half of the m14 SMTP fix: a
// clear PUT with empty from/to must save (200) and persist the empty
// strings. Pre-fix, the validator rejected "" (smtpAddr "required"), so a
// configured from/to could never be cleared via the API or UI.
func TestSmtpFromToCanBeCleared(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetSetting("smtp_from", "old@home.lan"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("smtp_to", "old2@home.lan"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewProbeWorker(db))

	body := `{"providers":[{"kind":"smtp","url":"10.0.0.25","extra":{"from":"","to":""}}]}`
	if code := m14PutSettings(t, srv.Mux(), body); code != http.StatusOK {
		t.Fatalf("clear PUT => %d, want 200 (empty from/to must be clearable)", code)
	}
	if got := db.GetSetting("smtp_from"); got != "" {
		t.Fatalf("smtp_from = %q after a clear PUT, want \"\"", got)
	}
	if got := db.GetSetting("smtp_to"); got != "" {
		t.Fatalf("smtp_to = %q after a clear PUT, want \"\"", got)
	}
}

// TestSmtpFromToValidationStillGuards brackets the validator from both
// sides: empty skips validation (the clear), a valid bare address passes,
// and an invalid non-empty address still fails — the clear must not open
// a hole for garbage.
func TestSmtpFromToValidationStillGuards(t *testing.T) {
	if err := validateProviderUpdateInternal(context.Background(), "smtp", nil, nil,
		map[string]string{"from": "", "to": ""}, map[string]string{}, false); err != nil {
		t.Fatalf("empty from/to => %v, want nil (clearing must skip validation like port/tls_mode)", err)
	}
	if err := validateProviderUpdateInternal(context.Background(), "smtp", nil, nil,
		map[string]string{"from": "ops@home.lan"}, map[string]string{}, false); err != nil {
		t.Fatalf("valid bare address => %v, want nil", err)
	}
	if err := validateProviderUpdateInternal(context.Background(), "smtp", nil, nil,
		map[string]string{"to": "not-an-address"}, map[string]string{}, false); err == nil {
		t.Fatal("invalid to address => nil, want an error (validation must still guard non-empty values)")
	}
}
