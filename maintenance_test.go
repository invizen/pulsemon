package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func sensorState(t *testing.T, db *store.Store, id string) string {
	t.Helper()
	var state string
	if err := db.QueryRow("SELECT state FROM sensors WHERE id = ?", id).Scan(&state); err != nil {
		t.Fatalf("read state for %s: %v", id, err)
	}
	return state
}

// putMaint drives a real PUT /api/settings through the API.
func putMaint(t *testing.T, srv *Server, on bool) {
	t.Helper()
	putMaintStatus(t, srv, on, http.StatusOK)
}

// putMaintStatus drives a real PUT /api/settings and asserts a specific code.
func putMaintStatus(t *testing.T, srv *Server, on bool, want int) {
	t.Helper()
	val := "false"
	if on {
		val = "true"
	}
	req, _ := http.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"maintenance_mode":`+val+`}`))
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != want {
		t.Fatalf("PUT maintenance=%v = %d, want %d: %s", on, rr.Code, want, rr.Body.String())
	}
}

func newMaintTestDB(t *testing.T, rows []string) *store.Store {
	t.Helper()
	db, err := store.NewStore(filepath.Join(t.TempDir(), "maint.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	for _, r := range rows {
		if _, err := db.Exec(r); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	return db
}

const maintSeedActive = `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES ('a1', 'alpha', '192.0.2.1', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`
const maintSeedPaused = `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES ('u1', 'gamma', '192.0.2.3', 60, 1000, 25, 2, 3, 'paused', 'up', '2026-01-01T00:00:00Z')`

// TestMaintenancePauseResume pins the rework: enable pauses every ACTIVE
// sensor and snapshots that set; disable reactivates exactly the snapshot.
// A user-paused sensor never leaves the paused state.
func TestMaintenancePauseResume(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES ('a2', 'beta', '192.0.2.2', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`, maintSeedPaused})
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	// Baseline: a1 + a2 active, u1 user-paused.
	if got := sensorState(t, db, "a1"); got != "active" {
		t.Fatalf("baseline a1 = %s", got)
	}

	// ENABLE: both active sensors pause, user-paused stays paused.
	putMaint(t, srv, true)
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("maintenance_mode != 1 after enable")
	}
	if db.GetSetting("maintenance_active_ids") == "" {
		t.Fatal("snapshot empty after enable")
	}
	for id, want := range map[string]string{"a1": "paused", "a2": "paused", "u1": "paused"} {
		if got := sensorState(t, db, id); got != want {
			t.Fatalf("after enable %s = %s, want %s", id, got, want)
		}
	}

	// DISABLE: snapshot reactivates a1 + a2; u1 stays paused; snapshot cleared.
	putMaint(t, srv, false)
	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("maintenance_mode != 0 after disable")
	}
	if db.GetSetting("maintenance_active_ids") != "" {
		t.Fatal("snapshot not cleared after disable")
	}
	for id, want := range map[string]string{"a1": "active", "a2": "active", "u1": "paused"} {
		if got := sensorState(t, db, id); got != want {
			t.Fatalf("after disable %s = %s, want %s", id, got, want)
		}
	}
}

// TestMaintenanceIgnoresSensorsAddedDuringMaint pins that a sensor NOT in the
// snapshot (added while maintenance is on, starting paused like all new
// sensors) is left alone by resume — it stays paused even after the cycle.
func TestMaintenanceIgnoresSensorsAddedDuringMaint(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	putMaint(t, srv, true)

	// A sensor created while maintenance is on. New sensors start paused, and
	// it was not in the snapshot (taken at enable), so resume must not revive
	// it.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES ('n1', 'newbie', '192.0.2.4', 60, 1000, 25, 2, 3, 'paused', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("add during maintenance: %v", err)
	}

	putMaint(t, srv, false)

	if got := sensorState(t, db, "a1"); got != "active" {
		t.Fatalf("a1 = %s after disable, want active (in snapshot)", got)
	}
	if got := sensorState(t, db, "n1"); got != "paused" {
		t.Fatalf("n1 = %s after disable, want paused (not in snapshot)", got)
	}
}

// TestMaintenanceIdempotentDisable pins that disabling with an empty/missing
// snapshot (e.g. a stale DB from before the rework) doesn't error and leaves
// states alone.
func TestMaintenanceIdempotentDisable(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	// No snapshot was ever written; just flip the flag off.
	if err := db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}
	putMaint(t, srv, false)
	if got := sensorState(t, db, "a1"); got != "active" {
		t.Fatalf("a1 = %s, want active (untouched)", got)
	}
	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("flag not off")
	}
}

// TestMaintenanceEnableNoActiveSensors pins the guard: enabling maintenance
// when NOTHING is active must be rejected (400) — an empty snapshot means
// resume would have nothing to restore, a state that can't be cleanly undone.
func TestMaintenanceEnableNoActiveSensors(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedPaused})
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	putMaintStatus(t, srv, true, http.StatusBadRequest)
	if db.GetSetting("maintenance_mode") == "1" {
		t.Fatal("maintenance flag set despite zero active sensors")
	}
	if got := sensorState(t, db, "u1"); got != "paused" {
		t.Fatalf("u1 = %s, want paused (untouched)", got)
	}
}

// TestConcurrentEnterMaintenancePreservesSnapshot pins the double-click
// race end to end under M16's folded transaction. Both PUTs pre-read
// maintenance_mode "0" (the exact double-click shape the pre-tx read is
// racy on), but the write-lock pin at the top of applySettingsTx
// serializes them: PUT A parks INSIDE its tx at the enterMaintenanceInTx
// seam holding the lock, and PUT B blocks at the pin — it cannot reach
// the transition, let alone commit, while A's tx is open. When A commits
// (pause + snapshot + mode ON), B proceeds: its in-tx mode re-check sees
// the committed "1" and no-ops, preserving A's snapshot. Without the
// re-check B would see 0 active sensors (A paused them all) and
// overwrite the snapshot with "null" — leaving maintenance then resumes
// NOTHING and strands the whole fleet paused.
func TestConcurrentEnterMaintenancePreservesSnapshot(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES ('a2', 'beta', '192.0.2.2', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`})
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	firstReached := make(chan struct{})
	releaseA := make(chan struct{})
	var mu sync.Mutex
	enterN := 0
	origEnter := enterMaintenanceInTx
	enterMaintenanceInTx = func(ctx context.Context, tx *sql.Tx) ([]string, error) {
		mu.Lock()
		enterN++
		n := enterN
		mu.Unlock()
		if n == 1 {
			// Park PUT A INSIDE its tx: applySettingsTx pinned the write
			// lock before the transition, so PUT B blocks at the pin
			// until A commits.
			close(firstReached)
			<-releaseA
		}
		// n == 2: PUT B runs its in-tx transition against A's committed
		// state — the real mode re-check no-ops on "1".
		return store.EnterMaintenanceInTx(ctx, tx)
	}
	defer func() { enterMaintenanceInTx = origEnter }()

	put := func(done chan<- int) {
		req, _ := http.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"maintenance_mode":true}`))
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		done <- rr.Code
	}
	codeA := make(chan int, 1)
	go put(codeA)
	<-firstReached // PUT A is parked AT the transition, INSIDE its tx
	codeB := make(chan int, 1)
	go put(codeB) // PUT B's pre-read observes "0" (A hasn't committed)
	// M16: B must NOT complete while A's tx is open — the write-lock pin
	// serializes the whole settings+transition tx. B completing here would
	// mean the old pre-commit interleaving is still reachable.
	select {
	case code := <-codeB:
		t.Fatalf("PUT B completed with %d while A's tx was open — the write lock does not serialize concurrent enters", code)
	case <-time.After(250 * time.Millisecond):
		// Still blocked at the pin — correct.
	}
	close(releaseA) // A's tx commits: 2 paused, snapshot [a1 a2], mode ON
	if code := <-codeA; code != http.StatusOK {
		t.Fatalf("PUT A = %d (want 200)", code)
	}
	// B proceeds past the pin: its in-tx mode re-check sees the committed
	// mode "1" → no-op; A's snapshot stands.
	if code := <-codeB; code != http.StatusOK {
		t.Fatalf("PUT B = %d (want 200)", code)
	}
	// The snapshot must be the 2 active sensors, not "null".
	raw := db.GetSetting("maintenance_active_ids")
	var snap []string
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		t.Fatalf("snapshot is not valid JSON after the double-click enter: %v (%q)", err, raw)
	}
	if len(snap) != 2 {
		t.Fatalf("snapshot after the double-click enter = %v, want the 2 active sensors (a second enter would overwrite it with null)", snap)
	}
	// Leave resumes the full set — the fleet is not stranded.
	putMaint(t, srv, false)
	for _, id := range []string{"a1", "a2"} {
		if got := sensorState(t, db, id); got != "active" {
			t.Fatalf("%s = %s after leave, want active (fleet stranded paused)", id, got)
		}
	}
}

// TestMaintenanceTransitionOrdering pins the maintenance transition ORDER
// through the worker's observation hooks (nil in production): the
// alert-snapshot swap must land AFTER the transition's DB commit and
// BEFORE the in-memory pause flips, on BOTH sides —
//
//	enter: DB → reloadAlertSettings() → SetPaused(true)
//	leave: DB → ResetAlertStates() → reloadAlertSettings() → SetPaused(false)
//
// A handler-exit-defer-only reload would fire alerts under a stale
// maintenance:false on enter (in-flight probes
// finishing after the commit — an alert during a maintenance the operator just
// asked for); on leave, a fast sensor recovering between the resume and
// the handler exit would read a stale maintenance:true and drop its recovery
// alert permanently.
func TestMaintenanceTransitionOrdering(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)

	var mu sync.Mutex
	var events []string
	pw.reloadObs = func() {
		mu.Lock()
		events = append(events, "reload")
		mu.Unlock()
	}
	pw.pausedObs = func(id string, paused bool) {
		mu.Lock()
		events = append(events, fmt.Sprintf("pause:%s:%v", id, paused))
		mu.Unlock()
	}
	takeEvents := func() []string {
		mu.Lock()
		defer mu.Unlock()
		e := make([]string, len(events))
		copy(e, events)
		events = nil
		return e
	}
	firstIndex := func(ev []string, s string) int {
		for i, x := range ev {
			if x == s {
				return i
			}
		}
		return -1
	}

	// ENTER: the explicit reload (post-commit) must precede the pause
	// flip. The handler-exit deferred reload is a later, idempotent event
	// and is irrelevant to the ordering — only the FIRST reload counts.
	putMaint(t, srv, true)
	ev := takeEvents()
	if i := firstIndex(ev, "pause:a1:true"); i == -1 {
		t.Fatalf("enter: no SetPaused(a1,true) observed (events %v)", ev)
	}
	if r := firstIndex(ev, "reload"); r == -1 {
		t.Fatalf("enter: no reloadAlertSettings observed (events %v)", ev)
	} else if r > firstIndex(ev, "pause:a1:true") {
		t.Fatalf("enter: reload (%d) after the pause flip (%d) — in-flight probes fire under a stale maintenance:false (events %v)",
			r, firstIndex(ev, "pause:a1:true"), ev)
	}

	// LEAVE: the reload (gate open) must precede the resume kick —
	// nothing can recover before the gate opens.
	putMaint(t, srv, false)
	ev = takeEvents()
	if i := firstIndex(ev, "pause:a1:false"); i == -1 {
		t.Fatalf("leave: no SetPaused(a1,false) observed (events %v)", ev)
	}
	if r := firstIndex(ev, "reload"); r == -1 {
		t.Fatalf("leave: no reloadAlertSettings observed (events %v)", ev)
	} else if r > firstIndex(ev, "pause:a1:false") {
		t.Fatalf("leave: reload (%d) after the resume kick (%d) — a fast recovery reads a stale maintenance:true and drops its alert (events %v)",
			r, firstIndex(ev, "pause:a1:false"), ev)
	}
}

// ---- consolidated from m14_maintenance_noop_test.go ----

// m14 pins: (1) a no-op PUT /api/settings carrying
// {"maintenance_mode": false} while maintenance is already OFF must NOT
// run the leave path — ResetAlertStates would push every down sensor's
// re-alert timer a full realert_min cycle forward; a REAL on→off
// transition must still reset. (2) SMTP from/to must be clearable: an
// empty value skips save-time validation like port and tls_mode, and the
// in-tx writer persists the empty string.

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

// ---- consolidated from maintenance_snapshot_test.go ----

// Entering maintenance mode reads the active-sensor snapshot INSIDE the pause
// transaction (a pre-tx read let sensors activated in the gap keep probing).

func TestEnterMaintenanceWithFreshSnapshot(t *testing.T) {
	d := newTestDB(t)
	ins := func(id, state string) {
		if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 60, 1000, 25, 3, 3, ?, 'up', ?)`,
			id, id, state, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	ins("a1", "active")
	ins("a2", "active")
	ins("p1", "paused")

	ids, err := d.EnterMaintenanceWithFreshSnapshot(context.Background())
	if err != nil {
		t.Fatalf("EnterMaintenanceWithFreshSnapshot: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("paused ids = %v, want the 2 active sensors", ids)
	}
	var paused, stillActive int
	if err := d.QueryRow(`SELECT COUNT(*) FROM sensors WHERE state='paused'`).Scan(&paused); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM sensors WHERE state='active'`).Scan(&stillActive); err != nil {
		t.Fatal(err)
	}
	if paused != 3 || stillActive != 0 {
		t.Fatalf("states wrong: paused=%d active=%d (want 3/0; p1 was already paused)", paused, stillActive)
	}
	if mode := d.GetSetting("maintenance_mode"); mode != "1" {
		t.Fatalf("maintenance_mode = %q, want 1", mode)
	}
	var snap []string
	if err := json.Unmarshal([]byte(d.GetSetting("maintenance_active_ids")), &snap); err != nil {
		t.Fatalf("snapshot not valid JSON: %v (%q)", err, d.GetSetting("maintenance_active_ids"))
	}
	if len(snap) != 2 {
		t.Fatalf("snapshot = %v, want the 2 previously-active ids", snap)
	}
}

// TestEnterMaintenanceAlreadyOnIsNoOp pins the in-tx mode re-check: a
// second enter while maintenance is already ON (the double-click loser —
// both requests read maintenance_mode "0" before their txs) must be a
// no-op. A fresh-snapshot re-read would see 0 active sensors (the
// winner paused them all) and marshal "null" over the winner's good
// snapshot — leaving maintenance then resume NOTHING and strand
// the whole fleet paused.
func TestEnterMaintenanceAlreadyOnIsNoOp(t *testing.T) {
	d := newTestDB(t)
	ins := func(id, state string) {
		if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 60, 1000, 25, 3, 3, ?, 'up', ?)`,
			id, id, state, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	ins("a1", "active")
	ins("a2", "active")

	ids, err := d.EnterMaintenanceWithFreshSnapshot(context.Background())
	if err != nil {
		t.Fatalf("EnterMaintenanceWithFreshSnapshot: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("paused ids = %v, want the 2 active sensors", ids)
	}

	// The concurrent loser: mode is already ON under the write lock.
	ids2, err := d.EnterMaintenanceWithFreshSnapshot(context.Background())
	if err != nil {
		t.Fatalf("second enter (already ON): %v", err)
	}
	if ids2 != nil {
		t.Fatalf("second enter returned %v, want nil (no-op)", ids2)
	}
	raw := d.GetSetting("maintenance_active_ids")
	var snap []string
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		t.Fatalf("snapshot is no longer valid JSON after a concurrent enter: %v (%q)", err, raw)
	}
	if len(snap) != 2 {
		t.Fatalf("snapshot after a concurrent enter = %v, want the original 2 ids (a losing enter would overwrite it with null)", snap)
	}

	// Leave resumes the original set — the fleet is not stranded.
	resumed, _, err := d.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("LeaveMaintenanceFromSnapshot: %v", err)
	}
	if len(resumed) != 2 {
		t.Fatalf("leave resumed %v, want the 2 snapshot ids", resumed)
	}
	var active int
	if err := d.QueryRow(`SELECT COUNT(*) FROM sensors WHERE state='active'`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 2 {
		t.Fatalf("active after leave = %d, want 2 (fleet stranded paused)", active)
	}
}

// Leaving maintenance is the mirror: the restore-set snapshot is read
// INSIDE the resume transaction. A snapshot that fails to decode is a
// HARD failure — mode stays ON, the snapshot stays on disk, sensors stay
// paused, and the operator can fix the value and retry. Reading it with
// the swallow-to-""
// GetSetting would resume NOTHING on a failed read/decode while wiping
// the snapshot and the banner: every maintenance-paused sensor stranded
// forever with no record of the set.

func TestLeaveMaintenanceFromSnapshot(t *testing.T) {
	d := newTestDB(t)
	ins := func(id, state string) {
		if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 60, 1000, 25, 3, 3, ?, 'up', ?)`,
			id, id, state, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	ins("a1", "active")
	ins("a2", "active")
	ins("p1", "paused")

	if _, err := d.EnterMaintenanceWithFreshSnapshot(context.Background()); err != nil {
		t.Fatalf("enter: %v", err)
	}
	resumed, _, err := d.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("LeaveMaintenanceFromSnapshot: %v", err)
	}
	if len(resumed) != 2 {
		t.Fatalf("resumed ids = %v, want the 2 snapshotted sensors", resumed)
	}
	var active, paused int
	if err := d.QueryRow(`SELECT COUNT(*) FROM sensors WHERE state='active'`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM sensors WHERE state='paused'`).Scan(&paused); err != nil {
		t.Fatal(err)
	}
	if active != 2 || paused != 1 {
		t.Fatalf("states wrong: active=%d paused=%d (want 2/1; p1 was user-paused)", active, paused)
	}
	if mode := d.GetSetting("maintenance_mode"); mode != "0" {
		t.Fatalf("maintenance_mode = %q, want 0", mode)
	}
	if snap := d.GetSetting("maintenance_active_ids"); snap != "" {
		t.Fatalf("snapshot = %q after leave, want cleared", snap)
	}
}

func TestLeaveMaintenanceUndecodableSnapshotFailsLoud(t *testing.T) {
	d := newTestDB(t)
	if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('a1', 'alpha', '127.0.0.1', 60, 1000, 25, 3, 3, 'active', 'up', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := d.EnterMaintenanceWithFreshSnapshot(context.Background()); err != nil {
		t.Fatalf("enter: %v", err)
	}
	// Corrupt the snapshot the way a torn write / manual edit would.
	const garbage = `{"not":"a list of ids"`
	if err := d.SetSetting("maintenance_active_ids", garbage); err != nil {
		t.Fatal(err)
	}

	if _, _, err := d.LeaveMaintenanceFromSnapshot(context.Background()); err == nil {
		t.Fatal("leave with an undecodable snapshot: want an error, got nil (the silent-wipe regression is back)")
	}
	if mode := d.GetSetting("maintenance_mode"); mode != "1" {
		t.Errorf("maintenance_mode = %q after the failed leave, want 1 (mode must stay ON; the banner must NOT vanish)", mode)
	}
	if snap := d.GetSetting("maintenance_active_ids"); snap != garbage {
		t.Errorf("snapshot = %q after the failed leave, want %q intact for inspection", snap, garbage)
	}
	var state string
	if err := d.QueryRow(`SELECT state FROM sensors WHERE id='a1'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "paused" {
		t.Errorf("a1 = %s after the failed leave, want paused (tx must roll back whole)", state)
	}
}

// A flag ON with NO snapshot row at all (a pre-rework DB) is not a
// failure: there is no restore set to lose, so leave resumes nothing and
// clears the flag cleanly. Only a PRESENT-but-undecodable value is fatal.
func TestLeaveMaintenanceMissingSnapshotIsNotAnError(t *testing.T) {
	d := newTestDB(t)
	if _, err := d.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('a1', 'alpha', '127.0.0.1', 60, 1000, 25, 3, 3, 'active', 'up', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := d.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}

	resumed, _, err := d.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("leave with no snapshot row: %v, want success", err)
	}
	if len(resumed) != 0 {
		t.Fatalf("resumed = %v, want nothing to resume", resumed)
	}
	if mode := d.GetSetting("maintenance_mode"); mode != "0" {
		t.Fatalf("maintenance_mode = %q, want 0", mode)
	}
	var state string
	if err := d.QueryRow(`SELECT state FROM sensors WHERE id='a1'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "active" {
		t.Errorf("a1 = %s, want active (untouched)", state)
	}
}

// ---- consolidated from m8_maint_decode_test.go ----

func TestM8MaintUsesSharedDecode(t *testing.T) {
	src := readSource(t, "maint_api.go")
	if strings.Contains(src, "dec.Decode(&req)") {
		t.Fatal("maint_api.go still calls dec.Decode directly — trailing garbage accepted, MaxBytesError wrapped into 400, raw err leaked")
	}
	if n := strings.Count(src, "decodeJSONBody(dec, &req)"); n != 2 {
		t.Fatalf("decodeJSONBody used %d times, want 2 (POST + PATCH)", n)
	}
	if n := strings.Count(src, "requestBodyErr(err)"); n < 2 {
		t.Fatal("maint_api.go does not map decode errors through requestBodyErr on both handlers")
	}
}

// ---- consolidated from m9_maintwin_bounds_test.go ----

// m9: label bounds count RUNES (not UTF-8 bytes) and reject ASCII control
// characters; the weekly days list is capped before dedupe; the stored
// table is capped; an empty window list marshals as [] not null.
// History: docs/DECISIONS.md -> m-batch-20261214-m9-maintwin-input-bounds.
func TestM9MaintWinBounds(t *testing.T) {
	// 64 multibyte runes = 128 bytes: legal under the rune contract.
	label64 := strings.Repeat("é", 64)
	if utf8.RuneCountInString(label64) != 64 || len(label64) != 128 {
		t.Fatal("test premise broken: label64 is not 64 runes / 128 bytes")
	}
	sm, dm := 120, 45
	if msg := validateMaintWindow(&maintWindowReq{Label: label64, Repeat: "daily", StartMin: &sm, DurMin: &dm}); msg != "" {
		t.Fatalf("64-rune label rejected (byte count?): %q", msg)
	}
	if msg := validateMaintWindow(&maintWindowReq{Label: "ok\x01ctl", Repeat: "daily", StartMin: &sm, DurMin: &dm}); msg == "" {
		t.Fatal("control character accepted in label")
	}
	if msg := validateMaintWindow(&maintWindowReq{Label: "ok\x7f", Repeat: "daily", StartMin: &sm, DurMin: &dm}); msg == "" {
		t.Fatal("DEL (0x7f) accepted in label")
	}
	days := make([]int, 65)
	for i := range days {
		days[i] = i % 7
	}
	if msg := validateMaintWindow(&maintWindowReq{Label: "ok", Repeat: "weekly", Days: days, StartMin: &sm, DurMin: &dm}); msg == "" {
		t.Fatal("oversized days list accepted")
	}

	// Empty table marshals as [] (old `var out []MaintWindow` -> null).
	db := newTestDB(t)
	wins, err := db.ListMaintWindows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"windows": wins})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"windows":[]`) {
		t.Fatalf("empty window list marshaled as %s", b)
	}

	// Stored-table cap: 100 inserts accepted, the 101st refused.
	for i := 0; i < 100; i++ {
		if _, err := db.InsertMaintWindow(context.Background(), store.MaintWindow{
			Label: "w", Repeat: "daily", StartMin: 0, DurMin: 60,
		}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if _, err := db.InsertMaintWindow(context.Background(), store.MaintWindow{
		Label: "w101", Repeat: "daily", StartMin: 0, DurMin: 60,
	}); err == nil {
		t.Fatal("101st window accepted — table uncapped")
	} else if !strings.Contains(err.Error(), "too many") {
		t.Fatalf("101st insert error is not the cap error: %v", err)
	}
}

// ---- consolidated from maint_dispatch_test.go ----
// maint_dispatch_test.go — M13 pin: the maintenance transition
// dispatches on req.MaintMode unconditionally; a stale pre-flight read
// can never skip a legitimate transition (the in-tx re-checks are the
// authoritative gate).
func TestApplySettingsTxMaintenanceDispatchIsUnconditional(t *testing.T) {
	srv, db := fixServerWithDB(t)
	fcSensor(t, db, "m13a", "m13a", "active")

	// Enter: mode OFF -> ON (snapshot captured by the in-tx transition).
	yes := true
	req1 := &settingsPutReq{MaintMode: &yes}
	srv.applySettingsTx(httptest.NewRecorder(), httptest.NewRequest("PUT", "/api/settings", nil), req1, nil)
	if got := db.GetSetting("maintenance_mode"); got != "1" {
		t.Fatalf("enter: maintenance_mode = %q, want 1", got)
	}

	// Leave: a STALE pre-read (mode OFF) would have skipped this branch
	// and returned 200 with the mode still ON. The unconditional
	// dispatch leaves it to the in-tx re-check, which sees ON and
	// runs the transition.
	no := false
	req2 := &settingsPutReq{MaintMode: &no}
	srv.applySettingsTx(httptest.NewRecorder(), httptest.NewRequest("PUT", "/api/settings", nil), req2, nil)
	if got := db.GetSetting("maintenance_mode"); got != "0" {
		t.Fatalf("leave: maintenance_mode = %q, want 0 — dispatch still gated on a stale pre-read", got)
	}
}

// ---- consolidated from maint_repeat_test.go ----
func TestActiveOccurrenceRejectsUnknownRepeat(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.Local)
	unknown := store.MaintWindow{Repeat: "monthly", StartMin: 0, DurMin: 1440}
	if _, ok := activeOccurrence(unknown, now); ok {
		t.Fatal("unknown repeat matched as a daily window")
	}

	daily := unknown
	daily.Repeat = "daily"
	if _, ok := activeOccurrence(daily, now); !ok {
		t.Fatal("daily control window did not match")
	}
	weekly := unknown
	weekly.Repeat = "weekly"
	weekly.Days = []int{int(now.Weekday())}
	if _, ok := activeOccurrence(weekly, now); !ok {
		t.Fatal("weekly control window did not match")
	}
}

// ---- consolidated from maint_sched_test.go ----
func TestWindowActiveAt(t *testing.T) {
	// 2026-12-13 is a Sunday; times are LOCAL (windowActiveAt reads
	// t.Hour()/t.Weekday()).
	sun := time.Date(2026, 12, 13, 0, 0, 0, 0, time.Local)
	mon := sun.Add(24 * time.Hour)
	wed := sun.Add(72 * time.Hour) // Dec 13 is a SUNDAY: +72h = Wednesday (+48h is Tuesday)
	at := func(day time.Time, h, m int) time.Time {
		return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
	}

	daily45 := store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45}
	weeklySun := store.MaintWindow{Repeat: "weekly", Days: []int{0}, StartMin: 2 * 60, DurMin: 120}
	weeklySunWed := store.MaintWindow{Repeat: "weekly", Days: []int{0, 3}, StartMin: 2 * 60, DurMin: 60}
	wrapSun := store.MaintWindow{Repeat: "weekly", Days: []int{0}, StartMin: 23 * 60, DurMin: 240} // 23:00 -> 03:00
	fullday := store.MaintWindow{Repeat: "daily", StartMin: 6 * 60, DurMin: 1440}

	cases := []struct {
		name string
		w    store.MaintWindow
		t    time.Time
		want bool
	}{
		{"daily start inclusive", daily45, at(mon, 5, 0), true},
		{"daily inside", daily45, at(mon, 5, 44), true},
		{"daily end exclusive", daily45, at(mon, 5, 45), false},
		{"daily before", daily45, at(mon, 4, 59), false},
		{"weekly matching day inside", weeklySun, at(sun, 3, 59), true},
		{"weekly end exclusive", weeklySun, at(sun, 4, 0), false},
		{"weekly wrong day", weeklySun, at(mon, 2, 30), false},
		{"weekly multi-day hit", weeklySunWed, at(wed, 2, 30), true},
		{"weekly multi-day miss", weeklySunWed, at(mon, 2, 30), false},
		{"wrap pre-midnight", wrapSun, at(sun, 23, 30), true},
		{"wrap just before midnight", wrapSun, at(sun, 23, 59), true},
		{"wrap post-midnight next day", wrapSun, at(mon, 0, 30), true},
		{"wrap post-midnight inside", wrapSun, at(mon, 2, 59), true},
		{"wrap post-midnight end exclusive", wrapSun, at(mon, 3, 0), false},
		{"wrap day before start", wrapSun, at(sun, 22, 59), false},
		{"wrap monday evening not re-entered", wrapSun, at(mon, 23, 30), false},
		{"fullday any time", fullday, at(mon, 3, 17), true},
		{"fullday midnight", fullday, at(sun, 0, 0), true},
	}
	for _, c := range cases {
		if got := windowActiveAt(c.w, c.t); got != c.want {
			t.Errorf("%s: windowActiveAt = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestM11FullDayWindowWallClockDay pins the DST full-day contract: a
// DurMin-1440 window spans wall-clock day-to-day, not 24h elapsed —
// on America/Chicago's 25-hour fall-back day (2026-11-01) the elapsed
// end leaves the last hour uncovered (the fleet resumes for an hour /
// DND unmutes), and on a 23-hour spring-forward day an elapsed end
// leaks an hour into the next day (a weekly Sunday window still reads
// "active" Monday morning). The fix generalizes past StartMin==0: any
// full-day window ends at the SAME StartMin the next day.
// History: docs/DECISIONS.md -> m11-fullday-dst-wallclock.
func TestM11FullDayWindowWallClockDay(t *testing.T) {
	chi, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Skipf("tz database unavailable: %v", err)
	}
	// 2026-11-01 (25h, fall-back) and 2026-03-08 (23h, spring-forward)
	// are both Sundays in Chicago.
	fullday := store.MaintWindow{Repeat: "daily", StartMin: 0, DurMin: 1440}
	fullday6 := store.MaintWindow{Repeat: "daily", StartMin: 6 * 60, DurMin: 1440}
	weeklySun := store.MaintWindow{Repeat: "weekly", Days: []int{0}, StartMin: 0, DurMin: 1440}

	// Fall-back night: the last wall-clock hour stays covered.
	if !windowActiveAt(fullday, time.Date(2026, 11, 1, 23, 30, 0, 0, chi)) {
		t.Error("full-day window left [23:00, 24:00) CST on the 25-hour fall-back day uncovered")
	}
	// Between-occurrence gap for a 06:00 start: yesterday's occurrence
	// spans to 06:00 TODAY wall-clock, not 05:00 (elapsed).
	if !windowActiveAt(fullday6, time.Date(2026, 11, 2, 5, 30, 0, 0, chi)) {
		t.Error("06:00-start full-day window ended an hour early on the fall-back day (gap before today's occurrence)")
	}
	// Spring-forward: a weekly Sunday full-day window must NOT leak into
	// Monday 00:30 (the elapsed end overran the 23-hour day).
	if windowActiveAt(weeklySun, time.Date(2026, 3, 9, 0, 30, 0, 0, chi)) {
		t.Error("weekly full-day window leaked into the next day on the 23-hour spring-forward day")
	}
}

// TestDismissedCoversActiveSpringForward pins the DST dismissal case
// (America/Chicago, 2026-03-08 spring-forward): a daily 05:00-08:00 window
// with a manual resume at 05:10 CDT must stay dismissed at 06:00/06:30
// CDT. The occurrence start is the wall-clock 05:00 CDT (time.Date), not
// midnight + 300 ELAPSED minutes — which on this day is 06:00 CDT, an hour
// later — because the latter reads as a newer occurrence and re-enters
// maintenance over the operator's manual resume.
func TestDismissedCoversActiveSpringForward(t *testing.T) {
	loc, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	w := store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 180}

	// The occurrence covering 06:30 CDT began at 05:00 CDT.
	at := time.Date(2026, 3, 8, 6, 30, 0, 0, loc)
	start, ok := activeOccurrence(w, at)
	if !ok || !start.Equal(time.Date(2026, 3, 8, 5, 0, 0, 0, loc)) {
		t.Fatalf("activeOccurrence(%v) = %v, %v; want Mar 8 05:00 CDT, true", at, start, ok)
	}

	db := fcDB(t)
	srv := &Server{db: db}
	dismissed := time.Date(2026, 3, 8, 5, 10, 0, 0, loc) // 05:10 CDT
	marker := strconv.FormatInt(dismissed.Unix(), 10)

	t.Run("resume after start stays dismissed", func(t *testing.T) {
		for _, at := range []time.Time{
			time.Date(2026, 3, 8, 6, 0, 0, 0, loc),
			time.Date(2026, 3, 8, 6, 30, 0, 0, loc),
			time.Date(2026, 3, 8, 7, 59, 0, 0, loc),
		} {
			if !srv.dismissedCoversActive([]store.MaintWindow{w}, at, marker) {
				t.Errorf("%v: manual resume at 05:10 CDT no longer covers the 05:00 CDT occurrence", at)
			}
		}
	})
	t.Run("pre-start dismissal expires at the occurrence", func(t *testing.T) {
		earlier := time.Date(2026, 3, 8, 4, 0, 0, 0, loc) // 04:00 CDT, before the 05:00 start
		earlyMarker := strconv.FormatInt(earlier.Unix(), 10)
		if srv.dismissedCoversActive([]store.MaintWindow{w}, time.Date(2026, 3, 8, 6, 0, 0, 0, loc), earlyMarker) {
			t.Error("a 04:00 CDT dismissal must not cover the 05:00 CDT occurrence")
		}
	})
	t.Run("next-day occurrence is newer than the dismissal", func(t *testing.T) {
		next := time.Date(2026, 3, 9, 6, 0, 0, 0, loc) // Mar 9: the 05:00 CDT start is a NEW occurrence
		if srv.dismissedCoversActive([]store.MaintWindow{w}, next, marker) {
			t.Error("the Mar 9 05:00 CDT occurrence began after the Mar 8 05:10 dismissal; it must re-enter")
		}
	})
}

// ---------- reconciler ----------

const maintSeedActive2 = `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES ('a2', 'beta', '192.0.2.2', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`

func insertTestWindow(t *testing.T, db *store.Store, w store.MaintWindow) store.MaintWindow {
	t.Helper()
	created, err := db.InsertMaintWindow(context.Background(), w)
	if err != nil {
		t.Fatalf("insert window: %v", err)
	}
	return created
}

func assertStates(t *testing.T, db *store.Store, want map[string]string) {
	t.Helper()
	for id, w := range want {
		if got := sensorState(t, db, id); got != w {
			t.Fatalf("sensor %s = %s, want %s", id, got, w)
		}
	}
}

// TestSchedEnterLeavesCycle pins the full scheduled cycle: window start
// enters (snapshot = the ACTIVE set only), window end leaves (snapshot set
// resumes; the user-paused sensor stays paused; source cleared).
func TestSchedEnterLeavesCycle(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedActive2, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local) // a Monday
	w := insertTestWindow(t, db, store.MaintWindow{Label: "nightly", Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	// Window start: enter.
	srv.schedReconcile(ctx, now)
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("mode not ON at window start")
	}
	if got, want := db.GetSetting(maintSourceSetting), "sched:"+w.ID; got != want {
		t.Fatalf("source = %q, want %q", got, want)
	}
	assertStates(t, db, map[string]string{"a1": "paused", "a2": "paused", "u1": "paused"})

	// Mid-window: idempotent, nothing changes.
	srv.schedReconcile(ctx, now.Add(20*time.Minute))
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("mode flipped mid-window")
	}

	// Window end (05:46 > 05:45): leave.
	srv.schedReconcile(ctx, now.Add(46*time.Minute))
	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("mode not OFF at window end")
	}
	if db.GetSetting(maintSourceSetting) != "" {
		t.Fatalf("source not cleared: %q", db.GetSetting(maintSourceSetting))
	}
	// The user-paused sensor was never in the snapshot — it stays paused.
	assertStates(t, db, map[string]string{"a1": "active", "a2": "active", "u1": "paused"})
}

// TestSchedManualResumeMidWindowIsNoOp pins the operator's exact scenario:
// window starts (scheduler enters), the operator manually resumes mid-window,
// the window end must be a no-op — the scheduler never fights a manual toggle.
func TestSchedManualResumeMidWindowIsNoOp(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	srv.schedReconcile(ctx, now)                     // 05:00 enter
	putMaint(t, srv, false)                          // 05:30 the operator resumes manually
	srv.schedReconcile(ctx, now.Add(46*time.Minute)) // 05:46 window end

	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("mode not OFF — scheduler re-asserted over the manual leave")
	}
	if db.GetSetting(maintSourceSetting) != "" {
		t.Fatalf("source not cleared by the manual leave: %q", db.GetSetting(maintSourceSetting))
	}
	assertStates(t, db, map[string]string{"a1": "active", "u1": "paused"})
}

// TestSchedManualLeaveMidWindowNotReEntered pins M1: a manual leave
// mid-window must not be re-entered by the next tick ("manual always
// wins" — the scheduler realizes it's already unpaused), and the next
// day's occurrence enters normally.
func TestSchedManualLeaveMidWindowNotReEntered(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	srv.schedReconcile(ctx, now) // 05:00 enter
	// Pin the wall clock so the dismissal marker is stamped at the faked
	// 05:30, not the test runner's real time — otherwise the marker is
	// "newer" than the faked next-day occurrence and over-suppresses
	// whenever the suite happens to run after the window's start time.
	srv.clock = func() time.Time { return now.Add(30 * time.Minute) }
	putMaint(t, srv, false)                          // 05:30 the operator resumes manually
	srv.schedReconcile(ctx, now.Add(31*time.Minute)) // 05:31 — must NOT re-enter
	srv.schedReconcile(ctx, now.Add(44*time.Minute)) // 05:44 still in window — must NOT re-enter

	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("scheduler re-entered mid-window after a manual leave")
	}
	assertStates(t, db, map[string]string{"a1": "active", "u1": "paused"})

	srv.schedReconcile(ctx, now.Add(24*time.Hour+5*time.Minute)) // next day 05:05 — new occurrence
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("next-day occurrence did not enter — dismissal marker over-suppresses")
	}
}

// TestSchedLeaveInTxRechecksSource pins M2: schedLeave must re-verify the
// source stamp INSIDE its write-locked tx. schedReconcile's pre-read is
// lock-free; a manual leave+re-enter interleaved before the tx (stubbed
// here via schedPreLeaveSeam) would otherwise be resumed by
// LeaveMaintenanceInTx — which re-checks only the mode — killing the
// operator's fresh manual maintenance.
func TestSchedLeaveInTxRechecksSource(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	srv.schedReconcile(ctx, now) // 05:00 enter — scheduler owns the mode
	// Interleave the TOCTOU window: at window end, before schedLeave's tx
	// takes the write lock, the operator manually leaves AND re-enters.
	schedPreLeaveSeam = func() {
		putMaint(t, srv, false)
		putMaint(t, srv, true)
	}
	defer func() { schedPreLeaveSeam = nil }()
	srv.schedReconcile(ctx, now.Add(46*time.Minute)) // 05:46 window end

	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("scheduler left a manual mode ON — schedLeave's in-tx source recheck failed")
	}
	if got := db.GetSetting(maintSourceSetting); got != "manual" {
		t.Fatalf("source = %q, want manual (the operator's re-entry must survive)", got)
	}
	assertStates(t, db, map[string]string{"a1": "paused", "u1": "paused"})
}

// TestSchedManualEnterWins pins the mirror: a MANUAL mode ON before the
// window is never touched — no re-stamp at window start, no auto-leave at
// window end.
func TestSchedManualEnterWins(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	putMaint(t, srv, true)                           // manual enter before the window
	srv.schedReconcile(ctx, now)                     // window start — hands off
	srv.schedReconcile(ctx, now.Add(46*time.Minute)) // window end — hands off

	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("scheduler left a manual mode ON")
	}
	if got := db.GetSetting(maintSourceSetting); got != "manual" {
		t.Fatalf("source = %q, want manual (scheduler must not restamp)", got)
	}
	assertStates(t, db, map[string]string{"a1": "paused", "u1": "paused"})
}

// TestSchedOverlapExitsAfterLast pins overlap semantics: two windows active
// at once enter ONCE and leave only when the LAST one ends.
func TestSchedOverlapExitsAfterLast(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Label: "short", Repeat: "daily", StartMin: 5 * 60, DurMin: 60, Enabled: true}) // 05:00-06:00
	insertTestWindow(t, db, store.MaintWindow{Label: "long", Repeat: "daily", StartMin: 5 * 60, DurMin: 120, Enabled: true}) // 05:00-07:00
	ctx := context.Background()

	srv.schedReconcile(ctx, now)
	if db.GetSetting("maintenance_mode") != "1" || !strings.HasPrefix(db.GetSetting(maintSourceSetting), "sched:") {
		t.Fatal("first window did not enter with a sched source")
	}
	// First window ended, second still active: must NOT leave.
	srv.schedReconcile(ctx, now.Add(61*time.Minute))
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("left while the overlapping window was still active")
	}
	// Last window ended: leave.
	srv.schedReconcile(ctx, now.Add(121*time.Minute))
	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("did not leave after the last window ended")
	}
}

// TestSchedSourceStampsManualPath pins the ownership invariant the
// manual-wins rule rests on: the manual settings path stamps "manual" on
// enter and clears it on leave (same tx as the transition).
func TestSchedSourceStampsManualPath(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))

	putMaint(t, srv, true)
	if got := db.GetSetting(maintSourceSetting); got != "manual" {
		t.Fatalf("source after manual enter = %q, want manual", got)
	}
	putMaint(t, srv, false)
	if got := db.GetSetting(maintSourceSetting); got != "" {
		t.Fatalf("source after manual leave = %q, want empty", got)
	}
}

// TestSchedDisabledWindowIgnored pins that a disabled window never fires.
func TestSchedDisabledWindowIgnored(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: false})

	srv.schedReconcile(context.Background(), now)
	// A fresh DB has maintenance_mode UNSET ("") — assert the window did
	// not fire (mode must not be "1"), not that it equals "0".
	if db.GetSetting("maintenance_mode") == "1" {
		t.Fatal("disabled window fired")
	}
}

// ---------- API ----------

func maintWinReq(t *testing.T, srv *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req, _ = http.NewRequest(method, path, nil)
	} else {
		req, _ = http.NewRequest(method, path, bytes.NewBufferString(body))
	}
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	return rr
}

func TestMaintWindowAPICRUD(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := NewServer(db, NewProbeWorker(db))

	// Create.
	rr := maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows",
		`{"label":"nightly","repeat":"daily","start_min":300,"dur_min":45}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST = %d, want 201: %s", rr.Code, rr.Body.String())
	}
	var list struct {
		Windows []store.MaintWindow `json:"windows"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Windows) != 1 {
		t.Fatalf("list after create = %d windows", len(list.Windows))
	}
	w := list.Windows[0]
	if w.Label != "nightly" || w.Repeat != "daily" || w.StartMin != 300 || w.DurMin != 45 || !w.Enabled {
		t.Fatalf("created window round-trip wrong: %+v", w)
	}

	// Toggle off.
	rr = maintWinReq(t, srv, http.MethodPatch, "/api/maintenance-windows/"+w.ID, `{"enabled":false}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH = %d: %s", rr.Code, rr.Body.String())
	}
	json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Windows) != 1 || list.Windows[0].Enabled {
		t.Fatalf("window not disabled after PATCH: %+v", list.Windows)
	}

	// Delete.
	rr = maintWinReq(t, srv, http.MethodDelete, "/api/maintenance-windows/"+w.ID, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE = %d: %s", rr.Code, rr.Body.String())
	}
	json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Windows) != 0 {
		t.Fatalf("list after delete = %d windows", len(list.Windows))
	}

	// Unknown id -> 404 on both mutations.
	if rr := maintWinReq(t, srv, http.MethodPatch, "/api/maintenance-windows/nope", `{"enabled":true}`); rr.Code != http.StatusNotFound {
		t.Fatalf("PATCH unknown = %d, want 404", rr.Code)
	}
	if rr := maintWinReq(t, srv, http.MethodDelete, "/api/maintenance-windows/nope", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("DELETE unknown = %d, want 404", rr.Code)
	}
}

func TestMaintWindowValidation(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := NewServer(db, NewProbeWorker(db))

	bad := []string{
		`{"repeat":"monthly","start_min":0,"dur_min":5}`,
		`{"repeat":"weekly","start_min":0,"dur_min":5}`,                                          // weekly needs days
		`{"repeat":"weekly","days":[7],"start_min":0,"dur_min":5}`,                               // day out of range
		`{"repeat":"daily","start_min":1440,"dur_min":5}`,                                        // start out of range
		`{"repeat":"daily","start_min":-1,"dur_min":5}`,                                          // start negative
		`{"repeat":"daily","start_min":0,"dur_min":0}`,                                           // dur zero
		`{"repeat":"daily","start_min":0,"dur_min":1441}`,                                        // dur over
		`{"repeat":"daily","dur_min":5}`,                                                         // missing start
		`{"repeat":"daily","start_min":0}`,                                                       // missing dur
		`{"label":"` + strings.Repeat("x", 65) + `","repeat":"daily","start_min":0,"dur_min":5}`, // label too long
		`{"repeat":"daily","start_min":0,"dur_min":5,"bogus":1}`,                                 // unknown field
	}
	for _, body := range bad {
		rr := maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows", body)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("POST %s = %d, want 400: %s", body, rr.Code, rr.Body.String())
		}
	}
	// Nothing partial committed.
	rr := maintWinReq(t, srv, http.MethodGet, "/api/maintenance-windows", "")
	var list struct {
		Windows []store.MaintWindow `json:"windows"`
	}
	json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Windows) != 0 {
		t.Fatalf("rejected creates leaked rows: %d", len(list.Windows))
	}

	// Midnight start + full-day duration are VALID (0 and 1440 are in range).
	rr = maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows",
		`{"repeat":"daily","start_min":0,"dur_min":1440}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("midnight fullday = %d, want 201: %s", rr.Code, rr.Body.String())
	}
}

// ---- consolidated from m10_window_dst_test.go ----

// m10: DST correctness — a window whose wall-clock minutes are skipped on
// a spring-forward night still fires (time.Date normalizes forward), and
// a window straddling the fall-back night fires exactly ONCE (elapsed
// arithmetic; the old wall-clock mod re-fired it).
// History: docs/DECISIONS.md -> m-batch-20261214-m10-dst-elapsed.
func TestM10WindowDst(t *testing.T) {
	chi, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Skipf("no tzdata: %v", err)
	}

	// Spring-forward 2026-03-08 (US): 02:00 -> 03:00, so local 02:30 does
	// not exist. Go's time.Date normalizes it (empirically to 01:30 CST —
	// whatever the direction, the window must FIRE somewhere that day,
	// not be skipped as the old wall-clock arithmetic did).
	daily230 := store.MaintWindow{Repeat: "daily", StartMin: 150, DurMin: 15}
	start := time.Date(2026, 3, 8, 2, 30, 0, 0, chi) // same call windowActiveAt makes
	if !windowActiveAt(daily230, start.Add(5*time.Minute)) {
		t.Fatalf("spring-forward window skipped: normalized start %v not covered", start)
	}
	if windowActiveAt(daily230, start.Add(20*time.Minute)) {
		t.Fatal("spring-forward window covers beyond its duration")
	}

	// Fall-back 2026-11-01 (US): 02:00 CDT -> 01:00 CST, so local 01:30
	// occurs twice. Window 01:30 + 60min elapsed covers the FIRST
	// occurrence only; the second 01:30 (CST) is outside. The old
	// wall-clock mod re-fired there.
	daily130 := store.MaintWindow{Repeat: "daily", StartMin: 90, DurMin: 60}
	first := time.Date(2026, 11, 1, 1, 30, 0, 0, chi)
	if !windowActiveAt(daily130, first.Add(30*time.Minute)) {
		t.Fatal("first fall-back occurrence not covered")
	}
	if windowActiveAt(daily130, first.Add(time.Hour)) {
		t.Fatal("fall-back window fired twice (second 01:30 covered)")
	}
}
