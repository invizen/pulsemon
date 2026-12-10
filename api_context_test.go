package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"pulsemon/internal/store"
	"strings"
	"testing"
	"time"
)

// TestFix_HandlerDBCallsHonorRequestContext pins the contract that HTTP
// handler DB calls carry the request context: fetchSensors,
// handleSensorHistory, handleSensorGraph, handleEvents,
// handleSensorClearHistory, handleClearAllHistory and handleTags must use
// the ctx-bound forms (a bare s.db.Query/QueryRow/Exec/Begin, unlike the
// PATCH path's ImmediateTx(r.Context()), would run past a client
// cancel).
//
// The deterministic slice pinable here: a request whose context is already
// dead (client disconnected) must NOT have its DB statements executed —
// database/sql fails fast at the pool level for a canceled ctx (verified:
// BeginTx/ExecContext on a canceled ctx return in microseconds).
//
// Empirically verified against modernc.org/sqlite v1.29.1 (the driver this
// app uses): a statement ALREADY blocked inside the driver on the 15s
// busy_timeout is NOT interrupted by cancellation — the driver ignores the
// ctx during the lock wait and runs the full timeout. So the pool-level
// fast-fail at the call site is the guarantee the code can make, and this
// test pins exactly that (a ctx-ignoring wipe would commit
// with a 200 and the rows gone).
func TestFix_HandlerDBCallsHonorRequestContext(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	// Seed a sensor + probe rows that the wipe handlers would delete.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('ctx-s1', 'ctx-s1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'ctx-s1'), ?, 1.0)`, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // simulate a client that disconnected before the DB call ran

	// 1. handleClearAllHistory (write path): a ctx-ignoring Begin() + tx.Exec
	// would commit the wipe (200, rows gone).
	// BeginTx surfaces the ctx error immediately and the store is intact.
	req := httptest.NewRequest("DELETE", "/api/history", nil).WithContext(ctx)
	rr := httptest.NewRecorder()
	srv.handleClearAllHistory(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("clear-all with dead request ctx: %d, want 500 (the DB call must surface the ctx error)", rr.Code)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("clear-all with a dead request ctx executed the wipe — the ctx was ignored")
	}

	// 2. handleSensors GET (read path, fetchSensors): a ctx-ignoring Query()
	// would return the fleet (200). QueryContext fails fast
	// → the nil sentinel → 500.
	req = httptest.NewRequest("GET", "/api/sensors", nil).WithContext(ctx)
	rr = httptest.NewRecorder()
	srv.handleSensors(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("sensors GET with dead request ctx: %d, want 500", rr.Code)
	}

	// Sanity: with a live ctx both paths work as before.
	req = httptest.NewRequest("DELETE", "/api/history", nil)
	rr = httptest.NewRecorder()
	srv.handleClearAllHistory(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("clear-all with live ctx: %d, want 200", rr.Code)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM probes").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("clear-all with live ctx: %d probe rows left, want 0", n)
	}
}

// TestFix_MaintenanceAndTagDeleteHonorRequestContext pins the ctx
// contract: the last four ctx-less DB calls on the request path —
// ActiveSensorIDs, EnterMaintenanceWithFreshSnapshot, LeaveMaintenanceFromSnapshot,
// DeleteTagReturning — now carry the request context. Same pool-level fast-fail
// contract as TestFix_HandlerDBCallsHonorRequestContext: a dead ctx means
// the statement never runs.
//
// Handler-level (ActiveSensorIDs): m14b moved the FIRST ctx-aware call on
// the maintenance-enable path — validateSettingsPut's pre-flight settings
// read is now request-scoped (GetAllSettingsCtx(r.Context())), so a
// dead-ctx request fails there first, labeled ("read current settings").
// The ActiveSensorIDs pre-check ("snapshot active sensors") is still
// ctx-aware and still runs before the settings tx ("begin settings
// update") — the label pin below tracks the NEW first-failure label.
//
// Method-level (the other three): each has a preceding ctx-aware call in
// its handler, so a fully-dead ctx 500s before reaching them — the gap is
// the narrow "client disconnects mid-handler" window. Calling the methods
// directly with a canceled ctx pins the same guarantee deterministically:
// error, store intact.
func TestFix_MaintenanceAndTagDeleteHonorRequestContext(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('ctx-m1', 'ctx-m1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('ctx-m1', 'ctxtag')`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // simulate a client that disconnected

	// 1. Maintenance enable with a dead ctx: the first ctx-aware call on
	// this path is the request-scoped pre-flight settings read (m14b) — it
	// must fail fast with its own label, not run the maintenance machinery
	// and 500 later. respondInternal logs the operation label (the body is
	// a generic "internal error"), so the label pin is on the captured log
	// line: "read current settings" (the pre-m14b shape logged the
	// ActiveSensorIDs pre-check "snapshot active sensors" — the pre-flight
	// read ran on a hidden Background ctx back then).
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"maintenance_mode":true}`)).WithContext(ctx)
	rr := httptest.NewRecorder()
	var logBuf bytes.Buffer
	prevLog := log.Writer()
	log.SetOutput(&logBuf)
	srv.handleSettingsPut(rr, req)
	log.SetOutput(prevLog)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("maintenance enable with dead ctx: %d, want 500", rr.Code)
	} else if !strings.Contains(logBuf.String(), "read current settings") {
		t.Errorf("maintenance enable with dead ctx: 500 logged from %q — want the request-scoped pre-flight settings read to fail first (m14b)", logBuf.String())
	}
	if got := db.GetSetting("maintenance_mode"); got == "1" {
		t.Error("maintenance mode was set with a dead request ctx")
	}

	// 2-4. The three narrow-window methods, called directly with a
	// canceled ctx: each must fast-fail with the store intact.
	if _, err := db.DeleteTagReturning(ctx, "ctxtag"); err == nil {
		t.Error("DeleteTagReturning with a canceled ctx: want an error (statement never ran)")
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensor_tags WHERE tag = 'ctxtag'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Error("DeleteTagReturning with a canceled ctx deleted the tag row")
	}
	if _, err := db.EnterMaintenanceWithFreshSnapshot(ctx); err == nil {
		t.Error("EnterMaintenanceWithFreshSnapshot with a canceled ctx: want an error")
	}
	if got := db.GetSetting("maintenance_mode"); got == "1" {
		t.Error("EnterMaintenanceWithFreshSnapshot with a canceled ctx set the mode flag")
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors WHERE id = 'ctx-m1' AND state = 'paused'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("EnterMaintenanceWithFreshSnapshot with a canceled ctx paused sensors")
	}
	if _, _, err := db.LeaveMaintenanceFromSnapshot(ctx); err == nil {
		t.Error("LeaveMaintenanceFromSnapshot with a canceled ctx: want an error (tx never ran)")
	}

	// Sanity: live ctx, the same operations work end-to-end — the ctx
	// threading must not have broken the happy path.
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"maintenance_mode":true}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("maintenance enable with live ctx: %d (%s), want 200", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("maintenance_mode"); got != "1" {
		t.Error("maintenance enable with live ctx did not set the mode flag")
	}
	if _, _, err := db.LeaveMaintenanceFromSnapshot(context.Background()); err != nil {
		t.Errorf("LeaveMaintenanceFromSnapshot with live ctx: %v", err)
	}
	if got := db.GetSetting("maintenance_mode"); got == "1" {
		t.Error("LeaveMaintenanceFromSnapshot with live ctx did not clear the mode flag")
	}
	if _, err := db.DeleteTagReturning(context.Background(), "ctxtag"); err != nil {
		t.Errorf("DeleteTagReturning with live ctx: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM sensor_tags WHERE tag = 'ctxtag'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("DeleteTagReturning with live ctx did not delete the tag row")
	}
}

// TestSensorExistenceCheckDistinguishesErrors pins the error-distinction contract:
// handleSensorHistory, handleSensorGraph and handleSensorClearHistory
// collapsed EVERY existence-check error (context canceled, SQLITE_BUSY,
// disk I/O) into a 404 "sensor not found", unlike handleSensorByID /
// handleSensorPing which map only sql.ErrNoRows to a 404 and everything
// else to a 500. A canceled client ctx (disconnected) must now surface as
// a 500 (a transient server error), while a genuinely-missing sensor (live
// ctx) stays a 404 — a locked DB must not read as "the sensor was deleted".
// The clone route joins the case list: handleSensorClone's
// source-row read was the last site of this class left unconverted — its
// own later queries already answered transient failures with 500.
//
// The test routes through srv.Mux() (not the handler methods directly) so
// r.PathValue("id") is populated; the fresh test DB has no users, so auth
// is off and the requireAdmin-wrapped DELETE /history route stands down.
func TestSensorExistenceCheckDistinguishesErrors(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	// One real sensor (happy path); the missing-sensor cases use an id
	// that is never seeded.
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('exist-s1', 'exist-s1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = 'exist-s1'), ?, 1.0)`, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		method string
		path   string
	}{
		{"GET", "/api/sensors/{id}/history"},
		{"GET", "/api/sensors/{id}/graph?range=1h"},
		{"DELETE", "/api/sensors/{id}/history"},
		{"POST", "/api/sensors/{id}/clone"},
	}

	// 1. Dead request ctx (client disconnected before the DB call) → 500,
	// NOT 404. A collapsed existence check would return 404.
	deadCtx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range cases {
		req := httptest.NewRequest(c.method, strings.ReplaceAll(c.path, "{id}", "exist-s1"), nil).WithContext(deadCtx)
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Errorf("%s %s with dead ctx: %d, want 500 (a canceled ctx is a transient server error, not 'sensor not found')", c.method, c.path, rr.Code)
		}
	}

	// 2. Genuinely-missing sensor (live ctx) → 404, NOT 500. The sensor
	// really is gone, so the 404 is correct — the fix must not over-correct
	// a real miss into a 500.
	for _, c := range cases {
		req := httptest.NewRequest(c.method, strings.ReplaceAll(c.path, "{id}", "no-such-sensor"), nil)
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s %s for a missing sensor: %d, want 404 (the sensor really is gone, not a 500)", c.method, c.path, rr.Code)
		}
	}

	// 3. Existing sensor (live ctx) → 200 (happy path intact); the clone
	// route creates a resource, so its happy path is 201.
	for _, c := range cases {
		want := http.StatusOK
		if c.method == http.MethodPost {
			want = http.StatusCreated
		}
		req := httptest.NewRequest(c.method, strings.ReplaceAll(c.path, "{id}", "exist-s1"), nil)
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		if rr.Code != want {
			t.Errorf("%s %s for an existing sensor: %d, want %d (%s)", c.method, c.path, rr.Code, want, rr.Body.String())
		}
	}
}

// TestFix_SettingsAndTagsReadsFailLoudly pins the fail-loud contract: the
// last swallow-to-default reads on the request path — handleTags GET
// (AllTags), handleSensorByID GET (SensorTags), fetchSensors
// (SensorTagsFor) — now carry the request ctx AND surface DB errors, and
// handleSettingsGet fails loud (500) on a settings read failure instead
// of rendering a 200 of fabricated defaults. The settings shape is the
// dangerous one: the dashboard's alerts form seeds itself from
// GET /api/settings and PUTs those fields back on save, so a swallowed
// read failure (alert_scope "all", realert_min 30, maintenance off) can
// be written back as operator intent, overwriting the real settings.
//
// Deterministic injections (same pool-level fast-fail the
// request-context pins established): a canceled ctx fails AllTags/SensorTags/
// SensorTagsFor at the pool, and a closed store fails the settings reads
// with "database is closed". The closed-store check runs last so the
// other phases keep a live store.
func TestFix_SettingsAndTagsReadsFailLoudly(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('ctx-t1', 'ctx-t1', '127.0.0.1', 'icmp', 60, 1000, 25, 2, 3, 'active', 'up', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensor_tags (sensor_id, tag) VALUES ('ctx-t1', 'loudtag')`); err != nil {
		t.Fatal(err)
	}

	// Live ctx: 200s with real payloads.
	req := httptest.NewRequest("GET", "/api/tags", nil)
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "loudtag") {
		t.Fatalf("tags GET live ctx: %d %s, want 200 with loudtag", rr.Code, rr.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/settings", nil)
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("settings GET live ctx: %d, want 200", rr.Code)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Dead ctx: the tag reads must fail fast with an error (method-level
	// pin covers the mid-handler window for the calls that a dead-ctx
	// request can no longer reach, per the fail-loud pattern).
	if _, err := db.AllTags(ctx); err == nil {
		t.Error("AllTags with canceled ctx returned no error — the ctx was ignored")
	}
	if _, err := db.SensorTags(ctx, "ctx-t1"); err == nil {
		t.Error("SensorTags with canceled ctx returned no error — the ctx was ignored")
	}
	if _, err := db.SensorTagsFor(ctx, []string{"ctx-t1"}); err == nil {
		t.Error("SensorTagsFor with canceled ctx returned no error — the ctx was ignored")
	}
	// Handler-level: AllTags is the FIRST DB call on this path, so a
	// dead-ctx GET reaches it directly and must answer 500, not 200 {}.
	req = httptest.NewRequest("GET", "/api/tags", nil).WithContext(ctx)
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("tags GET with dead request ctx: %d, want 500 (the query result IS the payload; a failure must not render as an empty tag fleet)", rr.Code)
	}

	// Closed store: settings GET must 500 — swallow-to-defaults GetSetting
	// reads would turn the failure into a 200 of concrete defaults the
	// alerts form would later PUT back over the real settings.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", "/api/settings", nil)
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("settings GET with a failing settings read: %d, want 500 (a read failure must not render as 200 of defaults: body=%s)", rr.Code, rr.Body.String())
	}
}

// TestFix_SettingsApplyPathHonorsRequestContext pins the settings PUT
// apply phase: an unbound tx.QueryRow in applyProviderUpdateInTx /
// guardSMTP-NoCredsOverTLSInTx, and an unbound tx.Exec in
// store.SetSettingInTx, would run past a client cancel. handleSettingsPut binds r.Context() at BeginTx and at
// the txlock pin, so the tx itself IS context-bound (the database/sql
// cancellation watcher rolls back on cancel and every later op on the tx
// answers ErrTxDone) — a mid-handler disconnect never risks a partial
// settings save. What the unbound calls DID break is the guarantee
// api_context_test.go pins everywhere else: the ctx observed at the CALL
// SITE. An unbound statement issued in the window between ctx cancellation
// and the watcher goroutine closing tx.done EXECUTES; the ctx-aware forms
// check ctx.Err() synchronously and never run the statement. This test
// reproduces exactly that window (tx begun on a live ctx, statement ctx
// canceled at the call site) and pins the three sites: the guard read,
// applyProviderUpdateInTx, and SetSettingInTx all must fail fast with the
// store intact.
func TestFix_SettingsApplyPathHonorsRequestContext(t *testing.T) {
	db := newTestDB(t)

	// Seed a stored SMTP credential so the in-tx guard read has something
	// to find: with the unbound QueryRow the read SUCCEEDS after the ctx is
	// canceled (the ctx is never observed), so the guard answers the
	// sentinel; with QueryRowContext the read fails fast and the guard
	// fails closed with the ctx error — a distinct, checkable signature.
	if _, err := db.Exec(`INSERT INTO settings (setting_key, value, updated_at)
		VALUES ('smtp_username', 'realuser', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}

	txLive, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = txLive.Rollback() }()
	if _, err := txLive.ExecContext(context.Background(), "UPDATE settings SET value = value WHERE setting_key = ?", "\x00pulsemon-txlock"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // "mid-handler": the request ctx died after BeginTx succeeded

	// 1. guardSMTPNoCredsOverTLSInTx: the in-tx read fails fast
	// (ctx.Err() at the call site) and the guard fails CLOSED with that
	// error. A ctx-ignoring read would succeed and let the guard
	// return the sentinel — the assertion distinguishes the two.
	err = guardSMTPNoCredsOverTLSInTx(ctx, txLive, map[string]string{"tls_mode": "none"})
	if err == nil {
		t.Error("guard with canceled ctx: nil, want a fail-closed error")
	} else if errors.Is(err, errSMTPNoneWithCreds) {
		t.Error("guard with canceled ctx returned the sentinel — the in-tx read ran with the ctx ignored")
	} else if !errors.Is(err, context.Canceled) {
		t.Errorf("guard with canceled ctx: %v, want the ctx error", err)
	}

	// 2. applyProviderUpdateInTx: every write is ctx-bound, so a canceled
	// ctx fails fast (nothing persisted). Ctx-ignoring writes would persist.
	if err := applyProviderUpdateInTx(ctx, txLive, "telegram", strPtr("https://api.telegram.org/botT/sendMessage"), boolPtr(true), nil, nil); err == nil {
		t.Error("applyProviderUpdateInTx with canceled ctx: nil, want an error (writes must not run)")
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM settings WHERE setting_key = 'telegram_url'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("applyProviderUpdateInTx with a canceled ctx persisted telegram_url — the ctx was ignored")
	}

	// 3. store.SetSettingInTx: same, called directly (the routing-field
	// writes in handleSettingsPut).
	if err := store.SetSettingInTx(ctx, txLive, "realert_min", "9"); err == nil {
		t.Error("SetSettingInTx with canceled ctx: nil, want an error")
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM settings WHERE setting_key = 'realert_min'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("SetSettingInTx with a canceled ctx wrote realert_min — the ctx was ignored")
	}
	// Release the first tx BEFORE the sanity block: a second open write
	// tx is the deferred-upgrade BUSY_SNAPSHOT hazard itself (see the
	// handleSettingsPut txlock pin), not what sanity is here to prove.
	if err := txLive.Rollback(); err != nil {
		t.Fatal(err)
	}

	// Sanity (live ctx, fresh tx): the ctx threading must not have broken
	// the happy path — guard reads succeed and the writes apply. The tx
	// pins the write lock first (the production apply-phase order), so the
	// guard read is a committed-state read and the write is not a
	// deferred upgrade.
	txOK, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = txOK.Rollback() }()
	if _, err := txOK.ExecContext(context.Background(), "UPDATE settings SET value = value WHERE setting_key = ?", "\x00pulsemon-txlock"); err != nil {
		t.Fatal(err)
	}
	if err := guardSMTPNoCredsOverTLSInTx(context.Background(), txOK, map[string]string{"tls_mode": "none"}); !errors.Is(err, errSMTPNoneWithCreds) {
		t.Errorf("guard with live ctx over stored creds: %v, want the sentinel", err)
	}
	if err := store.SetSettingInTx(context.Background(), txOK, "realert_min", "9"); err != nil {
		t.Errorf("SetSettingInTx with live ctx: %v", err)
	}
	if err := txOK.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := db.GetSetting("realert_min"); got != "9" {
		t.Errorf("SetSettingInTx with live ctx: realert_min=%q, want 9", got)
	}
}
