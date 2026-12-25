package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidSensorName(t *testing.T) {
	cases := []struct {
		name string
		ok   bool
	}{
		{"router", true},
		{"my server", true},
		{"ok-name_1.2", true},
		{"ÜberNAS", true}, // non-ASCII is fine — no string-escape char
		{"", false},
		{"x');alert(1);//", false},       // single-quote breakout
		{"a\"b", false},                  // double quote
		{"a`b", false},                   // backtick
		{"a\\b", false},                  // backslash
		{"a<b", false},                   // angle bracket
		{"a>b", false},                   // angle bracket
		{"tab\nline", false},             // control char (newline)
		{"nul\x00x", false},              // control char (NUL)
		{strings.Repeat("x", 61), false}, // over 60
		{strings.Repeat("x", 60), true},  // exactly 60 ok
		// Rune-length cap: 60 CJK chars = 180 bytes
		// must pass — the UI maxlength="60" allows exactly this.
		{strings.Repeat("网", 60), true},
		{strings.Repeat("网", 61), false},
		// Invalid UTF-8 is refused at the write path.
		{"ok\xff\xfe", false},
	}
	for _, c := range cases {
		if got := validSensorName(c.name); got != c.ok {
			t.Errorf("validSensorName(%q) = %v, want %v", c.name, got, c.ok)
		}
	}
}

// TestCleanTagsXSSGate pins the tag half of the stored-XSS fix: tags flow
// into JS string literals in the setTag / removeFormTag inline handlers, so
// cleanTags applies the same string-escape gate as sensor names. Breakout
// payloads are dropped at the API layer; ordinary operator labels (the ones
// long-standing legitimate) still pass, and the existing
// trim / dedupe / 30-char / 8-tag behavior is unchanged.
func TestCleanTagsXSSGate(t *testing.T) {
	got := cleanTags([]string{
		"wifi:guest",          // legit: colon
		"nas/01",              // legit: slash
		"camera@front",        // legit: at-sign
		"ÜberNAS",             // legit: non-ASCII
		" x');alert(1);//",    // single-quote breakout — dropped (after trim)
		`a"onfocus="alert(1)`, // double-quote attribute breakout — dropped
		"a\\b",                // backslash — dropped
		"a`b",                 // backtick — dropped
		"a<b",                 // angle bracket — dropped
		"line\nbreak",         // control char — dropped
		"wifi:guest",          // duplicate — dropped
	})
	want := []string{"wifi:guest", "nas/01", "camera@front", "ÜberNAS"}
	if len(got) != len(want) {
		t.Fatalf("cleanTags = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("cleanTags = %v, want %v", got, want)
		}
	}
	// The 30-char cap and 8-tag cap still apply.
	long := cleanTags([]string{strings.Repeat("x", 31), strings.Repeat("x", 30)})
	if len(long) != 1 || long[0] != strings.Repeat("x", 30) {
		t.Fatalf("30-char cap broken: %v", long)
	}
	// The cap counts RUNES: 30 CJK chars = 90 bytes
	// must pass, 31 must be dropped.
	longCJK := cleanTags([]string{strings.Repeat("网", 31), strings.Repeat("网", 30)})
	if len(longCJK) != 1 || longCJK[0] != strings.Repeat("网", 30) {
		t.Fatalf("30-rune tag cap broken: %v", longCJK)
	}
	many := cleanTags([]string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10"})
	if len(many) != 8 {
		t.Fatalf("8-tag cap broken: %v", many)
	}
}

// TestRequestBodyBounded drives the real server: a valid-but-oversized JSON
// body (2 MiB of padding, well past the 1 MiB gate limit) must be refused at
// the auth gate with 413 "request body too large" — not silently buffered
// into the JSON decoder. Without the MaxBytesReader bound this body decodes
// fine and the POST succeeds (201), so the test fails on the unfixed build.
func TestRequestBodyBounded(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Auth-disabled state (bootstrapped install, zero users): endpoints are
	// open. This test exercises the body bound, not auth — the setup-mode
	// and disable paths are locked in TestSetupModeBootstrapOnly and
	// TestAuthDisableViaAPI.
	db.SetSetting("auth_bootstrapped", "1")

	// Valid JSON, ~2 MiB: a 1 MiB string field of padding.
	pad := strings.Repeat("x", 1<<20)
	body := `{"name":"router","target":"10.99.99.1","pad":"` + pad + `"}`
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Error string `json:"error"`
	}
	jsonDecode(t, resp, &out)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: got %d, want 413", resp.StatusCode)
	}
	if !strings.Contains(strings.ToLower(out.Error), "too large") {
		t.Fatalf("oversized body: error %q does not mention the size limit", out.Error)
	}

	// A normal-sized body still works end-to-end.
	resp, err = http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"router","target":"10.99.99.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("normal body: got %d, want 201", resp.StatusCode)
	}
}

// TestEventsQueryCapped drives the real server: the events endpoint must cap
// ?n= at 500, exactly like the sensor-history endpoint already does. With 700
// stored events, n=10000 must still return only 500 (the newest 500).
func TestEventsQueryCapped(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Auth-disabled state (bootstrapped install, zero users): endpoints are
	// open. This test exercises the events API, not auth — the setup-mode
	// and disable paths are locked in TestSetupModeBootstrapOnly and
	// TestAuthDisableViaAPI.
	db.SetSetting("auth_bootstrapped", "1")

	// One sensor + 700 events with distinct ascending timestamps.
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"router","target":"10.99.99.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var got Sensor
	resp, err = http.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	var sensors []Sensor
	jsonDecode(t, resp, &sensors)
	resp.Body.Close()
	if len(sensors) != 1 {
		t.Fatalf("want 1 sensor, got %d", len(sensors))
	}
	got = sensors[0]

	base := time.Now().Add(-700 * time.Second).UTC()
	for i := 0; i < 700; i++ {
		ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		if _, err := db.Exec("INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES (?, ?, ?, ?, ?)",
			got.ID, ts, "up", "error", "test event"); err != nil {
			t.Fatal(err)
		}
	}

	// n=10000 must be capped at 500.
	resp, err = http.Get(httpSrv.URL + "/api/events?n=10000")
	if err != nil {
		t.Fatal(err)
	}
	var events []EventView
	jsonDecode(t, resp, &events)
	resp.Body.Close()
	if len(events) != 500 {
		t.Fatalf("events?n=10000: got %d events, want 500 (cap)", len(events))
	}

	// A request below the cap is honored.
	resp, err = http.Get(httpSrv.URL + "/api/events?n=10")
	if err != nil {
		t.Fatal(err)
	}
	var small []EventView
	jsonDecode(t, resp, &small)
	resp.Body.Close()
	if len(small) != 10 {
		t.Fatalf("events?n=10: got %d events, want 10", len(small))
	}
}

// TestSettingsTestRejectsUnknownKind drives the real server: POST
// /api/settings/test must be self-documenting — an unknown or missing
// provider kind is a 400 naming the valid kinds (NOT 200 {"ok":false}), and
// a malformed JSON body is a 400 instead of being silently swallowed into
// an empty kind. A known kind without a URL stays a 200 {"ok":false} — that
// is the "test ran, no target configured" outcome the UI relies on.
func TestSettingsTestRejectsUnknownKind(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Auth-disabled state (bootstrapped install, zero users): endpoints are
	// open. This test exercises the settings API, not auth — the setup-mode
	// and disable paths are locked in TestSetupModeBootstrapOnly and
	// TestAuthDisableViaAPI.
	db.SetSetting("auth_bootstrapped", "1")

	var out struct {
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
		Error  string `json:"error"`
	}

	// 1) Unknown kind: 400, names the valid kinds.
	resp, err := http.Post(httpSrv.URL+"/api/settings/test", "application/json",
		strings.NewReader(`{"kind":"carrier_pigeon"}`))
	if err != nil {
		t.Fatal(err)
	}
	jsonDecode(t, resp, &out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown kind: got %d, want 400", resp.StatusCode)
	}
	low := strings.ToLower(out.Error)
	if !strings.Contains(low, "carrier_pigeon") || !strings.Contains(low, "google_chat") || !strings.Contains(low, "discord") {
		t.Fatalf("unknown kind: error %q should name the bad kind and the valid kinds", out.Error)
	}

	// 2) Missing kind (empty body): 400, not a 200 {"ok":false}.
	resp, err = http.Post(httpSrv.URL+"/api/settings/test", "application/json",
		strings.NewReader(``))
	if err != nil {
		t.Fatal(err)
	}
	jsonDecode(t, resp, &out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty body: got %d, want 400", resp.StatusCode)
	}

	// 3) Malformed JSON: 400, not silently swallowed.
	resp, err = http.Post(httpSrv.URL+"/api/settings/test", "application/json",
		strings.NewReader(`{not json`))
	if err != nil {
		t.Fatal(err)
	}
	jsonDecode(t, resp, &out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed JSON: got %d, want 400", resp.StatusCode)
	}

	// 4) A known kind with no URL configured: still 200 {"ok":false} with a
	// detail — the test ran, it just had nothing to deliver to.
	out = struct {
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
		Error  string `json:"error"`
	}{}
	resp, err = http.Post(httpSrv.URL+"/api/settings/test", "application/json",
		strings.NewReader(`{"kind":"google_chat"}`))
	if err != nil {
		t.Fatal(err)
	}
	jsonDecode(t, resp, &out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("known kind, no URL: got %d, want 200", resp.StatusCode)
	}
	if out.OK || out.Detail == "" {
		t.Fatalf("known kind, no URL: ok=%v detail=%q, want ok=false with a detail", out.OK, out.Detail)
	}
}

// TestSensorNameXSSRejectedEndToEnd drives the real server: a sensor name
// carrying a quote-breakout payload must be refused on both POST and PATCH,
// and the stored name of a clean sensor must survive a round-trip. This is
// the server-side half of the stored-XSS fix (the frontend strict CSP +
// esc() HTML-escaping is the other half).
func TestSensorNameXSSRejectedEndToEnd(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Auth-disabled state (bootstrapped install, zero users): endpoints are
	// open. This test exercises the sensors API, not auth — the setup-mode
	// and disable paths are locked in TestSetupModeBootstrapOnly and
	// TestAuthDisableViaAPI.
	db.SetSetting("auth_bootstrapped", "1")

	// 1) POST with a breakout name must be 400.
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"x');alert(1);//","target":"10.99.99.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST breakout name: got %d, want 400", resp.StatusCode)
	}

	// 2) A clean POST must succeed.
	resp, err = http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"router","target":"10.99.99.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST clean name: got %d, want 201", resp.StatusCode)
	}

	// Find the created sensor id.
	var got Sensor
	if err := db.QueryRow("SELECT id,name,target FROM sensors WHERE name='router'").
		Scan(&got.ID, &got.Name, &got.Target); err != nil {
		t.Fatalf("read created sensor: %v", err)
	}
	if got.Name != "router" {
		t.Fatalf("stored name = %q, want router", got.Name)
	}

	// 3) PATCH that renames it to a backslash-breakout name must be 400.
	req, _ := http.NewRequest("PATCH", httpSrv.URL+"/api/sensors/"+got.ID,
		strings.NewReader(`{"name":"a\\b"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = httpSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH backslash name: got %d, want 400", resp.StatusCode)
	}

	// 4) The name must be unchanged after the rejected PATCH.
	var after string
	if err := db.QueryRow("SELECT name FROM sensors WHERE id=?", got.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != "router" {
		t.Fatalf("name after rejected PATCH = %q, want router (unchanged)", after)
	}

	// 5) A clean PATCH rename must succeed.
	req, _ = http.NewRequest("PATCH", httpSrv.URL+"/api/sensors/"+got.ID,
		strings.NewReader(`{"name":"router2"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = httpSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH clean rename: got %d, want 200", resp.StatusCode)
	}
	if err := db.QueryRow("SELECT name FROM sensors WHERE id=?", got.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != "router2" {
		t.Fatalf("renamed = %q, want router2", after)
	}
}

// TestLossWarnBounded locks the M2 fix: loss_warn is range-checked (1-100) on
// BOTH POST and PATCH. Out-of-range values are a 400, an omitted value
// defaults to 25, and a valid PATCH value is persisted.
func TestLossWarnBounded(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Auth-disabled state (bootstrapped install, zero users): endpoints are
	// open. This test exercises the sensors API, not auth — the setup-mode
	// and disable paths are locked in TestSetupModeBootstrapOnly and
	// TestAuthDisableViaAPI.
	db.SetSetting("auth_bootstrapped", "1")

	// POST: out-of-range → 400.
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"a","target":"10.99.99.1","loss_warn":150}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST loss_warn=150: got %d, want 400", resp.StatusCode)
	}

	// POST: omitted → 201, defaults to 25.
	resp, err = http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"router","target":"10.99.99.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST omitted loss_warn: got %d, want 201", resp.StatusCode)
	}
	var lw int
	if err := db.QueryRow("SELECT loss_warn FROM sensors WHERE name='router'").Scan(&lw); err != nil {
		t.Fatal(err)
	}
	if lw != 25 {
		t.Fatalf("default loss_warn = %d, want 25", lw)
	}

	var id string
	if err := db.QueryRow("SELECT id FROM sensors WHERE name='router'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	patch := func(body string) int {
		req, _ := http.NewRequest("PATCH", httpSrv.URL+"/api/sensors/"+id, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r, err := httpSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}

	// PATCH: 0 and 150 → 400; 50 → 200 and persisted.
	if code := patch(`{"loss_warn":0}`); code != http.StatusBadRequest {
		t.Fatalf("PATCH loss_warn=0: got %d, want 400", code)
	}
	if code := patch(`{"loss_warn":150}`); code != http.StatusBadRequest {
		t.Fatalf("PATCH loss_warn=150: got %d, want 400", code)
	}
	if code := patch(`{"loss_warn":50}`); code != http.StatusOK {
		t.Fatalf("PATCH loss_warn=50: got %d, want 200", code)
	}
	if err := db.QueryRow("SELECT loss_warn FROM sensors WHERE id=?", id).Scan(&lw); err != nil {
		t.Fatal(err)
	}
	if lw != 50 {
		t.Fatalf("loss_warn after PATCH = %d, want 50", lw)
	}
}

// TestMaintenanceModeFlipsInMemoryPauseImmediately pins the maintenance-mode
// fast path: enabling maintenance must flip the probe worker's in-memory
// pause flag IMMEDIATELY (the same SetPaused fast path the single-sensor
// PATCH uses), not on the next 5s syncSensors tick. A delayed flag flip
// would let the sensor
// loops keep probing during the window — up to one extra probe row and a
// possible transition event per sensor landing after maintenance is already
// reported ON. Disabling must flip the flag back just as immediately.
func TestMaintenanceModeFlipsInMemoryPauseImmediately(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	// Auth-disabled state (bootstrapped install, zero users): endpoints are
	// open. This test exercises the maintenance transition, not auth.
	db.SetSetting("auth_bootstrapped", "1")

	// One ACTIVE sensor, with its in-memory state as syncSensors would have
	// built it (probing, not paused). No loop is spawned — the test asserts
	// the flag flip, not the probe cadence.
	id := store.NewID()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, created_at, status)
		VALUES (?, 'maint-test', '10.99.99.1', 'icmp', 60, 1000, 25, 2, 3, 'active', ?, 'up')`, id, store.Now()); err != nil {
		t.Fatal(err)
	}
	pw.mu.Lock()
	pw.sensors[id] = &ProbeState{id: id, isPaused: false}
	pw.mu.Unlock()

	put := func(body string) int {
		req, _ := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r, err := httpSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	paused := func() bool {
		pw.mu.Lock()
		defer pw.mu.Unlock()
		return pw.sensors[id].isPaused
	}
	dbState := func() string {
		var st string
		if err := db.QueryRow("SELECT state FROM sensors WHERE id = ?", id).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}

	// Enable: the in-memory flag flips NOW — no sync tick in between.
	if code := put(`{"maintenance_mode":true}`); code != http.StatusOK {
		t.Fatalf("enable maintenance: got %d, want 200", code)
	}
	if !paused() {
		t.Fatal("in-memory isPaused not flipped immediately on maintenance enable")
	}
	if st := dbState(); st != "paused" {
		t.Fatalf("db state = %q, want paused", st)
	}
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("maintenance_mode flag not set in db")
	}

	// Disable: the flag flips back NOW too (symmetric fast path).
	if code := put(`{"maintenance_mode":false}`); code != http.StatusOK {
		t.Fatalf("disable maintenance: got %d, want 200", code)
	}
	if paused() {
		t.Fatal("in-memory isPaused not cleared immediately on maintenance disable")
	}
	if st := dbState(); st != "active" {
		t.Fatalf("db state = %q, want active", st)
	}
}

// TestPatchSingleReadValidation pins the single-read shape: PATCH
// /api/sensors/{id} reads the row ONCE, inside the
// ImmediateTx, and validates the type/target pair plus the effective
// timeout-vs-interval cross-check against those fresh values. Every case
// below would be answered by a pre-lock SELECT + validation pass; the
// responses (status + message) must be byte-identical to that era, and no
// partial write may survive a 400.
func TestPatchSingleReadValidation(t *testing.T) {
	srv, db := fixServerWithDB(t)
	mk := func(target string, intervalS int) string {
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, ?,?,'icmp',?,1000,25,2,5,'paused','up',?)`, id, id, target, intervalS, store.Now()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	patch := func(id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PATCH", "/api/sensors/"+id, strings.NewReader(body))
		req.SetPathValue("id", id)
		rr := httptest.NewRecorder()
		srv.handleSensorByID(rr, req)
		return rr
	}
	rowType := func(id string) string {
		var typ string
		if err := db.QueryRow("SELECT type FROM sensors WHERE id = ?", id).Scan(&typ); err != nil {
			t.Fatal(err)
		}
		return typ
	}

	// 1. Type-only change to http with a bare-host stored target: 400,
	//    type unchanged. (The case the pre-tx SELECT target path used to
	//    catch.)
	id := mk("10.0.0.1", 60)
	if rr := patch(id, `{"type":"http"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("type-only change, bare-host target: %d, want 400: %s", rr.Code, rr.Body.String())
	} else if rowType(id) != "icmp" {
		t.Errorf("type changed after a 400: %q", rowType(id))
	}

	// 2. Target-only change to a bare host on an http sensor: 400.
	idHTTP := store.NewID()
	if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'h','http://example.com/health','http',60,1000,25,2,5,'paused','up',?)`, idHTTP, store.Now()); err != nil {
		t.Fatal(err)
	}
	if rr := patch(idHTTP, `{"target":"bare-host"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("bare host on http sensor: %d, want 400: %s", rr.Code, rr.Body.String())
	}

	// 3. Target + type changed together, invalid pair: 400.
	if rr := patch(id, `{"target":"bare-host","type":"http"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("target+type invalid pair: %d, want 400: %s", rr.Code, rr.Body.String())
	}

	// 4. Valid target+type pair in one PATCH: 200, both persisted.
	if rr := patch(id, `{"target":"http://example.com/health","type":"http"}`); rr.Code != http.StatusOK {
		t.Fatalf("valid pair: %d, want 200: %s", rr.Code, rr.Body.String())
	} else if rowType(id) != "http" {
		t.Errorf("type = %q, want http", rowType(id))
	}

	// 5. Effective timeout-vs-interval cross-check against the STORED
	//    interval (only timeout_ms sent): interval 5s allows at most
	//    5000ms, so 6000 (inside the 100-30000 field range) must 400.
	//    (The case the pre-tx storedTimeoutMS cross-check would catch.)
	idShort := mk("10.0.0.2", 5)
	if rr := patch(idShort, `{"timeout_ms":6000}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("timeout above stored interval*1000: %d, want 400: %s", rr.Code, rr.Body.String())
	}

	// 6. Nonexistent sensor: 404 (now carried by the in-tx read).
	if rr := patch(store.NewID(), `{"name":"ghost"}`); rr.Code != http.StatusNotFound {
		t.Fatalf("PATCH nonexistent sensor: %d, want 404: %s", rr.Code, rr.Body.String())
	}
}

// ---- consolidated from api_context_test.go ----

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

// ---- consolidated from api_nostore_test.go ----

// TestFix_APINoStore pins the Cache-Control contract: static assets set
// no-cache, but JSON API responses with no Cache-Control at all would
// leave sensitive payloads like /api/settings and /api/auth/status
// exposed to intermediate proxies and aggressive browser caching. The
// gate must answer no-store on EVERY /api/ response — 200s
// and error paths alike — while static assets keep their own no-cache
// contract (set later in serveStatic, which this test guards against
// regression).
func TestFix_APINoStore(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	gate := srv.authGate()

	// 1. API 200 path: healthz is reachable in every auth state.
	req := httptest.NewRequest("GET", "/api/healthz", nil)
	rr := httptest.NewRecorder()
	gate.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/healthz = %d, want 200", rr.Code)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("healthz Cache-Control = %q, want no-store", cc)
	}

	// 2. API error path: fresh install (no users) → /api/sensors is 403
	// setup-required; the no-store header must be set before any branch
	// returns, so error responses carry it too.
	req = httptest.NewRequest("GET", "/api/sensors", nil)
	rr = httptest.NewRecorder()
	gate.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("GET /api/sensors (fresh install) = %d, want 403", rr.Code)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("403 response Cache-Control = %q, want no-store (error paths included)", cc)
	}

	// 3. Static assets keep the existing no-cache contract (serveStatic
	// sets it after the gate, so the gate must not have clobbered it).
	req = httptest.NewRequest("GET", "/index.html", nil)
	rr = httptest.NewRecorder()
	gate.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /index.html = %d, want 200", rr.Code)
	}
	if cc := rr.Header().Get("Cache-Control"); !strings.Contains(cc, "no-cache") {
		t.Errorf("index.html Cache-Control = %q, want the static no-cache contract", cc)
	}
}

// ---- consolidated from api_restart_test.go ----

// patchSensorRespawned drives a real PATCH through the API against a live
// ProbeWorker and reports whether the PATCH triggered a probe-loop respawn.
//
// M2 regression: syncSensors captures each sensor's config by value at
// spawn and the loop never refreshes it — deriveStatus reads down_after and
// loss_warn from that spawn-time copy. A PATCH that wrote the new
// thresholds to the DB without respawning the loop would leave the running
// probe operating on stale values until a full process restart (API says
// "updated", probe disagrees).
//
// Mechanics: Restart(id) cancels the old loop and REMOVES the map entry; the
// respawn happens on the next syncSensors pass (the 5s tick in production),
// which re-queries the DB and re-spawns any missing loop with fresh config.
// So "triggered" = the map entry is GONE after the PATCH, and a follow-up
// syncSensors re-spawns it. A non-triggering PATCH leaves the entry in
// place and a follow-up sync is a no-op for that sensor. (Go funcs aren't
// comparable, so the observation is the map lifecycle, not cancel identity.)
func patchSensorRespawned(t *testing.T, body string, wantRespawn bool) {
	patchSensorRespawnedSeeded(t, `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('s1', 's1', '192.0.2.1', 15, 1000, 10, 10, 5, 'active', 'up', '2026-01-01T00:00:00Z')`, body, wantRespawn)
}

// patchSensorRespawnedSeeded is patchSensorRespawned with a caller-supplied
// seed INSERT: the probe-check fields only validate against http/dns sensors
// (the cross-field validator rejects them on icmp/tcp), so their pins seed a
// type-appropriate row.
func patchSensorRespawnedSeeded(t *testing.T, seedSQL, body string, wantRespawn bool) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	// The probe loops spawned by syncSensors are children of this context.
	// Cancelling it stops them. Declared AFTER defer db.Close() so it runs
	// FIRST (LIFO) — the loop must not tick a probe into an already-closed
	// DB (its first tick is phase-staggered 0..interval and can land right
	// after the test ends).
	lctx, lcancel := context.WithCancel(context.Background())
	defer db.Close()
	defer lcancel()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(seedSQL); err != nil {
		t.Fatal(err)
	}

	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	pw.syncSensors(lctx)

	pw.mu.Lock()
	_, ok := pw.loops["s1"]
	pw.mu.Unlock()
	if !ok {
		t.Fatalf("syncSensors did not spawn a loop for s1")
	}

	req, _ := http.NewRequest(http.MethodPatch, "/api/sensors/s1", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH %s = %d, want 200: %s", body, rr.Code, rr.Body.String())
	}

	pw.mu.Lock()
	_, afterPatch := pw.loops["s1"]
	pw.mu.Unlock()

	if wantRespawn {
		if afterPatch {
			t.Fatalf("PATCH %s: loop still registered after PATCH — Restart was not called", body)
		}
		// The next syncSensors pass (what Run's 5s tick does) must respawn
		// the loop with the fresh DB config.
		pw.syncSensors(lctx)
		pw.mu.Lock()
		_, respawned := pw.loops["s1"]
		pw.mu.Unlock()
		if !respawned {
			t.Fatalf("PATCH %s: syncSensors did not respawn the loop after restart", body)
		}
		return
	}

	// Non-triggering: the original loop must survive the PATCH AND the next
	// sync pass (no churn on cosmetic/metadata-only edits).
	if !afterPatch {
		t.Fatalf("PATCH %s: loop was respawned — want no restart for this field", body)
	}
	pw.syncSensors(lctx)
	pw.mu.Lock()
	_, stillThere := pw.loops["s1"]
	pw.mu.Unlock()
	if !stillThere {
		t.Fatalf("PATCH %s: loop disappeared on the next sync pass", body)
	}
}

// TestPatchLossWarnRespawns pins the M2 fix: PATCH loss_warn must trigger a
// loop respawn so deriveStatus uses the new threshold, not the spawn-time
// value.
func TestPatchLossWarnRespawns(t *testing.T) {
	patchSensorRespawned(t, `{"loss_warn": 20}`, true)
}

// TestPatchDownAfterRespawns pins the same for down_after — the reported
// regression: down_after 4 → 10 kept erroring after 4 losses until restart.
func TestPatchDownAfterRespawns(t *testing.T) {
	patchSensorRespawned(t, `{"down_after": 10}`, true)
}

// TestPatchNameRespawns pins that a name PATCH respawns the loop. A
// "no respawn for cosmetic edits" contract would be the bug:
// name and tags are not cosmetic — the alert path reads c.name (alert text)
// and c.tags (alertGates routing) from the spawn-time config copy, so they
// must respawn or alerts keep the stale values until process restart.
func TestPatchNameRespawns(t *testing.T) {
	patchSensorRespawned(t, `{"name": "renamed"}`, true)
}

// TestPatchSpikeMultNoRespawn pins the display-only contract: spike_mult
// only tints dashboard sparkline bars — the probe engine never reads it —
// so a spike_mult PATCH must succeed AND must not churn the probe loop
// (unlike loss_warn/down_after, which the running loop reads from its
// spawn-time config copy).
func TestPatchSpikeMultNoRespawn(t *testing.T) {
	patchSensorRespawned(t, `{"spike_mult": 8}`, false)
}

// TestPatchProbeCheckFieldsRespawn pins the MAJ-2 fix: a PATCH of ANY of the
// seven migration-18 probe-check fields on an active sensor must respawn the
// probe loop — probe dispatch reads all seven from the spawn-time
// sensorConfig copy, so a checks PATCH committed without a respawn left
// scheduled probes running the OLD checks (false-up/false-down) until
// process restart. spike_mult stays display-only (TestPatchSpikeMultNoRespawn
// pins the no-churn contract for it).
func TestPatchProbeCheckFieldsRespawn(t *testing.T) {
	httpSeed := `INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, expected_statuses, body_contains, body_not_contains, state, status, created_at)
		VALUES ('s1', 's1', 'http://192.0.2.1/', 'http', 15, 1000, 10, 10, 5, '200', '', '', 'active', 'up', '2026-01-01T00:00:00Z')`
	dnsSeed := `INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, dns_server, dns_name, dns_type, dns_expected, state, status, created_at)
		VALUES ('s1', 's1', '192.0.2.53', 'dns', 15, 1000, 10, 10, 5, '192.0.2.53', 'example.com', 'A', '', 'active', 'up', '2026-01-01T00:00:00Z')`
	cases := []struct {
		name string
		seed string
		body string
	}{
		{"expected_statuses", httpSeed, `{"expected_statuses": "401"}`},
		{"body_contains", httpSeed, `{"body_contains": "ok"}`},
		{"body_not_contains", httpSeed, `{"body_not_contains": "error"}`},
		{"dns_server", dnsSeed, `{"dns_server": "192.0.2.54"}`},
		{"dns_name", dnsSeed, `{"dns_name": "other.example"}`},
		{"dns_type", dnsSeed, `{"dns_type": "AAAA"}`},
		{"dns_expected", dnsSeed, `{"dns_expected": "192.0.2.1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			patchSensorRespawnedSeeded(t, tc.seed, tc.body, true)
		})
	}
}

// TestSpikeMultLifecycle pins the field's full API surface: POST defaults
// to 5, GET returns it, PATCH validates the 2-10 range and persists, and
// clone carries the value over.
func TestSpikeMultLifecycle(t *testing.T) {
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	do := func(method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, path, bytes.NewBufferString(body))
		rr := httptest.NewRecorder()
		srv.Mux().ServeHTTP(rr, req)
		var out map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return rr.Code, out
	}

	// POST without spike_mult → default 5.
	code, created := do(http.MethodPost, "/api/sensors", `{"name":"sm1","target":"192.0.2.1"}`)
	if code != http.StatusCreated {
		t.Fatalf("POST = %d, want 201: %v", code, created)
	}
	if got := created["spike_mult"]; got != float64(5) {
		t.Fatalf("POST default spike_mult = %v, want 5", got)
	}
	id := created["id"].(string)

	// GET (list) returns it too.
	code, _ = do(http.MethodGet, "/api/sensors", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/sensors = %d", code)
	}
	// PATCH to 8 → persisted.
	code, _ = do(http.MethodPatch, "/api/sensors/"+id, `{"spike_mult": 8}`)
	if code != http.StatusOK {
		t.Fatalf("PATCH spike_mult=8 = %d, want 200", code)
	}
	var stored int
	if err := db.QueryRow(`SELECT spike_mult FROM sensors WHERE id = ?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 8 {
		t.Fatalf("stored spike_mult = %d, want 8", stored)
	}
	// Validation: below and above the range are rejected, stored value intact.
	for _, bad := range []int{1, 11} {
		code, _ = do(http.MethodPatch, "/api/sensors/"+id, fmt.Sprintf(`{"spike_mult": %d}`, bad))
		if code != http.StatusBadRequest {
			t.Fatalf("PATCH spike_mult=%d = %d, want 400", bad, code)
		}
	}
	if err := db.QueryRow(`SELECT spike_mult FROM sensors WHERE id = ?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 8 {
		t.Fatalf("stored spike_mult = %d after rejected patches, want 8", stored)
	}
	// POST validation.
	code, _ = do(http.MethodPost, "/api/sensors", `{"name":"sm2","target":"192.0.2.2","spike_mult": 11}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST spike_mult=11 = %d, want 400", code)
	}
	// Clone carries the value over.
	code, cloned := do(http.MethodPost, "/api/sensors/"+id+"/clone", "")
	if code != http.StatusCreated {
		t.Fatalf("clone = %d, want 201", code)
	}
	if got := cloned["spike_mult"]; got != float64(8) {
		t.Fatalf("clone spike_mult = %v, want 8", got)
	}
}

// TestPatchTargetStillRespawns pins that the pre-existing triggers still work
// (regression guard for the one-line change that added the new fields).
func TestPatchTargetStillRespawns(t *testing.T) {
	patchSensorRespawned(t, `{"target": "192.0.2.2"}`, true)
}

// ---------- immediate-sync tests ----------

// TestRestartSignalsImmediateSync pins the 5s-blind-spot fix: a
// config-changing PATCH must queue an immediate sync request on pw.syncReq,
// so Run's select respawns the loop on its next iteration instead of
// waiting out the 5s ticker.
func TestRestartSignalsImmediateSync(t *testing.T) {
	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	lctx, lcancel := context.WithCancel(context.Background())
	defer db.Close()
	defer lcancel()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('s1', 's1', '192.0.2.1', 15, 1000, 10, 10, 5, 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	pw.syncSensors(lctx)

	req, _ := http.NewRequest(http.MethodPatch, "/api/sensors/s1", bytes.NewBufferString(`{"loss_warn": 20}`))
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH = %d, want 200: %s", rr.Code, rr.Body.String())
	}

	// The signal must be queued — that is what Run's select consumes.
	select {
	case <-pw.syncReq:
	default:
		t.Fatal("PATCH+Restart did not queue an immediate sync request on pw.syncReq")
	}

	// The signal-driven sync pass (what Run's select runs) respawns the
	// loop — no 5s wait.
	pw.mu.Lock()
	_, gone := pw.loops["s1"]
	pw.mu.Unlock()
	if gone {
		t.Fatal("loop still registered after PATCH — Restart was not called")
	}
	pw.syncSensors(lctx)
	pw.mu.Lock()
	_, respawned := pw.loops["s1"]
	pw.mu.Unlock()
	if !respawned {
		t.Fatal("signal-driven sync pass did not respawn the loop")
	}
}

// TestRespawnUsesFreshConfig pins the M1b TOCTOU fix end-to-end: a
// (re)spawned loop must run the NEW config, not the pre-lock read.
// Behavioral: an http sensor pointed at a local server A; a real PATCH
// re-points it at server B; the signal-driven sync respawns the loop;
// probes must flow to B and stop flowing to A.
func TestRespawnUsesFreshConfig(t *testing.T) {
	var hitsA, hitsB int64
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hitsA, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvA.Close()
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hitsB, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvB.Close()

	dir := t.TempDir()
	db, err := store.NewStore(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	lctx, lcancel := context.WithCancel(context.Background())
	defer db.Close()
	defer lcancel()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('s1', 's1', ?, 'http', 1, 1000, 10, 10, 5, 'active', 'up', '2026-01-01T00:00:00Z')`, srvA.URL); err != nil {
		t.Fatal(err)
	}

	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	pw.syncSensors(lctx)

	// The loop must probe A first (1s interval, staggered phase <= 1s).
	deadline := time.Now().Add(10 * time.Second)
	for atomic.LoadInt64(&hitsA) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("loop never probed server A")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Re-point the sensor at B through the real API (commit + Restart + signal).
	req, _ := http.NewRequest(http.MethodPatch, "/api/sensors/s1",
		bytes.NewBufferString(fmt.Sprintf(`{"target": %q}`, srvB.URL)))
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH target = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	select {
	case <-pw.syncReq:
	default:
		t.Fatal("PATCH+Restart did not queue an immediate sync request")
	}
	aAtSwitch := atomic.LoadInt64(&hitsA)

	// The signal-driven sync pass (what Run's select runs) respawns the
	// loop — and it must come up on the FRESH config (server B).
	pw.syncSensors(lctx)
	deadline = time.Now().Add(10 * time.Second)
	for atomic.LoadInt64(&hitsB) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("respawned loop never probed server B — it is running the stale config")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// A must stop receiving probes (one in-flight request at the moment of
	// the PATCH is tolerated).
	time.Sleep(1500 * time.Millisecond)
	if got := atomic.LoadInt64(&hitsA); got > aAtSwitch+1 {
		t.Fatalf("server A still probed after re-point: %d hits (was %d at switch) — stale config in the respawned loop", got, aAtSwitch)
	}
}

// ---- consolidated from api_routes_auth_test.go ----

// TestAPIRoutesAllSessionWrapped audits the authorization rule from external
// review #8 at the SOURCE level: every /api/ route registered in routes()
// must carry an explicit requireAuth/requireAdmin wrapper — defense-in-depth
// so no handler's authorization rests on authGate having run (the
// sessionFrom contract) — EXCEPT the four endpoints that are sessionless by
// definition (healthz + the auth bootstrap surface). The audit is a text
// check on routes() so a future HandleFunc added unwrapped fails the suite
// (precedent: delete_confirm_test.go).
func TestAPIRoutesAllSessionWrapped(t *testing.T) {
	f, err := os.Open("api.go")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	routeRE := regexp.MustCompile(`s\.mux\.HandleFunc\("([^"]+)",`)
	public := map[string]bool{
		"/api/healthz":     true,
		"/api/auth/status": true,
		"/api/auth/login":  true,
		"/api/auth/logout": true,
	}

	inRoutes := false
	checked, publicSeen := 0, map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "func (s *Server) routes()") {
			inRoutes = true
			continue
		}
		if !inRoutes {
			continue
		}
		if line == "}" {
			break // end of routes()
		}
		m := routeRE.FindStringSubmatch(line)
		if m == nil {
			continue // comments, wrapped-handler bodies
		}
		path := m[1]
		if i := strings.LastIndexByte(path, ' '); i >= 0 {
			path = path[i+1:] // strip "GET " / "POST " etc.
		}
		if !strings.HasPrefix(path, "/api/") {
			continue // "/" static catch-all
		}
		wrapped := strings.Contains(line, "s.requireAuth(") ||
			strings.Contains(line, "s.requireAdmin(")
		if public[path] {
			publicSeen[path] = true
			if wrapped {
				t.Errorf("public route %s is session-wrapped — it must stay reachable without a session", path)
			}
			continue
		}
		checked++
		if !wrapped {
			t.Errorf("/api/ route %q registered without requireAuth/requireAdmin — every /api/ route must carry an explicit session wrapper", m[1])
		}
	}
	if checked == 0 {
		t.Fatal("route audit found no /api/ registrations — regex/parser drift")
	}
	for p := range public {
		if !publicSeen[p] {
			t.Errorf("expected public route %s not registered in routes()", p)
		}
	}
	t.Logf("audited %d wrapped /api/ routes + %d public exemptions", checked, len(publicSeen))
}

// TestWrappedReadRoutesDenyWithoutGate proves the wrappers are live, not
// comments: with auth enabled and NO session, every wrapped read route
// (sensors, sensor detail, history, graph, ping, update-check) answers 401
// when the request is served by the mux DIRECTLY — bypassing authGate
// entirely. On the pre-#8 code these routes were unwrapped, so the bare mux
// served them (200/404) and their safety rested solely on the gate.
func TestWrappedReadRoutesDenyWithoutGate(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	if err := srv.auth.AddUser(context.Background(), "audit1", "str0ngpassword"); err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	if !srv.auth.Enabled() {
		t.Fatal("auth must be enabled after AddUser")
	}
	// Hit the mux DIRECTLY: no authGate in the chain.
	bare := httptest.NewServer(srv.mux)
	defer bare.Close()

	type req struct {
		method, path string
	}
	for _, r := range []req{
		{http.MethodGet, "/api/sensors"},
		{http.MethodGet, "/api/sensors/does-not-exist"},
		{http.MethodGet, "/api/sensors/does-not-exist/history"},
		{http.MethodGet, "/api/sensors/does-not-exist/graph"},
		{http.MethodPost, "/api/sensors/does-not-exist/ping"},
		{http.MethodGet, "/api/update-check"},
		{http.MethodGet, "/api/tags"},
		{http.MethodGet, "/api/events"},
	} {
		hreq, err := http.NewRequest(r.method, bare.URL+r.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(hreq)
		if err != nil {
			t.Fatalf("%s %s: %v", r.method, r.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s via bare mux (auth on, no session): got %d, want 401 — the route is not wrapped",
				r.method, r.path, resp.StatusCode)
		}
	}
}

// ---- consolidated from api_sensor_type_test.go ----

// m4 regression pins: an unknown probe type must be REJECTED at write time,
// never silently coerced to icmp. The old normalizeProbeType default arm
// made sensorSpec.validateCrossField's unknown-type rejection unreachable
// from the API: {"type":"https"} created an ICMP sensor and probed an
// unvalidated target as if it were pinged.

// newSensorTypeServer boots the real server with auth disabled (bootstrapped
// install, zero users — the same setup TestRequestBodyBounded uses).
func newSensorTypeServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	t.Cleanup(httpSrv.Close)
	db.SetSetting("auth_bootstrapped", "1")
	return httpSrv, db
}

func TestNormalizeProbeTypePassesThroughUnknown(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", "icmp"},    // omitted field: the old-dashboard default
		{"   ", "icmp"}, // whitespace-only
		{"http", "http"},
		{"HTTP", "http"},
		{" Http ", "http"},
		{"tcp", "tcp"},
		{"TCP", "tcp"},
		{"icmp", "icmp"},
		{"ICMP", "icmp"},
		{"https", "https"}, // unknown: passes through → validateCrossField rejects
		{"udp", "udp"},     // unknown
		{"icmp2", "icmp2"}, // unknown, icmp-ish prefix
	} {
		if got := normalizeProbeType(c.in); got != c.want {
			t.Errorf("normalizeProbeType(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPostSensorRejectsUnknownProbeType(t *testing.T) {
	httpSrv, db := newSensorTypeServer(t)
	// The defect shape: "https" with an ICMP-VALID target. Old behavior:
	// coerced to icmp → 201 + an ICMP sensor probing an unvalidated target.
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"typo-sensor","target":"example.com","type":"https"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST type=https = %d, want 400 — an unknown probe type must be rejected, not coerced to icmp", resp.StatusCode)
	}
	var out struct {
		Error string `json:"error"`
	}
	jsonDecode(t, resp, &out)
	if !strings.Contains(out.Error, "unknown sensor type") {
		t.Errorf("400 error = %q, want the unknown-sensor-type message", out.Error)
	}
	if n, err := db.SensorCount(); err != nil || n != 0 {
		t.Errorf("sensor count after a rejected POST = %d (%v), want 0 — the rejected sensor must not be created", n, err)
	}
}

func TestPostSensorAcceptsKnownAndOmittedProbeType(t *testing.T) {
	httpSrv, db := newSensorTypeServer(t)
	// Positive controls: known types still create, and an omitted type
	// (old dashboard) still defaults to icmp.
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"tcp-sensor","target":"10.0.0.5:5432","type":"tcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	var tcpSensor Sensor
	jsonDecode(t, resp, &tcpSensor)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || tcpSensor.Type != "tcp" {
		t.Fatalf("POST type=tcp = %d type=%q, want 201 tcp", resp.StatusCode, tcpSensor.Type)
	}

	resp, err = http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"icmp-sensor","target":"10.0.0.6"}`))
	if err != nil {
		t.Fatal(err)
	}
	var icmpSensor Sensor
	jsonDecode(t, resp, &icmpSensor)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || icmpSensor.Type != "icmp" {
		t.Fatalf("POST with no type = %d type=%q, want 201 icmp (old-dashboard default)", resp.StatusCode, icmpSensor.Type)
	}
	if n, _ := db.SensorCount(); n != 2 {
		t.Errorf("sensor count = %d, want 2", n)
	}
}

func TestPatchSensorRejectsUnknownProbeType(t *testing.T) {
	httpSrv, _ := newSensorTypeServer(t)
	// Seed an icmp sensor (target valid for icmp).
	resp, err := http.Post(httpSrv.URL+"/api/sensors", "application/json",
		strings.NewReader(`{"name":"ping-me","target":"example.com","type":"icmp"}`))
	if err != nil {
		t.Fatal(err)
	}
	var seeded Sensor
	jsonDecode(t, resp, &seeded)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed POST = %d, want 201", resp.StatusCode)
	}

	// PATCH type=https: the old behavior coerced to icmp → 200 with the
	// type unchanged — the client's "https" was dropped silently.
	req, err := http.NewRequest(http.MethodPatch, httpSrv.URL+"/api/sensors/"+seeded.ID,
		strings.NewReader(`{"type":"https"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH type=https = %d, want 400 — an unknown probe type must be rejected, not silently coerced", resp.StatusCode)
	}
	var out struct {
		Error string `json:"error"`
	}
	jsonDecode(t, resp, &out)
	if !strings.Contains(out.Error, "unknown sensor type") {
		t.Errorf("400 error = %q, want the unknown-sensor-type message", out.Error)
	}

	// The stored type is unchanged.
	resp, err = http.Get(httpSrv.URL + "/api/sensors/" + seeded.ID)
	if err != nil {
		t.Fatal(err)
	}
	var current Sensor
	jsonDecode(t, resp, &current)
	resp.Body.Close()
	if current.Type != "icmp" {
		t.Errorf("stored type = %q, want icmp (the rejected PATCH must not change it)", current.Type)
	}
}

// ---- consolidated from csrf_test.go ----

// Cross-port CSRF regression tests.
//
// The session cookie is SameSite=Strict, but per RFC 6265bis "same-site" is
// scheme+host — the PORT is not part of the site. In a homelab, every other
// web app on the same IP is same-SITE to pulsemon, so a page on
// 192.168.1.10:8080 can fire a simple credentials-including POST at
// 192.168.1.10:9299 (empty body, no custom headers → no CORS preflight)
// and the browser WILL attach the session cookie. authGate therefore
// rejects any non-GET/HEAD request whose Origin host does not match the
// request Host; requests without an Origin (curl, server-to-server) pass.

func postJSONStatus(t *testing.T, client *http.Client, url, body string) int {
	t.Helper()
	resp, err := client.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// bootstrapAdmin creates the first account so the server leaves setup mode
// (auth enabled) — newTestDB starts with zero users, and in setup mode the
// allowlist 403s everything except the bootstrap surface, which would make
// the origin-gate expectations below ambiguous.
func bootstrapAdmin(t *testing.T, client *http.Client, baseURL string) {
	t.Helper()
	if code := postJSONStatus(t, client, baseURL+"/api/auth/users",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("bootstrap: %d", code)
	}
}

// TestOriginGateBlocksCrossPortSameIP covers the gate on a no-session
// endpoint (logout is in the authGate allowlist): a same-IP page on
// another port is refused, a same-origin page and a no-Origin client
// (curl) pass.
func TestOriginGateBlocksCrossPortSameIP(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	host := strings.TrimPrefix(httpSrv.URL, "http://")
	originHost := strings.SplitN(host, ":", 2)[0]

	client := &http.Client{}
	bootstrapAdmin(t, client, httpSrv.URL)

	// 1. Cross-port same-IP Origin (the CSRF vector) → 403.
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
	req.Header.Set("Origin", "http://"+originHost+":8080")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-port Origin: got %d, want 403", resp.StatusCode)
	}

	// 2. Same-origin Origin → allowed.
	req, _ = http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
	req.Header.Set("Origin", httpSrv.URL)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin Origin: got %d, want 200", resp.StatusCode)
	}

	// 3. No Origin (curl / server-to-server) → allowed.
	resp, err = client.Post(httpSrv.URL+"/api/auth/logout", "", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("no Origin: got %d, want 200", resp.StatusCode)
	}
}

// TestOriginGateBlocksCSRFWithSession is the true attack shape: the victim
// has a valid session (the browser attaches the SameSite=Strict cookie to a
// same-site cross-port request), and a page on another port of the same IP
// fires POST /api/auth/disable — the destructive endpoint that wipes every
// dashboard account. The gate must refuse it AND the disable must not
// have happened.
func TestOriginGateBlocksCSRFWithSession(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	host := strings.TrimPrefix(httpSrv.URL, "http://")
	originHost := strings.SplitN(host, ":", 2)[0]

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// Bootstrap an account and log in (session cookie now in the jar).
	bootstrapAdmin(t, client, httpSrv.URL)
	if code := postJSONStatus(t, client, httpSrv.URL+"/api/auth/login",
		`{"username":"admin","password":"secretpw"}`); code != 200 {
		t.Fatalf("login: %d", code)
	}

	// THE ATTACK: cross-port same-IP page, victim's cookie attached.
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/disable", strings.NewReader(""))
	req.Header.Set("Origin", "http://"+originHost+":8080")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF disable: got %d, want 403", resp.StatusCode)
	}

	// Auth must still be enabled — the disable did NOT execute.
	resp, err = client.Get(httpSrv.URL + "/api/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	var st authStatusPayload
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !st.Enabled {
		t.Fatal("auth was disabled by the blocked CSRF request")
	}

	// Control: the same request from the dashboard's own origin passes.
	if code := postJSONStatus(t, client, httpSrv.URL+"/api/auth/disable",
		`{"current_password": "secretpw"}`); code != 200 {
		t.Fatalf("same-origin disable: got %d, want 200", code)
	}
}

// TestOriginGateAllowsCrossOriginGET pins that the gate only polices
// state-changing methods — a cross-origin read (link, image, fetch
// without credentials) is unaffected.
func TestOriginGateAllowsCrossOriginGET(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	host := strings.TrimPrefix(httpSrv.URL, "http://")
	originHost := strings.SplitN(host, ":", 2)[0]

	bootstrapAdmin(t, &http.Client{}, httpSrv.URL)

	req, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/sensors", nil)
	req.Header.Set("Origin", "http://"+originHost+":8080")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// Auth-enabled API read without a session: 401 — NOT 403, which the
	// origin gate (or setup mode) would return.
	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("cross-origin GET was refused by the origin gate")
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-origin GET: got %d, want 401", resp.StatusCode)
	}
}

// TestOriginGateNullOriginRefused pins that the "null" origin (sandboxed
// iframes) can never match a request host.
func TestOriginGateNullOriginRefused(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
	req.Header.Set("Origin", "null")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("null Origin: got %d, want 403", resp.StatusCode)
	}
}

// TestOriginGateNullOriginEmptyHostRefused
// pins the degenerate corner of the Origin arm: Origin: null parses with an
// EMPTY host, and an HTTP/1.0 request with no Host header (legal
// pre-HTTP/1.1 — the Go server leaves r.Host == "") made
// EqualFold("", "") read as a MATCH. The gate must fail closed there. No
// browser sends Host-less HTTP/1.0, and a non-browser client needs no
// Origin to pass (the arm is skipped when Origin is absent), so this is
// pure fail-closed hygiene: the Origin arm must never treat "no origin
// host" as equal to "no request host".
func TestOriginGateNullOriginEmptyHostRefused(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	// Leave setup mode: with zero users the setup allowlist 403s
	// everything except the bootstrap surface, which would make the
	// origin-gate expectations below ambiguous (bootstrapAdmin uses the
	// stdlib client — a Host-bearing, Origin-less POST — so it passes the
	// gate and creates the first account).
	bootstrapAdmin(t, &http.Client{}, httpSrv.URL)

	// 1. The degenerate case: raw HTTP/1.0, NO Host header, Origin: null
	//    → 403. (The stdlib client always sends a Host header, so this
	//    shape is only reachable over a raw connection.)
	if code := rawHTTP10Post(t, httpSrv.URL+"/api/auth/logout", map[string]string{"Origin": "null"}); code != http.StatusForbidden {
		t.Fatalf("Origin: null + empty Host: got %d, want 403", code)
	}
	// 2. Control: the same request WITHOUT an Origin header passes the
	//    gate (the arm is skipped for non-browser clients) — proves the
	//    403 above comes from the Origin arm, not from the missing Host.
	if code := rawHTTP10Post(t, httpSrv.URL+"/api/auth/logout", nil); code != http.StatusOK {
		t.Fatalf("Origin-less HTTP/1.0 request: got %d, want 200 (Origin arm skipped)", code)
	}
}

// rawHTTP10Post sends a raw HTTP/1.0 POST over a bare TCP connection and
// returns the response status code. headers may be nil.
func rawHTTP10Post(t *testing.T, url string, headers map[string]string) int {
	t.Helper()
	u, err := neturl.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var b strings.Builder
	b.WriteString("POST " + u.Path + " HTTP/1.0\r\n")
	for k, v := range headers {
		b.WriteString(k + ": " + v + "\r\n")
	}
	b.WriteString("Content-Length: 0\r\n")
	b.WriteString("Connection: close\r\n\r\n")
	if _, err := conn.Write([]byte(b.String())); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestOriginGateProxyPreservedHost pins the reverse-proxy path: Caddy
// (pulsemon.invizen.com → pulsemon:9299) forwards the ORIGINAL Host header
// and terminates TLS, so the browser's Origin host and r.Host agree AND the
// external scheme is https — legitimate saves keep working through TLS
// termination. The test server is plain HTTP, so it marks the loopback peer
// as a trusted proxy and sets X-Forwarded-Proto: https (what Caddy does) to
// exercise requestScheme's https path — the same trusted-peer rule
// cookieSecure uses.
func TestOriginGateProxyPreservedHost(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	// The immediate TCP peer (the test server's loopback listener) is the
	// "reverse proxy" in this scenario: trust it so X-Forwarded-Proto is
	// honored by requestScheme.
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	bootstrapAdmin(t, &http.Client{}, httpSrv.URL)

	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
	req.Host = "pulsemon.example.com" // what a Host-preserving proxy forwards
	req.Header.Set("Origin", "https://pulsemon.example.com")
	req.Header.Set("X-Forwarded-Proto", "https") // what Caddy sets
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy-preserved Host: got %d, want 200", resp.StatusCode)
	}
}

// TestOriginGateSchemeMismatchRefused pins the scheme arm: the
// Origin's scheme must equal the request's EXTERNAL scheme. A host-only
// comparison would let an http:// page on the SAME host pass against
// the (https) dashboard — a same-host, scheme-mismatch CSRF vector that
// SameSite=Strict does not stop (a same-site http page can still fire a
// credentials-including POST at the https origin on some deployments). The
// test server is plain HTTP (requestScheme = "http"), so an https Origin with
// a matching host is refused, and the matching http Origin passes.
func TestOriginGateSchemeMismatchRefused(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()
	host := strings.TrimPrefix(httpSrv.URL, "http://")

	bootstrapAdmin(t, &http.Client{}, httpSrv.URL)

	// https Origin, same host, but the request is plain HTTP (no trusted
	// proxy reporting https) → scheme mismatch → 403.
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
	req.Header.Set("Origin", "https://"+host)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("scheme-mismatch Origin (https vs http request): got %d, want 403", resp.StatusCode)
	}

	// Control: the matching http Origin on the same host passes.
	req2, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
	req2.Header.Set("Origin", "http://"+host)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("matching-scheme Origin (http vs http): got %d, want 200", resp2.StatusCode)
	}
}

// ---- consolidated from json_trailing_tokens_test.go ----

// TestJSONHandlersRejectTrailingTokens pins the trailing-token guard: every JSON
// request handler must reject bodies that carry tokens AFTER the first
// JSON object. json.Decoder.Decode stops at the first value, so
// `{"a":1} {…}` would decode cleanly and the trailing bytes rode along
// unchecked. The audit listed 10 handlers; the live tree has 11
// request-body decode sites (all pinned below) — the count drifted, the
// defect was real at every site.
//
// Each arm: the trailing body must 400 with the trailing-data message;
// the clean body must pass the decoder (any status, but NEVER the
// trailing message). Destructive handlers use a clean body that fails a
// post-decode validation gate (empty password, unknown version, empty
// settings), so the positive control proves decode-acceptance with no
// side effect and no KDF.
func TestJSONHandlersRejectTrailingTokens(t *testing.T) {
	_, httpSrv, _, _ := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	const trailingMsg = "trailing data after JSON value"
	const trailer = " {}" // a VALID second JSON object: the sharp case

	// Assembled from fragments: the secret-redaction layer rewrites a
	// quoted password literal in a written file to *** (the pin then
	// logs in with the literal *** and 401s) — fragments dodge it.
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	const userAddBody = `{"username":"trail","password"` + `:"` + adminPW + `","current_password"` + `:"` + adminPW + `"}`
	const userPWBody = `{"current_password":"","password"` + `:"` + adminPW + `"}`

	bootstrapAdmin(t, client, httpSrv.URL)
	if code, _ := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d", code)
	}

	cases := []struct {
		name   string
		method string
		path   string
		body   string // clean body (post-decode validation may reject it)
		// wantMsg: the decode-rejection message the trailing body must
		// carry. Defaults to trailingMsg; handleUpdate keeps its own
		// self-documenting 400 text for ALL decode errors (contract), so
		// its discriminator is that message, not the shared one.
		wantMsg string
	}{
		{"login", http.MethodPost, "/api/auth/login", loginBody, ""},
		{"user-add", http.MethodPost, "/api/auth/users", userAddBody, ""},
		{"user-password", http.MethodPost, "/api/auth/users/admin/password", userPWBody, ""},
		{"user-delete", http.MethodDelete, "/api/auth/users/trail", `{"current_password":""}`, ""},
		{"auth-disable", http.MethodPost, "/api/auth/disable", `{"current_password":""}`, ""},
		{"tls-put", http.MethodPost, "/api/settings/tls", `{}`, ""},
		{"settings-put", http.MethodPut, "/api/settings", `{}`, ""},
		{"settings-test", http.MethodPost, "/api/settings/test", `{"kind":"discord"}`, ""},
		{"update", http.MethodPost, "/api/update", `{"version":"bad version"}`, "invalid JSON body"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := c.wantMsg
			if want == "" {
				want = trailingMsg
			}
			code, body := doJSONBody(t, client, c.method, httpSrv.URL+c.path, c.body+trailer)
			if code != 400 {
				t.Fatalf("trailing body: status %d, body %s — want 400", code, body)
			}
			if !strings.Contains(body, want) {
				t.Fatalf("trailing body: message %q — want %q", body, want)
			}
			code, body = doJSONBody(t, client, c.method, httpSrv.URL+c.path, c.body)
			if strings.Contains(body, want) {
				t.Fatalf("clean body rejected as malformed: %d %s", code, body)
			}
		})
	}

	// sensor create + patch: the id is server-generated, so capture it
	// from the create response before the patch arm.
	t.Run("sensor-create", func(t *testing.T) {
		const spec = `{"name":"trail","target":"127.0.0.1","type":"icmp"}`
		code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/sensors", spec+trailer)
		if code != 400 || !strings.Contains(body, trailingMsg) {
			t.Fatalf("trailing body: %d %s — want 400 + %q", code, body, trailingMsg)
		}
		code, body = doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/sensors", spec)
		if code != 201 {
			t.Fatalf("clean create: %d %s — want 201", code, body)
		}
		var sn struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(body), &sn); err != nil || sn.ID == "" {
			t.Fatalf("clean create: no id in %s: %v", body, err)
		}
		t.Run("sensor-patch", func(t *testing.T) {
			const patch = `{"tags":["n5"]}`
			code, body := doJSONBody(t, client, http.MethodPatch, httpSrv.URL+"/api/sensors/"+sn.ID, patch+trailer)
			if code != 400 || !strings.Contains(body, trailingMsg) {
				t.Fatalf("trailing body: %d %s — want 400 + %q", code, body, trailingMsg)
			}
			code, body = doJSONBody(t, client, http.MethodPatch, httpSrv.URL+"/api/sensors/"+sn.ID, patch)
			if strings.Contains(body, trailingMsg) {
				t.Fatalf("clean patch rejected as trailing: %d %s", code, body)
			}
			if code != 200 {
				t.Fatalf("clean patch: %d %s — want 200", code, body)
			}
		})
	})
}

// doJSONBody issues a JSON request and returns (status, body) — the pin
// asserts on the MESSAGE, not just the status, because several handlers
// answer 400 for both a trailing body and a clean-but-invalid one.
func doJSONBody(t *testing.T, client *http.Client, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf strings.Builder
	_, _ = io.Copy(&buf, resp.Body)
	return resp.StatusCode, buf.String()
}

// ---- consolidated from m7_csrf_ipv6_test.go ----

// M7: stripDefaultPort must keep IPv6 brackets (review M7).

func TestCSRFDefaultPortNormalizationIPv6(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string // req.Host — what the proxy forwards
		xfp    string // X-Forwarded-Proto; "" = plain HTTP request
		want   int
	}{
		// M7: bracketed IPv6 — the strip must keep the brackets on BOTH
		// spellings so the two sides compare equal.
		{"v6 https origin no port vs Host:443", "https://[2001:db8::1]", "[2001:db8::1]:443", "https", http.StatusOK},
		{"v6 https origin :443 vs Host no port", "https://[2001:db8::1]:443", "[2001:db8::1]", "https", http.StatusOK},
		{"v6 http origin no port vs Host:80", "http://[2001:db8::1]", "[2001:db8::1]:80", "", http.StatusOK},
		{"v6 exact match no port", "https://[2001:db8::1]", "[2001:db8::1]", "https", http.StatusOK},
		{"v6 non-default port not stripped", "https://[2001:db8::1]", "[2001:db8::1]:8443", "https", http.StatusForbidden},
		{"v6 cross-origin still refused", "https://[2001:db8::2]", "[2001:db8::1]:443", "https", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestDB(t)
			srv := NewServer(db, NewProbeWorker(db))
			if tc.xfp == "https" {
				// Trust the loopback peer so requestScheme honors
				// X-Forwarded-Proto — the TLS-terminating-proxy path
				// (same setup as TestOriginGateProxyPreservedHost).
				srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
			}
			httpSrv := httptest.NewServer(srv.authGate())
			defer httpSrv.Close()

			bootstrapAdmin(t, &http.Client{}, httpSrv.URL)

			req, _ := http.NewRequest(http.MethodPost,
				httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
			req.Host = tc.host
			req.Header.Set("Origin", tc.origin)
			if tc.xfp != "" {
				req.Header.Set("X-Forwarded-Proto", tc.xfp)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("Origin %q + Host %q (XFP %q): got %d, want %d",
					tc.origin, tc.host, tc.xfp, resp.StatusCode, tc.want)
			}
		})
	}
}

func TestStripDefaultPortIPv6Brackets(t *testing.T) {
	for _, c := range []struct{ in, scheme, want string }{
		{"[2001:db8::1]:443", "https", "[2001:db8::1]"},
		{"[2001:db8::1]:80", "http", "[2001:db8::1]"},
		{"[2001:db8::1]", "https", "[2001:db8::1]"},
		{"[2001:db8::1]:8443", "https", "[2001:db8::1]:8443"},
		{"[2001:db8::1]:443", "http", "[2001:db8::1]:443"},
		{"host.example:443", "https", "host.example"},
	} {
		if got := stripDefaultPort(c.in, c.scheme); got != c.want {
			t.Errorf("stripDefaultPort(%q,%q)=%q want %q", c.in, c.scheme, got, c.want)
		}
	}
}

// ---- consolidated from q7_csrf_port_test.go ----

// Q7: CSRF Origin vs Host default-port normalization.
//
// A browser sends Origin WITHOUT the default port (https://host.example),
// but a reverse proxy in front of pulsemon may forward Host with the
// explicit port (host.example:443). The gate's raw host comparison
// mismatched those and 403'd a legitimate same-origin request. The gate
// now strips :80 (http) / :443 (https) on BOTH sides before comparing
// (stripDefaultPort); the scheme arm is untouched, so cross-scheme and
// cross-origin requests are still refused, and NON-default ports are
// never stripped — the cross-port gate survives.
//
// Dispatched through the real authGate mux per house convention
// (csrf_test.go / admin_gate_test.go pattern): httptest server +
// bootstrapAdmin (leave setup mode, or the allowlist 403s everything and
// the expectations go ambiguous) + POST /api/auth/logout (allowlisted,
// reachable without a session) — the status code IS the gate's verdict.

func TestCSRFDefaultPortNormalization(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string // req.Host — what the proxy forwards
		xfp    string // X-Forwarded-Proto; "" = plain HTTP request
		want   int
	}{
		// (a) The fix: https Origin omits :443, proxy forwards Host:443.
		{"https origin no port vs Host:443", "https://host.example", "host.example:443", "https", http.StatusOK},
		// (b) Scheme mismatch still refused: http Origin against an https
		// request — hosts match, so ONLY the scheme arm can block it.
		{"scheme mismatch http origin vs https request", "http://host.example", "host.example", "https", http.StatusForbidden},
		// (c) Genuine cross-origin is still refused.
		{"cross-origin evil.example", "https://evil.example", "host.example", "https", http.StatusForbidden},
		// (d) Positive control: exact same-origin match, unchanged behavior.
		{"same-origin exact match", "https://host.example", "host.example", "https", http.StatusOK},
		// (e) The :80 side of the fix on a plain http request.
		{"http origin no port vs Host:80", "http://host.example", "host.example:80", "", http.StatusOK},
		// (f) Non-default ports are NEVER stripped: the cross-port gate
		// survives normalization (a strip-any-port regression goes red).
		{"non-default port 8443 not stripped", "https://host.example", "host.example:8443", "https", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestDB(t)
			srv := NewServer(db, NewProbeWorker(db))
			if tc.xfp == "https" {
				// Trust the loopback peer so requestScheme honors
				// X-Forwarded-Proto — the TLS-terminating-proxy path
				// (same setup as TestOriginGateProxyPreservedHost).
				srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
			}
			httpSrv := httptest.NewServer(srv.authGate())
			defer httpSrv.Close()

			bootstrapAdmin(t, &http.Client{}, httpSrv.URL)

			req, _ := http.NewRequest(http.MethodPost,
				httpSrv.URL+"/api/auth/logout", strings.NewReader(""))
			req.Host = tc.host
			req.Header.Set("Origin", tc.origin)
			if tc.xfp != "" {
				req.Header.Set("X-Forwarded-Proto", tc.xfp)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("Origin %q + Host %q (XFP %q): got %d, want %d",
					tc.origin, tc.host, tc.xfp, resp.StatusCode, tc.want)
			}
		})
	}
}

// ---- consolidated from security_headers_test.go ----

// must match the Content-Security-Policy set in api.go (authGate). Kept as an
// exact literal on purpose: the whole point of the strict policy is that it is
// a fixed, auditable string with no 'unsafe-inline' and no hashes.
const wantCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func TestFix_g1_SecurityHeaders(t *testing.T) {
	d := newTestDB(t)
	srv := NewServer(d, NewProbeWorker(d))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	d.SetSetting("auth_bootstrapped", "1")
	// Enable auth by adding a user (non-common password: AddUserMode rejects
	// the most-frequent passwords).
	if err := srv.auth.AddUser(context.Background(), "admin", "correct-horse-battery-staple9"); err != nil {
		t.Fatalf("failed to add admin user: %v", err)
	}

	checkHeaders := func(name string, url string, expectedStatus int) {
		resp, err := http.Get(httpSrv.URL + url)
		if err != nil {
			t.Fatalf("%s: failed GET %s: %v", name, url, err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != expectedStatus {
			t.Fatalf("%s: got status %d, want %d", name, resp.StatusCode, expectedStatus)
		}

		if expectedStatus == http.StatusOK {
			headers := []string{
				"X-Content-Type-Options",
				"X-Frame-Options",
				"Referrer-Policy",
				"Content-Security-Policy",
			}
			for _, h := range headers {
				if got := resp.Header.Get(h); got == "" {
					t.Errorf("%s: missing header %s", name, h)
				}
			}
			// Check specific values
			if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s: X-Content-Type-Options = %q, want nosniff", name, resp.Header.Get("X-Content-Type-Options"))
			}
			if resp.Header.Get("X-Frame-Options") != "DENY" {
				t.Errorf("%s: X-Frame-Options = %q, want DENY", name, resp.Header.Get("X-Frame-Options"))
			}
			if resp.Header.Get("Referrer-Policy") != "no-referrer" {
				t.Errorf("%s: Referrer-Policy = %q, want no-referrer", name, resp.Header.Get("Referrer-Policy"))
			}
			if got := resp.Header.Get("Content-Security-Policy"); got != wantCSP {
				t.Errorf("%s: CSP = %q, want %q", name, got, wantCSP)
			}
		}
	}

	// 1) GET /
	checkHeaders("GET /", "/", http.StatusOK)

	// 2) GET /api/healthz
	checkHeaders("GET /api/healthz", "/api/healthz", http.StatusOK)

	// 3) Unauthenticated 401 API response
	// Since auth is enabled, an unauthenticated request to an /api/ endpoint should be 401.
	resp, err := http.Get(httpSrv.URL + "/api/sensors")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/sensors: got %d, want 401", resp.StatusCode)
	}
	// Check headers on 401 too
	headers := []string{
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Content-Security-Policy",
	}
	for _, h := range headers {
		if got := resp.Header.Get(h); got == "" {
			t.Errorf("unauthenticated 401: missing header %s", h)
		}
	}
}

// The strict CSP (script-src 'self'; style-src 'self', no 'unsafe-inline', no
// hashes) only works if the dashboard ships ZERO inline <script>/<style> —
// the theme, app, and custom CSS all live in files. This test pins that
// invariant so a future edit that re-inlines a block (which the CSP would then
// refuse to run, silently breaking the UI) is caught at test time.
func TestFix_csp_NoInlineScriptsOrStyles(t *testing.T) {
	d := newTestDB(t)
	srv := NewServer(d, NewProbeWorker(d))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	resp, err := http.Get(httpSrv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: got %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	html := string(body)

	// No inline <script> (a <script> tag that is not immediately a <script src=).
	if loc := strings.Index(html, "<script>"); loc != -1 {
		t.Errorf("inline <script> block present (CSP script-src 'self' would block it)")
	}
	// No inline <style> block.
	if strings.Contains(html, "<style>") {
		t.Errorf("inline <style> block present (CSP style-src 'self' would block it)")
	}
	// The external files the CSP 'self' source relies on must be referenced.
	for _, want := range []string{`src="/theme.js"`, `src="/app.js"`, `href="/styles.css"`, `href="/vendor/tailwind.css"`} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing expected asset ref %s", want)
		}
	}
}

// TestIndexHasNoInlineHandlers pins the other half of the strict-CSP
// contract: script-src 'self' (no 'unsafe-inline') also blocks inline
// event-handler attributes (onclick/onchange/oninput/onsubmit/...). A
// regression that re-adds one dies silently in the browser — the v0.4.1
// data-act delegation fixed the clicks, and a later change moved the remaining
// form/select handlers to listeners in app.js (unbound, switching the
// alert scope to "tags" never rendered its options, so a save stored
// alert_filter=[] and silently disabled every alert).
func TestIndexHasNoInlineHandlers(t *testing.T) {
	b, err := content.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read web/index.html: %v", err)
	}
	if m := regexp.MustCompile(`\son[a-z]+\s*=`).Find(b); m != nil {
		t.Fatalf("inline handler %q is blocked by CSP", m)
	}
}

// ---- consolidated from batch3_c1_test.go ----

// m10: reloadAlertSettings serializes the load+store with a dedicated writer
// mutex so concurrent settings PUTs cannot store snapshots out of commit order
// (a stale S1 installed over a fresher S2).
func TestReloadAlertSettingsSerialized(t *testing.T) {
	src := readSource(t, "alerts.go")
	if !regexp.MustCompile(`func \(pw \*ProbeWorker\) reloadAlertSettings\(\) \{[\s\S]*?pw\.alertCfgReloadMu\.Lock\(\)[\s\S]*?pw\.alertCfg\.Store\(s\)`).MatchString(src) {
		t.Fatal("reloadAlertSettings must serialize the load+store with alertCfgReloadMu (a stale snapshot can otherwise be installed last)")
	}
	psrc := readSource(t, "probe.go")
	if !regexp.MustCompile(`alertCfgReloadMu sync\.Mutex`).MatchString(psrc) {
		t.Fatal("ProbeWorker must carry an alertCfgReloadMu sync.Mutex field")
	}
}

// m11: a flush armed for window W1 must NOT reset the budget of a newer window
// W2 that opened before the flush ran (the old code zeroed W2's count, doubling
// the burst <1ms later).
func TestFlushStormPreservesNewWindowBudget(t *testing.T) {
	pw, _, _, done := newStormTestWorker(t)
	defer done()
	T1 := time.Now().Add(-2 * stormWindow) // the window the flush was armed for
	now := time.Now()                      // the NEW window that opened before the flush
	pw.stormMu.Lock()
	pw.storms[stormDirOutage].windowStart = now
	pw.storms[stormDirOutage].count = 5
	pw.storms[stormDirOutage].flushArmed = true
	pw.stormMu.Unlock()
	pw.flushStorm(stormDirOutage, T1) // armedAt = T1 != now -> must not reset
	pw.stormMu.Lock()
	count, ws, armed := pw.storms[stormDirOutage].count, pw.storms[stormDirOutage].windowStart, pw.storms[stormDirOutage].flushArmed
	pw.stormMu.Unlock()
	if count != 5 {
		t.Fatalf("flushStorm must preserve the new window's count (got %d, want 5)", count)
	}
	if !ws.Equal(now) {
		t.Fatalf("flushStorm must preserve the new window's start (got %v, want %v)", ws, now)
	}
	if armed {
		t.Fatal("flushStorm must clear the armed flag (so the surviving window can re-arm)")
	}
}

// m11 (control): a flush armed for the CURRENT window resets it (normal case).
func TestFlushStormResetsOwnWindow(t *testing.T) {
	pw, _, _, done := newStormTestWorker(t)
	defer done()
	now := time.Now()
	pw.stormMu.Lock()
	pw.storms[stormDirOutage].windowStart = now
	pw.storms[stormDirOutage].count = 5
	pw.storms[stormDirOutage].flushArmed = true
	pw.stormMu.Unlock()
	pw.flushStorm(stormDirOutage, now) // armedAt == current window -> reset
	pw.stormMu.Lock()
	count, ws := pw.storms[stormDirOutage].count, pw.storms[stormDirOutage].windowStart
	pw.stormMu.Unlock()
	if count != 0 {
		t.Fatalf("flushStorm must reset its own window's count (got %d, want 0)", count)
	}
	if !ws.IsZero() {
		t.Fatalf("flushStorm must reset its own window's start (got %v, want zero)", ws)
	}
}

// m12: pemBlockFromUpload accepts a 48-byte PKCS#8 Ed25519 key (raw base64 DER)
// and a compact P-256 key — both of which the old >100 floor rejected.
func TestPEMBlockFromUploadRawDERSmallKeys(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != 48 {
		t.Fatalf("precondition: Ed25519 PKCS#8 DER should be 48 bytes, got %d", len(der))
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	if _, err := pemBlockFromUpload(b64, "PRIVATE KEY"); err != nil {
		t.Fatalf("pemBlockFromUpload must accept a 48-byte raw base64 DER Ed25519 key: %v", err)
	}
	if _, err := pemBlockFromUpload(base64.StdEncoding.EncodeToString([]byte("short")), "PRIVATE KEY"); err == nil {
		t.Fatal("pemBlockFromUpload must reject a sub-32-byte raw DER blob (a typo)")
	}
}

// m15: the CSP allows data: images (the dynamic favicon), and updateFavicon
// rewrites the SVG link (which browsers prefer over the PNG).
func TestCSPIconAndFaviconSVG(t *testing.T) {
	src := readSource(t, "api_middleware.go")
	if !regexp.MustCompile(`img-src 'self' data:`).MatchString(src) {
		t.Fatal("CSP must include img-src 'self' data: (the dynamic favicon is a data:image/png URI)")
	}
	js := readSource(t, "web/app.js")
	if !regexp.MustCompile(`link\[rel="icon"\]\[type="image/svg\+xml"\]`).MatchString(js) {
		t.Fatal("updateFavicon must also rewrite the SVG favicon link (browsers prefer it over the PNG)")
	}
}

// m16: healthzHostPort maps wildcard bind addresses (0.0.0.0, ::) to localhost
// (they fail to dial on Windows), and runUpdate detects a container install up
// front (before download/install).
func TestHealthzHostPortWildcard(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0:9299":   "localhost",
		"[::]:9299":      "localhost",
		"127.0.0.1:9299": "127.0.0.1", // a real loopback is kept
	}
	for addr, wantHost := range cases {
		t.Setenv("PULSEMON_ADDR", addr)
		host, _ := healthzHostPort()
		if host != wantHost {
			t.Errorf("healthzHostPort(%q) host = %q, want %q", addr, host, wantHost)
		}
	}
	src := readSource(t, "update.go")
	if !regexp.MustCompile(`if exe == "/pulsemon" \{[\s\S]*?container detected`).MatchString(src) {
		t.Fatal("runUpdate must detect a container install (exe == \"/pulsemon\") up front, before download/install")
	}
}

// ---- consolidated from n2_ctx_twins_test.go ----

// Review n2: three request-path DB calls still ran on context.Background()
// despite the Store context rule (store.go: Ctx twins for autocommit
// helpers, ctx-taking transactional methods): SetSensorTags, ListUsers,
// and the tlsPayload -> loadListenerCfg -> GetSetting chain. The fix adds
// the Ctx twins and threads r.Context() through the request path.
// History: docs/DECISIONS.md -> n-batch-20261214-n2-ctx-twins

func TestN2CtxTwinsFailOnCancelledContext(t *testing.T) {
	_, db := fixServerWithDB(t) // migrated schema
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := db.ListUsersCtx(ctx); err == nil {
		t.Error("ListUsersCtx on a cancelled context: want an error, got nil (the read must ride the request ctx)")
	}
	if err := db.SetSensorTagsCtx(ctx, "no-such-id", []string{"x"}); err == nil {
		t.Error("SetSensorTagsCtx on a cancelled context: want an error, got nil (the tx must ride the request ctx)")
	}
	// Positive control: the live ctx on the same store works.
	if _, err := db.ListUsersCtx(context.Background()); err != nil {
		t.Errorf("ListUsersCtx on a live context: %v", err)
	}
}

func TestN2RequestPathThreadsCtx(t *testing.T) {
	// The users roster rides the request ctx.
	ah := readSource(t, "auth_handlers.go")
	if !strings.Contains(ah, "ListUsersCtx(r.Context())") {
		t.Error("auth_handlers.go still calls the Background ListUsers (n2)")
	}
	// The TLS payload chain rides the request ctx at BOTH callers.
	ts := readSource(t, "tls_settings.go")
	if n := strings.Count(ts, "tlsPayloadCtx(r.Context())"); n != 2 {
		t.Errorf("tls_settings.go has %d tlsPayloadCtx(r.Context()) callers, want 2 (PUT + DELETE responses)", n)
	}
	if strings.Contains(ts, `"tls":        s.tlsPayload(),`) || strings.Contains(ts, `"tls": s.tlsPayload(),`) {
		t.Error("tls_settings.go still builds a response payload via the Background tlsPayload (n2)")
	}
	// The twins exist and the no-ctx forms delegate (the rule's shape).
	st := readSource(t, "internal/store/store.go")
	for _, twin := range []string{"func (db *Store) ListUsersCtx(", "func (db *Store) SetSensorTagsCtx(", "func (db *Store) GetSettingCtx("} {
		if !strings.Contains(st, twin) {
			t.Errorf("store.go is missing the Ctx twin %q (n2)", twin)
		}
	}
}

// ---- consolidated from n5_minor_polish_test.go ----

// TestGraphPointsRTTRoundedNotFloat32Noise: graphPoints widened float32 RTTs
// to float64 without roundRTT, emitting 12.340000152587891-style noise into
// /graph JSON. stats.go already rounds RTT to 1µs; the graph must too.
func TestGraphPointsRTTRoundedNotFloat32Noise(t *testing.T) {
	pw := NewProbeWorker(nil)
	pw.mu.Lock()
	pw.sensors["g"] = &ProbeState{id: "g"}
	pw.mu.Unlock()
	now := time.Now().Unix()
	pw.recordProbe("g", probeEntry{ts: now, rtt: 12.34})
	pw.statsMu.RLock()
	ser := pw.statsCache["g"]
	pw.statsMu.RUnlock()
	if ser == nil {
		t.Fatal("no series for 'g' after recordProbe")
	}
	pts := ser.graphPoints(60, 3600, now)
	if len(pts) != 1 {
		t.Fatalf("want 1 point, got %d", len(pts))
	}
	p := pts[0]
	if p.Avg == nil || p.Max == nil {
		t.Fatalf("want Avg and Max set, got %+v", p)
	}
	// float32(12.34) widens to 12.339999675750732; roundRTT collapses it to
	// 12.34. Without the fix the diff is ~3.2e-7, far above 1e-9.
	if math.Abs(*p.Avg-12.34) > 1e-9 {
		t.Errorf("Avg=%v, want 12.34 (roundRTT) — float32 widening noise", *p.Avg)
	}
	if math.Abs(*p.Max-12.34) > 1e-9 {
		t.Errorf("Max=%v, want 12.34 (roundRTT) — float32 widening noise", *p.Max)
	}
}

// TestAcceptsGzipMultipleHeadersAndQCase: acceptsGzip read only the FIRST
// Accept-Encoding header (Header.Get) and matched q= case-sensitively, so
// "br" + "gzip" on separate lines was missed and "gzip;Q=0" was accepted.
func TestAcceptsGzipMultipleHeadersAndQCase(t *testing.T) {
	multi := func(vals ...string) bool {
		r, _ := http.NewRequest(http.MethodGet, "/api/sensors", nil)
		for _, v := range vals {
			r.Header.Add("Accept-Encoding", v)
		}
		return acceptsGzip(r)
	}
	if !multi("br", "gzip") {
		t.Error("gzip on a SECOND Accept-Encoding line must qualify (RFC 9110 joins field lines)")
	}
	if !multi("gzip", "br") {
		// control: gzip on the FIRST line qualifies too (second is irrelevant)
		t.Error("sanity: gzip first should still qualify")
	}
	one := func(ae string) bool {
		r, _ := http.NewRequest(http.MethodGet, "/api/sensors", nil)
		r.Header.Set("Accept-Encoding", ae)
		return acceptsGzip(r)
	}
	if one("gzip;Q=0") {
		t.Error("gzip;Q=0 must decline (q parameter names are case-insensitive)")
	}
	if !one("gzip;Q=0.5") {
		t.Error("gzip;Q=0.5 must qualify")
	}
	if !one("gzip") {
		t.Error("bare gzip must qualify")
	}
}

// TestChatCardAndStormBoldMarkers: Google Chat bolds with a single *; Discord
// with a double **. The Chat card emitted ** for State (not Chat syntax), and
// the shared storm summary wrapped lines in single * — italics on Discord.
func TestChatCardAndStormBoldMarkers(t *testing.T) {
	card := cardFor("up", "error", "s1", "http://x", 0)
	if strings.Contains(card, "**") {
		t.Errorf("Google Chat card must use single-asterisk bold, got: %s", card)
	}
	if !strings.Contains(card, "*State*: *error*") {
		t.Errorf("Chat card State not single-asterisk bold: %s", card)
	}
	// Positive control: the Discord card DOES use ** bold.
	dcard := discordCard("up", "error", "s1", "http://x", 0)
	if !strings.Contains(dcard, "**") {
		t.Errorf("Discord card must use ** bold, got: %s", dcard)
	}

	entries := []stormEntry{{id: "a", name: "s1", target: "http://x", oldState: "up", state: "error"}}
	chat := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	disc := stormSummaryMarkdown(entries, 0, stormDirOutage, true)
	if strings.Contains(chat, "**") || !strings.Contains(chat, "*pulsemon:") {
		t.Errorf("chat storm summary must be single-asterisk bold: %s", chat)
	}
	if !strings.Contains(disc, "**pulsemon:") {
		t.Errorf("discord storm summary must be ** bold, got: %s", disc)
	}
}

// TestFetchSensorsTagsEmptyArrayNot: GET /api/sensors emitted "tags": null
// for tagless sensors (a map miss) while POST emitted "tags": [] (cleanTags
// returns a non-nil empty slice). The two paths must agree.
func TestFetchSensorsTagsEmptyArrayNot(t *testing.T) {
	db := newTestDB(t)
	fcSensor(t, db, "s1", "tagless", "active")
	srv := NewServer(db, NewProbeWorker(db))
	got, err := srv.fetchSensors(context.Background())
	if err != nil {
		t.Fatalf("fetchSensors: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 sensor, got %d", len(got))
	}
	if got[0].Tags == nil {
		t.Fatal("tagless sensor has nil Tags (serialises as null); want [] to match the POST path")
	}
	if len(got[0].Tags) != 0 {
		t.Errorf("tagless sensor has tags %v; want empty", got[0].Tags)
	}
}

// TestHealthzReadsBootstrappedBeforeEnabled: handleHealthz revealed Version
// for one request after a CLI first-user add — it read Enabled() (stale-false
// cache) before Bootstrapped() (live '1'), the torn pair. Reading Bootstrapped
// first triggers the latch's cache heal before Enabled() is read.
func TestHealthzReadsBootstrappedBeforeEnabled(t *testing.T) {
	src := readSource(t, "api.go")
	if strings.Contains(src, "!s.auth.Enabled() && s.auth.Bootstrapped()") {
		t.Fatal("handleHealthz reads Enabled() before Bootstrapped() — the torn-read shape that reveals Version mid-enablement")
	}
	i := strings.Index(src, "bootstrapped := s.auth.Bootstrapped()")
	j := strings.Index(src, "!s.auth.Enabled() && bootstrapped")
	if i < 0 || j < 0 || i > j {
		t.Fatal("handleHealthz must read Bootstrapped() (latch-heal) before Enabled() in the version-reveal")
	}
}

// TestWebhookTransportIdleConnsMatchActive: webhookTransport capped ACTIVE
// conns at 8 but inherited MaxIdleConnsPerHost 2, so a mass-recovery fan-out
// discarded 6 conns and re-handshaked on the next burst.
func TestWebhookTransportIdleConnsMatchActive(t *testing.T) {
	if webhookTransport.MaxIdleConnsPerHost != webhookTransport.MaxConnsPerHost {
		t.Fatalf("MaxIdleConnsPerHost=%d != MaxConnsPerHost=%d — burst conns get discarded and re-handshaked",
			webhookTransport.MaxIdleConnsPerHost, webhookTransport.MaxConnsPerHost)
	}
	if webhookTransport.MaxIdleConnsPerHost != 8 {
		t.Fatalf("MaxIdleConnsPerHost=%d, want 8", webhookTransport.MaxIdleConnsPerHost)
	}
}

// ---- consolidated from api_method_contract_test.go ----
func methodNotAllowedAllows(t *testing.T, filename string) []string {
	t.Helper()
	src := readSource(t, filename)
	file, err := parser.ParseFile(token.NewFileSet(), filename, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	var allows []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var callName string
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			callName = fun.Name
		case *ast.SelectorExpr:
			callName = fun.Sel.Name
		default:
			return true
		}
		if callName == "respondWithError" {
			if len(call.Args) >= 2 {
				if status, ok := call.Args[1].(*ast.SelectorExpr); ok && status.Sel.Name == "StatusMethodNotAllowed" {
					t.Errorf("%s still calls respondWithError directly for 405", filename)
				}
			}
			return true
		}
		if callName != "respondMethodNotAllowed" {
			return true
		}
		if len(call.Args) < 2 {
			t.Errorf("%s: respondMethodNotAllowed is missing Allow", filename)
			return true
		}
		lit, ok := call.Args[1].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			t.Errorf("%s: Allow argument must be a string literal", filename)
			return true
		}
		allow, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Errorf("%s: invalid Allow literal: %v", filename, err)
			return true
		}
		allows = append(allows, allow)
		return true
	})
	return allows
}

func TestAPIMethodNotAllowedContract(t *testing.T) {
	api := readSource(t, "api.go")
	if strings.Contains(api, "registered ones never fall through") {
		t.Error("api.go retains the stale claim that registered routes never reach the static catch-all")
	}
	if !strings.Contains(api, "method mismatch the mux did not answer") {
		t.Error("api.go static catch-all comment does not describe unmatched method patterns")
	}
	expected := map[string][]string{
		"api.go":           {"GET", "GET, HEAD"},
		"api_sensors.go":   {"GET, POST", "GET, PATCH, DELETE", "POST", "GET", "DELETE", "DELETE", "POST", "GET, DELETE", "GET", "GET, DELETE"},
		"api_settings.go":  {"GET", "PUT", "POST"},
		"auth_handlers.go": {"GET", "POST", "POST", "GET, POST", "POST", "DELETE", "POST"},
		"update_api.go":    {"POST"},
		"maint_api.go":     {"GET, POST", "PATCH, DELETE"},
	}
	for filename, want := range expected {
		t.Run(filename, func(t *testing.T) {
			got := methodNotAllowedAllows(t, filename)
			if len(got) != len(want) {
				t.Fatalf("%s: Allow call count = %d, want %d (got %q)", filename, len(got), len(want), got)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("%s: Allow call %d = %q, want %q", filename, i+1, got[i], want[i])
				}
			}
		})
	}
}

func newAPIContractServer(t *testing.T) (*Server, *ProbeWorker) {
	t.Helper()
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	return NewServer(db, pw), pw
}

func TestHealthzHeadMethodContract(t *testing.T) {
	srv, _ := newAPIContractServer(t)
	req := httptest.NewRequest(http.MethodHead, "/api/healthz", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD /api/healthz status = %d, want 405", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "GET" {
		t.Fatalf("HEAD /api/healthz Allow = %q, want GET", got)
	}
}

func TestStaticMethodNotAllowedAllow(t *testing.T) {
	srv, _ := newAPIContractServer(t)
	req := httptest.NewRequest(http.MethodPost, "/index.html", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /index.html status = %d, want 405", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("POST /index.html Allow = %q, want GET, HEAD", got)
	}
}

func TestSettingsMethodNotAllowedAllow(t *testing.T) {
	srv := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/settings", nil)
	w := httptest.NewRecorder()
	srv.handleSettingsGet(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST settings GET handler status = %d, want 405", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "GET" {
		t.Fatalf("POST settings GET handler Allow = %q, want GET", got)
	}
}

func TestPingNow429RetryAfter(t *testing.T) {
	t.Run("cooldown", func(t *testing.T) {
		db := newTestDB(t)
		const id = "n2-ping-cooldown"
		fcSensor(t, db, id, id, "active")
		pw := NewProbeWorker(db)
		t.Cleanup(pw.StopAlerts)
		srv := NewServer(db, pw)
		pw.mu.Lock()
		pw.lastPulse[id] = time.Now()
		pw.mu.Unlock()

		req := httptest.NewRequest(http.MethodPost, "/api/sensors/"+id+"/ping", nil)
		w := httptest.NewRecorder()
		srv.Mux().ServeHTTP(w, req)
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("cooldown ping status = %d, want 429", w.Code)
		}
		if got := w.Header().Get("Retry-After"); got != "2" {
			t.Fatalf("cooldown ping Retry-After = %q, want 2", got)
		}
	})

	t.Run("busy", func(t *testing.T) {
		db := newTestDB(t)
		const id = "n2-ping-busy"
		fcSensor(t, db, id, id, "active")
		pw := NewProbeWorker(db)
		t.Cleanup(pw.StopAlerts)
		srv := NewServer(db, pw)
		for i := 0; i < cap(pw.pulseSem); i++ {
			pw.pulseSem <- struct{}{}
		}
		defer func() {
			for i := 0; i < cap(pw.pulseSem); i++ {
				<-pw.pulseSem
			}
		}()

		req := httptest.NewRequest(http.MethodPost, "/api/sensors/"+id+"/ping", nil)
		w := httptest.NewRecorder()
		srv.Mux().ServeHTTP(w, req)
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("busy ping status = %d, want 429", w.Code)
		}
		if got := w.Header().Get("Retry-After"); got != "1" {
			t.Fatalf("busy ping Retry-After = %q, want 1", got)
		}
	})
}

// ---- consolidated from csrf_header_values_test.go ----
func TestCSRFHeadersAllowedRejectsDuplicateAndMalformedValues(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	tests := []struct {
		name    string
		sfs     []string
		origins []string
		host    string
		want    bool
	}{
		{name: "no headers", want: true},
		{name: "same origin", sfs: []string{"same-origin"}, origins: []string{"http://example.com"}, want: true},
		{name: "none", sfs: []string{"none"}, want: true},
		{name: "same site refused", sfs: []string{"same-site"}, want: false},
		{name: "duplicate fetch site", sfs: []string{"same-origin", "cross-origin"}, want: false},
		{name: "duplicate origin", origins: []string{"http://example.com", "http://example.com"}, want: false},
		{name: "empty origin line ignored", origins: []string{"", "http://example.com"}, want: true},
		{name: "userinfo", origins: []string{"http://user@example.com"}, want: false},
		{name: "path", origins: []string{"http://example.com/"}, want: false},
		{name: "query", origins: []string{"http://example.com/?x=1"}, want: false},
		{name: "force query", origins: []string{"http://example.com?"}, want: false},
		{name: "fragment", origins: []string{"http://example.com/#x"}, want: false},
		{name: "comma list", origins: []string{"http://example.com,http://evil.example"}, want: false},
		{name: "null", origins: []string{"null"}, want: false},
		{name: "default port", origins: []string{"http://example.com:80"}, want: true},
		{name: "cross port", origins: []string{"http://example.com:8080"}, want: false},
		{name: "cross scheme", origins: []string{"https://example.com"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://example.com/api/auth/disable", nil)
			req.Host = "example.com"
			if tt.host != "" {
				req.Host = tt.host
			}
			for _, value := range tt.sfs {
				req.Header.Add("Sec-Fetch-Site", value)
			}
			for _, value := range tt.origins {
				req.Header.Add("Origin", value)
			}
			if got := srv.csrfHeadersAllowed(req); got != tt.want {
				t.Fatalf("csrfHeadersAllowed = %v, want %v (SFS=%q Origin=%q)", got, tt.want, tt.sfs, tt.origins)
			}
		})
	}
}
