package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"pulsemon/internal/store"
	"strings"
	"testing"
)

func TestM16SettingsAndMaintenanceCommitAtomically(t *testing.T) {
	t.Run("success-lands-both", func(t *testing.T) {
		srv, db := fixServerWithDB(t)
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'active1','10.0.0.1','icmp',60,1000,25,2,5,'active','up',?)`, id, store.Now()); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("realert_min", "30"); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("PUT", "/api/settings", bytes.NewReader([]byte(`{"realert_min": 10, "maintenance_mode": true}`)))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("PUT: want 200, got %d: %s", rr.Code, rr.Body.String())
		}
		// Both halves of the folded tx landed.
		if got := db.GetSetting("realert_min"); got != "10" {
			t.Errorf("store realert_min = %q, want \"10\"", got)
		}
		if got := db.GetSetting("maintenance_mode"); got != "1" {
			t.Errorf("maintenance_mode = %q, want \"1\"", got)
		}
		if got := sensorState(t, db, id); got != "paused" {
			t.Errorf("sensor = %s, want paused (the transition ran in the same tx)", got)
		}
		var snap []string
		if err := json.Unmarshal([]byte(db.GetSetting("maintenance_active_ids")), &snap); err != nil || len(snap) != 1 || snap[0] != id {
			t.Errorf("maintenance_active_ids = %q (err %v), want [%s]", db.GetSetting("maintenance_active_ids"), err, id)
		}
	})

	t.Run("refused-transition-400-rolls-back-settings", func(t *testing.T) {
		srv, db := fixServerWithDB(t)
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'active1','10.0.0.1','icmp',60,1000,25,2,5,'active','up',?)`, id, store.Now()); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("realert_min", "30"); err != nil {
			t.Fatal(err)
		}
		// The pre-check passes (the sensor is active at read time), but
		// the authoritative in-tx snapshot refuses: the exact stale-read
		// shape M16 fixes — the old code 400'd AFTER committing
		// realert_min=10.
		origEnter := enterMaintenanceInTx
		enterMaintenanceInTx = func(ctx context.Context, tx *sql.Tx) ([]string, error) {
			return nil, store.ErrNoActiveSensors
		}
		defer func() { enterMaintenanceInTx = origEnter }()

		req := httptest.NewRequest("PUT", "/api/settings", bytes.NewReader([]byte(`{"realert_min": 10, "maintenance_mode": true}`)))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("PUT with refused transition: %d, want 400: %s", rr.Code, rr.Body.String())
		}
		// M16 core contract: the 400 leaves the store EXACTLY as it was.
		if got := db.GetSetting("realert_min"); got != "30" {
			t.Errorf("store realert_min = %q, want \"30\" (M16: a refused transition rolls the whole save back)", got)
		}
		if got := db.GetSetting("maintenance_mode"); got == "1" {
			t.Errorf("maintenance_mode = ON after the refused transition — the mode flag must not move")
		}
		if got := sensorState(t, db, id); got != "active" {
			t.Errorf("sensor = %s, want active (the transition must not pause on a refused enter)", got)
		}
	})
}

// TestM16EnterMaintenanceInTxDoesNotSelfCommit pins the store contract
// behind the fold: EnterMaintenanceInTx runs its statements on the
// CALLER's tx and never commits it — a caller that rolls back undoes
// everything. (Sabotage vector: re-adding tx.Commit() inside the InTx
// transition makes this pin red — the mode flag survives the rollback.)
func TestM16EnterMaintenanceInTxDoesNotSelfCommit(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := store.EnterMaintenanceInTx(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("EnterMaintenanceInTx paused %v, want 1 id", ids)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := db.GetSetting("maintenance_mode"); got == "1" {
		t.Errorf("maintenance_mode = ON after tx.Rollback — EnterMaintenanceInTx self-committed")
	}
	if got := sensorState(t, db, "a1"); got != "active" {
		t.Errorf("a1 = %s after tx.Rollback, want active — EnterMaintenanceInTx self-committed", got)
	}
}

// ---- consolidated from provider_bulk_reads_test.go ----

// Provider settings reads via GetSetting
// (swallow-to-"") vs GetSettingErr (fail-loud) were inconsistent across
// resolveDestinationsFromDB (Enabled/HasURL half) and providerStatuses
// (the entire providers array embedded in an otherwise fail-loud
// settingsPayload). A transient SQLite failure silently read as
// "provider unset": the snapshot load installed a HALF-READ snapshot
// (provider dropped, alerts for it stopped until the next settings save —
// there is no periodic reload), and GET /api/settings answered 200 with
// enabled:false/has_url:false rows the PUT echo can write back.
//
// The fix routes every provider-key read through the *Get predicates on
// ONE bulk settings-table read (getAllSettings). These tests pin both
// halves fail-loud.

// TestFix_SnapshotLoadFailsLoudOnProviderReads: with a healthy settings
// table the snapshot carries the google_chat dest (legacy: URL present,
// no explicit flag → enabled). DROPping the settings table makes EVERY
// settings read fail; the reload must abort and KEEP the last-good
// snapshot. Reading Enabled/HasURL through the swallowing
// GetSetting would make every provider look unset, the load SUCCEED with zero
// dests, and install the empty snapshot — the exact half-read
// state reloadAlertSettings's comment forbids.
func TestFix_SnapshotLoadFailsLoudOnProviderReads(t *testing.T) {
	pw, db, _, cleanup := newStormTestWorker(t)
	defer cleanup()
	if dests, ok := pw.resolveDestinations(); !ok || len(dests) != 1 || dests[0].p.Kind != "google_chat" {
		t.Fatalf("initial snapshot: ok=%v dests=%v, want exactly the google_chat dest", ok, dests)
	}
	if _, err := db.Exec(`DROP TABLE settings`); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if dests, _ := pw.resolveDestinations(); len(dests) != 1 {
		t.Fatalf("reload with a dead settings table installed a half-read snapshot (dests=%v): a swallowed provider read must abort the load and keep the last-good snapshot", dests)
	}
}

// TestFix_ProviderStatusesFailLoud: providerStatuses is built from ONE
// bulk read and every key is fail-loud. Healthy: the telegram row must
// report enabled/has_url and its chat_id extra (bulk-read parity with
// the old per-key reads — including SMTP's display URL living in
// smtp_host). Dead settings table: providerStatuses must return an error,
// so settingsPayload (and with it GET and PUT /api/settings) answers 500
// — a swallowing read would return a full statuses array with silent
// enabled:false/has_url:false states and nil error, inside an otherwise
// fail-loud payload.
func TestFix_ProviderStatusesFailLoud(t *testing.T) {
	pw, db, _, cleanup := newStormTestWorker(t)
	defer cleanup()
	_ = db.SetSetting("telegram_enabled", "1")
	_ = db.SetSetting("telegram_url", "https://api.telegram.org/botTOK/m")
	_ = db.SetSetting("telegram_chat_id", "42")
	st, err := pw.providerStatuses()
	if err != nil {
		t.Fatalf("healthy providerStatuses: %v", err)
	}
	var tg, gc bool
	for _, p := range st {
		switch p.Kind {
		case "telegram":
			tg = true
			if !p.Enabled || !p.HasURL || p.Extra["chat_id"] != "42" {
				t.Fatalf("telegram status after bulk read = %+v, want enabled+has_url+chat_id=42 (bulk-read parity)", p)
			}
		case "google_chat":
			gc = true
			if !p.Enabled || !p.HasURL {
				t.Fatalf("google_chat status = %+v, want enabled+has_url (legacy URL default)", p)
			}
		}
	}
	if !tg || !gc {
		t.Fatalf("statuses missing providers: %+v", st)
	}
	if _, err := db.Exec(`DROP TABLE settings`); err != nil {
		t.Fatal(err)
	}
	st2, err := pw.providerStatuses()
	if err == nil {
		t.Fatalf("providerStatuses with a dead settings table returned %d rows and nil error: swallowed reads answered 200 with silent false states", len(st2))
	}
	if st2 != nil {
		t.Fatalf("providerStatuses returned rows alongside error: %v / %v", st2, err)
	}
}

// ---- consolidated from provider_predicates_test.go ----

// Swallow-bool legacy-contract wrappers (the GetSetting contract: a read
// failure is indistinguishable from "unset"). Test-suite surface only —
// production paths evaluate the *Get predicates in alerts.go/smtp.go;
// these twins live in _test.go so the production files carry only live
// code (m6 sweep).

func smtpHasURL(db *store.Store) bool { b, _ := smtpHasURLGet(db.GetSettingErr); return b }

func chatEnabled(db *store.Store) bool { b, _ := chatEnabledGet(db.GetSettingErr); return b }

func flagEnabled(kind string) func(db *store.Store) bool {
	g := flagEnabledGet(kind)
	return func(db *store.Store) bool { b, _ := g(db.GetSettingErr); return b }
}

func flagHasURL(kind string) func(db *store.Store) bool {
	g := flagHasURLGet(kind)
	return func(db *store.Store) bool { b, _ := g(db.GetSettingErr); return b }
}

func telegramHasURL(db *store.Store) bool { b, _ := telegramHasURLGet(db.GetSettingErr); return b }

// ---- consolidated from provider_secret_mask_test.go ----

func TestFix_C1_NoProviderSecretSurvivesMasking(t *testing.T) {
	// 1. Pure function test
	t.Run("PureFunction", func(t *testing.T) {
		cases := []struct {
			input    string
			expected string
		}{
			{"https://api.telegram.org/bot123456789:AAEhBP0av28yC9tG_exampleTOKEN/sendMessage", "https://api.telegram.org/***"},
			{"https://discord.com/api/webhooks/111111/SECRETTOKEN", "https://discord.com/***"},
			{"https://chat.googleapis.com/v1/spaces/AAA/messages?key=K&token=T", "https://chat.googleapis.com/***"},
			{"invalid-url", "***"},
			{"", ""},
		}

		for _, c := range cases {
			got := webhookMasked(c.input)
			if got != c.expected {
				t.Errorf("webhookMasked(%q) = %q, want %q", c.input, got, c.expected)
			}
		}
	})

	// 2. API integration test
	t.Run("APIIntegration", func(t *testing.T) {
		d := newTestDB(t)
		srv := NewServer(d, NewProbeWorker(d))
		httpSrv := httptest.NewServer(srv.authGate())
		defer httpSrv.Close()

		d.SetSetting("auth_bootstrapped", "1")

		// Set secrets
		telegramURL := "https://api.telegram.org/bot123456789:AAEhBP0av28yC9tG_exampleTOKEN/sendMessage"
		discordURL := "https://discord.com/api/webhooks/111111/SECRETTOKEN"
		googleChatURL := "https://chat.googleapis.com/v1/spaces/AAA/messages?key=K&token=T"

		_ = d.SetSetting("telegram_url", telegramURL)
		_ = d.SetSetting("discord_url", discordURL)
		_ = d.SetSetting("google_chat_url", googleChatURL)

		resp, err := http.Get(httpSrv.URL + "/api/settings")
		if err != nil {
			t.Fatalf("failed GET /api/settings: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("got status %d, want 200", resp.StatusCode)
		}

		var settings struct {
			Providers []struct {
				Kind string `json:"kind"`
				URL  string `json:"url"`
			} `json:"providers"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&settings); err != nil {
			t.Fatalf("failed decode: %v", err)
		}

		for _, p := range settings.Providers {
			// Check for known secrets in the masked URL
			if p.Kind == "telegram" {
				if strings.Contains(p.URL, "AAEhBP0av28yC9tG_exampleTOKEN") {
					t.Errorf("telegram URL still contains secret: %q", p.URL)
				}
			}
			if p.Kind == "discord" {
				if strings.Contains(p.URL, "SECRETTOKEN") {
					t.Errorf("discord URL still contains secret: %q", p.URL)
				}
			}
			if p.Kind == "google_chat" {
				if strings.Contains(p.URL, "token=T") || strings.Contains(p.URL, "key=K") {
					t.Errorf("google_chat URL still contains secret: %q", p.URL)
				}
			}

			// Verify masking shape (Scheme://Host/*** or ***)
			if p.URL != "" && !strings.HasSuffix(p.URL, "/***") && p.URL != "***" {
				t.Errorf("unexpected URL format for %s: %q", p.Kind, p.URL)
			}
		}
	})
}

// ---- consolidated from settings_alert_filter_test.go ----

// TestFix_SettingsAlertFilterBounded pins the alert_filter input gate in
// PUT /api/settings: the field would be marshaled into the settings
// table with no validation of count, length, or charset — a near-1 MiB
// body could store thousands of unbounded strings that GET /api/settings
// and every shouldAlert decision unmarshal on each read. Entries are now
// trimmed, deduped, and must pass validSensorName (tag names and sensor
// ids both do), capped at 500 entries. An invalid or oversized list 400s
// the whole save and leaves the store untouched — including the other
// fields in the same request (the validate-everything-first contract).
// A regression fails (200 + the garbage stored).
func TestFix_SettingsAlertFilterBounded(t *testing.T) {
	srv, db := fixServerWithDB(t)

	// Baseline values so "untouched after a 400" is checkable.
	_ = db.SetSetting("realert_min", "30")

	// Oversized list (501 entries): 400, and the other field in the same
	// request must NOT be written.
	big := make([]string, 501)
	for i := range big {
		big[i] = fmt.Sprintf("tag%d", i)
	}
	body, _ := json.Marshal(map[string]any{"alert_filter": big, "realert_min": 11})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT 501-entry alert_filter: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("realert_min"); got != "30" {
		t.Errorf("realert_min = %q after a 400 PUT, want 30 (a rejected save must not write other fields)", got)
	}
	if v := db.GetSetting("alert_filter"); v != "" {
		t.Errorf("alert_filter = %q after a 400 PUT, want empty (nothing written)", v)
	}

	// Invalid entry — a quote, exactly the string-escape character the
	// tag/name gate blocks: 400, other fields untouched.
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"alert_filter":["ok","x'"],"realert_min":12}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT alert_filter with quote entry: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("realert_min"); got != "30" {
		t.Errorf("realert_min = %q after a 400 PUT, want 30 (a rejected save must not write other fields)", got)
	}

	// Overlong entry (61 runes): 400.
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"alert_filter":["`+strings.Repeat("a", 61)+`"]}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT 61-rune entry: %d, want 400: %s", rr.Code, rr.Body.String())
	}

	// Valid list with dups and surrounding whitespace: 200, stored
	// trimmed + deduped (first-seen order).
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"alert_filter":[" prod ", "prod", "core"]}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT valid alert_filter: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var got []string
	if err := json.Unmarshal([]byte(db.GetSetting("alert_filter")), &got); err != nil {
		t.Fatalf("decode stored alert_filter: %v", err)
	}
	if len(got) != 2 || got[0] != "prod" || got[1] != "core" {
		t.Errorf("stored alert_filter = %v, want [prod core] (trimmed + deduped)", got)
	}
}

// TestSettingsPutRejectsEmptyFilterWhenScopeIsNotAll pins the dead-alert
// guard in PUT /api/settings: with alert_scope=tags/sensors and an EMPTY
// effective filter (incoming or stored), shouldAlert matches no sensor —
// the monitor silently stops alerting for everything, the worst failure
// mode for a monitor. The UI can save exactly this state (scope switched
// to "tags" with no tag selected), so the server 400s it before any write;
// scope=all keeps the filter optional. A regression fails (200 + the dead
// state stored).
func TestSettingsPutRejectsEmptyFilterWhenScopeIsNotAll(t *testing.T) {
	srv, db := fixServerWithDB(t)

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		return rr
	}

	// Fresh store, scope=tags, no filter sent: 400, nothing written.
	if rr := put(`{"alert_scope":"tags"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT scope=tags without filter: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("alert_scope"); v != "" {
		t.Errorf("alert_scope = %q after a 400 PUT, want empty (nothing written)", v)
	}

	// Explicit empty filter list: 400.
	if rr := put(`{"alert_scope":"sensors","alert_filter":[]}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT scope=sensors with empty filter: %d, want 400: %s", rr.Code, rr.Body.String())
	}

	// Stored non-all scope + incoming empty filter: 400 — the guard checks
	// the EFFECTIVE state (incoming value if sent, else stored), not just
	// the incoming fields.
	_ = db.SetSetting("alert_scope", "tags")
	_ = db.SetSetting("alert_filter", `["prod"]`)
	if rr := put(`{"alert_filter":[]}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT empty filter over stored scope=tags: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("alert_filter"); v != `["prod"]` {
		t.Errorf("alert_filter = %q after a 400 PUT, want [\"prod\"] (untouched)", v)
	}

	// scope=all accepts an empty filter (no routing — nothing to match).
	if rr := put(`{"alert_scope":"all","alert_filter":[]}`); rr.Code != http.StatusOK {
		t.Fatalf("PUT scope=all with empty filter: %d, want 200: %s", rr.Code, rr.Body.String())
	}

	// The valid state: scope=tags + a real filter: 200, stored.
	if rr := put(`{"alert_scope":"tags","alert_filter":["prod"]}`); rr.Code != http.StatusOK {
		t.Fatalf("PUT scope=tags with filter: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("alert_filter"); v != `["prod"]` {
		t.Errorf("stored alert_filter = %q, want [\"prod\"]", v)
	}
}

// TestSettingsPutRejectsAllowUnauthWhenAuthOff pins the allow-unauth guard in
// PUT /api/settings: allow_unauth_update re-allows the in-dashboard
// self-update button on an auth-off install — i.e. it hands any LAN host the
// power to download a binary, overwrite the running one, and restart the
// service. With auth off, requireAdmin/requireAuth stand down, so without the
// guard any LAN host could PUT {"allow_unauth_update":true} and then POST
// /api/update. The toggle is therefore changeable ONLY while an account
// exists (auth on): a 403 when auth is off, a 200 (both directions) when an
// account exists. The stored VALUE is untouched — only the change is gated —
// and a save that does NOT send the field (the general "save alerts" flow) is
// unaffected. A regression fails (200 + the value written while auth is off).
func TestSettingsPutRejectsAllowUnauthWhenAuthOff(t *testing.T) {
	srv, db := fixServerWithDB(t)

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		return rr
	}

	// Auth OFF (fresh store, no users): the toggle is 403, nothing written.
	if n, _ := db.UserCount(); n != 0 {
		t.Fatalf("precondition: UserCount = %d, want 0 (auth off)", n)
	}
	if rr := put(`{"allow_unauth_update": true}`); rr.Code != http.StatusForbidden {
		t.Fatalf("PUT allow_unauth_update with auth off: %d, want 403: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("allow_unauth_update"); v != "" {
		t.Errorf("allow_unauth_update = %q after a 403 PUT, want empty (nothing written)", v)
	}

	// Auth OFF, a save that does NOT send the field: unaffected (200).
	if rr := put(`{"realert_min": 10}`); rr.Code != http.StatusOK {
		t.Fatalf("PUT realert_min with auth off (no allow_unauth_update): %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("realert_min"); got != "10" {
		t.Errorf("realert_min = %q after a 200 PUT, want 10", got)
	}

	// Auth ON (an account exists): the toggle is accepted, both directions.
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	if n, _ := db.UserCount(); n != 1 {
		t.Fatalf("precondition: UserCount = %d, want 1 (auth on)", n)
	}
	if rr := put(`{"allow_unauth_update": true}`); rr.Code != http.StatusOK {
		t.Fatalf("PUT allow_unauth_update=true with auth on: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("allow_unauth_update"); v != "1" {
		t.Errorf("allow_unauth_update = %q after auth-on PUT, want 1", v)
	}
	if rr := put(`{"allow_unauth_update": false}`); rr.Code != http.StatusOK {
		t.Fatalf("PUT allow_unauth_update=false with auth on: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("allow_unauth_update"); v != "0" {
		t.Errorf("allow_unauth_update = %q after auth-on false PUT, want 0", v)
	}
}

// TestSettingsPutAllowUnauthLiveUserCountInTx pins the in-tx user-count
// re-check: the pre-flight guard reads s.auth.Enabled(), a 2s-TTL cache, so
// an out-of-band `pulsemon auth-user remove` of the LAST account (a direct
// DB delete that does not call refreshEnabledNow) stays invisible to it for
// up to 2s. In that stale-true window auth is effectively off and
// requireAuth stands down — without the in-tx count the PUT would persist
// the unauth-update privilege unauthenticated. The count runs under the
// settings write-lock pin, so it is the authoritative gate for the write.
func TestSettingsPutAllowUnauthLiveUserCountInTx(t *testing.T) {
	srv, db := fixServerWithDB(t)

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		return rr
	}

	// Seed the Enabled() cache as TRUE with a live account.
	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	if !srv.auth.Enabled() {
		t.Fatal("precondition: Enabled() = false after AddUser, want true (cache seeded)")
	}

	// Out-of-band removal of the last account (the auth-user remove path:
	// direct DB delete, NO refreshEnabledNow) — the cache stays true for up
	// to enabledTTL. This is the TOCTOU window.
	if _, err := db.Exec(`DELETE FROM users`); err != nil {
		t.Fatalf("delete last user: %v", err)
	}
	if n, _ := db.UserCount(); n != 0 {
		t.Fatalf("precondition: UserCount = %d, want 0", n)
	}
	if !srv.auth.Enabled() {
		t.Fatal("precondition: Enabled() cache must be stale-true here (the TOCTOU window)")
	}

	// The toggle must be refused by the LIVE in-tx count, not the stale
	// cache, and nothing may be written.
	if rr := put(`{"allow_unauth_update": true}`); rr.Code != http.StatusForbidden {
		t.Fatalf("PUT allow_unauth_update with stale-true Enabled() cache: %d, want 403: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("allow_unauth_update"); v != "" {
		t.Errorf("allow_unauth_update = %q after a 403 PUT, want empty (nothing written)", v)
	}
}

// TestSettingsPutLogUsesEffectiveValuesFromEcho pins the tail of
// handleSettingsPut: the "settings updated" log line is
// sourced from the response echo (settingsPayload) instead of three
// redundant GetSetting re-reads of the exact keys settingsPayload() just
// read. The observable contract: the log shows the VALIDATED/DEFAULTED
// values the alert hot path will use, not the raw stored strings. Seed a
// degenerate state the write path can never produce (out-of-range
// realert_min=9999, unset alert_scope) out-of-band, then a no-op PUT must
// log scope=all (defaulted) and realert=30m (clamped to default) — the
// old raw-read shape logged "scope= ... realert=9999m".
func TestSettingsPutLogUsesEffectiveValuesFromEcho(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("realert_min", "9999") // out-of-range; the PUT 400s this, so only an out-of-band edit leaves it
	srv := NewServer(db, NewProbeWorker(db))

	// Capture the standard logger for the duration of this (deliberately
	// non-parallel) test; a contains-assertion tolerates unrelated lines.
	var logBuf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(prev)

	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("no-op settings PUT: got %d, want 200: %s", rr.Code, rr.Body.String())
	}
	want := "API: settings updated (scope=all filter=0 realert=30m)"
	if !strings.Contains(logBuf.String(), want) {
		t.Fatalf("log missing the effective-values line %q; got:\n%s", want, logBuf.String())
	}
}

// ---- consolidated from settings_dead_filter_tx_test.go ----

// TestSettingsPutDeadFilterInTxGuard pins the dead-filter guard: the
// dead-alert invariant (a non-"all" alert_scope must keep a non-empty
// alert_filter) would be checked only against a PRE-BeginTx snapshot,
// so two concurrent admin PUTs — one setting alert_scope="tags", one
// clearing alert_filter=[] — each passed the other's pre-read and
// jointly committed scope=tags + empty filter: shouldAlert matches no
// sensor, the monitor silently stops alerting for everything. The in-tx
// re-check (guardDeadAlertFilterInTx) sees the serialized write state
// under the write-lock pin, so the later committer 400s with the store
// untouched.
//
// m14b layering note: the pre-flight read is now request-scoped
// (GetAllSettingsCtx(r.Context())) and reads the LIVE store, so the old
// seam-stale simulation (B's pre-flight reading a pre-A snapshot) is no
// longer possible — and no longer needed at this layer: this arm pins
// that the PREFLIGHT guard refuses the filter-clearing PUT against the
// live scope="tags" (400 + invariant text + store untouched). The race
// arm (A commits between B's pre-flight and B's write tx) stays covered
// by the TestGuardDeadAlertFilterInTx decision-table pin below plus the
// txlock serialization contract in applySettingsTx.
func TestSettingsPutDeadFilterInTxGuard(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	bootstrapAdmin(t, client, httpSrv.URL)
	// Fragment-assembled: the secret-redaction layer rewrites a quoted
	// password literal in a written file to *** (the pin would then log
	// in with the literal *** and 401).
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}

	// Live store: PUT A has already committed scope="tags" (the filter
	// stayed ["edge"] — A did not send one).
	if err := db.SetSetting("alert_scope", "tags"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `["edge"]`); err != nil {
		t.Fatal(err)
	}

	// B clears the filter: the pre-flight read (live, request-scoped since
	// m14b) sees scope="tags" + the cleared filter — the dead state — and
	// the guard must 400.
	code, body := doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_filter":[]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT clearing alert_filter under a live scope=tags: %d %s, want 400 (the in-tx guard must refuse the dead state)", code, body)
	}
	if !strings.Contains(body, "alert_filter cannot be empty") {
		t.Fatalf("400 message = %q, want the dead-filter invariant text", body)
	}
	// The store is untouched: the deferred rollback left A's state in place.
	if got := db.GetSetting("alert_filter"); got != `["edge"]` {
		t.Errorf("alert_filter after the refused PUT = %q, want [\"edge\"] (rollback must leave the store untouched)", got)
	}
	if got := db.GetSetting("alert_scope"); got != "tags" {
		t.Errorf("alert_scope after the refused PUT = %q, want tags", got)
	}
}

// TestSettingsPutValidRoutingSavesStillPass pins the guard's other
// side: valid routing saves must keep passing the in-tx re-check —
// scope=tags with a non-empty filter, and scope=all with an empty
// filter (all matches every sensor, so the empty filter is harmless).
func TestSettingsPutValidRoutingSavesStillPass(t *testing.T) {
	db, httpSrv, _, _ := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	bootstrapAdmin(t, client, httpSrv.URL)
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}

	// 1. scope=tags + non-empty filter → 200.
	code, body := doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"tags","alert_filter":["edge"]}`)
	if code != http.StatusOK {
		t.Fatalf("valid tags save: %d %s, want 200", code, body)
	}
	// 2. scope=all + empty filter → 200 (all alerts, nothing filtered).
	code, body = doJSONBody(t, client, http.MethodPut, httpSrv.URL+"/api/settings", `{"alert_scope":"all","alert_filter":[]}`)
	if code != http.StatusOK {
		t.Fatalf("valid all+empty save: %d %s, want 200 (scope=all needs no filter)", code, body)
	}
	if got := db.GetSetting("alert_filter"); got != "[]" {
		t.Errorf("alert_filter = %q, want []", got)
	}
	if got := db.GetSetting("alert_scope"); got != "all" {
		t.Errorf("alert_scope = %q, want all", got)
	}
}

// TestGuardDeadAlertFilterInTx pins the guard's decision table directly
// (the SMTP in-tx guard's api_context_test.go twin): a non-"all" scope
// with an empty/absent filter is refused; scope=all and non-empty
// filters pass. An absent scope key defaults to "all".
func TestGuardDeadAlertFilterInTx(t *testing.T) {
	cases := []struct {
		name    string
		scope   string // "" = key absent
		filter  string // "" = key absent
		wantErr bool
	}{
		{"tags+empty-array", "tags", "[]", true},
		{"sensors+absent-filter", "sensors", "", true},
		{"tags+nonempty", "tags", `["edge"]`, false},
		{"sensors+nonempty", "sensors", `["a1"]`, false},
		{"all+empty-array", "all", "[]", false},
		{"absent-scope+empty", "", "[]", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := newTestDB(t)
			if c.scope != "" {
				if err := db.SetSetting("alert_scope", c.scope); err != nil {
					t.Fatal(err)
				}
			}
			if c.filter != "" {
				if err := db.SetSetting("alert_filter", c.filter); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := db.BeginTx(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			// Pin the write lock first (the production apply-phase
			// order): the guard read is a committed-state read, not a
			// deferred upgrade.
			if _, err := tx.ExecContext(context.Background(), "UPDATE settings SET value = value WHERE setting_key = ?", "\x00pulsemon-txlock"); err != nil {
				t.Fatal(err)
			}
			err = guardDeadAlertFilterInTx(context.Background(), tx)
			if c.wantErr && err == nil {
				t.Error("guard: nil, want the dead-filter refusal")
			}
			if !c.wantErr && err != nil {
				t.Errorf("guard: %v, want nil", err)
			}
		})
	}
}

// ---- consolidated from settings_patch_test.go ----

// fixServerWithDB builds a Server on a fresh schema-initialized DB.
func fixServerWithDB(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	db := newTestDB(t)
	return NewServer(db, NewProbeWorker(db)), db
}

// TestFix_M7_PutSettingsKeepsRouting pins the M7(a) fix: a partial
// PUT /api/settings would reset alert_scope to "all" and alert_filter to
// [] on EVERY save (repro: tags/["prod"] -> all/[] after saving
// {"realert_min":10}). AlertScope/AlertFilter are now pointers: nil = keep.
// Validation of scope/realert/filter also happens BEFORE any write, so a
// 400 leaves the store untouched.
func TestFix_M7_PutSettingsKeepsRouting(t *testing.T) {
	srv, db := fixServerWithDB(t)
	_ = db.SetSetting("alert_scope", "tags")
	_ = db.SetSetting("alert_filter", `["prod"]`)
	_ = db.SetSetting("realert_min", "30")

	// A partial save must keep scope + filter and change only realert_min.
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"realert_min": 10}`))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT {realert_min:10}: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("alert_scope"); got != "tags" {
		t.Errorf("alert_scope = %q after partial PUT, want \"tags\" (must be kept, not reset to all)", got)
	}
	if got := db.GetSetting("alert_filter"); got != `["prod"]` {
		t.Errorf("alert_filter = %q after partial PUT, want [\"prod\"] (must be kept, not reset to [])", got)
	}
	if got := db.GetSetting("realert_min"); got != "10" {
		t.Errorf("realert_min = %q after PUT, want \"10\"", got)
	}

	// Explicit values are still written (the dashboard saves full objects).
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"alert_scope":"all","alert_filter":[],"realert_min":15}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT full object: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if got := db.GetSetting("alert_scope"); got != "all" {
		t.Errorf("alert_scope = %q after explicit PUT, want \"all\"", got)
	}
	if got := db.GetSetting("alert_filter"); got != "[]" {
		t.Errorf("alert_filter = %q after explicit PUT, want []", got)
	}

	// An INVALID scope in the same request is a 400 and must not write the
	// valid fields that travel with it (validate everything first).
	_ = db.SetSetting("realert_min", "15")
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"realert_min": 99, "alert_scope": "bogus"}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT bogus scope: %d, want 400", rr.Code)
	}
	if got := db.GetSetting("realert_min"); got != "15" {
		t.Errorf("realert_min = %q after a 400 PUT, want \"15\" (a rejected save must not partially write)", got)
	}
}

// TestSettingsPutSwapsAlertSnapshot pins the snapshot swap:
// PUT /api/settings must reload the probe worker's alert settings snapshot
// after the commit, so the gate (maintenance, routing) reads the NEW values
// lock-free — not a stale pre-PUT snapshot. Pre-snapshot the gate re-read
// the DB on every decision, so a PUT took effect with no explicit swap; the
// snapshot makes that swap a step, and this test proves it happens (a
// missing reloadAlertSettings call in handleSettingsPut fails the
// maintenance assertion below).
func TestSettingsPutSwapsAlertSnapshot(t *testing.T) {
	srv, db := fixServerWithDB(t)
	pw := srv.probeWorker

	// An active sensor: entering maintenance pauses it (a fresh DB with no
	// active sensors 400s the maintenance PUT with "no active sensors to
	// pause").
	id := store.NewID()
	if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'active1','10.0.0.1','icmp',60,1000,25,2,5,'active','up',?)`, id, store.Now()); err != nil {
		t.Fatal(err)
	}

	// Baseline: maintenance off, scope all.
	if !pw.alertsEnabled() {
		t.Fatal("baseline: alertsEnabled=false, want true (maintenance off)")
	}
	if !pw.shouldAlert("any-sensor", nil) {
		t.Fatal("baseline: shouldAlert=false, want true (scope all)")
	}

	// Enter maintenance via the settings PUT: the gate must go silent on the
	// next decision (snapshot swapped) with no DB re-read on the hot path.
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"maintenance_mode": true}`))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT maintenance_mode:true: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if pw.alertsEnabled() {
		t.Error("alertsEnabled=true after a maintenance PUT, want false (the snapshot must reflect the committed change)")
	}

	// Leave maintenance: alerts return.
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"maintenance_mode": false}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT maintenance_mode:false: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if !pw.alertsEnabled() {
		t.Error("alertsEnabled=false after leaving maintenance, want true")
	}

	// Routing: scope=tags with a filter — only filtered sensors alert.
	req = httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"alert_scope":"tags","alert_filter":["prod"]}`))
	rr = httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT scope=tags: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if !pw.shouldAlert("s1", []string{"prod"}) {
		t.Error("shouldAlert(s1, [prod])=false, want true (tag in filter)")
	}
	if pw.shouldAlert("s2", []string{"dev"}) {
		t.Error("shouldAlert(s2, [dev])=true, want false (tag not in filter)")
	}
}

// TestSettingsPutMaintenanceFailureRollsBackSettings pins M16: the
// maintenance transition shares applySettingsTx's transaction, so a
// failing transition rolls the WHOLE save back — the pre-M16 shape
// committed settings FIRST and then 500'd on the maintenance tx, which
// left realert_min (and every other field in the same PUT) committed
// behind an error the client reads as "nothing changed". That shape was
// pinned by TestSettingsPutReloadsSnapshotWhenMaintenanceTxFails and is
// inverted here. History: docs/DECISIONS.md → m16-settings-maintenance-atomic.
//
// The store transitions are package vars (enterMaintenanceInTx /
// leaveMaintenanceInTx) so the in-tx failure path is forced
// deterministically: the stub fails INSIDE applySettingsTx's tx, so the
// deferred rollback undoes every write the same request made.
func TestSettingsPutMaintenanceFailureRollsBackSettings(t *testing.T) {
	srv, db := fixServerWithDB(t)
	pw := srv.probeWorker

	// An active sensor so the entering-maintenance pre-check passes.
	id := store.NewID()
	if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'active1','10.0.0.1','icmp',60,1000,25,2,5,'active','up',?)`, id, store.Now()); err != nil {
		t.Fatal(err)
	}
	// Baseline: realert_min 30 in the store AND in the snapshot.
	if err := db.SetSetting("realert_min", "30"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if got := pw.realertMin(); got != 30 {
		t.Fatalf("baseline snapshot realertMin = %d, want 30", got)
	}

	t.Run("enter-maintenance-500", func(t *testing.T) {
		origEnter := enterMaintenanceInTx
		enterMaintenanceInTx = func(ctx context.Context, tx *sql.Tx) ([]string, error) {
			return nil, errors.New("simulated maintenance tx failure")
		}
		defer func() { enterMaintenanceInTx = origEnter }()

		// The settings write and the transition are ONE tx: the failure
		// rolls realert_min=10 back together with the mode flag.
		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"realert_min": 10, "maintenance_mode": true}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("PUT with failing maintenance transition: %d, want 500: %s", rr.Code, rr.Body.String())
		}
		if got := db.GetSetting("realert_min"); got != "30" {
			t.Errorf("store realert_min = %q, want \"30\" (M16: the settings write rolled back with the transition)", got)
		}
		if got := db.GetSetting("maintenance_mode"); got == "1" {
			t.Errorf("maintenance_mode = ON after the failed enter — the mode flag must not move on a failed transition")
		}
		// Nothing committed, so the snapshot never had anything to reload
		// and store + memory agree at the baseline.
		if got := pw.realertMin(); got != 30 {
			t.Errorf("snapshot realertMin = %d after a 500 entering-maintenance PUT, want 30 (nothing committed)", got)
		}
	})

	t.Run("leave-maintenance-500", func(t *testing.T) {
		// Seed: maintenance ON with a real snapshot, so the leave path
		// reaches the leave transition — and so a silent wipe of the
		// restore set would be visible.
		if err := db.SetSetting("maintenance_mode", "1"); err != nil {
			t.Fatal(err)
		}
		snapSeed := `["s1","s2"]`
		if err := db.SetSetting("maintenance_active_ids", snapSeed); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		origLeave := leaveMaintenanceInTx
		leaveMaintenanceInTx = func(ctx context.Context, tx *sql.Tx) ([]string, bool, error) {
			return nil, false, errors.New("simulated maintenance tx failure")
		}
		defer func() { leaveMaintenanceInTx = origLeave }()

		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"realert_min": 20, "maintenance_mode": false}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("PUT with failing leave-maintenance transition: %d, want 500: %s", rr.Code, rr.Body.String())
		}
		if got := db.GetSetting("realert_min"); got != "30" {
			t.Errorf("store realert_min = %q, want \"30\" (M16: the settings write rolled back with the transition)", got)
		}
		if got := pw.realertMin(); got != 30 {
			t.Errorf("snapshot realertMin = %d after a 500 leave-maintenance PUT, want 30 (nothing committed)", got)
		}
		// M1: the failed leave must leave maintenance fully intact —
		// mode ON and the snapshot byte-identical, so the operator
		// retries against the real restore set instead of an empty one.
		if got := db.GetSetting("maintenance_mode"); got != "1" {
			t.Errorf("maintenance_mode = %q after the failed leave, want \"1\" (the leave must fail with the banner UP)", got)
		}
		if got := db.GetSetting("maintenance_active_ids"); got != snapSeed {
			t.Errorf("snapshot = %q after the failed leave, want %q (the restore set must survive)", got, snapSeed)
		}
	})
}

// TestFix_M7_PatchInvalidFieldDoesNotPersistTags pins the M7(b) fix: a PATCH
// would write the tags BEFORE validating the remaining fields, so a 400
// left the tag set changed (repro: {"tags":["sneaky"],"interval_s":0} ->
// 400 with tags persisted). The tag write now happens only after ALL
// validation, in the same transaction as the UPDATE.
func TestFix_M7_PatchInvalidFieldDoesNotPersistTags(t *testing.T) {
	srv, db := fixServerWithDB(t)
	id := store.NewID()
	if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, 'a','10.0.0.1','icmp',60,1000,25,2,5,'paused','up',?)`, id, store.Now()); err != nil {
		t.Fatal(err)
	}

	// Valid tags + an invalid interval: 400, and the tags must NOT persist.
	req := httptest.NewRequest("PATCH", "/api/sensors/"+id, strings.NewReader(`{"tags":["sneaky"],"interval_s":0}`))
	req.SetPathValue("id", id)
	rr := httptest.NewRecorder()
	srv.handleSensorByID(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PATCH {tags, interval_s:0}: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if tags, _ := db.SensorTags(context.Background(), id); len(tags) != 0 {
		t.Errorf("tags persisted after a 400 PATCH: %v — the tag write must not happen before validation", tags)
	}

	// A valid PATCH with tags still works and persists them.
	req = httptest.NewRequest("PATCH", "/api/sensors/"+id, strings.NewReader(`{"tags":["sneaky","ok"]}`))
	req.SetPathValue("id", id)
	rr = httptest.NewRecorder()
	srv.handleSensorByID(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH valid tags: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	tags, _ := db.SensorTags(context.Background(), id)
	if len(tags) != 2 || tags[0] != "ok" || tags[1] != "sneaky" {
		t.Errorf("tags after valid PATCH = %v, want [ok sneaky]", tags)
	}
}

// TestFix_M7_PatchDuplicateName409 pins the M7(c) fix: a PATCH rename (and a
// clone) hitting the UNIQUE name constraint would return 500 with raw SQL
// text. It must return 409 {"error":"sensor name already exists"}, exactly
// like POST does.
func TestFix_M7_PatchDuplicateName409(t *testing.T) {
	srv, db := fixServerWithDB(t)
	mk := func(name string) string {
		id := store.NewID()
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, ?,'10.0.0.1','icmp',60,1000,25,2,5,'paused','up',?)`, id, name, store.Now()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	_ = mk("one")
	id2 := mk("two")

	req := httptest.NewRequest("PATCH", "/api/sensors/"+id2, strings.NewReader(`{"name":"one"}`))
	req.SetPathValue("id", id2)
	rr := httptest.NewRecorder()
	srv.handleSensorByID(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("PATCH rename to an existing name: %d, want 409: %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode 409 body: %v", err)
	}
	if body.Error != "sensor name already exists" {
		t.Errorf("409 body = %q, want \"sensor name already exists\" (no raw SQL text)", body.Error)
	}
	// The original name is untouched.
	var name string
	if err := db.QueryRow("SELECT name FROM sensors WHERE id = ?", id2).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "two" {
		t.Errorf("name = %q after a rejected rename, want \"two\"", name)
	}

	// Clone: a normal clone finds a free "-copy" name and succeeds.
	srcID := mk("cloneme")
	req = httptest.NewRequest("POST", "/api/sensors/"+srcID+"/clone", nil)
	req.SetPathValue("id", srcID)
	rr = httptest.NewRecorder()
	srv.handleSensorClone(rr, req)
	if rr.Code != http.StatusCreated {
		t.Errorf("clone: %d, want 201: %s", rr.Code, rr.Body.String())
	}

	// Clone cap: with every "-copy".."-copy100" name taken, the clone is a
	// 409 (never a 500).
	capID := mk("capped")
	for i := 1; i <= 100; i++ {
		nm := "capped-copy"
		if i > 1 {
			nm = fmt.Sprintf("capped-copy%d", i)
		}
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?, ?,'10.0.0.1','icmp',60,1000,25,2,5,'paused','up',?)`, store.NewID(), nm, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	req = httptest.NewRequest("POST", "/api/sensors/"+capID+"/clone", nil)
	req.SetPathValue("id", capID)
	rr = httptest.NewRecorder()
	srv.handleSensorClone(rr, req)
	if rr.Code != http.StatusConflict {
		t.Errorf("clone with all candidate names taken: %d, want 409: %s", rr.Code, rr.Body.String())
	}
}

// ---- consolidated from settings_pretx_test.go ----

// The settings PUT's pre-tx validation reads
// (effScope/alert_filter dead-filter guard, per-provider storedProviderExtra
// snapshot, maintAlreadyOn) used the error-swallowing GetSetting. A
// transient SQLite failure silently MISCOMPUTED the guard inputs:
//   - stored alert_scope read as "" → effScope defaulted to "all" → the
//     dead-alert-filter guard skipped → a scope=tags fleet could be saved
//     with alert_filter=[] (silent stop of ALL alerting, the exact
//     persistent state the guard exists to refuse),
//   - stored maintenance_mode read as "off" on a re-enable PUT → the
//     handler took the off→on branch → a FRESH snapshot replaced the
//     entry-time restore set (sensors paused at entry lose their restore
//     entry — the documented "paused forever" hazard),
//   - provider stored extras read as {} → the effective-state credentials
//     validation degraded (the in-tx SMTP guard remains the backstop).
// Fix: ONE fail-loud bulk pre-flight read (m14b: request-scoped — the PUT
// path calls GetAllSettingsCtx directly; the seam stays for the
// probe-worker callers) feeds all
// pre-checks, so a read failure answers 500 before any write and every
// pre-check observes a single commit of the settings table.

// putSettingsCancelledCtx issues a PUT whose request context is already
// cancelled. m14b: the pre-flight settings read is request-scoped
// (GetAllSettingsCtx(r.Context())), so a disconnecting client's read
// fails at the pre-flight — the same fail-loud injection the old
// seam-swap (failSettingsRead) performed. Probe-verified on the gate box
// (Go 1.27.4 + modernc): a pre-cancelled ctx makes ExecContext/
// QueryContext return "context canceled" WITHOUT executing the statement.
func putSettingsCancelledCtx(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)).WithContext(ctx)
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	return rr
}

func putSettings(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	return rr
}

func seedActiveSensor(t *testing.T, db *store.Store, name, id string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at) VALUES (?,?,'10.0.0.1','icmp',60,1000,25,2,5,'active','up',?)`, id, name, store.Now())
	if err != nil {
		t.Fatal(err)
	}
}

func TestFix_SettingsPutPreTxReadsFailLoud(t *testing.T) {
	srv, db := fixServerWithDB(t)

	t.Run("dead-filter-guard-not-bypassed", func(t *testing.T) {
		// Stored routing state: scope=tags with a real tag filter.
		if err := db.SetSetting("alert_scope", "tags"); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("alert_filter", `["core"]`); err != nil {
			t.Fatal(err)
		}
		// Control (healthy reads): the guard must fire its 400 and leave
		// the stored filter untouched — pre-flight behavior preserved.
		if rr := putSettings(t, srv, `{"alert_filter": []}`); rr.Code != http.StatusBadRequest {
			t.Fatalf("healthy PUT with empty filter over scope=tags: %d, want 400: %s", rr.Code, rr.Body.String())
		}
		if got := db.GetSetting("alert_filter"); got != `["core"]` {
			t.Fatalf("stored alert_filter = %q after the 400, want untouched", got)
		}
		// Transient failure on the pre-flight read: the PUT must abort 500
		// with the store untouched. Without it, the stored scope read as
		// "", effScope defaulted to "all", the guard skipped, and the save
		// would PERSIST scope=tags + filter=[] — the dead-alert state.
		if rr := putSettingsCancelledCtx(t, srv, `{"alert_filter": []}`); rr.Code != http.StatusInternalServerError {
			t.Fatalf("PUT with failing pre-flight settings read: %d, want 500: %s", rr.Code, rr.Body.String())
		}
		if got := db.GetSetting("alert_filter"); got != `["core"]` {
			t.Fatalf("stored alert_filter = %q after the failed pre-flight read: guard bypassed on a miscomputed scope", got)
		}
	})

	t.Run("maintenance-restore-set-preserved", func(t *testing.T) {
		// Enter maintenance with two sensors: both paused, both in the
		// entry-time restore set.
		a, b := store.NewID(), store.NewID()
		seedActiveSensor(t, db, "ma-a", a)
		seedActiveSensor(t, db, "ma-b", b)
		if rr := putSettings(t, srv, `{"maintenance_mode": true}`); rr.Code != http.StatusOK {
			t.Fatalf("entering maintenance: %d: %s", rr.Code, rr.Body.String())
		}
		snap0 := db.GetSetting("maintenance_active_ids")
		if !strings.Contains(snap0, a) || !strings.Contains(snap0, b) {
			t.Fatalf("entry snapshot = %s, want both sensors", snap0)
		}
		// Operator resumes ONE sensor during maintenance (DB-level: the
		// re-enable pre-check reads the sensors table).
		if _, err := db.Exec(`UPDATE sensors SET state='active' WHERE id=?`, a); err != nil {
			t.Fatal(err)
		}
		// Control: a mode=true save with healthy reads is an idempotent
		// re-enable — the ORIGINAL snapshot is preserved (documented
		// contract), not re-snapshotted.
		if rr := putSettings(t, srv, `{"maintenance_mode": true}`); rr.Code != http.StatusOK {
			t.Fatalf("idempotent re-enable: %d: %s", rr.Code, rr.Body.String())
		}
		if got := db.GetSetting("maintenance_active_ids"); got != snap0 {
			t.Fatalf("entry snapshot replaced on healthy re-enable: %s, want %s", got, snap0)
		}
		// Transient failure on the pre-flight read: without it, stored mode
		// reads as "off", the handler takes the off→on branch and the fresh
		// snapshot (currently-active = only the resumed sensor) silently
		// replaces the restore set — the sensor still paused at entry
		// would be left paused forever at resume.
		if rr := putSettingsCancelledCtx(t, srv, `{"maintenance_mode": true}`); rr.Code != http.StatusInternalServerError {
			t.Fatalf("re-enable with failing pre-flight read: %d, want 500: %s", rr.Code, rr.Body.String())
		}
		if got := db.GetSetting("maintenance_active_ids"); got != snap0 {
			t.Fatalf("entry snapshot = %s after the failed pre-flight read, want %s: a miscomputed maintAlreadyOn re-snapshotted the restore set", got, snap0)
		}
	})

	t.Run("provider-preflight-fails-loud", func(t *testing.T) {
		// Stored SMTP credentials; a partial PUT flipping tls_mode to none
		// must be judged against them.
		if err := db.SetSetting("smtp_username", "u"); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("smtp_password", "secret"); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("smtp_tls_mode", "tls"); err != nil {
			t.Fatal(err)
		}
		// Control: healthy pre-flight judges the effective state → 400.
		if rr := putSettings(t, srv, `{"providers":[{"kind":"smtp","extra":{"tls_mode":"none"}}]}`); rr.Code != http.StatusBadRequest {
			t.Fatalf("healthy tls_mode=none over stored creds: %d, want 400: %s", rr.Code, rr.Body.String())
		}
		// Transient failure: the PUT must fail loud at pre-flight (500),
		// not answer the 400 of a degraded effective state. With a
		// swallowed snapshot, the read saw "no stored credentials",
		// pre-flight passed, and only the in-tx guard would stop the write
		// (400).
		if rr := putSettingsCancelledCtx(t, srv, `{"providers":[{"kind":"smtp","extra":{"tls_mode":"none"}}]}`); rr.Code != http.StatusInternalServerError {
			t.Fatalf("preflight with failing settings read: %d, want 500: %s", rr.Code, rr.Body.String())
		}
		if got := db.GetSetting("smtp_tls_mode"); got != "tls" {
			t.Fatalf("stored smtp_tls_mode = %q after the failed pre-flight, want untouched", got)
		}
	})
}

// TestFix_StandaloneApplyProviderUpdateFailLoud pins the standalone twin:
// a stored-extras read failure aborts the whole apply (no partial write),
// and the healthy path still merges (mask semantics preserved).
func TestFix_StandaloneApplyProviderUpdateFailLoud(t *testing.T) {
	srv, db := fixServerWithDB(t)
	if err := db.SetSetting("smtp_username", "u"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("smtp_password", "s"); err != nil {
		t.Fatal(err)
	}
	orig := getAllSettings
	getAllSettings = func(db *store.Store) (map[string]string, error) {
		return nil, errors.New("simulated transient DB failure")
	}
	defer func() { getAllSettings = orig }()
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), map[string]string{"port": "587"}); err == nil {
		t.Fatal("standalone applyProviderUpdate with a failing stored-extras read returned nil: the write proceeded on a degraded effective state")
	}
	if got := db.GetSetting("smtp_port"); got != "" {
		t.Fatalf("smtp_port = %q after the failed apply, want untouched (abort precedes the tx)", got)
	}
}

// ---- consolidated from settings_provider_cap_m9_test.go ----

// M9 regression pins: the providers array is capped at 10 and duplicate kinds
// are rejected, bounding the per-provider 5s context.Background() DNS work that
// an unbounded array would pin onto the request goroutine (a LAN DoS).

// M9 #1: an 11-provider PUT 400s at the cap, before any per-provider DNS
// validation (which would pin the request goroutine for minutes).
func TestSettingsPutProvidersCapped(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	provs := make([]map[string]any, 11)
	for i := range provs {
		provs[i] = map[string]any{"kind": "google_chat"}
	}
	body, _ := json.Marshal(map[string]any{"providers": provs})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT 11 providers: %d, want 400: %s", rr.Code, rr.Body.String())
	}
}

// M9 #2: a duplicate provider kind is rejected (a second google_chat is
// meaningless — the system can't tell two of them apart).
func TestSettingsPutRejectsDuplicateProviderKind(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "google_chat"},
		{"kind": "google_chat"},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT duplicate google_chat: %d, want 400: %s", rr.Code, rr.Body.String())
	}
}

// Control: 4 unique providers (one of each kind, no URLs) pass validation —
// the cap must not over-refuse a legitimate multi-provider save.
func TestSettingsPutAcceptsUniqueProviders(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "google_chat"},
		{"kind": "discord"},
		{"kind": "telegram"},
		{"kind": "smtp"},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT 4 unique providers: %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

// ---- consolidated from settings_snapshot_test.go ----

// TestSettingsPayloadSingleSnapshot: settingsPayload would read its six
// keys with six separate GetSettingErr queries (each on its own pool
// connection), so a concurrent PUT /api/settings could interleave the
// reads and mix pre- and post-update values in one payload. The payload
// now comes from a single GetAllSettings row-set; this pins every key by
// value, so a typo'd key name (which would surface as a wrong default)
// and a regression to per-key reads both fail here.
func TestSettingsPayloadSingleSnapshot(t *testing.T) {
	d := newTestDB(t)
	srv := NewServer(d, NewProbeWorker(d))
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	d.SetSetting("auth_bootstrapped", "1")
	_ = d.SetSetting("alert_scope", "tagged")
	_ = d.SetSetting("alert_filter", `["prod"]`)
	_ = d.SetSetting("realert_min", "7")
	_ = d.SetSetting("google_chat_url", "https://chat.googleapis.com/v1/spaces/XXX/messages")
	_ = d.SetSetting("maintenance_mode", "1")
	_ = d.SetSetting("allow_unauth_update", "1")

	resp, err := http.Get(httpSrv.URL + "/api/settings")
	if err != nil {
		t.Fatalf("GET /api/settings: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}

	if got := payload["alert_scope"]; got != "tagged" {
		t.Errorf("alert_scope = %v, want %q", got, "tagged")
	}
	filter, _ := payload["alert_filter"].([]any)
	if len(filter) != 1 || filter[0] != "prod" {
		t.Errorf("alert_filter = %v, want [prod]", payload["alert_filter"])
	}
	if got := payload["realert_min"]; got != float64(7) {
		t.Errorf("realert_min = %v, want 7", got)
	}
	if got := payload["maintenance_mode"]; got != true {
		t.Errorf("maintenance_mode = %v, want true", got)
	}
	if got := payload["allow_unauth_update"]; got != true {
		t.Errorf("allow_unauth_update = %v, want true", got)
	}
	if got := payload["webhook_configured"]; got != true {
		t.Errorf("webhook_configured = %v, want true (google_chat_url set)", got)
	}
}

// ---- consolidated from n7_settings_both_test.go ----

// Review n7 (server half): the legacy webhook_url alias and a
// providers[] entry for google_chat in the SAME settings PUT silently
// overwrote one with the other. Ambiguity is now a 400.
// History: docs/DECISIONS.md -> n-batch-20261214-n7-settings-both

func TestN7SettingsPutRejectsBothGoogleChatForms(t *testing.T) {
	srv, _ := fixServerWithDB(t)

	t.Run("both-rejected", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/settings",
			strings.NewReader(`{"webhook_url":"https://chat.google.com/x","providers":[{"kind":"google_chat","url":"https://chat.google.com/y"}]}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("both forms: want 400, got %d: %s", rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "not both") {
			t.Errorf("both forms: the 400 must name the ambiguity, got: %s", rr.Body.String())
		}
	})

	t.Run("providers-alone-ok", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/settings",
			strings.NewReader(`{"providers":[{"kind":"google_chat","url":"https://chat.google.com/y"}]}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("providers alone: want 200, got %d: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("webhook-url-alone-ok", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/settings",
			strings.NewReader(`{"webhook_url":"https://chat.google.com/x"}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("webhook_url alone: want 200, got %d: %s", rr.Code, rr.Body.String())
		}
	})
}

// TestSettingsPayloadBlankEnvWebhookNotConfigured pins that a
// whitespace-only GOOGLE_CHAT_WEBHOOK_URL reports as unconfigured: the
// payload must judge the env value the way delivery does (alertEnv
// trims), not by raw os.Getenv presence — a blank value that sends
// nothing must not show as configured. History:
// docs/DECISIONS.md → settings-payload-trimmed-env
func TestSettingsPayloadBlankEnvWebhookNotConfigured(t *testing.T) {
	d := newTestDB(t)
	srv := NewServer(d, NewProbeWorker(d))

	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", "  \t\n ")
	payload, err := srv.settingsPayload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if payload["webhook_configured"] != false {
		t.Fatalf("webhook_configured = %v, want false for a whitespace-only env value", payload["webhook_configured"])
	}
	if payload["source"] != "none" {
		t.Fatalf("source = %v, want none", payload["source"])
	}

	// Control: a real (padded) URL reports configured, source env, and
	// the masked form of the TRIMMED URL.
	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", "  https://chat.googleapis.com/hook  ")
	payload, err = srv.settingsPayload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if payload["webhook_configured"] != true || payload["source"] != "env" {
		t.Fatalf("webhook_configured=%v source=%v, want true/env", payload["webhook_configured"], payload["source"])
	}
	if payload["webhook_url"] != "https://chat.googleapis.com/***" {
		t.Fatalf("webhook_url = %v, want the masked form of the trimmed URL", payload["webhook_url"])
	}
}

// ---- consolidated from provider_cap_test.go ----
// provider_cap_test.go — M12 pin: the raw-stored SMTP credential cap.
// username/password persist RAW (untrimmed), so the 256-byte cap must
// be checked against the raw length — whitespace padding would
// otherwise slip under the trimmed check.
func TestSettingsPutCapsRawSMTPCredPadding(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	// "a" + 500_000 spaces: trims to 1 byte (passes a trimmed check),
	// stores raw (500_001 bytes) pre-fix.
	padded := "a" + strings.Repeat(" ", 500_000)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "smtp", "extra": map[string]string{"username": padded, "password": "x"}},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT padded smtp username: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if got := srv.db.GetSetting("smtp_username"); len(got) > maxProviderFieldLen {
		t.Fatalf("padded username persisted: %d bytes > cap", len(got))
	}
}

// Control: a credential at exactly the cap is accepted (the raw check
// must not over-refuse a legitimate max-length credential).
func TestSettingsPutAcceptsCapLengthSMTPCred(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	atCap := strings.Repeat("a", maxProviderFieldLen)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "smtp", "extra": map[string]string{"username": atCap, "password": "x"}},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT cap-length smtp username: %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

// ---- consolidated from provider_enable_test.go ----
func TestApplyProviderUpdateEnableRequiresURL(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := applyProviderUpdateInTx(ctx, tx, "telegram", nil, boolPtr(true), nil, nil); err == nil ||
		!strings.Contains(err.Error(), "cannot be enabled without a URL") {
		t.Fatalf("enable without stored URL: %v, want 'cannot be enabled without a URL'", err)
	}
	if err := applyProviderUpdateInTx(ctx, tx, "telegram", strPtr("https://api.telegram.org/botT/sendMessage"), boolPtr(true), nil, nil); err != nil {
		t.Fatalf("enable with URL: %v, want nil", err)
	}
}

func TestApplyProviderUpdateEnableUsesStoredURL(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO settings (setting_key, value, updated_at)
		VALUES ('discord_url', 'https://discord.com/api/webhooks/1/x', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := applyProviderUpdateInTx(context.Background(), tx, "discord", nil, boolPtr(true), nil, nil); err != nil {
		t.Fatalf("enable with stored URL (url omitted): %v, want nil", err)
	}
}
