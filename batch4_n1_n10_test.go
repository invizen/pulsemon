package main

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// ---------- n1: RemoveUser delegates to the store's atomic check ----------

// TestFix_n1_RemoveUserDelegatesToStore pins that RemoveUser no longer runs a
// redundant non-atomic userExists pre-check (which failed OPEN on a DB error
// and masked a 500 as a 400 ErrLastUser). The store's atomic in-tx check is
// the single source of truth: last user -> ErrLastUser, missing user ->
// ErrUserNotFound.
func TestFix_n1_RemoveUserDelegatesToStore(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "u1", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddUser(ctx, "u2", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveUser(ctx, "u1"); err != nil {
		t.Fatalf("RemoveUser(u1): %v", err)
	}
	// Last remaining user: the store's atomic check must refuse with ErrLastUser.
	if err := a.RemoveUser(ctx, "u2"); !errors.Is(err, store.ErrLastUser) {
		t.Fatalf("RemoveUser(last) = %v, want store.ErrLastUser (not the old pre-check 400)", err)
	}
	// Missing user: the store's ErrUserNotFound, not a masked ErrLastUser.
	if err := a.RemoveUser(ctx, "ghost"); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("RemoveUser(ghost) = %v, want store.ErrUserNotFound", err)
	}
}

// ---------- n2: password checks — trim + rune-count min length ----------

// TestFix_n2_PasswordChecks pins: isCommonPassword trims surrounding spaces
// ("password " must be caught), and the min-length check counts RUNES, not
// UTF-8 bytes (a 7-rune multibyte password is rejected; an 8-rune one passes).
func TestFix_n2_PasswordChecks(t *testing.T) {
	if !isCommonPassword("password ") {
		t.Error(`isCommonPassword("password ") = false — must trim spaces before the blocklist lookup`)
	}
	if !isCommonPassword("  PASSWORD  ") {
		t.Error(`isCommonPassword("  PASSWORD  ") = false — must trim + casefold before lookup`)
	}

	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	// 8 runes, each 2 bytes (16 bytes total): must PASS min length (rune count).
	if err := a.AddUser(ctx, "u8", "éééééééé"); err != nil {
		t.Errorf("AddUser with an 8-rune (16-byte) password: %v — min length must count runes, not bytes", err)
	}
	// 7 runes: must be REJECTED (min 8 runes), even though it's 14 bytes.
	if err := a.AddUser(ctx, "u7", "ééééééé"); err == nil {
		t.Error("AddUser with a 7-rune password succeeded — min length must count runes (7 < 8)")
	}
}

// ---------- n4: expired session is deleted during re-validation ----------

// TestFix_n4_ExpiredSessionDeletedOnRevalidation pins the leak fix: a session
// that EXPIRES (not dropped) during the out-of-lock userExists re-validation
// query must be deleted from a.sessions, not leaked.
func TestFix_n4_ExpiredSessionDeletedOnRevalidation(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "u", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	tok, ok, _ := a.CreateSession(ctx, "u", "longenoughpw", false)
	if !ok {
		t.Fatal("CreateSession failed")
	}
	// The session must pass the FIRST expiry check, then expire during the
	// out-of-lock query. Give the first check 50ms; the query sleeps 200ms.
	a.mu.Lock()
	ss := a.sessions[tok]
	ss.expiry = time.Now().Add(50 * time.Millisecond)
	a.sessions[tok] = ss
	a.mu.Unlock()
	a.userOKCache = map[string]userOKEntry{} // force the re-validation query

	// M3 moved the re-validation query from existence to the hash seam;
	// the sleep stays inside whatever query the renewal path runs.
	orig := userHashQuery
	userHashQuery = func(as *AuthState, ctx context.Context, username string) (string, error) {
		time.Sleep(200 * time.Millisecond)
		return orig(as, ctx, username)
	}
	defer func() { userHashQuery = orig }()

	if _, ok, _, _, _ := a.SessionUserAndRenewal(context.Background(), tok, false); ok {
		t.Fatal("SessionUserAndRenewal succeeded on a session that expired during re-validation")
	}
	a.mu.Lock()
	_, leaked := a.sessions[tok]
	a.mu.Unlock()
	if leaked {
		t.Error("expired session leaked in a.sessions during re-validation (n4)")
	}
}

// ---------- n5: Enabled() rate-limits re-queries on sustained DB errors ----------

// TestFix_n5_EnabledRateLimitsOnSustainedError pins that a sustained COUNT(*)
// error re-queries at most once per TTL (the last-known value is kept and the
// TTL refreshed), not on every Enabled() call.
func TestFix_n5_EnabledRateLimitsOnSustainedError(t *testing.T) {
	db := newTestDB(t)
	a := NewAuthState(db)
	ctx := context.Background()
	if err := a.AddUser(ctx, "u", "longenoughpw"); err != nil {
		t.Fatal(err)
	}
	a.Enabled() // prime the cache (enabled = true)

	calls := 0
	a.userCountFn = func() (int, error) { calls++; return 0, errors.New("database is locked") }
	// Expire the cache with a NON-zero (known-state) timestamp: a zero
	// timestamp would hit the fail-closed path (which sets enabledAt even
	// without the n5 fix). A stale non-zero timestamp is the sustained-error
	// case the fix targets.
	a.enabledMu.Lock()
	a.enabledAt = time.Now().Add(-3 * time.Second)
	a.enabledAtFast.Store(0)
	a.enabledMu.Unlock()

	a.Enabled() // 1st query: calls = 1, TTL refreshed on the error
	a.Enabled() // rate-limited: calls stays 1
	a.Enabled() // rate-limited: calls stays 1
	if calls != 1 {
		t.Errorf("Enabled() re-queried %d times on a sustained DB error — must be rate-limited to 1 per TTL", calls)
	}
	if !a.Enabled() {
		t.Error("Enabled() flipped to disabled on a sustained DB error — must keep the last-known state")
	}
}

// ---------- n6: GET /api/sensors/{id} excludes deleting sensors ----------

// TestFix_n6_ByIDGetExcludesDeleting pins that the by-id GET returns 404 for a
// state='deleting' sensor (matching the list GET), so an inspector polling
// mid-delete does not render the sensor as UP.
func TestFix_n6_ByIDGetExcludesDeleting(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	ts := httptest.NewServer(srv.Mux())
	defer ts.Close()
	id := "n6s"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '10.0.0.1', 5, 1000, 25, 1, 5, 'deleting', 'up', '2026-01-01T00:00:00Z')`, id, "n6"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(ts.URL + "/api/sensors/" + id)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /api/sensors/%s (state=deleting) = %d — want 404 (n6)", id, resp.StatusCode)
	}
}

// ---------- n7: optF.MarshalJSON guards NaN/Inf ----------

// TestFix_n7_OptFIsInf pins that a corrupt REAL (NaN / +/-Inf) in optF
// serializes to null, never to the invalid JSON tokens "NaN"/"+Inf".
func TestFix_n7_OptFIsInf(t *testing.T) {
	for _, v := range []optF{optF(math.Inf(1)), optF(math.Inf(-1)), optF(math.NaN())} {
		b, err := v.MarshalJSON()
		if err != nil {
			t.Fatalf("optF(%v).MarshalJSON: %v", v, err)
		}
		var out interface{}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Errorf("optF(%v).MarshalJSON produced invalid JSON %q: %v", v, b, err)
		}
		if string(b) != "null" {
			t.Errorf("optF(%v).MarshalJSON = %q, want null", v, b)
		}
	}
}

// ---------- n8: deriveStatus guards down_after = 0 ----------

// TestFix_n8_DeriveStatusZeroDownAfterNotError pins that a hand-edited
// down_after = 0 row does not mark a SUCCEEDING newest probe (consec = 0) as
// "error" via 0 >= 0. The newest probe succeeds but the previous one was a
// loss, so the UP rule does not fire and the consec check is reached.
func TestFix_n8_DeriveStatusZeroDownAfterNotError(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	ctx := context.Background()
	id := "n8s"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '10.0.0.1', 5, 1000, 25, 0, 5, 'active', 'up', '2026-01-01T00:00:00Z')`, id, "n8"); err != nil {
		t.Fatal(err)
	}
	var sk int64
	if err := db.QueryRow(`SELECT sk FROM sensors WHERE id = ?`, id).Scan(&sk); err != nil {
		t.Fatal(err)
	}
	// Older probe: loss (rtt NULL). Newer probe: success (rtt 10ms).
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES (?, 1000, NULL)`, sk); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES (?, 2000, 10)`, sk); err != nil {
		t.Fatal(err)
	}
	c := sensorConfig{id: id, sk: sk, downAfter: 0, lossWarn: 25}
	if got := pw.deriveStatus(ctx, c, "up"); got == "error" {
		t.Errorf("deriveStatus with down_after=0 and a succeeding newest probe = %q — must not be 'error' (n8: consec>0 guard)", got)
	}
}

// ---------- n9: alertTarget trims leading whitespace ----------

// TestFix_n9_AlertTargetTrimsWhitespace pins that a legacy whitespace-prefixed
// URL still has its userinfo stripped (authorityStart expects the scheme at
// offset 0).
func TestFix_n9_AlertTargetTrimsWhitespace(t *testing.T) {
	got := alertTarget("  https://user:pass@example.com/hook")
	if got != "https://example.com/hook" {
		t.Errorf("alertTarget(whitespace-prefixed URL) = %q, want %q (n9)", got, "https://example.com/hook")
	}
}

// ---------- n10: pingKey uses netip.Addr (no per-ping string alloc) ----------

// TestFix_n10_MkKeyUsesNetipAddr pins that mkKey normalizes the destination to
// a netip.Addr (comparable, allocation-free) so the pending map key works for
// v4 and v6 and is deterministic.
func TestFix_n10_MkKeyUsesNetipAddr(t *testing.T) {
	k := mkKey(1, net.ParseIP("10.0.0.1"))
	if k.dst != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("mkKey(10.0.0.1).dst = %v, want netip 10.0.0.1", k.dst)
	}
	if k2 := mkKey(1, net.ParseIP("10.0.0.1")); k != k2 {
		t.Error("mkKey is not deterministic — the pending map key would break")
	}
	if k3 := mkKey(1, net.ParseIP("10.0.0.2")); k == k3 {
		t.Error("different destinations produced the same pingKey")
	}
}
