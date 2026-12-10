//go:build linux

// m3 regression pins: the TLS restart state machine.
//  1. a restart that did NOT happen must re-arm the dedupe flag, or every
//     later TLS change is silently dropped until the process dies;
//  2. the PUT response's "restarting" must match whether a restart is
//     actually scheduled (a plain-HTTP port-only change restarts nothing);
//  3. the restart decision must run on the listener config re-read INSIDE
//     tlsSettingsMu — a DELETE completing between the pre-lock load and
//     the decision must not leave the decision on a stale certPath.
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// installTestPair places a valid pair directly on disk (the same pattern
// tls_atomic_install_test.go uses) — no handler, no restart scheduled, so
// the restart call count stays attributable to the request under test.
func installTestPair(t *testing.T, srv *Server, port string) {
	t.Helper()
	dir := tlsDir(srv.db)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, _ := makeTestCert(t, "ec")
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.db.SetSetting("listener_https_port", port); err != nil {
		t.Fatal(err)
	}
}

// tlsPutPortOnly issues a port-only PUT and returns the recorder — the body
// carries the "restarting" flag under test.
func tlsPutPortOnly(t *testing.T, srv *Server, port int) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"port": port})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handleTLSSettingsPut(rec, req)
	return rec
}

func waitForRestartCalls(t *testing.T, calls *int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(calls) < want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTLSRestartFailedReArms pins m3 #1: when tlsRestartFn reports the
// restart did NOT happen (systemd helper failed to start, re-exec failed),
// the dedupe flag must re-arm — otherwise every later TLS change is
// silently dropped until the process dies. A restart that DID happen must
// not re-arm (the process is being replaced; a duplicate schedule is what
// the flag exists to prevent).
func TestTLSRestartFailedReArms(t *testing.T) {
	oldFn := tlsRestartFn
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		// M8 added tlsRestarting: the "successful restart" arm below
		// leaves it set (the process is being replaced), and later
		// tests' PUT/DELETE would 503 on it. Clear it (and its
		// R1-followup2 deadline) with the lock.
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsRestartingUntil = time.Time{}
		tlsSettingsMu.Unlock()
	}()

	t.Run("failed restart re-arms", func(t *testing.T) {
		atomic.StoreInt32(&tlsRestartPending, 0)
		var calls int32
		tlsRestartFn = func() restartOutcome {
			atomic.AddInt32(&calls, 1)
			return restartOutcome{} // restarted=false: the process lives on
		}
		scheduleTLSRestart()
		waitForRestartCalls(t, &calls, 1)
		if f := atomic.LoadInt32(&tlsRestartPending); f != 0 {
			t.Fatalf("tlsRestartPending = %d after a FAILED restart, want 0 — a wedged flag silently drops every later TLS change", f)
		}
		scheduleTLSRestart()
		waitForRestartCalls(t, &calls, 2)
		if n := atomic.LoadInt32(&calls); n != 2 {
			t.Fatalf("restart calls = %d, want 2 — a re-armed flag must let the next TLS change schedule", n)
		}
	})

	t.Run("successful restart does not re-arm", func(t *testing.T) {
		atomic.StoreInt32(&tlsRestartPending, 0)
		var calls int32
		tlsRestartFn = func() restartOutcome {
			atomic.AddInt32(&calls, 1)
			return restartOutcome{restarted: true}
		}
		scheduleTLSRestart()
		waitForRestartCalls(t, &calls, 1)
		time.Sleep(300 * time.Millisecond)
		scheduleTLSRestart() // still deduplicated: the flag stays 1
		time.Sleep(300 * time.Millisecond)
		if n := atomic.LoadInt32(&calls); n != 1 {
			t.Fatalf("restart calls = %d, want 1 — a successful restart must not re-arm the dedupe flag", n)
		}
	})
}

// TestTLSRestartingFlagConsistency pins m3 #2: the PUT response's
// "restarting" must report whether a restart will actually be scheduled. A
// port-only change on a plain-HTTP listener (no pair installed, none in the
// body) touches no active listener — no restart is scheduled — yet the old
// response reported autoRestarts() unconditionally, telling the client the
// process was restarting when it never would.
func TestTLSRestartingFlagConsistency(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
	}()

	t.Run("plain-HTTP port-only: no restart reported, none scheduled", func(t *testing.T) {
		srv, _ := newTLSTestServer(t) // helper stubs tlsTestBind to nil
		atomic.StoreInt32(&tlsRestartPending, 0)
		atomic.StoreInt32(&calls, 0)

		rec := tlsPutPortOnly(t, srv, 8443)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT = %d, want 200: %s", rec.Code, rec.Body)
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if b, _ := resp["restarting"].(bool); b {
			t.Errorf("restarting = true for a port-only change with no pair installed and none requested — nothing restarts, the response must not claim it")
		}
		time.Sleep(400 * time.Millisecond)
		if n := atomic.LoadInt32(&calls); n != 0 {
			t.Errorf("restart calls = %d, want 0 — a plain-HTTP port-only change must not schedule a restart", n)
		}
	})

	t.Run("installed pair, port change: restart reported and scheduled", func(t *testing.T) {
		srv, _ := newTLSTestServer(t)
		installTestPair(t, srv, "8443")
		atomic.StoreInt32(&tlsRestartPending, 0)
		atomic.StoreInt32(&calls, 0)

		rec := tlsPutPortOnly(t, srv, 9443)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT = %d, want 200: %s", rec.Code, rec.Body)
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		want := autoRestarts() // a pair is involved: restart where available
		if b, _ := resp["restarting"].(bool); b != want {
			t.Errorf("restarting = %v, want %v (pair installed, port moved)", b, want)
		}
		time.Sleep(400 * time.Millisecond)
		if n := atomic.LoadInt32(&calls); n != 1 {
			t.Errorf("restart calls = %d, want 1 — an existing pair whose port moved must schedule a restart", n)
		}
	})
}

// TestTLSPutUsesFreshCfgInsideLock pins m3 #3: the restart decision must
// run on the listener config re-read INSIDE tlsSettingsMu. A DELETE that
// completes between the PUT's pre-lock config load and the decision must
// not leave the PUT scheduling a restart for a pair that no longer exists
// (and reporting restarting=true for it).
func TestTLSPutUsesFreshCfgInsideLock(t *testing.T) {
	oldFn := tlsRestartFn
	oldBind := tlsTestBind
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		tlsTestBind = oldBind
		atomic.StoreInt32(&tlsRestartPending, 0)
	}()

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")
	atomic.StoreInt32(&tlsRestartPending, 0)

	// The DELETE lands inside the PUT's preflight bind probe — i.e. after
	// the pre-lock config load, before the in-lock decision. Wait for the
	// DELETE's OWN restart to fire and re-arm the flag, so a (buggy) PUT
	// schedule would not be swallowed by the dedupe guard.
	tlsTestBind = func(network, addr string) error {
		if code := tlsDelete(srv, t); code != http.StatusOK {
			t.Errorf("concurrent DELETE = %d, want 200", code)
		}
		waitForRestartCalls(t, &calls, 1)
		atomic.StoreInt32(&tlsRestartPending, 0)
		return nil
	}

	rec := tlsPutPortOnly(t, srv, 9443)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d, want 200: %s", rec.Code, rec.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if b, _ := resp["restarting"].(bool); b {
		t.Errorf("restarting = true for a port-only PUT whose pair was deleted before the decision — the stale certPath reported a restart that will not happen")
	}
	time.Sleep(400 * time.Millisecond)
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("restart calls = %d, want 1 (the DELETE's own restart only) — the PUT must not schedule on the stale config", n)
	}
}
