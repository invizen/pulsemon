//go:build linux

// M8 regression pins: the TLS restart lock scope.
//  1. tlsRestarting (set when a restart is genuinely underway) makes
//     concurrent TLS mutations fail with 503 instead of renaming files
//     under the restart;
//  2. tlsSettingsMu is held ACROSS tlsRestartFn() — a mutation that
//     starts while the restart call is underway cannot interleave its
//     renames with the restart (the mid-rename mismatched-pair race);
//  3. the response WRITE (respondWithJSON + Flush) happens OUTSIDE the
//     mutex — a slow client's flush must not block a concurrent TLS
//     mutation (client network I/O used to hold the lock).
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLSRestartingFlagBlocksConcurrentMutation(t *testing.T) {
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsSettingsMu.Unlock()
	}()

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// Mark a restart in flight, exactly as the restart goroutine does
	// after tlsRestartFn reports restarted=true — flag AND fresh
	// deadline (the R1-followup2 concern-4 deadline layer: a flag
	// without a future deadline reads as expired and stops blocking).
	tlsSettingsMu.Lock()
	tlsRestarting = true
	tlsRestartingUntil = time.Now().Add(time.Minute)
	tlsSettingsMu.Unlock()

	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusServiceUnavailable {
		t.Errorf("PUT during restart-in-flight: %d, want 503 (a mutation must not rename files under a restart)", code)
	}
	if code := tlsDelete(srv, t); code != http.StatusServiceUnavailable {
		t.Errorf("DELETE during restart-in-flight: %d, want 503", code)
	}

	// The restart completes (flag cleared): mutations work again.
	tlsSettingsMu.Lock()
	tlsRestarting = false
	tlsRestartingUntil = time.Time{}
	tlsSettingsMu.Unlock()
	if code := tlsPutPortOnly(t, srv, 8445).Code; code != http.StatusOK {
		t.Errorf("PUT after restart completed: %d, want 200", code)
	}
	// Let the scheduled restart goroutine run to completion BEFORE the
	// deferred restore puts the real requestRestart back (a goroutine
	// firing after restore would restart the test process).
	waitForRestartCalls(t, &calls, 1)
	time.Sleep(300 * time.Millisecond)
}

func TestTLSRestartHoldsLockAcrossRestartCall(t *testing.T) {
	oldFn := tlsRestartFn
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	tlsRestartFn = func() restartOutcome {
		close(started)
		<-release
		return restartOutcome{restarted: true}
	}
	defer func() {
		unblock()
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
		tlsSettingsMu.Lock()
		tlsRestarting = false
		tlsSettingsMu.Unlock()
	}()
	atomic.StoreInt32(&tlsRestartPending, 0)

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	// PUT#1 schedules the restart (pair installed → willRestart).
	if code := tlsPutPortOnly(t, srv, 8444).Code; code != http.StatusOK {
		t.Fatalf("PUT#1: %d, want 200", code)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("restart goroutine never reached tlsRestartFn")
	}

	// DELETE#1 starts while the restart call is underway: it must BLOCK
	// on tlsSettingsMu (the lock is held across the call), then — after
	// the restart marks itself in flight — fail with 503.
	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodDelete, "/api/settings/tls", nil)
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsDelete(rec, req)
		done <- rec.Code
	}()
	select {
	case code := <-done:
		t.Fatalf("DELETE#1 completed with %d while the restart call was underway — tlsSettingsMu is NOT held across tlsRestartFn (mid-rename mismatched-pair race is back)", code)
	case <-time.After(150 * time.Millisecond):
		// still blocked on the mutex — correct.
	}

	unblock() // the restart call returns restarted=true → tlsRestarting → unlock
	select {
	case code := <-done:
		if code != http.StatusServiceUnavailable {
			t.Errorf("DELETE#1 after restart-in-flight: %d, want 503", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DELETE#1 never completed after the restart call returned")
	}
}

// blockingWR blocks its first Flush until the gate closes — standing in
// for a slow client whose write the handler must not hold the mutex for.
type blockingWR struct {
	http.ResponseWriter
	flushStarted chan struct{}
	gate         chan struct{}
	once         sync.Once
}

func (b *blockingWR) Flush() {
	b.once.Do(func() { close(b.flushStarted) })
	<-b.gate
	if rw, ok := b.ResponseWriter.(http.Flusher); ok {
		rw.Flush()
	}
}

func TestTLSResponseWriteOutsideLock(t *testing.T) {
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

	srv, _ := newTLSTestServer(t)
	installTestPair(t, srv, "8443")

	bf := &blockingWR{
		ResponseWriter: httptest.NewRecorder(),
		flushStarted:   make(chan struct{}),
		gate:           make(chan struct{}),
	}
	done1 := make(chan int, 1)
	go func() {
		body, _ := json.Marshal(map[string]any{"port": 8444})
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		srv.handleTLSSettingsPut(bf, req)
		done1 <- bf.ResponseWriter.(*httptest.ResponseRecorder).Code
	}()
	select {
	case <-bf.flushStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("PUT#1 never reached Flush")
	}

	// PUT#2 must complete while PUT#1's flush is still blocked: the
	// response write no longer holds tlsSettingsMu. (With the old
	// shape — respondWithJSON+Flush under the lock — PUT#2 would block
	// on the mutex and this select would time out.)
	done2 := make(chan int, 1)
	go func() {
		done2 <- tlsPutPortOnly(t, srv, 8445).Code
	}()
	select {
	case code := <-done2:
		if code != http.StatusOK {
			t.Errorf("PUT#2 during PUT#1's blocked flush: %d, want 200", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PUT#2 blocked while PUT#1's response flush was in progress — the response write still holds tlsSettingsMu (M8 regression)")
	}

	close(bf.gate) // let PUT#1 finish
	select {
	case <-done1:
	case <-time.After(3 * time.Second):
		t.Fatal("PUT#1 never completed after the gate opened")
	}
	// Let both scheduled restart goroutines run before the deferred
	// restore puts the real requestRestart back.
	waitForRestartCalls(t, &calls, 2)
	time.Sleep(300 * time.Millisecond)
}
