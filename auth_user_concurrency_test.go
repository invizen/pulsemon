package main

// C3 pins: the per-username gate must RESERVE the attempt BEFORE the KDF.
// The pre-C3 shape (read-only checkUserLock + post-KDF recordUserFail) let
// N concurrent requests — N = source IPs × the per-IP cap — all pass the
// check before any of them recorded a failure, so a multi-IP burst ran the
// KDF N times against one account in one wave instead of the intended
// 7/60s + 30/hr cadence.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TestBeginUserAttemptCapsConcurrentAdmissions is the unit pin: 50
// concurrent gate calls for one account (fresh buckets, so the per-IP layer
// is irrelevant here) admit EXACTLY loginFailMax — the rest are refused
// (rolling window full → 5-min lockout) without a reservation and without
// ever reaching the KDF.
func TestBeginUserAttemptCapsConcurrentAdmissions(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	const n = 50
	var wg sync.WaitGroup
	admitted := make(chan bool, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ok, _, _ := a.beginUserAttempt("admin", fmt.Sprintf("10.7.7.%d", i+1))
			admitted <- ok
		}(i)
	}
	close(start)
	wg.Wait()
	close(admitted)

	count := 0
	for ok := range admitted {
		if ok {
			count++
		}
	}
	if count != loginFailMax {
		t.Fatalf("concurrent admissions = %d, want %d (the rolling cap — the rest must refuse before the KDF)", count, loginFailMax)
	}
	a.loginThrottle.Lock()
	_, locked := a.loginThrottle.userLock["admin"]
	a.loginThrottle.Unlock()
	if !locked {
		t.Fatal("the account must be locked once the rolling window fills")
	}
}

// TestLoginConcurrentBurstCapsKDF is the end-to-end pin for the finding:
// 30 concurrent logins for one account from 30 distinct fresh IPs (each
// under the per-IP cap, so the per-IP layer admits all 30). The pre-C3 gate
// answered 401 for all 30 (every request passed the read-only check before
// the first bcrypt finished); the fixed gate admits EXACTLY loginFailMax to
// the KDF (401) and refuses the rest with a fast 429.
func TestLoginConcurrentBurstCapsKDF(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	srv.auth.trustedProxies = parseTrustedProxies("127.0.0.0/8")
	httpSrv := httptest.NewServer(srv.authGate())
	defer httpSrv.Close()

	if err := srv.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
		t.Fatal(err)
	}

	const n = 30
	var wg sync.WaitGroup
	start := make(chan struct{})
	statuses := make(chan int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r := loginPost(t, httpSrv.URL, `{"username":"admin","password": "***"}`, fmt.Sprintf("10.8.8.%d", i+1))
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			statuses <- r.StatusCode
		}(i)
	}
	close(start)
	wg.Wait()
	close(statuses)

	kdf, refused := 0, 0
	for code := range statuses {
		switch code {
		case http.StatusUnauthorized:
			kdf++
		case http.StatusTooManyRequests:
			refused++
		default:
			t.Fatalf("concurrent burst: unexpected status %d (want 401 for the admitted KDFs, 429 for the refused)", code)
		}
	}
	if kdf != loginFailMax {
		t.Fatalf("KDF runs = %d, want %d (the per-username rolling cap — the pre-C3 gate let all %d pass)", kdf, loginFailMax, n)
	}
	if refused != n-loginFailMax {
		t.Fatalf("refused = %d, want %d", refused, n-loginFailMax)
	}
}

// TestRefundUserAttemptReleasesReservation pins the disconnect contract: a
// reserved attempt whose KDF never ran (!kdfRan) is released — the account's
// budget drops by one, and a lockout that the refund takes under threshold
// is lifted (a refund that left the account over budget must not open the
// gate).
func TestRefundUserAttemptReleasesReservation(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()

	// Fill the rolling window to the cap (7 reserved) → the 8th locks.
	for i := 0; i < loginFailMax; i++ {
		if ok, _, _ := a.beginUserAttempt("admin", "10.1.1.1"); !ok {
			t.Fatalf("setup: admission %d refused", i)
		}
	}
	if ok, _, _ := a.beginUserAttempt("admin", "10.1.1.2"); ok {
		t.Fatal("setup: the 8th attempt must be refused (window full)")
	}

	// A disconnect refunds ONE reservation: the window has room again.
	a.refundUserAttempt("admin")
	if ok, _, _ := a.beginUserAttempt("admin", "10.1.1.3"); !ok {
		t.Fatal("after the refund the window must have room for one more admission")
	}

	// Refunding back to zero also releases the lockout.
	for i := 0; i < loginFailMax; i++ {
		a.refundUserAttempt("admin")
	}
	a.loginThrottle.Lock()
	_, locked := a.loginThrottle.userLock["admin"]
	n := len(a.loginThrottle.userFails["admin"])
	a.loginThrottle.Unlock()
	if locked {
		t.Fatal("the lockout must lift once the refunds take the window under the cap")
	}
	if n != 0 {
		t.Fatalf("rolling window = %d after the full refund, want 0", n)
	}
}
