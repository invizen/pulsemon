package main

import (
	"sync"
	"testing"
	"time"
)

// TestKnownGoodBurstStopsAtRevocationCap drives admission concurrently with
// an active account lockout. Only the reserved known-good budget may bypass
// that lockout; later burst members must fall through to it.
func TestKnownGoodBurstStopsAtRevocationCap(t *testing.T) {
	oldCap := knownGoodRevokeFails
	knownGoodRevokeFails = 3
	t.Cleanup(func() { knownGoodRevokeFails = oldCap })

	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	const user, bucket = "admin", "10.9.9.9"
	k := knownGoodKey(user, bucket)
	a.loginThrottle.knownGood[k] = time.Now()
	a.loginThrottle.userLock[user] = time.Now().Add(time.Hour)

	const burst = 8
	start := make(chan struct{})
	kinds := make(chan int, burst)
	var wg sync.WaitGroup
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, kind := a.beginUserAttempt(user, bucket)
			kinds <- kind
		}()
	}
	close(start)
	wg.Wait()
	close(kinds)

	counts := make(map[int]int)
	for kind := range kinds {
		counts[kind]++
	}
	if counts[2] != knownGoodRevokeFails {
		t.Fatalf("known-good admissions = %d, want %d (the revocation budget)", counts[2], knownGoodRevokeFails)
	}
	if counts[0] != burst-knownGoodRevokeFails {
		t.Fatalf("lockout refusals = %d, want %d; the burst bypassed the account lockout", counts[0], burst-knownGoodRevokeFails)
	}

	a.loginThrottle.Lock()
	charged := a.loginThrottle.knownGoodFails[k]
	_, live := a.loginThrottle.knownGood[k]
	a.loginThrottle.Unlock()
	if charged != knownGoodRevokeFails {
		t.Fatalf("knownGoodFails = %d, want exactly %d", charged, knownGoodRevokeFails)
	}
	if !live {
		t.Fatal("admission cap revoked the exemption before a failure was recorded")
	}
	a.recordUserFail(user, bucket)
	a.loginThrottle.Lock()
	_, live = a.loginThrottle.knownGood[k]
	a.loginThrottle.Unlock()
	if live {
		t.Fatal("recordUserFail did not revoke the exhausted exemption")
	}
}
