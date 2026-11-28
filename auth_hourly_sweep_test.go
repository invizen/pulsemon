package main

import (
	"fmt"
	"testing"
	"time"
)

// TestSweepThrottleHourlyWindow pins the C2 fix: userHour is evicted by its
// OWN 1-hour window (not by the 60s userFails rule), and len(userHour) is
// part of the sweep trigger AND the hard cap. Pre-fix a 1025-bogus-name
// spray every 61s swept a paced attacker's budget mid-hour (no fails in
// the last 60s, no active lock → evicted), so the 30/hr cap never fired.
// History: docs/DECISIONS.md → throttle-hourly-sweep-window.
func TestSweepThrottleHourlyWindow(t *testing.T) {
	// (1) The finding's attack shape: a victim at 29 fails spread over
	// the past hour (rolling window empty) + a 1025-bogus-name spray
	// that trips the sweep. The victim's mid-hour budget must survive.
	t.Run("sprayCannotResetMidHourBudget", func(t *testing.T) {
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		a.loginThrottle.userHour["victim"] = &userHourBudget{
			start: now.Add(-50 * time.Minute),
			count: 29,
		}
		for i := 0; i < 1025; i++ {
			a.loginThrottle.userFails[fmt.Sprintf("bogus-%04d", i)] = []time.Time{now}
		}
		if ok, _ := a.beginAttempt("203.0.113.50"); !ok {
			t.Fatal("beginAttempt refused the spray IP")
		}
		a.loginThrottle.Lock()
		b, ok := a.loginThrottle.userHour["victim"]
		a.loginThrottle.Unlock()
		if !ok || b.count != 29 {
			t.Fatalf("victim's hourly budget after the spray = %+v (present=%v), want {start:-50m count:29} — the sweep must not reset a mid-hour budget", b, ok)
		}
	})

	// (2) Positive control for the eviction path: a fully elapsed window
	// with no active lockout is still evicted (the fix must not make
	// userHour unbounded from the other side).
	t.Run("expiredBudgetEvicted", func(t *testing.T) {
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		a.loginThrottle.userHour["victim"] = &userHourBudget{
			start: now.Add(-70 * time.Minute),
			count: 30,
		}
		a.loginThrottle.Lock()
		a.sweepThrottle(now)
		a.loginThrottle.Unlock()
		a.loginThrottle.Lock()
		_, ok := a.loginThrottle.userHour["victim"]
		a.loginThrottle.Unlock()
		if ok {
			t.Fatal("a 70-minute-old budget with no lockout survived the sweep — expired budgets must still be evicted")
		}
	})

	// (3) Positive control for the lockout contract: an ACTIVE lockout
	// keeps the budget past the window (persist-across-rolling-lockouts).
	t.Run("activeLockoutKeepsBudget", func(t *testing.T) {
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		a.loginThrottle.userHour["victim"] = &userHourBudget{
			start: now.Add(-70 * time.Minute),
			count: 30,
		}
		a.loginThrottle.userLock["victim"] = now.Add(time.Hour)
		a.loginThrottle.Lock()
		a.sweepThrottle(now)
		a.loginThrottle.Unlock()
		a.loginThrottle.Lock()
		b, ok := a.loginThrottle.userHour["victim"]
		a.loginThrottle.Unlock()
		if !ok || b.count != 30 {
			t.Fatalf("an active-lockout budget was dropped by the sweep (present=%v) — the persist-across-lockouts contract requires it to survive", b)
		}
	})

	// (4) The sweep trigger watches len(userHour) on its own: a spray
	// that grows ONLY userHour (no userFails, no knownGood) must trip
	// the sweep. Pre-fix the trigger watched fails/userFails/knownGood
	// only, so userHour grew unbounded and its entries never got swept.
	t.Run("triggerWatchesUserHour", func(t *testing.T) {
		old := throttleSweepThreshold
		throttleSweepThreshold = 3
		defer func() { throttleSweepThreshold = old }()
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		for i := 0; i < 3; i++ {
			a.loginThrottle.userHour[fmt.Sprintf("fresh-%d", i)] = &userHourBudget{start: now, count: 1}
		}
		a.loginThrottle.userHour["stale"] = &userHourBudget{start: now.Add(-70 * time.Minute), count: 30}
		if ok, _ := a.beginAttempt("203.0.113.51"); !ok {
			t.Fatal("beginAttempt refused")
		}
		a.loginThrottle.Lock()
		_, stale := a.loginThrottle.userHour["stale"]
		ns := a.loginThrottle.nextSweep
		a.loginThrottle.Unlock()
		if stale {
			t.Fatal("the stale userHour entry survived — the sweep trigger must watch len(userHour), not just fails/userFails/knownGood")
		}
		if !ns.After(now) {
			t.Fatal("nextSweep not advanced — the sweep did not run on a userHour-only growth")
		}
	})

	// (5) The hard cap wipes userHour on its own. Isolation: the
	// userFails layer trips the sweep trigger (4 > 3) but stays under
	// its own cap (4 ≤ 5), so pre-fix NOTHING wiped userHour — and all
	// six userHour entries survive the sweep under BOTH the old and the
	// new rule (4 with in-window fails, 2 under active lockout), so
	// only the cap can remove them.
	t.Run("hardCapWipesUserHourAlone", func(t *testing.T) {
		oldT, oldH := throttleSweepThreshold, throttleHardCap
		throttleSweepThreshold, throttleHardCap = 3, 5
		defer func() { throttleSweepThreshold, throttleHardCap = oldT, oldH }()
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		for i := 0; i < 4; i++ {
			u := fmt.Sprintf("u%d", i)
			a.loginThrottle.userHour[u] = &userHourBudget{start: now, count: 1}
			a.loginThrottle.userFails[u] = []time.Time{now}
		}
		for i := 4; i < 6; i++ {
			u := fmt.Sprintf("u%d", i)
			a.loginThrottle.userHour[u] = &userHourBudget{start: now, count: 1}
			a.loginThrottle.userLock[u] = now.Add(time.Hour)
		}
		if ok, _ := a.beginAttempt("203.0.113.52"); !ok {
			t.Fatal("beginAttempt refused")
		}
		a.loginThrottle.Lock()
		n := len(a.loginThrottle.userHour)
		a.loginThrottle.Unlock()
		if n != 0 {
			t.Fatalf("userHour = %d entries after the cap, want 0 — the hard cap must include userHour on its own", n)
		}
	})

	// (6) Positive control: under the cap, fresh budgets survive the
	// sweep+cap pass untouched.
	t.Run("underCapNothingWiped", func(t *testing.T) {
		oldT, oldH := throttleSweepThreshold, throttleHardCap
		throttleSweepThreshold, throttleHardCap = 3, 5
		defer func() { throttleSweepThreshold, throttleHardCap = oldT, oldH }()
		a := NewAuthState(nil)
		a.ensureThrottleMaps()
		now := time.Now()
		for i := 0; i < 4; i++ {
			u := fmt.Sprintf("u%d", i)
			a.loginThrottle.userHour[u] = &userHourBudget{start: now, count: 1}
			a.loginThrottle.userFails[u] = []time.Time{now}
		}
		if ok, _ := a.beginAttempt("203.0.113.53"); !ok {
			t.Fatal("beginAttempt refused")
		}
		a.loginThrottle.Lock()
		n := len(a.loginThrottle.userHour)
		a.loginThrottle.Unlock()
		if n != 4 {
			t.Fatalf("userHour = %d entries, want 4 — under the cap the sweep+cap pass keeps fresh budgets", n)
		}
	})
}
