// Batch-3 (m10-m18) cluster 2 pins. m17: Enabled() clock-jump guard,
// beginAttempt hard-cap wipes outside the nextSweep gate, refundAttempt key
// deletion.
package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// m17(1): Enabled()'s lock-free fast path guards the wall-clock diff so a
// backward NTP step (negative diff) cannot pin the cached state for
// delta+TTL and hide CLI auth-user changes.
func TestEnabledFastPathClockJumpGuard(t *testing.T) {
	src := readSource(t, "auth.go")
	if !regexp.MustCompile(`diff := time\.Now\(\)\.UnixNano\(\) - at[\s\S]*?diff >= 0 && diff < enabledTTL\.Nanoseconds\(\)`).MatchString(src) {
		t.Fatal("Enabled() must guard the wall-clock diff (diff >= 0) against a backward NTP step")
	}
}

// m17(2): the hard-cap memory wipes run OUTSIDE the nextSweep gate, so a
// distributed flood during the 30s sweep cooldown can't grow a layer unbounded.
func TestBeginAttemptHardCapWipesOutsideSweepGate(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	origT, origH := throttleSweepThreshold, throttleHardCap
	throttleSweepThreshold, throttleHardCap = 2, 3
	t.Cleanup(func() { throttleSweepThreshold, throttleHardCap = origT, origH })

	// Force the sweep gate CLOSED (nextSweep in the future) so ONLY the m17
	// out-of-gate wipe can bound the map.
	a.loginThrottle.Lock()
	a.loginThrottle.nextSweep = time.Now().Add(time.Hour)
	for i := 0; i < 5; i++ {
		a.loginThrottle.fails[fmt.Sprintf("ip%d", i)] = []time.Time{time.Now()}
	}
	a.loginThrottle.Unlock()

	a.beginAttempt("newip")
	a.loginThrottle.Lock()
	n := len(a.loginThrottle.fails)
	a.loginThrottle.Unlock()
	if n > throttleHardCap {
		t.Fatalf("hard-cap wipe must run outside the sweep gate (fails=%d, cap=%d)", n, throttleHardCap)
	}
}

// m17(3): refundAttempt deletes the key when its slice drains to empty (a long
// tail of refunds otherwise leaks one empty-slice entry per IP).
func TestRefundAttemptDeletesDrainedKey(t *testing.T) {
	a := NewAuthState(newTestDB(t))
	a.ensureThrottleMaps()
	a.loginThrottle.Lock()
	a.loginThrottle.fails["ip1"] = []time.Time{time.Now()}
	a.loginThrottle.Unlock()
	a.refundAttempt("ip1")
	a.loginThrottle.Lock()
	_, ok := a.loginThrottle.fails["ip1"]
	a.loginThrottle.Unlock()
	if ok {
		t.Fatal("refundAttempt must delete the key when its slice drains to empty")
	}
}

// m18(1): purgeOld's events delete is a SINGLE batched statement (no
// per-sensor loop, no sensor_id filter) — events has idx_events_ts and no tail
// exemption, so the old per-sensor loop took N WAL write locks/hour for nothing.
func TestPurgeOldEventsSingleBatched(t *testing.T) {
	src := readSource(t, "probe.go")
	if !regexp.MustCompile(`DELETE FROM events WHERE id IN \(\s*SELECT id FROM events WHERE ts < \? LIMIT \?\)`).MatchString(src) {
		t.Fatal("purgeOld events must be a single batched delete (WHERE ts < ? LIMIT ?), not a per-sensor loop")
	}
	if regexp.MustCompile(`DELETE FROM events WHERE id IN \(\s*SELECT id FROM events WHERE sensor_id`).MatchString(src) {
		t.Fatal("purgeOld events must NOT filter per-sensor (no sensor_id in the events delete)")
	}
}

// m18(2): SensorKeys takes a context (shutdown-cancellable) and uses
// QueryContext.
func TestSensorKeysTakesContext(t *testing.T) {
	src := readSource(t, "internal/store/store.go")
	if !regexp.MustCompile(`func \(db \*Store\) SensorKeys\(ctx context\.Context\) \(\[\]SensorKey, error\) \{[\s\S]*?db\.QueryContext\(ctx,`).MatchString(src) {
		t.Fatal("SensorKeys must take a context.Context and use QueryContext (shutdown-cancellable)")
	}
}

// m18(3): NewStoreReadOnly converts slashes BEFORE escaping (the old order made
// ToSlash dead code on Windows).
func TestNewStoreReadOnlySlashBeforeEscape(t *testing.T) {
	src := readSource(t, "internal/store/store.go")
	if !regexp.MustCompile(`url\.PathEscape\(filepath\.ToSlash\(path\)\)`).MatchString(src) {
		t.Fatal("NewStoreReadOnly must do url.PathEscape(filepath.ToSlash(path)) — ToSlash first, else it's dead code on Windows")
	}
}

// m14(1): settingsPayload reuses its single GetAllSettings snapshot for the
// provider and TLS reads (the old shape issued a second bulk read + a third
// GetSetting, so a concurrent PUT could mix pre-/post-update values).
func TestSettingsPayloadReusesSnapshot(t *testing.T) {
	src := readSource(t, "api_settings.go")
	if !regexp.MustCompile(`providerStatusesFrom\(settings\)`).MatchString(src) {
		t.Fatal("settingsPayload must reuse the settings snapshot via providerStatusesFrom(settings)")
	}
	if !regexp.MustCompile(`tlsPayloadFrom\(loadListenerCfgFrom\(settings\["listener_https_port"\]\)\)`).MatchString(src) {
		t.Fatal("settingsPayload must reuse the settings snapshot via tlsPayloadFrom(loadListenerCfgFrom(...))")
	}
}

// m14(2): EnterMaintenanceWithFreshSnapshot fails closed with a typed sentinel
// when the authoritative in-tx snapshot is 0 sensors (the old shape marshaled
// "null" and enabled maintenance with 0 sensors — the state the 400 guard
// forbids).
func TestEnterMaintenanceNoActiveSensorsSentinel(t *testing.T) {
	db := newTestDB(t)
	// No sensors created → 0 active.
	ids, err := db.EnterMaintenanceWithFreshSnapshot(context.Background())
	if !errors.Is(err, store.ErrNoActiveSensors) {
		t.Fatalf("EnterMaintenanceWithFreshSnapshot with 0 active sensors must return ErrNoActiveSensors (got ids=%v err=%v)", ids, err)
	}
	if ids != nil {
		t.Fatalf("must return nil ids on the 0-sensor sentinel (got %v)", ids)
	}
	// Mode flag must NOT be set (the tx rolled back).
	if v := db.GetSetting("maintenance_mode"); v == "1" {
		t.Fatal("maintenance mode must not be enabled on the 0-sensor sentinel (tx must roll back)")
	}
}

// m13(1): the DELETE cascade runs on the server-lifetime context (survives a
// client disconnect, cancels on shutdown) — NOT context.WithoutCancel, which
// stripped baseCancel and let a slow cascade write past db.Close().
func TestDeleteCascadeUsesShutdownCtx(t *testing.T) {
	asrc := readSource(t, "api.go")
	if !regexp.MustCompile(`shutdownCtx context\.Context`).MatchString(asrc) {
		t.Fatal("Server must carry a shutdownCtx context.Context field")
	}
	msrc := readSource(t, "main.go")
	if !regexp.MustCompile(`func newHTTPServer\(handler http\.Handler\) \(\*http\.Server, context\.Context, context\.CancelFunc\)`).MatchString(msrc) {
		t.Fatal("newHTTPServer must return the baseCtx (3-value) so runServer can wire Server.shutdownCtx")
	}
	if !regexp.MustCompile(`server\.shutdownCtx = baseCtx`).MatchString(msrc) {
		t.Fatal("runServer must set server.shutdownCtx = baseCtx")
	}
	ssrc := readSource(t, "api_sensors.go")
	if !regexp.MustCompile(`ctx := s\.shutdownCtx`).MatchString(ssrc) {
		t.Fatal("the DELETE cascade must run on s.shutdownCtx (survives client disconnect, cancels on shutdown)")
	}
	if regexp.MustCompile(`ctx := context\.WithoutCancel\(r\.Context\(\)\)`).MatchString(ssrc) {
		t.Fatal("the DELETE cascade must NOT use context.WithoutCancel(r.Context()) (it strips baseCancel)")
	}
}

// m13(2): the four batched-delete endpoints extend the 30s server WriteTimeout
// via SetWriteDeadline (a 1.7M-row wipe on slow storage can exceed 30s and
// drop the HTTP response).
func TestDeleteEndpointsExtendWriteDeadline(t *testing.T) {
	src := readSource(t, "api_sensors.go")
	n := len(regexp.MustCompile(`rc\.SetWriteDeadline\(time\.Now\(\)\.Add\(120 \* time\.Second\)\)`).FindAllString(src, -1))
	if n < 4 {
		t.Fatalf("the four batched-delete endpoints must extend the WriteTimeout (found %d SetWriteDeadline(120s) calls, want >= 4)", n)
	}
}
