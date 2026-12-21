package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestPingNowThrottlesBeforeSensorQuery(t *testing.T) {
	db := newPollScalingCountingStore(t)
	const id = "pulse-throttle"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		t.Fatal("throttled PingNow ran a probe")
		return probeOutcome{}
	}
	pw.mu.Lock()
	pw.lastPulse[id] = time.Now()
	pw.mu.Unlock()

	atomic.StoreInt64(&stormQueryCount, 0)
	if _, err := pw.PingNow(context.Background(), id); !errors.Is(err, errPulseCoolingDown) {
		t.Fatalf("PingNow during cooldown: err = %v, want errPulseCoolingDown", err)
	}
	// Allowed range is 0..0: a throttled request must not read SQLite.
	if got := atomic.LoadInt64(&stormQueryCount); got > 0 {
		t.Fatalf("cooldown PingNow SQLite queries = %d, want range 0..0", got)
	}

	for i := 0; i < cap(pw.pulseSem); i++ {
		pw.pulseSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(pw.pulseSem); i++ {
			<-pw.pulseSem
		}
	}()
	atomic.StoreInt64(&stormQueryCount, 0)
	if _, err := pw.PingNow(context.Background(), id); !errors.Is(err, errPulseBusy) {
		t.Fatalf("PingNow with a full fleet semaphore: err = %v, want errPulseBusy", err)
	}
	if got := atomic.LoadInt64(&stormQueryCount); got > 0 {
		t.Fatalf("busy PingNow SQLite queries = %d, want range 0..0", got)
	}
}

func TestPingNowInFlightPulseThrottlesConcurrentRequest(t *testing.T) {
	db := fcDB(t)
	const id = "pulse-concurrent"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		return probeOutcome{lost: true}
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var hookCalls atomic.Int64
	origHook := pingNowReadHook
	pingNowReadHook = func() {
		if hookCalls.Add(1) == 1 {
			close(started)
			<-release
		}
	}
	t.Cleanup(func() { pingNowReadHook = origHook })

	firstErr := make(chan error, 1)
	go func() {
		_, err := pw.PingNow(context.Background(), id)
		firstErr <- err
	}()
	<-started
	_, secondErr := pw.PingNow(context.Background(), id)
	close(release)
	firstErrValue := <-firstErr
	if !errors.Is(secondErr, errPulseCoolingDown) {
		t.Fatalf("concurrent PingNow: err = %v, want errPulseCoolingDown", secondErr)
	}
	if firstErrValue != nil {
		t.Fatalf("first PingNow: %v", firstErrValue)
	}
}

func TestPingNowRemoveDuringReadDoesNotResurrectLastPulse(t *testing.T) {
	db := fcDB(t)
	const id = "pulse-remove-race"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	var probeCalls atomic.Int64
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		probeCalls.Add(1)
		return probeOutcome{lost: true}
	}
	origHook := pingNowReadHook
	pingNowReadHook = func() { pw.Remove(id) }
	t.Cleanup(func() { pingNowReadHook = origHook })

	_, err := pw.PingNow(context.Background(), id)
	pw.mu.Lock()
	_, leaked := pw.lastPulse[id]
	pw.mu.Unlock()
	if leaked {
		t.Fatal("Remove during the sensor read was followed by a lastPulse entry")
	}
	if !errors.Is(err, errSensorDeleting) {
		t.Fatalf("PingNow after Remove during read: err = %v, want errSensorDeleting", err)
	}
	if got := probeCalls.Load(); got != 0 {
		t.Fatalf("probe calls after Remove during read = %d, want 0", got)
	}
}

func TestRemoveSensorStateClearsSuppressedAndResetMaps(t *testing.T) {
	db := fcDB(t)
	const id = "pulse-cleanup"
	fcSensor(t, db, id, id, "active")
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)

	// Simulate an in-flight warm invalidation and a swallowed alert transition.
	pw.statsMu.Lock()
	if pw.statsResetPerID == nil {
		pw.statsResetPerID = make(map[string]uint64)
	}
	pw.statsResetPerID[id] = 1
	pw.statsMu.Unlock()
	pw.alertMemMu.Lock()
	if pw.silentSuppressed == nil {
		pw.silentSuppressed = make(map[string]bool)
	}
	pw.silentSuppressed[id] = true
	pw.alertMemMu.Unlock()

	pw.Remove(id)
	pw.statsMu.RLock()
	_, resetLeak := pw.statsResetPerID[id]
	pw.statsMu.RUnlock()
	pw.alertMemMu.Lock()
	_, suppressedLeak := pw.silentSuppressed[id]
	pw.alertMemMu.Unlock()
	if resetLeak || suppressedLeak {
		t.Fatalf("Remove left per-sensor state: statsResetPerID=%v silentSuppressed=%v", resetLeak, suppressedLeak)
	}
}
