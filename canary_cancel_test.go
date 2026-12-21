package main

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

func receiveCanaryResult(t *testing.T, ch <-chan bool) bool {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(3 * time.Second):
		t.Fatal("canaryClassify did not return")
		return false
	}
}

// TestCanaryLeaderCancelDoesNotEnterPathDown: cancelling the sensor that
// happens to lead the shared check must not turn that cancellation into a
// fleet outage. The worker's stopCtx keeps the shared probe alive and the
// reachable-gateway verdict wins.
func TestCanaryLeaderCancelDoesNotEnterPathDown(t *testing.T) {
	f := newCanaryFixture(t, true)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	f.pw.canaryPing = func(ctx context.Context, _ net.IP) bool {
		once.Do(func() { close(started) })
		<-release
		return ctx.Err() == nil
	}
	leaderCtx, leaderCancel := context.WithCancel(context.Background())
	result := make(chan bool, 1)
	go func() { result <- f.pw.canaryClassify(leaderCtx) }()
	<-started
	leaderCancel()
	close(release)
	if got := receiveCanaryResult(t, result); !got {
		t.Fatal("cancelled sensor leader turned a reachable gateway into path-down")
	}
	if f.pw.canaryDown() {
		t.Fatal("cancelled sensor leader engaged path-down")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("cancelled sensor leader persisted canary_silent")
	}
}

// TestCanaryWorkerCancelAbortsSingleFlight: cancellation of Run's context
// during the shared probe aborts the transition and broadcasts a non-outage
// verdict instead of committing a false path-down and mute.
func TestCanaryWorkerCancelAbortsSingleFlight(t *testing.T) {
	f := newCanaryFixture(t, false)
	runCtx, runCancel := context.WithCancel(context.Background())
	f.pw.runCtx = runCtx
	t.Cleanup(runCancel)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	f.pw.canaryPing = func(ctx context.Context, _ net.IP) bool {
		once.Do(func() { close(started) })
		<-release
		return false
	}
	result := make(chan bool, 1)
	go func() { result <- f.pw.canaryClassify(context.Background()) }()
	<-started
	runCancel()
	close(release)
	if got := receiveCanaryResult(t, result); !got {
		t.Fatal("worker cancellation was reported as a gateway outage")
	}
	if f.pw.canaryDown() {
		t.Fatal("worker cancellation committed path-down")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("worker cancellation persisted canary_silent")
	}
}

// TestCanaryShutdownDuringSnapshotDoesNotPersistMute: Run's cancellation
// during the entry snapshot must prevent the background mute write and the
// keepalive from being started after the snapshot fails.
func TestCanaryShutdownDuringSnapshotDoesNotPersistMute(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t)
	fcSensor(t, f.db, "cancel-snapshot", "cancel-snapshot", "active")
	runCtx, runCancel := context.WithCancel(context.Background())
	f.pw.runCtx = runCtx
	t.Cleanup(runCancel)
	snapshotStarted := make(chan struct{})
	releaseSnapshot := make(chan struct{})
	oldSeam := canarySnapshotSeam
	canarySnapshotSeam = func() {
		close(snapshotStarted)
		<-releaseSnapshot
	}
	t.Cleanup(func() { canarySnapshotSeam = oldSeam })
	result := make(chan bool, 1)
	go func() { result <- f.pw.canaryClassify(context.Background()) }()
	<-snapshotStarted
	runCancel()
	close(releaseSnapshot)
	_ = receiveCanaryResult(t, result)
	if got := f.setting(t); got == "1" {
		t.Fatal("shutdown during snapshot persisted canary_silent")
	}
}
