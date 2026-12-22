package main

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func waitCanaryOrderDone(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("canary operation did not finish")
	}
}

func TestCanaryRunBootReconcilePrecedesSensorLoops(t *testing.T) {
	src := readSource(t, "probe.go")
	boot := strings.Index(src, "\tpw.canaryBootReconcile(ctx)")
	sync := strings.Index(src, "\tpw.syncSensors(ctx) // immediate first pass")
	if boot < 0 || sync < 0 {
		t.Fatal("Run must contain the boot reconcile and immediate sensor sync calls")
	}
	if boot > sync {
		t.Fatal("Run starts sensor loops before resolving a stale canary mute")
	}
}

func TestCanaryRunWarmPrecedesSensorLoops(t *testing.T) {
	src := readSource(t, "probe.go")
	boot := strings.Index(src, "\tpw.canaryBootReconcile(ctx)")
	warm := strings.Index(src, "pw.canaryWarm(ctx)")
	sync := strings.Index(src, "\tpw.syncSensors(ctx) // immediate first pass")
	if boot < 0 || warm < 0 || sync < 0 {
		t.Fatal("Run must contain boot reconcile, warm ping, and immediate sensor sync calls")
	}
	if !(boot < warm && warm < sync) {
		t.Fatal("Run must warm the canary after boot reconcile and before sensor loops")
	}
}

func TestCanaryBootReconcileRechecksDownAfterPing(t *testing.T) {
	f := newCanaryFixture(t, true)
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	// The binding key must match the derivable target for reconcile to
	// reach the boot ping at all (boot binds the mute to the answered
	// gateway's IP).
	if err := f.db.SetSetting(canaryReachedIPSetting, "192.168.1.1"); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	f.pw.canaryPing = func(ctx context.Context, _ net.IP) bool {
		close(started)
		<-release
		return true
	}
	done := make(chan struct{})
	go func() {
		f.pw.canaryBootReconcile(context.Background())
		close(done)
	}()
	<-started
	// Simulate a sensor error winning the entry race while the boot ping is
	// in flight. A reachable boot result must not clear that newer mute.
	f.pw.canary.mu.Lock()
	f.pw.canary.down = true
	f.pw.canary.epoch++
	f.pw.canary.mu.Unlock()
	close(release)
	waitCanaryOrderDone(t, done)
	if got := f.setting(t); got != "1" {
		t.Fatalf("boot reconcile cleared a concurrent path-down mute: canary_silent=%q", got)
	}
}

func TestCanaryEnterEpochGuardKeepsNewerBaseline(t *testing.T) {
	f := newCanaryFixture(t, false)
	fcSensor(t, f.db, "old-a", "old-a", "active")
	// Keepalive goroutines are not the subject of this pin; make them exit
	// immediately while the entry functions still perform their DB writes.
	f.pw.stopCancel()
	f.pw.canary.mu.Lock()
	f.pw.canary.down = true
	f.pw.canary.epoch = 1
	f.pw.canary.mu.Unlock()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	oldSeam := canaryEntrySnapshotDoneHook
	var snapshotCalls int32
	canaryEntrySnapshotDoneHook = func() {
		if atomic.AddInt32(&snapshotCalls, 1) == 1 {
			close(firstStarted)
			<-releaseFirst
		}
	}
	t.Cleanup(func() { canaryEntrySnapshotDoneHook = oldSeam })

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	t.Cleanup(cancelFirst)
	firstDone := make(chan struct{})
	go func() {
		f.pw.canaryEnter(firstCtx, 1)
		close(firstDone)
	}()
	<-firstStarted

	// The newer entry owns a different active-sensor baseline.
	if _, err := f.db.Exec(`DELETE FROM sensors`); err != nil {
		t.Fatal(err)
	}
	fcSensor(t, f.db, "new-b", "new-b", "active")
	f.pw.canary.mu.Lock()
	f.pw.canary.epoch = 2
	f.pw.canary.mu.Unlock()
	secondDone := make(chan struct{})
	go func() {
		f.pw.canaryEnter(context.Background(), 2)
		close(secondDone)
	}()
	waitCanaryOrderDone(t, secondDone)

	// Finish the older snapshot while its context is still live, so only the
	// epoch guard can reject it; M5's cancellation guard must not mask this pin.
	close(releaseFirst)
	waitCanaryOrderDone(t, firstDone)

	f.pw.canary.mu.Lock()
	entry := append([]canarySensorRef(nil), f.pw.canary.entry...)
	f.pw.canary.mu.Unlock()
	if len(entry) != 1 || entry[0].id != "new-b" {
		t.Fatalf("stale entry overwrote the newer baseline: %#v", entry)
	}
}
