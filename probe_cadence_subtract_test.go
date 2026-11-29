package main

import (
	"context"
	"path/filepath"
	"pulsemon/internal/store"
	"sync"
	"testing"
	"time"
)

// TestSensorLoopCadenceSubtractsProbeTime pins the m3 residual: the
// sensorLoop re-arm must SUBTRACT the probe's elapsed time from the next
// delay, so the inter-probe-START cadence stays at the configured
// interval. Pre-fix the timer was re-armed with the full interval AFTER
// the probe, adding the probe's duration to every gap — a downed sensor
// with interval 5s + timeout 5s probed every ~10s, not ~5s, and the
// retention/status windows assume the configured pace.
//
// The probeTarget stub sleeps 300ms (the slow-probe case: a downed
// sensor burning its timeout budget). intervalS=1 is the API minimum,
// keeping the test fast: pre-fix gaps are ~1.3s, post-fix ~1.0s + timer
// overhead. Every gap between consecutive ticks must stay in
// [0.9s, 1.15s] — pre-fix ~1.3s reds on the upper bound.
//
// History: docs/DECISIONS.md → sensorloop-cadence-subtracts-probe-time
func TestSensorLoopCadenceSubtractsProbeTime(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "cadence-subtract.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	const id = "cadsub"
	const intervalS = 1 // API minimum; keeps the test fast
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 'icmp', ?, 500, 25, 2, 3, 'active', 'up', ?)`,
		id, id, intervalS, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}

	// Stub the probe transport: a SLOW probe (300ms) so the pre-fix shape
	// (re-arm with the full interval) adds a visible 300ms to every gap.
	// A clean "up" outcome keeps fastRetry off, so every re-arm uses the
	// configured interval — the cadence under test.
	var mu sync.Mutex
	var stamps []time.Time
	origTarget := probeTarget
	probeTarget = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		time.Sleep(300 * time.Millisecond)
		mu.Lock()
		stamps = append(stamps, time.Now())
		mu.Unlock()
		return probeOutcome{lost: false, rttMs: 5, ip: "127.0.0.1"}
	}
	defer func() { probeTarget = origTarget }()

	pw := &ProbeWorker{
		sensors:         make(map[string]*ProbeState),
		loops:           make(map[string]context.CancelFunc),
		db:              db,
		statsCache:      make(map[string]*probeSeries),
		alertOrderGates: make(map[string]chan func()),
	}
	pw.sensors[id] = &ProbeState{id: id}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pw.sensorLoop(ctx, sensorConfig{
		id: id, name: id, target: "127.0.0.1", probeType: "icmp",
		intervalS: intervalS, timeoutMS: 500,
		lossWarn: 25, downAfter: 2,
	}, false)

	// interval=1s + deterministic stagger phase (>=250ms): 6.5s yields
	// ~5 ticks.
	deadline := time.Now().Add(6500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(stamps)
		mu.Unlock()
		if n >= 5 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()

	mu.Lock()
	got := stamps
	mu.Unlock()
	if len(got) < 4 {
		t.Fatalf("sensorLoop fired %d times in 6.5s with interval=1s — expected >= 4", len(got))
	}
	const minGap, maxGap = 900, 1150 // ms around the ~1000ms expected cadence
	for i := 1; i < len(got); i++ {
		gap := got[i].Sub(got[i-1])
		if gap < minGap*time.Millisecond {
			t.Fatalf("tick %d came %v after tick %d — spurious rapid tick (a stale timer token fired immediately after Reset)", i, gap, i-1)
		}
		if gap > maxGap*time.Millisecond {
			t.Fatalf("tick %d came %v after tick %d — the probe's elapsed time was added to the cadence (pre-fix re-arm used the full interval; want ~%ds start-to-start)", i, gap, i-1, intervalS)
		}
	}
	t.Logf("sensorLoop cadence OK: %d ticks, gaps all within [%dms, %dms] (interval=%ds, 300ms probe)",
		len(got), minGap, maxGap, intervalS)
}
