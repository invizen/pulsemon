package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"
)

// M5 (probe/http scaling portion) pins. store.go items are another lane's.

// M5(1): probeTransport's idle pool must not cap at 100 hosts — beyond the
// cap every cycle evicts the pool (0% keep-alive reuse). The cap is env
// configurable and malformed values fall back to the default, never to
// 0 (= unlimited in net/http) or a negative.
func TestM5_ProbeMaxIdleConnsScalesAndIsConfigurable(t *testing.T) {
	if got := probeTransport.MaxIdleConns; got < 512 {
		t.Fatalf("probeTransport.MaxIdleConns = %d, want >= 512 (a 100 cap evicts the idle pool every cycle past 100 distinct hosts)", got)
	}
	for _, tc := range []struct {
		env  string
		want int
	}{
		{"", defaultProbeMaxIdleConns},
		{"2048", 2048},
		{" 1024 ", 1024},
		{"0", defaultProbeMaxIdleConns},
		{"-5", defaultProbeMaxIdleConns},
		{"lots", defaultProbeMaxIdleConns},
		{"99999999", maxProbeMaxIdleConns},
	} {
		if got := parseProbeMaxIdleConns(tc.env); got != tc.want {
			t.Errorf("parseProbeMaxIdleConns(%q) = %d, want %d", tc.env, got, tc.want)
		}
	}
}

// M5(1b): the intermediates pool is only needed when the server presented
// more than the leaf; a single-cert chain must not allocate one.
func TestM5_IntermediatePoolOnlyForMultiCertChains(t *testing.T) {
	c := &x509.Certificate{}
	if p := intermediatePool([]*x509.Certificate{c}); p != nil {
		t.Fatal("a 1-cert chain must not allocate an intermediates pool")
	}
	if p := intermediatePool(nil); p != nil {
		t.Fatal("an empty chain must not allocate an intermediates pool")
	}
	if p := intermediatePool([]*x509.Certificate{c, c, c}); p == nil {
		t.Fatal("a multi-cert chain needs an intermediates pool")
	}
}

// M5(2): the respawn window scales with the batch so leaving maintenance
// with a big fleet is not one 1s burst — but stays bounded, never below
// the historic 1s, and monotonic.
func TestM5_RespawnCapScalesWithBatch(t *testing.T) {
	if got := respawnCapFor(0); got != respawnFirstTickCap {
		t.Fatalf("respawnCapFor(0) = %v, want %v", got, respawnFirstTickCap)
	}
	if got := respawnCapFor(50); got != respawnFirstTickCap {
		t.Fatalf("a small batch must keep the historic %v window, got %v", respawnFirstTickCap, got)
	}
	prev := time.Duration(0)
	for _, n := range []int{0, 100, 500, 1000, 5000, 100000} {
		got := respawnCapFor(n)
		if got < prev {
			t.Fatalf("respawnCapFor(%d) = %v < previous %v: not monotonic", n, got, prev)
		}
		prev = got
	}
	if got := respawnCapFor(1000); got <= respawnFirstTickCap {
		t.Fatalf("respawnCapFor(1000) = %v, want > %v (a 1000-sensor resume in 1s is a stampede)", got, respawnFirstTickCap)
	}
	if got := respawnCapFor(1 << 30); got > respawnMaxCap {
		t.Fatalf("respawnCapFor(huge) = %v, want <= %v (resume delay must stay bounded)", got, respawnMaxCap)
	}
	// The cap really widens the hashed phase window.
	var max time.Duration
	for i := 0; i < 2000; i++ {
		if p := firstTickPhaseCap(fmt.Sprintf("m5-%d", i), time.Hour, true, respawnCapFor(2000)); p > max {
			max = p
		}
	}
	if max <= respawnFirstTickCap+250*time.Millisecond {
		t.Fatalf("2000-sensor respawn phases max out at %v: the window did not widen", max)
	}
}

// M5(2b): syncSensors wires the batch size into the respawn cap.
func TestM5_SyncSensorsScalesRespawnCapByBatch(t *testing.T) {
	db := fcDB(t)
	const n = 400
	for i := 0; i < n; i++ {
		fcSensor(t, db, fmt.Sprintf("m5s-%d", i), fmt.Sprintf("m5s-%d", i), "active")
	}
	pw := NewProbeWorker(db)
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome { return probeOutcome{} }
	// Mark every id as previously spawned so the pass is an all-respawn batch.
	for i := 0; i < n; i++ {
		pw.spawnedIDs[fmt.Sprintf("m5s-%d", i)] = true
	}
	ctx, cancel := context.WithCancel(context.Background())
	pw.syncSensors(ctx)
	cancel()
	pw.wg.Wait()
	if got, want := time.Duration(pw.lastRespawnCap.Load()), respawnCapFor(n); got != want || got <= respawnFirstTickCap {
		t.Fatalf("syncSensors respawn cap = %v, want respawnCapFor(%d) = %v (> %v)", got, n, want, respawnFirstTickCap)
	}
}

// M5(3): ps.kick is immutable for a loop's life (Restart/Remove cancel the
// loop and a replacement state gets a replacement loop), so sensorLoop must
// not re-read it under pw.mu on every tick. Structural pin: no selector
// `.kick` inside sensorLoop's for loop.
func TestM5_SensorLoopDoesNotReadKickPerTick(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "probe.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "sensorLoopCap" {
			continue
		}
		found = true
		hoisted := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.ForStmt:
				ast.Inspect(s.Body, func(m ast.Node) bool {
					if sel, ok := m.(*ast.SelectorExpr); ok && sel.Sel.Name == "kick" {
						t.Errorf("probe.go:%d: sensorLoopCap reads .kick inside its tick loop; hoist it above the loop (per-tick pw.mu churn)", fset.Position(sel.Pos()).Line)
					}
					return true
				})
				return false
			case *ast.SelectorExpr:
				if s.Sel.Name == "kick" {
					hoisted = true
				}
			}
			return true
		})
		if !hoisted {
			t.Error("sensorLoopCap never reads .kick before its tick loop: the resume fast path is gone")
		}
	}
	if !found {
		t.Fatal("sensorLoopCap not found")
	}
}

// M5(4): purgeOld skips a sensor whose oldest probe is newer than the
// cutoff (no DELETE, no write-lock bid), and still purges one that has
// purgeable rows.
func TestM5_PurgeOldSkipsSensorsWithNothingOlderThanCutoff(t *testing.T) {
	db := fcDB(t)
	fcSensor(t, db, "fresh", "fresh", "active")
	fcSensor(t, db, "stale", "stale", "active")
	fcSensor(t, db, "empty", "empty", "active")
	for k := 0; k < 5; k++ {
		fcProbe(t, db, "fresh", time.Now().UTC().Add(-time.Duration(k)*time.Minute), 1.0)
	}
	for h := 0; h <= 72; h++ {
		fcProbe(t, db, "stale", time.Now().UTC().Add(-time.Duration(h)*time.Hour), 1.0)
	}
	cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()
	keys, err := db.SensorKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"fresh": false, "stale": true, "empty": false}
	for _, k := range keys {
		got, err := hasProbesOlderThan(context.Background(), db, k.Sk, cutoff)
		if err != nil {
			t.Fatal(err)
		}
		if got != want[k.ID] {
			t.Errorf("hasProbesOlderThan(%s) = %v, want %v", k.ID, got, want[k.ID])
		}
	}
	pw := NewProbeWorker(db)
	pw.purgeOld(context.Background())
	var nFresh, nStale int
	_ = db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id='fresh')`).Scan(&nFresh)
	_ = db.QueryRow(`SELECT COUNT(*) FROM probes WHERE sk IN (SELECT sk FROM sensors WHERE id='stale')`).Scan(&nStale)
	if nFresh != 5 || nStale != seriesTailProbes {
		t.Fatalf("purge result fresh=%d (want 5) stale=%d (want %d)", nFresh, nStale, seriesTailProbes)
	}
}
