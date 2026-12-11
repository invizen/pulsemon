package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"net"
	"path/filepath"
	"pulsemon/internal/store"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

// This file holds the opt-in performance benchmarks. They are NOT part
// of the normal test gate: `go test` and the
// CI `go test -race ./...` do not run them. Run them explicitly:
//
//	go test -run=^$ -bench='BenchmarkPurgeOld|BenchmarkComputeSensorStats|BenchmarkProbeWrites' -benchtime=1x .
//
// BenchmarkPurgeOld and BenchmarkWarmStats are fixed-shape workloads (the
// purge DELETES its target rows; the warm-up reads a full 24h window) that
// cannot be looped without re-seeding (which would dominate the measurement).
// Both therefore GUARD b.N to 1: the harness reports the real single-run
// duration, so they are honest even under the default -benchtime (no longer
// "meaningless results unless run with -benchtime=1x"). BenchmarkComputeSensorStats
// is a pure in-memory read and loops cleanly on b.N, so it uses the default
// -benchtime.
//
// The file also hosts TestProbeWriteSoakFleetCadence — the bounded fleet-scale
// write soak — because it shares this file's fleet
// harness. It IS part of the gate (it is a test, not a bench).

// benchPurgeSensors x benchPurgeRowsPerSensor = 1M old rows — the reviewer's
// scale, close to the real steady-state table (100 sensors @ 5s @ 24h ≈ 1.7M).
const benchPurgeSensors = 100
const benchPurgeRowsPerSensor = 10_000

// BenchmarkPurgeOld measures the per-sensor batched retention purge at ~1M
// old rows. The F3 rewrite replaced one full-table-scan DELETE per table with
// per-sensor covering-index range deletes in purgeBatchSize (5000) batches;
// this benchmark tracks that the rewrite stays bounded as the table grows.
//
// Single representative run (see file doc): the seed is one-time setup, the
// purge is the measured work. The young (in-window) rows confirm the purge is
// bounded — they must survive — and are logged, not hard-asserted (a
// benchmark that Fatals on a data assertion is a test, not a bench; the
// correctness is locked by TestPurgeOldMultiBatchPerSensor).
func BenchmarkPurgeOld(b *testing.B) {
	b.ReportAllocs()
	b.N = 1 // guard: fixed-shape purge (deletes its targets), not a per-iteration loop
	db, err := store.NewStore(filepath.Join(b.TempDir(), "purgebench.db"))
	if err != nil {
		b.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		b.Fatalf("InitSchema: %v", err)
	}
	seedPurgeBenchmark(b, db)

	pw := &ProbeWorker{db: db}
	b.ResetTimer()
	pw.purgeOld(context.Background()) // one representative purge of the full ~1M-row table
	b.StopTimer()

	var young int
	if err := db.QueryRow("SELECT COUNT(*) FROM probes").Scan(&young); err != nil {
		b.Fatalf("count survivors: %v", err)
	}
	want := benchPurgeSensors * seriesTailProbes // per sensor: the 10 in-window rows + 50 exempted newest-old tail rows
	b.Logf("purged %d old rows across %d sensors; %d young rows survived (want %d)",
		benchPurgeSensors*benchPurgeRowsPerSensor, benchPurgeSensors, young, want)
	if young != want {
		b.Errorf("young rows after purge = %d, want %d (purge deleted in-window rows)", young, want)
	}
}

// seedPurgeBenchmark inserts benchPurgeSensors sensors, each with
// benchPurgeRowsPerSensor past-boundary (old) rows + 10 in-window (young)
// rows, in a single transaction with prepared statements (the same pattern as
// TestPurgeOldMultiBatchPerSensor, scaled up).
func seedPurgeBenchmark(b *testing.B, db *store.Store) {
	createdAt := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := db.Begin()
	if err != nil {
		b.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()
	sensSt, err := tx.Prepare(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 30, 1000, 25, 2, 3, 'active', 'up', ?)`)
	if err != nil {
		b.Fatalf("prepare sensor: %v", err)
	}
	defer sensSt.Close()
	probeSt, err := tx.Prepare(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, 10.0)`)
	if err != nil {
		b.Fatalf("prepare probe: %v", err)
	}
	defer probeSt.Close()

	now := time.Now().UTC()
	oldBase := now.Add(-30 * time.Hour) // old rows: 30h .. ~27.2h old (all past the 24h boundary)
	youngBase := now.Add(-time.Hour)    // young rows: 1h .. 1h9m old (inside the window)
	for s := 0; s < benchPurgeSensors; s++ {
		id := fmt.Sprintf("s%03d", s)
		if _, err := sensSt.Exec(id, id, createdAt); err != nil {
			b.Fatalf("insert sensor %s: %v", id, err)
		}
		for i := 0; i < benchPurgeRowsPerSensor; i++ {
			ts := oldBase.Add(time.Duration(i) * time.Second).UnixMilli()
			if _, err := probeSt.Exec(id, ts); err != nil {
				b.Fatalf("insert old probe %s/%d: %v", id, i, err)
			}
		}
		for i := 0; i < 10; i++ {
			ts := youngBase.Add(time.Duration(i) * time.Minute).UnixMilli()
			if _, err := probeSt.Exec(id, ts); err != nil {
				b.Fatalf("insert young probe %s/%d: %v", id, i, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatalf("commit: %v", err)
	}
}

// benchStatsSensors x benchStatsEntriesPerSensor: the reviewer's scale —
// 100 sensors, each with a full 24h of 5s-cadence probes (17,280 entries).
const benchStatsSensors = 100
const benchStatsEntriesPerSensor = 17_280

// BenchmarkComputeSensorStats measures the per-poll stats computation at
// 100 sensors x 17,280 entries (the 5s-cadence 24h steady state). The F4
// rewrite made the 1h and sparkline passes binary-search the hour boundary
// (skipping the older tail) and moved the 24h uptime to O(1) incremental
// counters; this benchmark tracks that the per-poll cost stays bounded as the
// series grows.
//
// computeSensorStats is a pure read (no mutation), so it loops cleanly under
// b.N. Each iteration computes stats for ALL 100 sensors = one dashboard poll
// cycle. SetBytes reports throughput over the 24-byte pointer-free entries.
func BenchmarkComputeSensorStats(b *testing.B) {
	b.ReportAllocs()
	now := time.Now().Unix()
	series := make([][]probeEntry, benchStatsSensors)
	for s := range series {
		series[s] = makeBenchSeries(benchStatsEntriesPerSensor, now)
	}
	// All entries span exactly 24h, so the 24h counters cover the whole series.
	total24 := benchStatsEntriesPerSensor
	lost24 := 0
	for i := 0; i < benchStatsEntriesPerSensor; i++ {
		if i%50 == 0 { // matches makeBenchSeries' loss pattern
			lost24++
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for s := range series {
			_ = computeSensorStats(series[s], now, total24, lost24)
		}
	}
	// 24 bytes per probeEntry (8 ts + 8 tsMS + 4 rtt + 1 manual + 3 padding).
	b.SetBytes(int64(benchStatsSensors * benchStatsEntriesPerSensor * int(unsafe.Sizeof(probeEntry{}))))
}

// makeBenchSeries builds a ts-sorted (oldest-first) slice of n entries at a
// 5s cadence ending at now, with a realistic mix of RTTs (10-49ms) and ~2%
// losses (every 50th entry).
func makeBenchSeries(n int, now int64) []probeEntry {
	e := make([]probeEntry, n)
	for i := range e {
		e[i].ts = now - int64(n-1-i)*5
		if i%50 == 0 {
			e[i].rtt = float32(math.NaN()) // lost
		} else {
			e[i].rtt = float32(10 + (i % 40)) // 10-49 ms
		}
	}
	return e
}

// benchWarmSensors x benchWarmRowsPerSensor: the warm-up's real scale — 100
// sensors, each with ~5000 probes spread across the 24h window (~500K rows).
const benchWarmSensors = 100
const benchWarmRowsPerSensor = 5_000

// BenchmarkWarmStats measures the heaviest DB read path: the 24h warm-up load
// (warmStats) that repopulates the in-memory series after a restart/deploy. It
// seeds benchWarmSensors sensors with ~500K in-window probes and times the full
// two-phase load (the 24h covering-index scan + the slow-sensor last-60
// backfill). Like BenchmarkPurgeOld it is a fixed-shape read workload, so b.N
// is guarded to 1 and the harness reports the real single-run duration.
func BenchmarkWarmStats(b *testing.B) {
	b.ReportAllocs()
	b.N = 1 // guard: fixed-shape 24h load, not a per-iteration loop
	db, err := store.NewStore(filepath.Join(b.TempDir(), "warmbench.db"))
	if err != nil {
		b.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		b.Fatalf("InitSchema: %v", err)
	}

	createdAt := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := db.Begin()
	if err != nil {
		b.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()
	sensSt, err := tx.Prepare(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 5, 1000, 25, 2, 3, 'active', 'up', ?)`)
	if err != nil {
		b.Fatalf("prepare sensor: %v", err)
	}
	defer sensSt.Close()
	probeSt, err := tx.Prepare(`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, 10.0)`)
	if err != nil {
		b.Fatalf("prepare probe: %v", err)
	}
	defer probeSt.Close()

	now := time.Now().UTC()
	for s := 0; s < benchWarmSensors; s++ {
		id := fmt.Sprintf("w%03d", s)
		if _, err := sensSt.Exec(id, id, createdAt); err != nil {
			b.Fatalf("insert sensor %s: %v", id, err)
		}
		for i := 0; i < benchWarmRowsPerSensor; i++ {
			// 17s spacing x 5000 = ~85000s ≈ 23.6h: every row inside the 24h window.
			ts := now.Add(-time.Duration(i*17) * time.Second).UnixMilli()
			if _, err := probeSt.Exec(id, ts); err != nil {
				b.Fatalf("insert probe %s/%d: %v", id, i, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatalf("commit: %v", err)
	}

	pw := NewProbeWorker(db)
	b.ResetTimer()
	pw.warmStats(context.Background())
	b.StopTimer()
}

// ---- consolidated from bench_write_test.go ----

// TestProbeWriteSoakFleetCadence: the fleet-scale write
// soak, bounded to fit the gate. 100 goroutines — the reviewer's 100-sensor
// fleet — hammer the dedicated probe-write handle (exactly doProbe's hot
// INSERT path: ProbeExecContext on the MaxOpenConns(1) handle with
// busy_timeout = ProbeWriteTimeout) with 20 writes each, all concurrent.
//
// Properties locked: every write lands (2000/2000 rows), and NO writer
// surfaces an error. The handle serializes commits, so concurrent writers
// QUEUE in the ctx-aware database/sql pool wait — they must never come back
// as SQLITE_BUSY: a busy error under queue-only contention means the probe
// handle lost its cap configuration (see TestProbeHandleCarriesCappedBusyTimeout)
// or the queue stopped being context-aware (the mid-write cancel path that
// store's probe-handle contract guarantees).
//
// Latency stats are logged, not hard-asserted (absolute times under -race are
// meaningless); a busy-handler park WOULD surface, as SQLITE_BUSY errors plus
// a total far past the busy cap, and the gate wall-clock exposes pathological
// stalls. Raw sustainable-rate numbers live in BenchmarkProbeWrites.
func TestProbeWriteSoakFleetCadence(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	const sensorsN, writesN = 100, 20
	ctx := context.Background()
	for i := 0; i < sensorsN; i++ {
		fcSensor(t, db, fmt.Sprintf("soak-%03d", i), fmt.Sprintf("soak-%03d", i), "active")
	}
	base := time.Now().UTC().Add(-time.Minute)

	start := time.Now()
	errCh := make(chan error, sensorsN)
	sensorDur := make([]time.Duration, sensorsN)
	var wg sync.WaitGroup
	for i := 0; i < sensorsN; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("soak-%03d", i)
			t0 := time.Now()
			for j := 0; j < writesN; j++ {
				ts := base.Add(time.Duration(i*writesN+j) * time.Millisecond)
				if _, err := pw.db.ProbeExecContext(ctx,
					`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?)`,
					id, ts.UnixMilli(), 1.0); err != nil {
					errCh <- fmt.Errorf("sensor %s write %d: %w", id, j, err)
					return
				}
			}
			sensorDur[i] = time.Since(t0)
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("fleet write soak failed (probe-write handle must queue, never busy-fail): %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM probes`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != sensorsN*writesN {
		t.Fatalf("soak rows = %d, want %d (every queued write must land)", n, sensorsN*writesN)
	}
	total := time.Since(start)
	var sum, max time.Duration
	for _, d := range sensorDur {
		sum += d
		if d > max {
			max = d
		}
	}
	t.Logf("100 sensors x %d concurrent writes: total=%v avg-sensor=%v max-sensor=%v throughput=%.0f writes/s",
		writesN, total, sum/time.Duration(sensorsN), max, float64(n)/total.Seconds())
}

// BenchmarkProbeWrites measures the sustained probe-write path at the
// reviewer's fleet scale: each b.N iteration is one "5s tick wave" — 100
// sensors each landing one hot INSERT concurrently through the probe-write
// handle — i.e. the exact 20 writes/s duty cycle a 100-sensor @5s fleet
// imposes. ns/op is one full wave; divide by 100 for per-write cost. Opt-in
// like the other benchmarks (run explicitly:
// `go test -run=^$ -bench=BenchmarkProbeWrites -benchtime=100x .`); it
// answers the scaling question with a repeatable number instead of
// a one-off scratch run.
func BenchmarkProbeWrites(b *testing.B) {
	db, err := store.NewStore(filepath.Join(b.TempDir(), "wbench.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < benchPurgeSensors; i++ {
		id := fmt.Sprintf("wbench-%03d", i)
		if _, err := db.Exec(`INSERT INTO sensors (id,name,target,type,interval_s,timeout_ms,loss_warn,down_after,spike_mult,state,status,created_at)
			VALUES (?,?,'10.0.0.1','icmp',5,1000,25,2,5,'active','up',?)`, id, id, store.Now()); err != nil {
			b.Fatal(err)
		}
	}
	ctx := context.Background()
	base := time.Now().UTC()
	var seq int64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var wg sync.WaitGroup
		for s := 0; s < benchPurgeSensors; s++ {
			wg.Add(1)
			go func(s int) {
				defer wg.Done()
				k := atomic.AddInt64(&seq, 1)
				ts := base.Add(time.Duration(k) * time.Millisecond)
				if _, err := db.ProbeExecContext(ctx,
					`INSERT INTO probes (sk, ts_ms, rtt_ms) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?)`,
					fmt.Sprintf("wbench-%03d", s), ts.UnixMilli(), 1.0); err != nil {
					b.Errorf("wave %d sensor %d: %v", i, s, err)
				}
			}(s)
		}
		wg.Wait()
	}
}

// ---- consolidated from m14_optf_bench_test.go ----

// M14 allocation benchmark: the hottest JSON path — one SensorStats with the
// full Recent (30) + Hour (60) arrays, marshalled exactly the way
// respondWithJSON does. Run with -benchmem on the gate box BEFORE and AFTER
// the optFSlice patch; the DECISIONS entry records both numbers.
//
// The file must compile against BOTH the pre-patch tree (Recent/Hour are
// []optF) and the post-patch tree (optFSlice): make([]optF, ...) + assignment
// is legal under Go assignability for both shapes, so the same benchmark
// measures the real before/after delta.

func BenchmarkM14SensorStatsJSON(b *testing.B) {
	rl := 12.5
	st := SensorStats{
		RTTLast: &rl,
		Recent:  make([]optF, 0, 30),
		Hour:    make([]optF, 60),
	}
	// Mix of shapes the wire actually carries: normal RTTs, a lost-probe
	// NaN, and the -2 no-data sentinel.
	for i := 0; i < 30; i++ {
		v := optF(0.5 + float64(i)*1.25)
		if i == 7 {
			v = optF(math.NaN())
		}
		st.Recent = append(st.Recent, v)
	}
	for i := 0; i < 60; i++ {
		if i%13 == 0 {
			st.Hour[i] = -2
		} else {
			st.Hour[i] = optF(float64(i) * 2.5)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := json.Marshal(&st)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

// ---- consolidated from m15_bench_test.go ----

// BenchmarkResolveICMPCacheHitParallel measures the read-heavy DNS cache hit
// path (dnsResolver.mu). m15: RWMutex lets concurrent hits share the lock.
func BenchmarkResolveICMPCacheHitParallel(b *testing.B) {
	d := newDNSResolver()
	ip := net.ParseIP("10.1.2.3").To4()
	const target = "m15-bench.invalid"
	d.mu.Lock()
	d.cache[target] = dnsCacheEntry{ip: ip, expires: time.Now().Add(time.Hour)}
	d.mu.Unlock()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := d.resolveICMP(ctx, target); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// ---- consolidated from m5_scaling_test.go ----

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
