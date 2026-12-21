package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pulsemon/internal/store"
)

func newPollScalingCountingStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "poll-scaling.db")
	realDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := sql.OpenDB(countingConnector{d: realDB.Driver(), dsn: dsn})
	db := store.NewStoreForTest(sqlDB, sqlDB)
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sqlDB.Close()
		realDB.Close()
	})
	return db
}

func TestFetchSensorsUsesOneStaticTagScan(t *testing.T) {
	db := newPollScalingCountingStore(t)
	const extra = 1
	n := store.InQueryChunk + extra
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("poll-%d", i)
		fcSensor(t, db, id, id, "active")
		if err := db.SetSensorTags(id, []string{"z", "a"}); err != nil {
			t.Fatal(err)
		}
	}
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	atomic.StoreInt64(&stormQueryCount, 0)
	got, err := srv.fetchSensors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n {
		t.Fatalf("sensors = %d, want %d", len(got), n)
	}
	for _, sensor := range got {
		if len(sensor.Tags) != 2 || sensor.Tags[0] != "a" || sensor.Tags[1] != "z" {
			t.Fatalf("tags for %s = %v, want [a z]", sensor.ID, sensor.Tags)
		}
	}
	// At most two queries: one sensor read plus one batched tag read.
	// The old chunked SensorTagsFor path needs a third query at this fleet size.
	if queries := atomic.LoadInt64(&stormQueryCount); queries < 1 || queries > 2 {
		t.Fatalf("fetchSensors queries = %d, want 1-2 batched queries", queries)
	}
}

func TestCanaryProbeRoundUsesBatchConfigQuery(t *testing.T) {
	db := newPollScalingCountingStore(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	const n = 30
	entry := make([]canarySensorRef, n)
	for i := range entry {
		id := fmt.Sprintf("canary-batch-%d", i)
		fcSensor(t, db, id, id, "active")
		entry[i] = canarySensorRef{id: id, name: id}
	}
	pw.probe = func(context.Context, string, string, time.Duration) probeOutcome {
		return probeOutcome{}
	}
	atomic.StoreInt64(&stormQueryCount, 0)
	out := pw.canaryProbeRound(context.Background(), entry)
	if len(out) != n {
		t.Fatalf("fresh results = %d, want %d", len(out), n)
	}
	// A bounded batch may use one or two config queries; per-sensor reads do not scale.
	if queries := atomic.LoadInt64(&stormQueryCount); queries < 1 || queries > 2 {
		t.Fatalf("canary config queries = %d, want 1-2 batched queries", queries)
	}
}

func TestStatsForSeriesExpiredFastPath(t *testing.T) {
	now := int64(200000)
	old := now - retentionSeconds - 60
	s := &probeSeries{
		raw: []probeEntry{
			{ts: old, rtt: 10},
			{ts: old + 1, rtt: float32(math.NaN())},
		},
		buckets: []minuteBucket{{minute: old / 60 * 60, total: 2, lost: 1}},
		total24: 4,
		lost24:  2,
	}
	st := (&ProbeWorker{}).statsForSeries(s, now)
	if st == nil {
		t.Fatal("expired series returned nil; inspector tail must remain available")
	}
	if st.Total != len(s.raw) {
		t.Fatalf("inspector total = %d, want %d", st.Total, len(s.raw))
	}
	if st.Uptime24h != 0 {
		t.Fatalf("expired 24h uptime = %v, want 0", st.Uptime24h)
	}
	src := readSource(t, "stats.go")
	body := mustFuncBody(t, src, "func (pw *ProbeWorker) statsForSeries(")
	for _, needle := range []string{"allExpired :=", "d24, l24 = 0, 0"} {
		if !strings.Contains(body, needle) {
			t.Fatalf("statsForSeries missing expired fast-path shape %q", needle)
		}
	}
}
