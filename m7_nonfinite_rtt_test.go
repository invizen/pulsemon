package main

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// m7 pins: a non-finite REAL in probes (±Inf, or a value above MaxFloat32
// whose float32 cast overflows to +Inf) must read as lost everywhere the
// series/JSON pipeline touches it. Probe-verified on the gate box
// (modernc 1.29.1): the driver stores ±Inf as `real` and NaN as NULL, SQL
// 1e400 stores as ±Inf, float32(1e300) overflows to +Inf, and
// json.Marshal(*float64 +Inf) fails with "unsupported value: +Inf" — so one
// corrupt row used to break the whole fleet response.
// History: docs/DECISIONS.md → m7-nonfinite-real-rtt

func TestIsLostCatchesNonFinite(t *testing.T) {
	for _, v := range []float32{float32(math.NaN()), float32(math.Inf(1)), float32(math.Inf(-1))} {
		if !isLost(v) {
			t.Errorf("isLost(%v) = false, want true (non-finite RTT must read as lost)", v)
		}
	}
	// Positive control: finite in-range values are NOT lost.
	for _, v := range []float32{0, 12.34, math.MaxFloat32} {
		if isLost(v) {
			t.Errorf("isLost(%v) = true, want false", v)
		}
	}
}

func TestRttFinite(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), math.MaxFloat64, 1e300, 3.5e38} {
		if rttFinite(v) {
			t.Errorf("rttFinite(%v) = true, want false (non-finite or above MaxFloat32)", v)
		}
	}
	// Positive control: zero, a typical RTT, and the exact MaxFloat32 bound.
	for _, v := range []float64{0, 12.5, math.MaxFloat32} {
		if !rttFinite(v) {
			t.Errorf("rttFinite(%v) = false, want true", v)
		}
	}
}

func TestWarmStatsSanitizesCorruptRTT(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().Unix()
	seed := func(id string, rows int, corrupt map[int]float64) {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
			VALUES (?, ?, '127.0.0.1', 30, 1000, 10, 3, 5, 'active', 'up', ?)`, id, id, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < rows; i++ {
			rtt := 5.0
			if c, ok := corrupt[i]; ok {
				rtt = c
			}
			if i == rows-1 {
				rtt = 12.5 // newest row: the finite control
			}
			tsMS := (now - int64(rows-i)*60) * 1000
			if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
				VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')`, id, tsMS, rtt); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Fast sensor: exactly seriesTailProbes rows, so the Phase-1 series is
	// kept as-is; slow sensor: fewer rows, so the Phase-2 backfill re-casts.
	seed("m7fast", 60, map[int]float64{0: math.Inf(1), 30: math.Inf(-1), 58: 1e300})
	seed("m7slow", 4, map[int]float64{0: math.Inf(1), 1: 1e300})

	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries), sensors: make(map[string]*ProbeState)}
	pw.warmStats(context.Background())

	check := func(id string, wantNaN int) {
		t.Helper()
		ps := pw.statsCache[id]
		if ps == nil {
			t.Fatalf("%s: no series after warm", id)
		}
		snap := ps.snapshot()
		nan := 0
		for _, e := range snap {
			f := float64(e.rtt)
			switch {
			case math.IsNaN(f):
				nan++
			case math.IsInf(f, 0):
				t.Fatalf("%s: series carries ±Inf — a corrupt REAL was not sanitized", id)
			}
		}
		if nan != wantNaN {
			t.Fatalf("%s: NaN count %d, want %d (corrupt REALs must stay the lost sentinel)", id, nan, wantNaN)
		}
		// The user-visible contract: this sensor's stats must JSON-encode.
		st := computeSensorStats(snap, now, len(snap), nan)
		if _, err := json.Marshal(st); err != nil {
			t.Fatalf("%s: marshaling stats failed: %v", id, err)
		}
		if st.RTTLast == nil || *st.RTTLast != 12.5 {
			t.Errorf("%s: RTTLast = %v, want 12.5 (newest finite control)", id, st.RTTLast)
		}
	}
	check("m7fast", 3)
	check("m7slow", 2)
}

func TestSensorHistoryNonFiniteReadsAsLost(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('m7hist', 'm7hist', '127.0.0.1', 30, 1000, 10, 3, 5, 'active', 'up', ?)`, time.Unix(now-7200, 0).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		tsMS int64
		rtt  float64
	}{
		{(now - 180) * 1000, math.Inf(1)},
		{(now - 120) * 1000, 1e300},
		{(now - 60) * 1000, 12.5},
	} {
		if _, err := db.Exec(`INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip)
			VALUES ((SELECT sk FROM sensors WHERE id = 'm7hist'), ?, ?, '127.0.0.1')`, r.tsMS, r.rtt); err != nil {
			t.Fatal(err)
		}
	}
	srv := NewServer(db, NewProbeWorker(db))
	req := httptest.NewRequest(http.MethodGet, "/api/sensors/m7hist/history?n=10", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("history: %d, want 200", w.Code)
	}
	var out struct {
		Count  int `json:"count"`
		Probes []struct {
			TS   string   `json:"ts"`
			RTT  *float64 `json:"rtt_ms"`
			Lost bool     `json:"lost"`
		} `json:"probes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (body: %.200s)", err, w.Body.String())
	}
	if out.Count != 3 || len(out.Probes) != 3 {
		t.Fatalf("count/probes = %d/%d, want 3/3", out.Count, len(out.Probes))
	}
	// Newest first: the finite control survives; ±Inf/overflow read as lost.
	if out.Probes[0].RTT == nil || *out.Probes[0].RTT != 12.5 {
		t.Errorf("newest probe rtt_ms = %v, want 12.5", out.Probes[0].RTT)
	}
	for i := 1; i < 3; i++ {
		if out.Probes[i].RTT != nil || !out.Probes[i].Lost {
			t.Errorf("probe %d: rtt_ms=%v lost=%v, want nil/true (corrupt REAL reads as lost)", i, out.Probes[i].RTT, out.Probes[i].Lost)
		}
	}
}
