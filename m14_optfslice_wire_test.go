package main

// M14 wire pins for optFSlice (Recent/Hour JSON encoding).
//
// Three contracts, each with its own failure mode:
//  1. BYTE IDENTITY: optFSlice must render exactly what encoding/json's own
//     []*float64 path rendered pre-optF — numbers via the stdlib floatEncoder
//     branch ('f' unless abs != 0 && (abs < 1e-6 || abs >= 1e21) → 'e'),
//     NaN/Inf → null, -2 sentinel → -2. Compared against the stdlib output
//     for the same values, so a formatting drift on EITHER side goes red.
//  2. STRUCT SHAPE: the whole SensorStats wire carries "recent":[...] and
//     "hour":[...] with exact expected bytes (nil → null, empty → []).
//  3. ALLOC BUDGET: per-element marshalling produces the SAME bytes — only
//     the alloc count differs (~91/op pre-patch). If optFSlice.MarshalJSON
//     is ever dropped or the fields reverted to []optF, pins 1-2 still pass;
//     this pin catches the perf regression itself.
//
// History: docs/DECISIONS.md → m14-optfslice-wire

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// allocBudgetM14 caps allocations for one full SensorStats marshal
// (30 Recent + 60 Hour). Measured post-patch on the gate box; the pre-patch
// per-element shape measured 91 allocs/op — the cap sits far below that so a
// revert to reflection-per-element marshalling fails loudly.
const allocBudgetM14 = 40

func m14FullStats() SensorStats {
	st := SensorStats{
		RTTLast: m14Ptr(12.5),
		Recent:  make(optFSlice, 0, 30),
		Hour:    make(optFSlice, 60),
	}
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
	return st
}

func m14Ptr(f float64) *float64 { return &f }

func TestM14OptFSliceWireBytes(t *testing.T) {
	// Both format branches + the sentinel + both null shapes.
	vals := []float64{12.34, math.NaN(), -2, 100, 1e-7, 1e21, 0, -5e-7, 123456.789, math.Inf(1), math.Inf(-1)}
	slice := make(optFSlice, len(vals))
	ref := make([]*float64, len(vals))
	for i, v := range vals {
		slice[i] = optF(v)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			ref[i] = nil // pre-optF wire: a lost probe was a nil pointer → null
		} else {
			ref[i] = &vals[i]
		}
	}
	got, err := json.Marshal(slice)
	if err != nil {
		t.Fatalf("marshal optFSlice: %v", err)
	}
	want, err := json.Marshal(ref)
	if err != nil {
		t.Fatalf("marshal []*float64 reference: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("optFSlice wire drifted from the []*float64 reference:\n got: %s\nwant: %s", got, want)
	}
	// Positive controls: the comparison above could pass for the wrong
	// reason if BOTH sides rendered the same wrong thing — assert the
	// stdlib floatEncoder branch actually produced 'e'-format output and
	// the null/sentinel shapes are present.
	for _, sub := range []string{"1e-7", "1e+21", "null", "-2", "12.34", "123456.789"} {
		if !strings.Contains(string(got), sub) {
			t.Errorf("optFSlice wire missing %q — format-selection or sentinel branch broke: %s", sub, got)
		}
	}
	// Negative control: strconv pads negative exponents to two digits
	// ("1e-07"); the stdlib floatEncoder trims to "1e-7". Padded output
	// means the exponent-cleanup copy was dropped.
	if strings.Contains(string(got), "1e-07") {
		t.Errorf("optFSlice wire has a padded exponent (1e-07) — the stdlib exponent cleanup is missing: %s", got)
	}
}

func TestM14SensorStatsRecentHourWireBytes(t *testing.T) {
	st := SensorStats{
		Recent: optFSlice{optF(12.34), optF(math.NaN()), -2},
		Hour:   optFSlice{},
	}
	out, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal SensorStats: %v", err)
	}
	s := string(out)
	for _, want := range []string{`"recent":[12.34,null,-2]`, `"hour":[]`} {
		if !strings.Contains(s, want) {
			t.Errorf("SensorStats wire missing %s — got: %s", want, s)
		}
	}
	// nil field → null (what encoding/json did for a nil []optF pre-patch).
	var nilSt SensorStats
	out2, err := json.Marshal(nilSt)
	if err != nil {
		t.Fatalf("marshal zero SensorStats: %v", err)
	}
	if !strings.Contains(string(out2), `"recent":null`) || !strings.Contains(string(out2), `"hour":null`) {
		t.Errorf("nil Recent/Hour must render null — got: %s", out2)
	}
}

func TestM14SensorStatsMarshalAllocBudget(t *testing.T) {
	st := m14FullStats()
	allocs := testing.AllocsPerRun(100, func() {
		out, err := json.Marshal(&st)
		if err != nil || len(out) == 0 {
			t.Fatalf("marshal: %v (len %d)", err, len(out))
		}
	})
	if allocs > allocBudgetM14 {
		t.Errorf("SensorStats marshal took %.0f allocs/op (budget %d) — the per-element "+
			"reflection marshalling (~91/op pre-patch) is back; optFSlice.MarshalJSON must "+
			"encode Recent+Hour in one buffer", allocs, allocBudgetM14)
	}
}
