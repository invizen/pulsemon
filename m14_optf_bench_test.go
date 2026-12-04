package main

// M14 allocation benchmark: the hottest JSON path — one SensorStats with the
// full Recent (30) + Hour (60) arrays, marshalled exactly the way
// respondWithJSON does. Run with -benchmem on the gate box BEFORE and AFTER
// the optFSlice patch; the DECISIONS entry records both numbers.
//
// The file must compile against BOTH the pre-patch tree (Recent/Hour are
// []optF) and the post-patch tree (optFSlice): make([]optF, ...) + assignment
// is legal under Go assignability for both shapes, so the same benchmark
// measures the real before/after delta.

import (
	"encoding/json"
	"math"
	"testing"
)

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
