package store

import (
	"context"
	"strings"
	"testing"
)

func TestInsertMaintWindowRejectsInvalidSchedule(t *testing.T) {
	base := func() MaintWindow {
		return MaintWindow{
			Label: "window", Repeat: "weekly", Days: []int{0},
			StartMin: 0, DurMin: 30,
		}
	}
	cases := []struct {
		name   string
		mutate func(*MaintWindow)
		want   string
	}{
		{"repeat", func(w *MaintWindow) { w.Repeat = "monthly" }, "repeat"},
		{"repeat-empty", func(w *MaintWindow) { w.Repeat = "" }, "repeat"},
		{"start-low", func(w *MaintWindow) { w.StartMin = -1 }, "start_min"},
		{"start-high", func(w *MaintWindow) { w.StartMin = 1440 }, "start_min"},
		{"duration-zero", func(w *MaintWindow) { w.DurMin = 0 }, "dur_min"},
		{"duration-high", func(w *MaintWindow) { w.DurMin = 1441 }, "dur_min"},
		{"day-low", func(w *MaintWindow) { w.Days = []int{-1} }, "days"},
		{"day-high", func(w *MaintWindow) { w.Days = []int{7} }, "days"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := openTestStore(t)
			w := base()
			tc.mutate(&w)
			if _, err := db.InsertMaintWindow(context.Background(), w); err == nil {
				t.Fatalf("invalid %s accepted at the store boundary", tc.name)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
			var n int
			if err := db.QueryRow(`SELECT COUNT(*) FROM maintenance_windows`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Fatalf("invalid insert left %d rows", n)
			}
		})
	}

	db := openTestStore(t)
	for _, w := range []MaintWindow{
		{Label: "daily", Repeat: "daily", StartMin: 0, DurMin: 1440},
		{Label: "weekly", Repeat: "weekly", Days: []int{6, 0}, StartMin: 1439, DurMin: 1},
	} {
		if _, err := db.InsertMaintWindow(context.Background(), w); err != nil {
			t.Fatalf("valid %s window rejected: %v", w.Repeat, err)
		}
	}
}
