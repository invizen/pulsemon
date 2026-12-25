package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestMaintWindowCRUDRoundTrip(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "mw.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	ctx := context.Background()

	wins, err := db.ListMaintWindows(ctx)
	if err != nil || len(wins) != 0 {
		t.Fatalf("fresh list = %v, %v; want empty, nil", wins, err)
	}

	w, err := db.InsertMaintWindow(ctx, MaintWindow{Label: "nightly", Repeat: "daily", StartMin: 300, DurMin: 45, Enabled: true})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if w.ID == "" || w.CreatedAt == "" {
		t.Fatalf("id/timestamp not generated: %+v", w)
	}
	w2, err := db.InsertMaintWindow(ctx, MaintWindow{Repeat: "weekly", Days: []int{3, 0}, StartMin: 120, DurMin: 90, Enabled: true})
	if err != nil {
		t.Fatalf("insert weekly: %v", err)
	}

	got, err := db.ListMaintWindows(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("list = %v, %v; want 2 windows", got, err)
	}
	byID := map[string]MaintWindow{}
	for _, g := range got {
		byID[g.ID] = g
	}
	if g := byID[w.ID]; g.Label != "nightly" || g.Repeat != "daily" || g.StartMin != 300 || g.DurMin != 45 || !g.Enabled || len(g.Days) != 0 {
		t.Fatalf("daily round-trip wrong: %+v", g)
	}
	if g := byID[w2.ID]; len(g.Days) != 2 || g.Days[0] != 0 || g.Days[1] != 3 {
		t.Fatalf("weekly days not sorted round-trip: %+v", g.Days)
	}

	// A corrupt days column degrades per-entry: valid ints survive,
	// junk and out-of-range values drop; the list itself still loads.
	if _, err := db.Exec(`UPDATE maintenance_windows SET days = '0,x,7,3' WHERE id = ?`, w2.ID); err != nil {
		t.Fatalf("corrupt days: %v", err)
	}
	got, err = db.ListMaintWindows(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("list after corrupt days = %v, %v", got, err)
	}
	for _, g := range got {
		if g.ID == w2.ID && (len(g.Days) != 2 || g.Days[0] != 0 || g.Days[1] != 3) {
			t.Fatalf("corrupt days not filtered per-entry: %+v", g.Days)
		}
	}

	// Enabled flip through RowsAffected.
	ok, err := db.SetMaintWindowEnabled(ctx, w.ID, false)
	if err != nil || !ok {
		t.Fatalf("SetEnabled existing = %v, %v; want true, nil", ok, err)
	}
	got, _ = db.ListMaintWindows(ctx)
	for _, g := range got {
		if g.ID == w.ID && g.Enabled {
			t.Fatal("window still enabled after flip")
		}
	}
	if ok, err := db.SetMaintWindowEnabled(ctx, "nope", true); ok || err != nil {
		t.Fatalf("SetEnabled unknown = %v, %v; want false, nil", ok, err)
	}

	// Delete.
	if ok, err := db.DeleteMaintWindow(ctx, w.ID); !ok || err != nil {
		t.Fatalf("delete existing = %v, %v; want true, nil", ok, err)
	}
	if ok, err := db.DeleteMaintWindow(ctx, "nope"); ok || err != nil {
		t.Fatalf("delete unknown = %v, %v; want false, nil", ok, err)
	}
}

// ---- consolidated from maintwin_cap_test.go ----
func capTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := NewStore(filepath.Join(t.TempDir(), "mwcap.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	return db
}

func capTestWindow() MaintWindow {
	return MaintWindow{Label: "cap", Repeat: "daily", StartMin: 300, DurMin: 45, Enabled: true}
}

// TestInsertMaintWindowCapEnforced: the 100-window cap holds
// sequentially and under concurrency — at 99 stored, two racing
// inserts must produce exactly one success and one
// ErrTooManyMaintWindows, never 101 rows.
func TestInsertMaintWindowCapEnforced(t *testing.T) {
	db := capTestStore(t)
	ctx := context.Background()

	for i := 0; i < maxMaintWindows-1; i++ {
		if _, err := db.InsertMaintWindow(ctx, capTestWindow()); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = db.InsertMaintWindow(ctx, capTestWindow())
		}(i)
	}
	wg.Wait()
	successes, capped := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrTooManyMaintWindows):
			capped++
		default:
			t.Fatalf("unexpected insert error: %v", err)
		}
	}
	if successes != 1 || capped != 1 {
		t.Fatalf("concurrent inserts at 99: %d successes, %d capped; want 1/1", successes, capped)
	}
	wins, err := db.ListMaintWindows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(wins) != maxMaintWindows {
		t.Fatalf("stored windows = %d, want exactly %d", len(wins), maxMaintWindows)
	}
	// At the cap, a further sequential insert is refused too.
	if _, err := db.InsertMaintWindow(ctx, capTestWindow()); !errors.Is(err, ErrTooManyMaintWindows) {
		t.Fatalf("insert at cap: err = %v, want ErrTooManyMaintWindows", err)
	}
}

// ---- consolidated from maintwin_validation_test.go ----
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

// ---- consolidated from maintenance_deleting_test.go ----
func TestLeaveMaintenanceDoesNotReviveDeletingSensor(t *testing.T) {
	db := openTestStore(t)
	seed := func(id string) {
		if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, state, status)
			VALUES (?, ?, 'http://127.0.0.1:1', 'http', 10, 1000, 10, 2, 'active', 'up')`, id, id); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("keep")
	seed("doomed")

	// Enter maintenance: snapshot = both active sensors.
	if _, err := db.EnterMaintenanceWithFreshSnapshot(context.Background()); err != nil {
		t.Fatalf("enter maintenance: %v", err)
	}

	// DELETE /api/sensors/doomed lands mid-maintenance: the handler marks
	// 'deleting' before the batched cascade tears the rows down.
	if _, err := db.Exec(`UPDATE sensors SET state = 'deleting' WHERE id = 'doomed'`); err != nil {
		t.Fatalf("mark deleting: %v", err)
	}

	ids, _, err := db.LeaveMaintenanceFromSnapshot(context.Background())
	if err != nil {
		t.Fatalf("leave maintenance: %v", err)
	}
	// r-maintenance-returning: the return is the RETURNING set — the ids
	// the UPDATE actually touched — not the raw snapshot. 'doomed' is
	// filtered by the state <> 'deleting' guard, so it must NOT appear
	// here (the old raw-snapshot return fed dead ids to the caller's
	// SetPaused fast path, re-creating wasPaused/gens entries for a row
	// that is gone). The M2 contract this pin was written for — doomed
	// must not be REVIVED — is the state assert below, untouched.
	// History: docs/DECISIONS.md -> maintenance-resume-skips-deleting,
	// r-maintenance-returning.
	if len(ids) != 1 || ids[0] != "keep" {
		t.Fatalf("leave returned %v, want exactly [keep] (the RETURNING set, dead ids excluded)", ids)
	}

	var keepState, doomedState string
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'keep'`).Scan(&keepState); err != nil {
		t.Fatalf("read keep state: %v", err)
	}
	if err := db.QueryRow(`SELECT state FROM sensors WHERE id = 'doomed'`).Scan(&doomedState); err != nil {
		t.Fatalf("read doomed state: %v", err)
	}
	if keepState != "active" {
		t.Errorf("snapshot sensor 'keep' should resume to 'active', got %q", keepState)
	}
	if doomedState != "deleting" {
		t.Errorf("a deleting sensor must NOT be revived by leave-maintenance, got state=%q", doomedState)
	}

	// Mode must be off after a clean leave.
	var mode string
	if err := db.QueryRow(`SELECT value FROM settings WHERE setting_key = 'maintenance_mode'`).Scan(&mode); err != nil {
		t.Fatalf("read mode: %v", err)
	}
	if mode != "0" {
		t.Errorf("maintenance_mode should be '0' after leave, got %q", mode)
	}
}
