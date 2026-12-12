package store

import (
	"context"
	"path/filepath"
	"testing"
)

// TestMaintWindowCRUDRoundTrip pins migration 16's table + the CRUD surface:
// fresh DB lists empty (the CREATE TABLE IF NOT EXISTS replay guard), insert
// generates id/timestamp, days round-trip sorted, the enabled flip and both
// deletes report existence through RowsAffected (a separate SELECT would
// race the write), and a malformed days column degrades per-entry instead
// of wedging the list.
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
