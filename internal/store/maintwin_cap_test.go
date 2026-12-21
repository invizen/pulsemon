package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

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
