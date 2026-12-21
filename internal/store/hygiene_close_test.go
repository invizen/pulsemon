package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func newHygieneCloseTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "hygiene-close.db")
	mainDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	probeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		mainDB.Close()
		t.Fatal(err)
	}
	db := NewStoreForTest(mainDB, probeDB)
	db.hygieneCancel = func() {}
	db.hygieneDone = make(chan struct{})
	return db
}

func TestCloseWaitsForHygieneDone(t *testing.T) {
	db := newHygieneCloseTestStore(t)
	returned := make(chan error, 1)
	go func() { returned <- db.Close() }()
	select {
	case err := <-returned:
		t.Fatalf("Close returned before hygieneDone closed: %v", err)
	case <-time.After(100 * time.Millisecond):
		// Expected: Close is waiting for the loop's checked-out conn.
	}
	close(db.hygieneDone)
	select {
	case err := <-returned:
		if err != nil {
			t.Fatalf("Close after hygieneDone: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not finish after hygieneDone closed")
	}
}

func TestNewStoreHygieneLoopSignalsDone(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "hygiene-done.db"))
	if err != nil {
		t.Fatal(err)
	}
	if db.hygieneDone == nil {
		t.Fatal("NewStore did not initialize hygieneDone")
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-db.hygieneDone:
	default:
		t.Fatal("hygiene loop had not signaled done when Close returned")
	}
}
