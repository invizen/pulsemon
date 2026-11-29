package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// n4 adjudication (2026-11-28): NewStoreReadOnly concatenates the path
// into a file: URI. Unescaped, a path containing '?' splits the DSN —
// "file:/d?a?b/pulsemon.db?mode=ro" parses as path "/d" with query
// "a?b/pulsemon.db?mode=ro" — and the open silently lands on an empty
// phantom file. The path is a URI component and must be escaped.
//
// Driver note (probe-verified on modernc.org/sqlite v1.29.1, 2026-11-28):
// for a `file:` DSN the driver hands the WHOLE string to SQLite's URI
// parser, which percent-decodes the path — nested dirs (%2F), spaces
// (%20), '#' (%23) and '%' (%25) all resolve to the real file, and a
// '?'-bearing path (%3F) fails loudly. The RW constructor refuses '?'
// paths outright (NewStore guard) because its bare-DSN query split at the
// FIRST '?' would truncate the filename and silently open/create the
// phantom ("…/we?ird.db" → "…/we").
func TestNewStoreReadOnlyEscapesURIPath(t *testing.T) {
	// Mechanism pin: the DSN must build the path through url.PathEscape.
	src, err := os.ReadFile("store.go")
	if err != nil {
		t.Fatalf("read store.go: %v", err)
	}
	body := funcBody(string(src), "func NewStoreReadOnly")
	if !strings.Contains(body, "url.PathEscape(path)") {
		t.Fatal("NewStoreReadOnly must escape the path as a URI component (url.PathEscape) — an unescaped path splits the file: DSN on '?'/'#'")
	}

	// Contract pin 1 (the 2026-11-28 probe): the RW constructor refuses a
	// '?'-bearing path LOUDLY and creates nothing — pre-guard, NewStore
	// ("…/we?ird.db") silently opened/created the truncated phantom "…/we".
	dir := t.TempDir()
	weird := filepath.Join(dir, "d?a?b")
	real := filepath.Join(weird, "pulsemon.db")
	if _, err := NewStore(real); err == nil {
		t.Fatal("NewStore must refuse a '?'-bearing path — the driver's DSN query split at the first '?' would truncate the filename and open a phantom")
	}
	if _, err := os.Stat(real); !os.IsNotExist(err) {
		t.Errorf("a refused '?' path must not create the file (stat err = %v, want not-exist)", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "d" {
			t.Error("a refused '?' path must not leave the truncated phantom fragment 'd' behind (the pre-guard DSN split shape)")
		}
	}

	// Contract pin 2: the read-only open of a '?' path fails loudly — no
	// silent empty-phantom open, ever.
	if _, err := NewStoreReadOnly(real); err == nil {
		t.Fatal("NewStoreReadOnly on a '?'-bearing (missing) path must not silently succeed — the loud failure is the contract")
	}
}
