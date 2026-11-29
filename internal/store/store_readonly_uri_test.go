package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// n4: NewStoreReadOnly concatenates the path into a file: URI. Unescaped,
// a path containing '?' (or '#') SPLIT the DSN — "file:/d?a?b/pulsemon.db?mode=ro"
// parses as path "/d" with query "a?b/pulsemon.db?mode=ro" — and the open
// silently landed on an empty phantom file (the driver creates it despite
// mode=ro): a caller reading "the snapshot" reads nothing and believes it
// is the real thing. The path is a URI component and must be escaped.
//
// Driver note (probed on modernc.org/sqlite v1.29.1): the driver mangles
// %3F/%23 decoding (it splits the raw DSN on those sequences before
// unescaping), so a '?'-bearing path cannot be opened at all with this
// driver — the escape converts the SILENT empty-phantom open into a LOUD
// "unable to open database file" failure, which is the contract this pin
// encodes. Safe paths (no ?/#) are unaffected: PathEscape is a no-op for
// them and the open behaves exactly as before.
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

	// Contract pin: a '?'-bearing path must never silently open an empty
	// phantom. Post-fix the open fails loudly (the driver cannot decode
	// %3F — see the driver note); pre-fix it returned an empty database
	// with no error.
	dir := t.TempDir()
	weird := filepath.Join(dir, "d?a?b")
	if err := os.Mkdir(weird, 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(weird, "pulsemon.db")
	s, err := NewStore(real)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	id := NewID()
	if _, err := s.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, state, status, created_at)
		VALUES (?, ?, ?, 60, 1000, 25, 2, 'paused', 'up', ?)`, id, "uri", "127.0.0.1", Now()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	s.Close()

	r, err := NewStoreReadOnly(real)
	if err != nil {
		// The loud failure — the fixed contract with this driver.
		return
	}
	defer r.Close()
	var count int
	if qerr := r.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&count); qerr != nil {
		t.Fatalf("read-only open succeeded but the first read failed: %v", qerr)
	}
	if count != 1 {
		t.Fatalf("a '?'-bearing path opened a database with %d sensors, want 1 — the DSN split on the raw '?' and the open landed on an empty phantom (the silent pre-fix hazard)", count)
	}
}
