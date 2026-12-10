package main

// M10 pins: openHealthzDB must open the live data DB READ-ONLY. The old
// shape called store.NewStore (two RW-create pools + journal_mode(WAL))
// for what every caller uses as a settings read — so `sudo pulsemon
// update --restart` against a non-root service user could leave root-owned
// -wal/-shm sidecars (false rollback), a pre-first-boot `pulsemon update`
// created an empty schema-less DB with the updater's umask, and the
// watchdog's RW pool contended with the new binary's InitSchema.
//
// House rule for RO pins: a post-run directory check cannot discriminate RW
// from RO WAL opens (Close() checkpoints and removes sidecars), so the
// call site is pinned by SOURCE SHAPE (line-anchored — a comment quoting
// the constructor must not satisfy it), and the behavioral proof lives in
// what IS observable in-process: a missing DB must NOT be created, and a
// write through the returned handle must be refused while reads work.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

// Source-shape pin: the openHealthzDB var body (line-anchored at the var
// declaration, closed at the column-0 brace) must open healthzDBPath()
// through store.NewStoreReadOnly and must NOT call the RW-create
// constructor. Catches the exact M10 defect shape at the call site, where
// the RW-vs-RO difference is otherwise unobservable after the fact.
func TestM10OpenHealthzDBSourceIsReadOnlyConstructor(t *testing.T) {
	// readSource normalizes CRLF -> LF (7799210): the first real
	// test-windows run reddened this pin with "var body never closed" —
	// the Windows autocrlf checkout delivers update_install.go with \r\n,
	// and the column-0 closing-brace match (lines[i] == "}") never hit a
	// "}\r" line. Pins test the FILE's shape, not the checkout's
	// line-ending policy.
	src := readSource(t, "update_install.go")
	lines := strings.Split(src, "\n")
	start := -1
	for i, ln := range lines {
		if strings.HasPrefix(ln, "var openHealthzDB = func() *store.Store {") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatal("var openHealthzDB declaration not found — line-anchored pin cannot verify the call site")
	}
	var body []string
	closed := false
	for i := start + 1; i < len(lines); i++ {
		if lines[i] == "}" { // column-0 brace closes the var; inner braces are tab-indented
			closed = true
			break
		}
		body = append(body, lines[i])
	}
	if !closed {
		t.Fatal("openHealthzDB var body never closed — parse shape changed; update this pin")
	}
	joined := strings.Join(body, "\n")
	if !strings.Contains(joined, "store.NewStoreReadOnly(healthzDBPath())") {
		t.Error("openHealthzDB no longer opens healthzDBPath() through store.NewStoreReadOnly — the M10 defect shape is back")
	}
	if strings.Contains(joined, "store.NewStore(") {
		t.Error("openHealthzDB calls store.NewStore( — the read-write-create constructor: RW pools + journal_mode(WAL) mutate the live DB out from under the service being updated (M10)")
	}
}

// Behavioral pin (defect #2): a missing DB must stay missing. The old RW-
// create shape materialized an empty schema-less pulsemon.db with the
// updater's umask (root:root under sudo) at a path the service never
// chose; mode=ro refuses to create, and the nil fallback is the documented
// first-run behavior.
func TestM10OpenHealthzDBNeverCreatesMissingDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")
	t.Setenv("PULSEMON_DB", dbPath)

	db := openHealthzDB() // the REAL constructor — never stubbed here
	if db != nil {
		db.Close()
		t.Error("openHealthzDB returned a store for a missing DB — mode=ro must refuse to open (and create) it")
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Errorf("openHealthzDB CREATED the missing DB (stat err=%v) — the empty schema-less DB with the updater's umask (M10 defect #2)", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("openHealthzDB left files in the data dir (%v) — a RW open strands -wal/-shm/journal sidecars beside a DB that must not exist yet", names)
	}
}

// Positive control + RO proof: against an EXISTING production-path DB
// (built through the real RW constructor, schema, settings, clean close),
// openHealthzDB must still read the settings the healthz/downgrade callers
// need — and a write through the returned handle must be REFUSED. The read
// half is the positive control (an "always nil" regression fails here);
// the write half is the observable RW-vs-RO discriminator the directory
// check cannot give.
func TestM10OpenHealthzDBReadsSettingsAndRefusesWrites(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pulsemon.db")

	// Fixture through the PRODUCTION code path (house rule: never a raw
	// byte-copy of a WAL-mode DB — that fixture shape production never
	// sees reds on sidecar assumptions).
	s, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore fixture: %v", err)
	}
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema fixture: %v", err)
	}
	if err := s.SetSetting(maxVersionSeenSetting, "v1.2.8"); err != nil {
		t.Fatalf("seed max_version_seen: %v", err)
	}
	if err := s.SetSetting("listener_https_port", "8443"); err != nil {
		t.Fatalf("seed listener_https_port: %v", err)
	}
	s.Close() // checkpoint + sidecar removal — the shape a running server leaves between writes

	t.Setenv("PULSEMON_DB", dbPath)
	db := openHealthzDB()
	if db == nil {
		t.Fatal("openHealthzDB returned nil against an existing production-path DB — the read-only open must still serve the healthz/downgrade settings readers")
	}
	defer db.Close()

	if got := db.GetSetting(maxVersionSeenSetting); got != "v1.2.8" {
		t.Errorf("GetSetting(max_version_seen) = %q, want v1.2.8 (the downgrade-guard read must work through the RO handle)", got)
	}
	if got := db.GetSetting("listener_https_port"); got != "8443" {
		t.Errorf("GetSetting(listener_https_port) = %q, want 8443 (the healthz port read must work through the RO handle)", got)
	}
	// The observable RW-vs-RO discriminator: a write through the handle
	// must fail. The old store.NewStore shape accepted this silently —
	// the update path never wrote here, but the OPEN itself was the
	// mutation (sidecars + WAL pragma), and a future caller with a write
	// habit would have mutated the live DB.
	if err := db.SetSetting("m10_probe", "x"); err == nil {
		t.Error("openHealthzDB handle ACCEPTED a write — the store is not read-only (M10 defect shape)")
	}
}
