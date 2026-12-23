package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	sqlite "modernc.org/sqlite"
)

var (
	// ErrLastUser: RemoveUser refuses to delete the final account (use
	// auth-off for that). A sentinel, not an inline fmt.Errorf, so the
	// HTTP handler can errors.Is it to a 400 while every other db
	// failure 500s (raw driver text must not reach the client).
	ErrLastUser = fmt.Errorf("cannot remove the last user — disable authentication instead")
	// ErrUserNotFound: RemoveUser of a name that doesn't exist. The
	// handler maps it to 404, the same policy as the password endpoint
	// (unknown username → 404, not 403, so the endpoint doesn't confirm
	// which names exist) — a mistyped username must not read as a
	// successful removal.
	ErrUserNotFound = fmt.Errorf("no such user")
)

// NewID generates a unique sensor id.
func NewID() string {
	return uuid.NewString()
}

// ProbeWriteTimeout is the busy_timeout of the dedicated probe-write handle
// (NewStore). It is the REAL bound on a sensor-loop stall: modernc.org/sqlite
// v1.29.1 does not preempt a write parked on the write lock with a context
// deadline — the busy handler sleeps out the full busy_timeout (empirically
// verified on Go 1.26: a parked write with a 300ms ctx deadline returns
// SQLITE_BUSY after 15.05s). So the cap on the park is a per-connection
// pragma, not context.WithTimeout; the ctx bound (dbWriteTimeout) covers
// pool/queue waits and long statements. A var (not const) so tests can
// shorten it; read at NewStore time, before opening the handle.
var ProbeWriteTimeout = 8 * time.Second

type Store struct {
	*sql.DB
	// probeDB is a second handle on the same file whose busy_timeout is
	// ProbeWriteTimeout. Probe-path writes run on it so a stalled writer
	// parks a sensor loop for the cap, not the main pool's 15s.
	probeDB *sql.DB
	// hygieneCancel stops the periodic SQLite hygiene loop NewStore starts
	// (PRAGMA optimize + wal_checkpoint(TRUNCATE) on a ticker).
	// hygieneDone is closed when that loop exits. Close cancels the loop and
	// waits for this signal (bounded by the shutdown hygiene budget) before
	// closing the handles, so a checked-out *sql.Conn cannot outlive Close.
	// nil for NewStoreForTest/NewStoreReadOnly stores — Close treats nil as
	// "no loop". The wait is bounded because a driver busy handler is not
	// necessarily preempted by context cancellation.
	hygieneCancel context.CancelFunc
	hygieneDone   chan struct{}
	// hygieneMu serializes the periodic pass and Close's final pass: the
	// cancel above stops FUTURE ticks, but a tick already running can meet
	// the final pass — two concurrent wal_checkpoint(TRUNCATE)s on one file.
	// Both callers TryLock and skip: the next tick (or the next boot) owns
	// the checkpoint, and Close must never block on a tick.
	// History: docs/DECISIONS.md -> r-hygiene-tryscale
	hygieneMu sync.Mutex
}

// Close closes both handles. Shadows the embedded sql.DB.Close so callers
// that only know about Store release the probe handle too.
func (db *Store) Close() error {
	if db.hygieneCancel != nil {
		db.hygieneCancel()
		// Do not let DB.Close race a checked-out hygiene connection. The
		// bound covers the driver's non-preemptible busy handler; if it
		// expires, hygiene remains best-effort rather than stalling shutdown
		// forever. A normally running tick finishes before this wait ends.
		if db.hygieneDone != nil {
			timer := time.NewTimer(time.Duration(shutdownHygieneBusyMs)*time.Millisecond + 500*time.Millisecond)
			select {
			case <-db.hygieneDone:
				timer.Stop()
			case <-timer.C:
			}
		}
		// One last best-effort hygiene pass: the graceful
		// shutdown ordering in main.go (HTTP drained, probe workers stopped)
		// makes this a quiet-DB moment for the long-running server, so the
		// TRUNCATE usually succeeds here. It must never be able to stall the
		// caller — see finalSQLiteHygiene.
		db.finalSQLiteHygiene()
	}
	return errors.Join(db.DB.Close(), db.probeDB.Close())
}

// sqliteHygieneInterval is how often the Store's background loop runs
// PRAGMA optimize + wal_checkpoint(TRUNCATE). A var,
// not a const, so tests can shorten it; read when NewStore starts the loop.
// 15 min: the WAL is already capped by journal_size_limit(67108864); the
// tick resets the file to zero when long-running readers would otherwise
// hold the passive autocheckpoint off, and refreshes planner stats — more
// often buys nothing at homelab fleet sizes.
var sqliteHygieneInterval = 15 * time.Minute

// sqliteHygieneTimeout bounds one hygiene pass's pool/queue waits. The busy
// handler itself is NOT preempted by a context deadline on modernc.org/sqlite
// (see ProbeWriteTimeout), so a checkpoint parked on a write lock sleeps out
// the DSN busy_timeout (15s) regardless; this only caps pool waits.
const sqliteHygieneTimeout = 30 * time.Second

// shutdownHygieneBusyMs is the busy_timeout the Close-path hygiene pass runs
// under, on a dedicated connection: measured on the gate box 2026-12-10, a
// TRUNCATE checkpoint against a held reader mark parked the FULL 15s DSN
// busy_timeout before returning busy=1 (no error). The healthcheck and CLI
// paths open and close Stores while the live server may be writing — an
// unbounded final pass could stall those 15s per close. 2s bounds the
// shutdown pass; a pass that cannot complete leaves the WAL for the next
// tick or boot (best-effort by design).
const shutdownHygieneBusyMs = 2000

// mainDSNBusyMs is the busy_timeout the main pool's DSN carries
// (NewStore → dsnWithPragmas). Named so the dedicated-connection hygiene
// passes can RESTORE a pooled connection's timeout after their short-
// timeout pass: a leftover 2s timeout would degrade every later writer
// that lands on that connection.
const mainDSNBusyMs = 15000

// hygieneAcquireTimeout bounds the pool wait for the dedicated connection
// a hygiene pass runs on (measured 30.0s on the
// gate box: Conn(ctx) parked behind a SATURATED pool, every connection in
// use, which is exactly when a final pass matters least). A pass that
// cannot get a connection in time is SKIPPED — free by design: the WAL is
// bounded by journal_size_limit and the next tick or boot reclaims it.
const hygieneAcquireTimeout = 250 * time.Millisecond

// runSQLiteHygieneLoop runs the periodic hygiene pass until ctx is
// done (Store.Close cancels it).
func (db *Store) runSQLiteHygieneLoop(ctx context.Context) {
	if db.hygieneDone != nil {
		defer close(db.hygieneDone)
	}
	t := time.NewTicker(sqliteHygieneInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			db.sqliteHygienePass(ctx)
		}
	}
}

// sqliteHygienePass runs the periodic hygiene pass on a DEDICATED
// connection with a short busy_timeout (measured
// on the gate box under -race): the previous main-pool form parked the FULL
// 15s DSN busy_timeout against a held reader and contended writers with
// SQLITE_BUSY for that window. A pass that cannot complete inside the bound
// is SKIPPED (busy=1, errors ignored) — the next tick is 15 minutes away
// and the WAL stays bounded by journal_size_limit.
func (db *Store) sqliteHygienePass(ctx context.Context) {
	// r-hygiene-tryscale: one pass at a time, ever — Close's final pass
	// TryLocks too, so a tick already running never meets it.
	if !db.hygieneMu.TryLock() {
		return
	}
	defer db.hygieneMu.Unlock()
	tctx, cancel := context.WithTimeout(ctx, sqliteHygieneTimeout)
	defer cancel()
	// Bounded acquisition: a SATURATED pool must
	// make the pass skip, not park — 250ms is ample at tick time (the pool
	// serves a homelab fleet, not peak burst).
	actx, acancel := context.WithTimeout(tctx, hygieneAcquireTimeout)
	conn, err := db.DB.Conn(actx)
	acancel()
	if err != nil {
		return // pool saturated or closed — a skipped tick is free
	}
	defer conn.Close()
	sqliteHygieneOnConn(tctx, conn, shutdownHygieneBusyMs)
}

// sqliteHygieneOnConn runs one best-effort hygiene pass (PRAGMA optimize +
// wal_checkpoint(TRUNCATE)) on a dedicated connection under busyMs, then
// RESTORES the connection's busy_timeout to the main DSN value — the
// connection returns to the pool, and a leftover short timeout would
// degrade every later writer that lands on it.
// Every error is deliberately ignored: hygiene is best-effort and must
// never fail its caller (the WAL stays bounded by journal_size_limit and
// the next tick retries).
func sqliteHygieneOnConn(ctx context.Context, conn *sql.Conn, busyMs int) {
	// The restore runs even when the pass below fails partway — and on a
	// BACKGROUND ctx, never the pass ctx: the pass runs on a bounded
	// timeout ctx, and checkpoint I/O that outruns the bound EXPIRES it,
	// so a restore on the pass ctx would fail instantly and hand the pool
	// a conn pinned at the short hygiene busy_timeout — the exact
	// degradation this function exists to prevent. A restore that fails
	// on a background ctx means the conn is broken; evict it rather than
	// return it (probe-verified on the gate box: Raw+driver.ErrBadConn
	// discards the conn — it never re-enters the pool).
	defer func() {
		if _, err := conn.ExecContext(context.Background(), fmt.Sprintf(`PRAGMA busy_timeout=%d`, mainDSNBusyMs)); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout=%d`, busyMs)); err != nil {
		return
	}
	// PRAGMA optimize refreshes planner stats for tables written since the
	// last pass. Probe-verified 2026-12-10 (gate box, modernc.org/sqlite
	// v1.29.1): INERT in every tested scenario — it neither created
	// sqlite_stat1 on a fresh db nor refreshed a 10x-stale stat1, and
	// returned no error in any case. Kept per the review finding: it is the
	// documented mechanism, costs ~nothing, and activates if a driver update
	// makes it bite. See docs/DECISIONS.md → review-m5-store-hygiene.
	conn.ExecContext(ctx, `PRAGMA optimize`)
	// wal_checkpoint(TRUNCATE) resets the -wal file to zero bytes — the
	// passive autocheckpoint journal_size_limit relies on can be held off by
	// long-running readers; this reclaims the file when they are not.
	// busy=1 (a reader or writer held the mark) is not an error: next tick.
	var busy, walFrames, ckptFrames int
	conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &walFrames, &ckptFrames)
}

// finalSQLiteHygiene runs one last best-effort hygiene pass on a DEDICATED
// connection with a short busy_timeout (shutdownHygieneBusyMs) so a contended
// database cannot stall Close for the full 15s DSN busy_timeout. The
// connection comes from the still-open pool under a bounded acquisition
// budget (measured 30.0s parked behind a
// saturated pool); any failure here (pool closed/saturated, lock held past
// the bound) is ignored — the WAL is left for the next tick or boot.
func (db *Store) finalSQLiteHygiene() {
	// r-hygiene-tryscale: skip (do not block, do not double-checkpoint)
	// when a periodic tick is already running — the next tick owns the
	// checkpoint, and Close must not stall behind one.
	if !db.hygieneMu.TryLock() {
		return
	}
	defer db.hygieneMu.Unlock()
	// Bounded acquisition: measured 30.0s on the
	// gate box — Conn(ctx) parked behind a saturated pool (every connection
	// in use). Skip instead; the WAL is reclaimed by the next boot.
	actx, acancel := context.WithTimeout(context.Background(), hygieneAcquireTimeout)
	conn, err := db.DB.Conn(actx)
	acancel()
	if err != nil {
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), sqliteHygieneTimeout)
	defer cancel()
	sqliteHygieneOnConn(ctx, conn, shutdownHygieneBusyMs)
}

// NewStoreForTest wraps already-opened *sql.DB handles (main + probe
// write) WITHOUT NewStore's DSN pragmas. For tests that need a specific
// pragma shape (e.g. foreign_keys OFF, to prove a SQL-level guard does
// not rely on the FK cascade). Production always uses NewStore.
func NewStoreForTest(db, probeDB *sql.DB) *Store {
	return &Store{DB: db, probeDB: probeDB}
}

func NewStore(dsn string) (*Store, error) {
	// A '?' in the path is unparseable: the driver splits the DSN query at
	// the FIRST '?', so a path like "…/we?ird.db" (pragmas appended with
	// '&') truncates the filename at the '?' and silently opens/creates the
	// phantom "…/we" (probe-verified 2026-11-28). Refuse loudly before any
	// open.
	if i := strings.IndexByte(dsn, '?'); i >= 0 {
		return nil, fmt.Errorf("database path %q must not contain '?' (the sqlite DSN query starts at the first '?')", dsn)
	}
	// Pragma settings go in the DSN query string so modernc.org/sqlite applies
	// them to EVERY connection the pool opens. Setting them via db.Exec() would
	// only configure the single connection that call happened to use — the
	// other pooled connections would run with the defaults (no busy_timeout),
	// and concurrent probe writes would fail instantly with SQLITE_BUSY.
	//
	//   busy_timeout(15000) — a blocked writer waits up to 15s instead of
	//                         failing immediately (critical under write bursts).
	//                         FIRST in the DSN: journal_mode is the only
	//                         pragma that writes, so the timeout must already
	//                         be in effect when it runs (see dsnWithPragmas).
	//   journal_mode(WAL)   — concurrent readers alongside a writer
	//   foreign_keys(ON)    — enforce ON DELETE CASCADE on probes/events/tags
	//   synchronous(NORMAL) — with WAL, commits no longer fsync each time. The
	//                         Store stays consistent across an app crash; only the
	//                         last few commits can be lost on a power cut, which
	//                         is acceptable for probe samples.
	//   temp_store(MEMORY)  — no /tmp exists in the scratch container; temp
	//                         B-trees must not spill to disk (see Dockerfile).
	//   journal_size_limit  — the WAL is truncated to 64 MiB after checkpoints
	//                         instead of staying at its post-purge high-water
	//                         mark (hundreds of MB) for the process lifetime.
	//   cache_size          — parameterized by dsnWithPragmas: the
	//                         main handle keeps -8000 (8 MiB — the default 2 MiB
	//                         churns on the warmStats 24h-window read); the
	//                         write-only probe handle drops to -2000 (2 MiB).
	//
	// NOTE: the '?' is load-bearing. modernc.org/sqlite treats everything after
	// it as query params; omit it and the whole string becomes a filename and
	// the driver silently opens a brand-new empty database (see v0.1.x incident
	// where a missing '?' caused a fresh seed-Store to be created beside the real
	// one). Verified against the live 22-sensor Store: all three path forms with
	// the '?' return sensors=22, busy_timeout=15000, journal_mode=wal.
	fullDSN := dsnWithPragmas(dsn, mainDSNBusyMs, -8000) // 8 MiB page cache (main reads)

	db, err := sql.Open("sqlite", fullDSN)
	if err != nil {
		return nil, err
	}
	// Pool sizing: SQLite WAL allows concurrent readers and serializes
	// writers internally (busy_timeout above makes a blocked writer wait
	// rather than fail). Ten connections comfortably cover the probe worker
	// plus concurrent HTTP handlers. Nested per-row queries inside rows.Next()
	// are NOT a thing in this codebase — batch them (see SensorTagsFor).
	//
	// DO NOT lower this to 1 (a "single writer" suggestion): a single
	// connection self-deadlocks on ANY nested query inside rows.Next() — the
	// outer cursor holds the only connection and the nested query blocks
	// forever. This exact bug shipped in an early revision and hung the whole
	// server (healthcheck passed, every HTTP request hung). The pool must stay
	// multi-connection so a cursor + nested query can use different
	// connections; "database is locked" is mitigated by busy_timeout (above),
	// not by pool size. Guarded by TestMaxOpenConnsOneSelfDeadlocksOnNestedQuery
	// and TestConcurrentProbeWritesDoNotBusy.
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(4)
	// Idle connections are reaped after 5 minutes:
	// every parked idle connection pins its cache_size (8 MiB) forever —
	// the finding's math: 4 idle × 8 MiB + the probe handle = ~40 MiB of
	// page cache pinned on an idle install. Reaping trades a reconnect (the
	// DSN pragmas reapply; journal_mode(WAL) is a no-op on an existing WAL
	// file) for the pin. The probe handle keeps ConnMaxIdleTime(0) below —
	// a single always-hot write connection whose reaping would only add
	// reconnect latency to every sensor loop.
	db.SetConnMaxIdleTime(5 * time.Minute)
	// Verify the store is reachable and the pragmas applied.
	if _, err := db.Exec("SELECT 1"); err != nil {
		// The pool above is real: a failed probe must not leave the
		// handle (and its idle pool) behind.
		db.Close()
		return nil, err
	}
	// Probe-write handle: the same file, busy_timeout = ProbeWriteTimeout.
	// That pragma — not a ctx deadline — is the real cap on a sensor loop
	// parked by a stalled writer (see ProbeWriteTimeout). MaxOpenConns(1):
	// probe writes across all sensor loops serialize on one connection, so
	// surplus waits queue in database/sql's Conn(ctx) pool-wait — which IS
	// ctx-aware — instead of parking in the driver's busy handler; shutdown
	// cancel aborts a probe waiting to write, and the driver bounds one
	// already parked.
	// -2000 = 2 MiB page cache: the probe handle is write-only —
	// 8 MiB of read cache there was pure overhead.
	probeDB, err := sql.Open("sqlite", dsnWithPragmas(dsn, int64(ProbeWriteTimeout/time.Millisecond), -2000))
	if err != nil {
		db.Close()
		return nil, err
	}
	probeDB.SetMaxOpenConns(1)
	probeDB.SetMaxIdleConns(1)
	probeDB.SetConnMaxIdleTime(0) // always-hot single writer; reaping would add reconnect latency
	if _, err := probeDB.Exec("SELECT 1"); err != nil {
		db.Close()
		probeDB.Close()
		return nil, err
	}
	s := &Store{DB: db, probeDB: probeDB, hygieneDone: make(chan struct{})}
	// Start the periodic SQLite hygiene loop for every NewStore
	// consumer — server, CLI, updater. NewStoreForTest/NewStoreReadOnly do
	// not start one (they build &Store{...} directly), so unit tests and the
	// read-only healthcheck path stay untouched.
	hctx, hcancel := context.WithCancel(context.Background())
	s.hygieneCancel = hcancel
	go s.runSQLiteHygieneLoop(hctx)
	return s, nil
}

// dsnWithPragmas appends the per-connection pragmas to dsn with the given
// busy_timeout in ms and page-cache size in KiB (parameterized so the write-only probe
// handle can carry a smaller cache than the main handle). The '?' semantics
// are the ones documented in
// NewStore.
//
// ORDER IS LOAD-BEARING: the driver executes _pragma params in the order
// they appear, and journal_mode(WAL) is the ONLY one that writes (it flips
// the file's mode and creates -wal/-shm) — so busy_timeout must be in
// effect BEFORE it: a lazy pool connection — and the 30s -healthz-http
// probe, which opens its own connection on every check — that lands while
// another connection holds the write lock would run the mode switch with
// busy_timeout = 0 and fail immediately with SQLITE_BUSY. The remaining
// pragmas are read-only connection settings; their order is immaterial.
//
//	temp_store(MEMORY) — the FROM-scratch image runs unprivileged with no
//	                      /tmp and a non-writable / (Dockerfile); a query
//	                      that spills a temp B-tree (a big sort, a
//	                      materialized CTE) would fail with SQLITE_CANTOPEN
//	                      on temp-file creation.
//	journal_size_limit — without it a large delete (clear-all-history, a
//	                      multi-million-row purge) checkpoints into a WAL
//	                      that stays hundreds of MB on disk forever; 64 MiB
//	                      is the cap (0 = unlimited).
//	cache_size          — parameterized: the main handle keeps
//	                      -8000 (8 MiB page cache per connection, negative =
//	                      KiB, 1 KiB pages — the default 2 MiB churns on the
//	                      warmStats 24h-window read ~1.7M rows); the
//	                      write-only probe handle drops to -2000 (2 MiB).
func dsnWithPragmas(dsn string, busyMs int64, cacheKiB int64) string {
	// NewStore rejects '?' in the path (its guard), so the first '?' in the
	// returned DSN is always the query separator — the driver's query split
	// can never truncate the filename.
	q := fmt.Sprintf("_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)&_pragma=journal_size_limit(67108864)&_pragma=cache_size(%d)", busyMs, cacheKiB)
	return dsn + "?" + q
}

func (db *Store) InitSchema() error {
	// read and validate the schema version BEFORE the base DDL
	// runs. An older binary against a DB migrated by a newer one must
	// refuse WITHOUT mutating it: db.Exec(schema) below re-creates
	// tables a future migration dropped (migration 14 dropped
	// probes.ts), and a negative/corrupt user_version must never reach
	// the migration loop. History: docs/DECISIONS.md → m14-init-schema-guard-first
	ver, err := db.schemaVersion()
	if err != nil {
		return err
	}
	if ver < 0 {
		// PRAGMA user_version is a signed 32-bit int: a corrupt or
		// hand-edited negative version would index schemaMigrations
		// below zero and panic the boot (probe-verified on the gate
		// box: "index out of range [-1]"). Refuse with a clear error
		// instead. History: docs/DECISIONS.md → m6-migration-tx-recheck
		return fmt.Errorf("database schema version %d is negative (corrupt or hand-edited): refusing to start", ver)
	}
	if ver > schemaVersionHead {
		// A DB stamped by a NEWER binary: this build's migration list
		// has no entry for the extra step(s), so the loop below would
		// be a pure skip that accepts a schema this binary cannot fully
		// read. Refuse to start — restore a backup or run the newer
		// binary.
		return fmt.Errorf("database schema version %d is newer than this binary's %d: refusing to start with a schema it cannot fully read", ver, schemaVersionHead)
	}
	schema := `
	CREATE TABLE IF NOT EXISTS sensors (
		id TEXT PRIMARY KEY,
		name TEXT UNIQUE NOT NULL,
		target TEXT NOT NULL,
		type TEXT NOT NULL DEFAULT 'icmp',
		interval_s INTEGER NOT NULL,
		timeout_ms INTEGER NOT NULL,
		loss_warn INTEGER NOT NULL,
		down_after INTEGER NOT NULL,
		spike_mult INTEGER NOT NULL DEFAULT 5,
		state TEXT NOT NULL,
		status TEXT NOT NULL,
		created_at TEXT
	);

	CREATE TABLE IF NOT EXISTS probes (
		id INTEGER PRIMARY KEY,
		sensor_id TEXT NOT NULL,
		ts DATETIME NOT NULL,
		rtt_ms REAL,
		resolved_ip TEXT,
		http_status INTEGER,
		manual INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (sensor_id) REFERENCES sensors(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS events (
		id INTEGER PRIMARY KEY,
		sensor_id TEXT NOT NULL,
		ts DATETIME NOT NULL,
		from_status TEXT,
		to_status TEXT,
		note TEXT,
		FOREIGN KEY (sensor_id) REFERENCES sensors(id) ON DELETE CASCADE
	);

	-- The probes covering index is deliberately NOT created here: this
	-- base DDL runs on EVERY boot (all statements are IF NOT EXISTS),
	-- and after migration 14 the probes table has no sensor_id/ts
	-- columns — a TEXT-era index line would fail every boot of a
	-- migrated DB. Migration 13 owns the TEXT-era index (transient: it
	-- only on fresh installs until migration 14 drops the table that
	-- carries it); migration 14 creates the new layout's index
	-- (idx_probes_cov).
	CREATE INDEX IF NOT EXISTS idx_events_sensor_ts ON events(sensor_id, ts);
	-- /api/events sorts the whole feed by e.ts (across all sensors), which the
	-- composite (sensor_id, ts) index above cannot serve. The table is 24h-
	-- bounded so this is cheap insurance, not a hot path — but the index is
	-- free, so the event feed's ORDER BY e.ts uses it instead of a full sort.
	CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

	CREATE TABLE IF NOT EXISTS settings (
		setting_key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at TEXT
	);

	CREATE TABLE IF NOT EXISTS sensor_tags (
		sensor_id TEXT NOT NULL,
		tag TEXT NOT NULL,
		PRIMARY KEY (sensor_id, tag),
		FOREIGN KEY (sensor_id) REFERENCES sensors(id) ON DELETE CASCADE
	);
	-- AllTags and DeleteTagReturning filter/group by tag alone; the PK's
	-- leading sensor_id cannot serve those lookups. Boot DDL keeps this
	-- replay-safe on existing DBs without a new versioned migration.
	-- History: docs/DECISIONS.md -> n5-sensor-tags-and-stdin-cap
	CREATE INDEX IF NOT EXISTS idx_sensor_tags_tag ON sensor_tags(tag);

	CREATE TABLE IF NOT EXISTS alert_state (
		sensor_id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		last_ts TEXT NOT NULL,
		FOREIGN KEY (sensor_id) REFERENCES sensors(id) ON DELETE CASCADE
	);

	-- Dashboard accounts (username/password auth). Auth is enabled iff this
	-- table has at least one row.
	CREATE TABLE IF NOT EXISTS users (
		username TEXT PRIMARY KEY,
		password_hash TEXT NOT NULL,
		created_at TEXT,
		is_admin INTEGER NOT NULL DEFAULT 0
	);
	`
	_, err = db.Exec(schema)
	if err != nil {
		return err
	}
	// Numbered, transactional schema migrations:
	// each step runs in its OWN transaction and advances PRAGMA
	// user_version inside that same transaction, so a crash can never
	// leave a half-applied step.
	//
	// Replay model: every pre-versioned DB (fleet and test fixtures)
	// reads user_version = 0, so its first boot after upgrade runs the
	// whole list once and stamps the head. That is why each step keeps
	// its pragma/data guards INSIDE the tx: they make every step a
	// no-op on an already-migrated DB, which is what makes replay from
	// 0 safe. Subsequent boots read the version and skip the list.
	for v := ver; v < len(schemaMigrations); v++ {
		if err := db.applyMigration(v+1, schemaMigrations[v]); err != nil {
			return err
		}
	}
	return nil
}

// schemaMigration is one numbered step of the schema history: a human
// label plus a body that runs inside the step's transaction. The body
// gets the Store too (two Go-side steps reuse Store helpers and run on
// pool connections; their transactions are read-only, so no lock
// interplay). Bodies KEEP their idempotency guards: user_version makes
// the common path a skip, the guards make replay safe.
type schemaMigration struct {
	name string
	run  func(db *Store, tx *sql.Tx) error
}

// schemaMigrations is the append-only migration history; the 1-based
// index is the PRAGMA user_version value. NEVER renumber or edit an
// applied step — fleet DBs are stamped by position; add the next one.
var schemaMigrations = []schemaMigration{
	{
		// 1: legacy single-tag column → sensor_tags table. Copy + DROP
		// land in ONE transaction; INSERT OR IGNORE is the replay guard
		// for DBs that half-applied this step before it was
		// transactional.
		name: "sensors.tag -> sensor_tags",
		run: func(db *Store, tx *sql.Tx) error {
			var tagCol int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sensors') WHERE name = 'tag'`).Scan(&tagCol); err != nil {
				return err
			}
			if tagCol == 0 {
				return nil
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO sensor_tags (sensor_id, tag)
				SELECT id, tag FROM sensors WHERE tag IS NOT NULL AND TRIM(tag) <> ''`); err != nil {
				return err
			}
			if _, err := tx.Exec(`ALTER TABLE sensors DROP COLUMN tag`); err != nil {
				return err
			}
			log.Println("schema: migrated sensors.tag -> sensor_tags")
			return nil
		},
	},
	{
		// 2: per-sensor latency-spike multiplier. LIVE (dashboard-only):
		// sparkline bars at/above spike_mult × the window's average RTT
		// render amber (absolute red >200 ms unchanged). The probe engine
		// never reads it — status derivation is unaffected — so it is a
		// display tuning knob, editable per sensor in the dashboard modal.
		name: "sensors.spike_mult",
		run:  addColumnIfMissing("sensors", "spike_mult", `ALTER TABLE sensors ADD COLUMN spike_mult INTEGER NOT NULL DEFAULT 5`),
	},
	{
		// 3: record what each probe resolved to (diagnoses "sensors that
		// never respond" — a NULL/absent resolved_ip means the DNS lookup
		// never returned, the leading cause of a stalled sensor).
		name: "probes.resolved_ip",
		run:  addColumnIfMissing("probes", "resolved_ip", `ALTER TABLE probes ADD COLUMN resolved_ip TEXT`),
	},
	{
		// 4: HTTP status code for HTTP sensors (NULL for ICMP probes and
		// no-response probes), so a card can show "HTTP 503" vs
		// "no response" for the same loss row.
		name: "probes.http_status",
		run:  addColumnIfMissing("probes", "http_status", `ALTER TABLE probes ADD COLUMN http_status INTEGER`),
	},
	{
		// 5: tag "Pulse Now" manual probes (manual=1). Manual rows stay in
		// history — sparkline, graph, inspector — but are EXCLUDED from
		// status derivation (recentFromDB/recentFromCache filter them),
		// honoring the contract that a manual pulse never affects status
		// or alerts (before the tag, one lost manual pulse + one lost
		// scheduled probe tripped the down_after=2 consecutive-loss test
		// into an "error" alert). Existing rows are all scheduled probes,
		// so DEFAULT 0 is exactly right.
		name: "probes.manual",
		run:  addColumnIfMissing("probes", "manual", `ALTER TABLE probes ADD COLUMN manual INTEGER NOT NULL DEFAULT 0`),
	},
	{
		// 6: name-resolution failure for ICMP probes lost BEFORE a target
		// IP could be determined (NULL for packet losses and HTTP probes).
		// The homelab resolver (Pi-hole/AdGuard) is itself a monitored
		// sensor: its death must not flip every hostname sensor to
		// "error" at once — one root cause reading as "N hosts down" —
		// so a DNS loss is recorded distinctly from a packet loss.
		name: "probes.dns_error",
		run:  addColumnIfMissing("probes", "dns_error", `ALTER TABLE probes ADD COLUMN dns_error TEXT`),
	},
	{
		// 7: sensor probe type. Existing sensors default to 'icmp' (the
		// original and only type), so this is a no-op data-wise; it lets
		// the probe worker dispatch the right probe.
		name: "sensors.type",
		run:  addColumnIfMissing("sensors", "type", `ALTER TABLE sensors ADD COLUMN type TEXT NOT NULL DEFAULT 'icmp'`),
	},
	{
		// 8: normalize legacy empty probe type to 'icmp'. The type column
		// was added with DEFAULT 'icmp', but rows created before the
		// column existed have type=''. This migration makes the DB the
		// single source of truth, so read paths never normalize
		// ''→'icmp'.
		name: "sensors.type '' -> icmp",
		run: func(db *Store, tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE sensors SET type = 'icmp' WHERE type = ''`)
			return err
		},
	},
	{
		// 9: rename stored statuses (v0.1.13): "down" was the old name
		// for error and "degraded" for warning; without this, the first
		// probe after upgrade would log a spurious transition and fire a
		// one-time alert on every already-affected sensor.
		//
		// Each UPDATE is filtered to the legacy rows it actually
		// rewrites. An unfiltered `UPDATE ... SET col = CASE ... ELSE col
		// END` matches EVERY row and, in SQLite, re-assigns+re-writes
		// each one even where the value is unchanged — so on a
		// fully-migrated Store this forced a full-table WAL write on
		// every boot, churning pages and blocking active probe writes
		// (WAL has a single writer). With the WHERE, a no-op replay
		// touches zero rows.
		name: "status rename down/degraded -> error/warning",
		run: func(db *Store, tx *sql.Tx) error {
			stmts := []string{
				`UPDATE sensors SET status = CASE status
					WHEN 'down' THEN 'error'
					WHEN 'degraded' THEN 'warning'
					ELSE status END
					WHERE status IN ('down', 'degraded')`,
				`UPDATE events SET from_status = CASE from_status
					WHEN 'down' THEN 'error' WHEN 'degraded' THEN 'warning' ELSE from_status END
					WHERE from_status IN ('down', 'degraded')`,
				`UPDATE events SET to_status = CASE to_status
					WHEN 'down' THEN 'error' WHEN 'degraded' THEN 'warning' ELSE to_status END
					WHERE to_status IN ('down', 'degraded')`,
				`UPDATE alert_state SET status = CASE status
					WHEN 'down' THEN 'error'
					WHEN 'degraded' THEN 'warning'
					ELSE status END
					WHERE status IN ('down', 'degraded')`,
				// Cosmetic: old event notes read "up -> degraded" / "down -> up".
				`UPDATE events SET note = replace(replace(replace(note, 'degraded', 'warning'), 'down', 'error'), 'warning -> up', 'recovered') WHERE note LIKE '%degraded%' OR note LIKE '%down%'`,
			}
			for _, s := range stmts {
				if _, err := tx.Exec(s); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		// 10: per-provider alert keys (v0.1.14). The single legacy
		// "webhook_url" was the Google Chat URL, so move it to
		// google_chat_url and mark the provider enabled (a fresh install
		// has no legacy row, so it leaves both unset → off). Without
		// this, existing installs would silently lose their configured
		// alert webhook on upgrade.
		//
		// INSERT OR IGNORE: the NOT EXISTS guard only checks for a
		// NON-EMPTY google_chat_url, so an install whose operator later
		// CLEARED the Google Chat URL (row exists, value = '') re-ran
		// this INSERT and hit the settings.setting_key PRIMARY KEY
		// constraint — InitSchema failed and runServer log.Fatalf'd,
		// crash-looping the service. OR IGNORE makes the re-insert a
		// no-op: a cleared provider stays cleared.
		name: "webhook_url -> google_chat settings",
		run: func(db *Store, tx *sql.Tx) error {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO settings (setting_key, value, updated_at)
				SELECT 'google_chat_url', value, COALESCE(updated_at, datetime('now'))
				FROM settings WHERE setting_key = 'webhook_url' AND TRIM(value) <> ''
				AND NOT EXISTS (SELECT 1 FROM settings WHERE setting_key = 'google_chat_url' AND TRIM(value) <> '')`); err != nil {
				return err
			}
			_, err := tx.Exec(`INSERT OR REPLACE INTO settings (setting_key, value, updated_at)
				SELECT 'google_chat_enabled', '1', COALESCE(updated_at, datetime('now'))
				FROM settings WHERE setting_key = 'webhook_url' AND TRIM(value) <> ''
				AND NOT EXISTS (SELECT 1 FROM settings WHERE setting_key = 'google_chat_enabled')`)
			return err
		},
	},
	{
		// 11: no-op by design (number preserved — fleet DBs are stamped by
		// position, never renumber). The legacy auth_token -> admin-user
		// conversion is an idempotent STARTUP step (runServer calls
		// MigrateLegacyAuthToken every boot), not a versioned step: a
		// deferred pass must stay retryable, and a version stamp would
		// commit on deferral and skip the retry forever — stamping a
		// deferred pass opened token-protected installs (0 users + dead
		// token = fully open dashboard).
		name: "legacy auth_token -> admin user (no-op; startup step)",
		run:  func(db *Store, tx *sql.Tx) error { return nil },
	},
	{
		// 12: users.is_admin + promote the oldest user when no admin
		// exists (the account panel is admin-gated; an existing install
		// must never boot with zero admins). Runs AFTER the legacy token
		// slot so the migrated 'admin' account gets promoted. Idempotent
		// by its own guards; runs ON the step tx so the column, the
		// promotion, and the version stamp commit atomically (a crash
		// mid-step replays the whole step).
		name: "users.is_admin + oldest-admin promotion",
		run:  func(db *Store, tx *sql.Tx) error { return db.migrateUserAdminColumn(tx) },
	},
	{
		// 13: probes index → covering. The (sensor_id, ts) index served
		// the range but not the SELECT list: warmStats Phase 1 (the 24h
		// window, ~1.7M rows at 100 sensors / 5s) and every
		// recentFromDB/history read paid a random table B-tree lookup
		// per row for rtt_ms + manual (~6.3s on the live fleet, against
		// the default 2 MiB page cache). The covering index reads
		// straight from the leaf pages. Runs in the step tx with the
		// version stamp (a few seconds of write lock at boot, once);
		// the CREATE/DROP guards keep replay a no-op.
		name: "idx_probes_sensor_ts -> covering",
		run: func(db *Store, tx *sql.Tx) error {
			// Shape guard (migration 14 era): on a DB that already went
			// through the INTEGER-layout swap, probes has no sensor_id/
			// ts columns — creating the TEXT-era index would fail.
			// Replay-from-0 must be a no-op here; migration 14 owns the
			// new layout's index.
			var legacyTS int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('probes') WHERE name = 'ts'`).Scan(&legacyTS); err != nil {
				return err
			}
			if legacyTS == 0 {
				return nil
			}
			if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_probes_sensor_ts_cov ON probes(sensor_id, ts, rtt_ms, manual)`); err != nil {
				return err
			}
			if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_probes_sensor_ts`); err != nil {
				return err
			}
			return nil
		},
	},
	{
		// 14: probes row layout -> INTEGER keys (sk + epoch-ms ts_ms).
		// Every probe row AND its covering index carried a 36-byte TEXT
		// UUID plus a 30-byte TEXT timestamp: 197 B/row simulated at the
		// 100-sensor / 5s / 24h envelope vs 68 B/row for an INTEGER key +
		// epoch-ms (317 MB -> 99.5 MB, 3.2x — the single biggest lever on
		// purge time, warm-up time, VACUUM-INTO backup size, and SD-card
		// wear). The swap is a single atomic replacement as far as the app
		// is concerned: no code path ever reads both shapes and there is
		// no dual-write transition. The table name stays `probes` (build
		// probes_v2 -> copy -> drop old -> rename), so the write/read
		// sites change only column names (sensor_id -> sk, ts -> ts_ms).
		//
		// sensors.sk is the surrogate key: a rowid backfill for existing
		// rows, and the sensors_sk_autogen trigger for every future
		// insert — one DDL line covers all creation paths (API create,
		// clone, seed, CLI, tests) without touching a single INSERT.
		//
		// The whole swap runs in the step transaction (the framework's
		// crash contract: a crash rolls the step back whole, the stamp
		// commits with it). Consequence: the WAL grows to the size of the
		// copied table for the duration of the step — a ~30 MB spike at
		// the current 22-sensor fleet, a ~500 MB spike at the 100-sensor
		// envelope (journal_size_limit caps post-commit checkpoints, not
		// in-tx growth). Accepted: the fleet is far from the envelope,
		// and the alternative (chunked copies across commits) breaks the
		// step's single-tx atomicity. If the envelope becomes real, the
		// lever is a chunked startup pass, not a renumbered step.
		//
		// The ts backfill converts via unixepoch(ts, 'subsec') * 1000
		// (CAST truncates the REAL): sub-millisecond storage precision
		// is deliberately dropped — ms is the design granularity. The
		// old strftime('%s')*1000 + SUBSTR(strftime('%f'),4) shape
		// mixed two parts that disagree at minute/hour rollovers: at
		// X:59:59.999999999 strftime('%s') carries to the next minute
		// while strftime('%f') stays at 59.999, so the sum OVERSHOT by
		// ~1s (probe-verified, modernc 1.29.1, 2026-12-10). The new
		// shape is equivalent to the old at every intra-second fraction
		// (1001-point sweep, 0 mismatches) and carries correctly at
		// rollovers. The old covering index dies with DROP TABLE
		// (indexes belong to their table).
		//
		// Replay guard: a probes table that already has ts_ms (this step
		// ran, or a fresh install replaying 1..N from 0 over its
		// legacy-anchor DDL) skips the step. Integrity guard: a ts that
		// is not TEXT, or TEXT SQLite cannot parse, fails the step
		// LOUDLY — strftime on a numeric ts interprets integers as Julian
		// day numbers (12345 -> year 33 AD) and would backfill
		// plausible-looking garbage.
		name: "probes -> (sk, ts_ms) INTEGER layout",
		run: func(db *Store, tx *sql.Tx) error {
			var hasNewLayout int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('probes') WHERE name = 'ts_ms'`).Scan(&hasNewLayout); err != nil {
				return err
			}
			if hasNewLayout > 0 {
				return nil
			}
			var bad int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM probes WHERE typeof(ts) IS NOT 'text' OR date(ts) IS NULL`).Scan(&bad); err != nil {
				return err
			}
			if bad > 0 {
				return fmt.Errorf("%d probes row(s) carry a ts that is not parseable TEXT: refusing to convert (restore a backup or repair the rows)", bad)
			}
			if _, err := tx.Exec(`ALTER TABLE sensors ADD COLUMN sk INTEGER`); err != nil {
				return err
			}
			// rowid is stable and unique (sensors is a rowid table); the
			// WHERE keeps a replay at zero touched rows.
			if _, err := tx.Exec(`UPDATE sensors SET sk = rowid WHERE sk IS NULL`); err != nil {
				return err
			}
			if _, err := tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_sensors_sk ON sensors(sk)`); err != nil {
				return err
			}
			// Auto-generate sk for every future sensor insert (the WHEN
			// guard leaves explicit sk values alone).
			if _, err := tx.Exec(`CREATE TRIGGER IF NOT EXISTS sensors_sk_autogen AFTER INSERT ON sensors
				WHEN NEW.sk IS NULL
				BEGIN
					UPDATE sensors SET sk = rowid WHERE rowid = NEW.rowid;
				END`); err != nil {
				return err
			}
			if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS probes_v2 (
				id INTEGER PRIMARY KEY,
				sk INTEGER NOT NULL REFERENCES sensors(sk) ON DELETE CASCADE,
				ts_ms INTEGER NOT NULL,
				rtt_ms REAL,
				resolved_ip TEXT,
				http_status INTEGER,
				dns_error TEXT,
				manual INTEGER NOT NULL DEFAULT 0
			)`); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO probes_v2 (id, sk, ts_ms, rtt_ms, resolved_ip, http_status, dns_error, manual)
				SELECT p.id, s.sk,
					CAST(unixepoch(p.ts, 'subsec') * 1000 AS INTEGER),
					p.rtt_ms, p.resolved_ip, p.http_status, p.dns_error, p.manual
				FROM probes p JOIN sensors s ON s.id = p.sensor_id`); err != nil {
				return err
			}
			if _, err := tx.Exec(`DROP TABLE probes`); err != nil {
				return err
			}
			if _, err := tx.Exec(`ALTER TABLE probes_v2 RENAME TO probes`); err != nil {
				return err
			}
			// Covering index on the new columns (the TEXT-era one died
			// with DROP TABLE).
			if _, err := tx.Exec(`CREATE INDEX idx_probes_cov ON probes(sk, ts_ms, rtt_ms, manual)`); err != nil {
				return err
			}
			log.Println("schema: migrated probes -> (sk, ts_ms) INTEGER layout")
			return nil
		},
	},
	{
		// sensors.sk is a monotonic, never-reused key: drawn from the
		// sensor_sk_seq high-water mark, not from rowid. rowid is
		// REUSABLE (deleting the max-rowid sensor hands that rowid to the
		// next INSERT), and a reused sk would let an in-flight probe row
		// of a deleted sensor pass the probes(sk) FK and land in the new
		// sensor's history. The sequence also keeps the trigger
		// collision-free under any rowid renumbering an external restore
		// tool applies (a dump/recover restore assigns 1..N).
		// History: docs/DECISIONS.md → sensor-sk-seq
		name: "sensor sk -> monotonic sequence",
		run: func(db *Store, tx *sql.Tx) error {
			if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS sensor_sk_seq (next_sk INTEGER NOT NULL)`); err != nil {
				return err
			}
			// Seed guard: a FROM-less SELECT, so NOT EXISTS yields zero
			// rows on replay (an aggregate SELECT returns one NULL row
			// even when the WHERE excludes everything — that shape
			// inserted a duplicate seq row on every boot).
			if _, err := tx.Exec(`INSERT INTO sensor_sk_seq (next_sk)
				SELECT (SELECT COALESCE(MAX(sk), 0) + 1 FROM sensors)
				WHERE NOT EXISTS (SELECT 1 FROM sensor_sk_seq)`); err != nil {
				return err
			}
			if _, err := tx.Exec(`DROP TRIGGER IF EXISTS sensors_sk_autogen`); err != nil {
				return err
			}
			if _, err := tx.Exec(`CREATE TRIGGER sensors_sk_autogen AFTER INSERT ON sensors
				WHEN NEW.sk IS NULL
				BEGIN
					UPDATE sensors SET sk = (SELECT next_sk FROM sensor_sk_seq)
					  WHERE rowid = NEW.rowid;
					UPDATE sensor_sk_seq SET next_sk = next_sk + 1;
				END`); err != nil {
				return err
			}
			log.Println("schema: migrated sensor sk -> monotonic sequence")
			return nil
		},
	},
	{
		// 16: recurring scheduled-maintenance windows (maint_sched.go).
		// The table is the schedule source of truth; the reconciler reads
		// it each tick and drives the existing maintenance transitions.
		// CREATE TABLE IF NOT EXISTS is the replay guard (a half-applied
		// step can never wedge the boot).
		name: "maintenance_windows table",
		run: func(db *Store, tx *sql.Tx) error {
			if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS maintenance_windows (
				id TEXT PRIMARY KEY,
				label TEXT NOT NULL DEFAULT '',
				repeat_kind TEXT NOT NULL DEFAULT 'weekly',
				days TEXT NOT NULL DEFAULT '',
				start_min INTEGER NOT NULL,
				dur_min INTEGER NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				created_at TEXT NOT NULL
			)`); err != nil {
				return err
			}
			log.Println("schema: created maintenance_windows table")
			return nil
		},
	},
	{
		// 17: purpose discriminator on maintenance_windows — "maintenance"
		// (drive the maintenance transitions, the original meaning) or
		// "silent" (scheduled silent time: probes keep running, alerts
		// mute). The guarded ALTER is the replay guard; legacy rows take
		// the default.
		name: "maintenance_windows.purpose column",
		run: addColumnIfMissing("maintenance_windows", "purpose",
			`ALTER TABLE maintenance_windows ADD COLUMN purpose TEXT NOT NULL DEFAULT 'maintenance'`),
	},
	{
		// 18: per-sensor probe checks. HTTP sensors gain an
		// expected-status allowlist + body substring checks; the DNS
		// sensor type gains its own server/name/type/expected columns
		// (target stays the sensor's display target). All default to
		// empty, which preserves today's behavior exactly: HTTP judges
		// final 2xx, and no DNS sensors exist yet.
		name: "sensors probe checks",
		run: func(db *Store, tx *sql.Tx) error {
			for _, col := range []struct{ name, ddl string }{
				{"expected_statuses", `ALTER TABLE sensors ADD COLUMN expected_statuses TEXT NOT NULL DEFAULT ''`},
				{"body_contains", `ALTER TABLE sensors ADD COLUMN body_contains TEXT NOT NULL DEFAULT ''`},
				{"body_not_contains", `ALTER TABLE sensors ADD COLUMN body_not_contains TEXT NOT NULL DEFAULT ''`},
				{"dns_server", `ALTER TABLE sensors ADD COLUMN dns_server TEXT NOT NULL DEFAULT ''`},
				{"dns_name", `ALTER TABLE sensors ADD COLUMN dns_name TEXT NOT NULL DEFAULT ''`},
				{"dns_type", `ALTER TABLE sensors ADD COLUMN dns_type TEXT NOT NULL DEFAULT ''`},
				{"dns_expected", `ALTER TABLE sensors ADD COLUMN dns_expected TEXT NOT NULL DEFAULT ''`},
			} {
				if err := addColumnIfMissing("sensors", col.name, col.ddl)(db, tx); err != nil {
					return err
				}
			}
			return nil
		},
	},
}

// schemaVersionHead is the applied-migration count a fully-migrated DB
// carries in PRAGMA user_version.
var schemaVersionHead = len(schemaMigrations)

// addColumnIfMissing builds the standard guarded-ALTER body: the pragma
// probe is the replay guard (no-op once the column exists).
func addColumnIfMissing(table, column, ddl string) func(*Store, *sql.Tx) error {
	return func(db *Store, tx *sql.Tx) error {
		var col int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('` + table + `') WHERE name = '` + column + `'`).Scan(&col); err != nil {
			return err
		}
		if col > 0 {
			return nil
		}
		_, err := tx.Exec(ddl)
		return err
	}
}

// schemaVersion reads PRAGMA user_version (0 = pre-versioning, every
// existing DB before this scheme).
func (db *Store) schemaVersion() (int, error) {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// migrationBusyRetryAttempts bounds the BUSY_SNAPSHOT retry loop in
// applyMigration. Two migrators (server boot + CLI auth-user) converging on
// the same unmigrated DB conflict at most once per step, so a small bound
// with a short backoff converges both.
const migrationBusyRetryAttempts = 5

// migrationConcurrentSeam is a test seam, called after the in-tx re-check and
// before the step body — the exact window where a concurrent migrator's
// commit stales our read snapshot. Nil in production; tests set it and MUST
// restore it (warmListedSeam is the precedent).
var migrationConcurrentSeam func(v int)

// sqliteBusySnapshot is SQLITE_BUSY_SNAPSHOT (result code 517): a DEFERRED
// transaction that established a read snapshot, then upgrades to a write
// after another writer committed. busy_timeout does NOT retry it — it
// fails immediately (probe-verified, m6-migration-tx-recheck). The
// top-level modernc.org/sqlite package does not export the code constant
// (it lives in the internal lib bindings), so the value is named here once
// instead of as a bare magic number at the retry check.
const sqliteBusySnapshot = 517

// applyMigration runs one numbered step inside its own transaction and
// stamps user_version inside the SAME transaction: the step and its
// stamp commit atomically, so a crash mid-step replays the step whole on
// the next boot (never a half-step, never a stamped half-step).
//
// A concurrent migrator can stale our snapshot mid-step: db.Begin() is a
// DEFERRED transaction, and once the re-check read inside the tx
// establishes the snapshot, a competing commit makes our next write fail
// with BUSY_SNAPSHOT (517) IMMEDIATELY — busy_timeout does not retry it
// (probe-verified on the gate box, modernc 1.29.1: "database is locked
// (517)" after 7µs, not after the 15s busy_timeout). The retry re-enters a
// fresh transaction whose re-check skips steps the other process already
// stamped, so both callers converge on the head. Only 517 is retried: a
// plain BUSY (5) already waited out the DSN's 15s busy_timeout, and
// retrying that would stack another 15s wait per attempt.
// History: docs/DECISIONS.md → m6-migration-tx-recheck
func (db *Store) applyMigration(v int, m schemaMigration) error {
	var lastErr error
	for attempt := 0; attempt < migrationBusyRetryAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		}
		lastErr = db.applyMigrationOnce(v, m)
		if lastErr == nil {
			return nil
		}
		var sqlErr *sqlite.Error
		if !errors.As(lastErr, &sqlErr) || sqlErr.Code() != sqliteBusySnapshot {
			return lastErr
		}
	}
	return lastErr
}

func (db *Store) applyMigrationOnce(v int, m schemaMigration) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // no-op after a successful Commit
	// Re-check inside the tx: a concurrent migrator may have stamped this
	// step between the boot loop's version read and this transaction (and
	// the BUSY_SNAPSHOT retry re-enters here). Skipping on cur >= v is what
	// makes the retry converge without re-running the step body.
	var cur int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&cur); err != nil {
		return err
	}
	// r-migration-head-check: a DB stamped NEWER than this build's head is
	// a downgrade — every migration below would no-op (cur >= v) and the
	// old binary would run against a schema it does not know. Fail loud
	// instead of silently.
	if cur > schemaVersionHead {
		return fmt.Errorf("database schema v%d is newer than this build's head v%d — refusing to run migrations (downgrade guard)", cur, schemaVersionHead)
	}
	if cur >= v {
		return nil
	}
	if migrationConcurrentSeam != nil {
		migrationConcurrentSeam(v)
	}
	if err := m.run(db, tx); err != nil {
		return fmt.Errorf("schema migration %d (%s): %w", v, m.name, err)
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
		return fmt.Errorf("schema migration %d (%s): stamp: %w", v, m.name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("schema migration %d (%s): commit: %w", v, m.name, err)
	}
	log.Printf("schema: applied migration %d (%s)", v, m.name)
	return nil
}

// migrateUserAdminColumn adds users.is_admin to pre-admin-flag DBs and
// promotes the oldest user when the table has no admin. Runs inside the
// migration step's transaction: the column, the promotion, and the version
// stamp commit atomically, so a crash mid-step replays the whole step
// (both statements are idempotent, so the replay is safe).
func (db *Store) migrateUserAdminColumn(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow("SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'is_admin'").Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	res, err := tx.Exec(userAdminPromoteSQL)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 1 {
		log.Println("Promoted the oldest dashboard user to admin (is_admin migration)")
	}
	return nil
}

// userAdminPromoteSQL promotes the oldest user when the table has no admin.
// A var (not a literal) so tests can swap in a failing statement to prove
// the step's atomicity — the WHOLE step (column + promotion + stamp) must
// roll back, not just the stamp.
var userAdminPromoteSQL = `UPDATE users SET is_admin = 1
	WHERE rowid = (SELECT rowid FROM users ORDER BY created_at ASC, username ASC LIMIT 1)
	AND (SELECT COUNT(*) FROM users WHERE is_admin = 1) = 0`

// SensorTags returns the sorted tag list for a sensor. ctx + error follow
// the request-context contract: a dead client ctx or a transient DB
// failure must surface as an error, not an empty list — for
// handleSensorByID / handleSensorClone an empty list reads as "sensor has
// no tags", a lie rendered to the operator, so they 500 on it.
func (db *Store) SensorTags(ctx context.Context, id string) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT tag FROM sensor_tags WHERE sensor_id = ? ORDER BY tag", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			// A per-row scan error is a real Store failure, not "no
			// tags": swallowing it would render a corrupt row as an
			// empty list.
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		// Mid-stream iteration error (Store file I/O failure): same
		// contract as the query error above — the caller decides.
		return nil, err
	}
	return out, nil
}

// InQueryChunk is the max number of ids per IN(...) chunk for batch queries.
// modernc.org/sqlite (v1.29.1) accepts up to 32,766 bound parameters
// (verified against the real driver: 32,766 binds, 32,767 fails with "too
// many SQL variables"). A query that repeats an id list N times needs
// N*chunk params, so a fixed 500 stays far under the limit with headroom for
// the repeated lists (warmStats uses its id list twice, once per UNION arm).
// A realistic homelab fleet runs on a single chunk; the cap only engages if
// the fleet ever grows to thousands of sensors, where it prevents the query
// from failing outright with "too many SQL variables".
const InQueryChunk = 500

// AllSensorTags returns every sensor's sorted tags in one static covering
// scan. Fleet polls want the whole table, so they do not need a dynamic IN
// list or one query per chunk. History: docs/DECISIONS.md → m5-poll-scaling.
func (db *Store) AllSensorTags(ctx context.Context) (map[string][]string, error) {
	out := make(map[string][]string)
	rows, err := db.QueryContext(ctx, "SELECT sensor_id, tag FROM sensor_tags ORDER BY sensor_id, tag")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, tag string
		if err := rows.Scan(&id, &tag); err != nil {
			log.Printf("db: sensor tag scan skipping corrupt row: %v", err)
			continue
		}
		out[id] = append(out[id], tag)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SensorTagsFor fetches the sorted tag lists for a batch of sensors. It runs
// in InQueryChunk-sized batches so an unbounded id list can't exceed the
// SQLite host-parameter limit. Batch callers (fetchSensors, syncSensors) must
// not run a per-row SensorTags() inside a rows.Next() loop: the outer
// iteration holds a pooled connection, and per-row queries starve the pool
// under concurrent load. Empty ids → empty map; ids are internal UUIDs (no
// user string injection). ctx + error: the chunk-query
// error is RETURNED, not logged-and-skipped — a silently-skipped chunk
// makes the affected sensors route alerts as if they had NO tags. Each
// caller owns the failure policy: request callers (fetchSensors) fail the
// request; the background reconcile (syncSensors) logs and keeps
// reconciling (the documented untagged-routing tradeoff, visibly).
// Corrupt rows are still skipped with a log.
func (db *Store) SensorTagsFor(ctx context.Context, ids []string) (map[string][]string, error) {
	out := make(map[string][]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	// Closure per chunk: defer closes this chunk's cursor when the chunk
	// finishes, before the next chunk's query runs — top-level defer, not a
	// bare close below a loop, so no pooled connection is held across chunks.
	fetchChunk := func(chunk []string) error {
		q := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for j, id := range chunk {
			q[j] = "?"
			args[j] = id
		}
		// ORDER BY sensor_id, tag uses the (sensor_id, tag) PK B-tree directly
		// (no temp sort); the per-sensor output is identical to ORDER BY tag
		// because tags within a sensor are still alphabetical.
		rows, err := db.QueryContext(ctx, "SELECT sensor_id, tag FROM sensor_tags WHERE sensor_id IN ("+
			strings.Join(q, ",")+") ORDER BY sensor_id, tag", args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, tag string
			if err := rows.Scan(&id, &tag); err != nil {
				log.Printf("db: sensor tag batch skipping corrupt row: %v", err)
				continue
			}
			out[id] = append(out[id], tag)
		}
		return rows.Err()
	}
	for i := 0; i < len(ids); i += InQueryChunk {
		end := i + InQueryChunk
		if end > len(ids) {
			end = len(ids)
		}
		if err := fetchChunk(ids[i:end]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sensorColumnFor batch-reads ONE VARCHAR column of sensors for the
// given ids, chunked by the SQLite IN limit; corrupt rows are skipped.
// col is always a compile-time constant from the wrappers below — never
// request data.
// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
func (db *Store) sensorColumnFor(ctx context.Context, ids []string, col string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	fetchChunk := func(chunk []string) error {
		q := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for j, id := range chunk {
			q[j] = "?"
			args[j] = id
		}
		rows, err := db.QueryContext(ctx, "SELECT id, "+col+" FROM sensors WHERE id IN ("+
			strings.Join(q, ",")+")", args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, val string
			if err := rows.Scan(&id, &val); err != nil {
				log.Printf("db: sensor %s batch skipping corrupt row: %v", col, err)
				continue
			}
			out[id] = val
		}
		return rows.Err()
	}
	for i := 0; i < len(ids); i += InQueryChunk {
		end := i + InQueryChunk
		if end > len(ids) {
			end = len(ids)
		}
		if err := fetchChunk(ids[i:end]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SensorStatesFor fetches the lifecycle state (sensors.state — active,
// paused, mid-delete) for a batch of sensors. The batch fire-time re-check
// (the storm summary path) owns the failure policy: an id ABSENT from the
// result (row deleted mid-storm) must be KEPT — the operator should still
// see the sensor the storm took down — and a chunk error must fail open.
// Corrupt rows are skipped with a log (the id then reads as absent →
// kept). Empty ids → empty map.
func (db *Store) SensorStatesFor(ctx context.Context, ids []string) (map[string]string, error) {
	return db.sensorColumnFor(ctx, ids, "state")
}

// SensorStatusesFor is the same batch read for the derived status
// column — the storm paths need it to re-check queued entries without a
// per-entry currentStatus point query.
func (db *Store) SensorStatusesFor(ctx context.Context, ids []string) (map[string]string, error) {
	return db.sensorColumnFor(ctx, ids, "status")
}

// SensorNamesFor returns id→name for the given sensors (one batched read;
// same contract as SensorStatusesFor). Used by the DND-suppressed replay
// to rebuild storm entries without per-sensor queries.
func (db *Store) SensorNamesFor(ctx context.Context, ids []string) (map[string]string, error) {
	return db.sensorColumnFor(ctx, ids, "name")
}

// SensorProbeConfig is the active probe configuration needed by one canary
// round. Paused, deleted, and corrupt rows are absent from the result.
type SensorProbeConfig struct {
	Target    string
	Type      string
	TimeoutMS int
	// Probe-check columns (migration 18): the canary digest round probes
	// with the sensor's real checks — a target-only config ran DNS sensors
	// as ICMP pings and HTTP sensors without their checks, misreading
	// path-recovery digests. History: docs/DECISIONS.md → canary-probe-checks-full-config.
	ExpectedStatuses string
	BodyContains     string
	BodyNotContains  string
	DNSServer        string
	DNSName          string
	DNSType          string
	DNSExpected      string
}

// SensorProbeConfigsFor batch-reads active probe configurations in bounded
// chunks. It replaces canary's per-sensor point queries without changing the
// active-only probe contract. History: docs/DECISIONS.md → m5-poll-scaling.
func (db *Store) SensorProbeConfigsFor(ctx context.Context, ids []string) (map[string]SensorProbeConfig, error) {
	out := make(map[string]SensorProbeConfig, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	fetchChunk := func(chunk []string) error {
		q := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for j, id := range chunk {
			q[j] = "?"
			args[j] = id
		}
		rows, err := db.QueryContext(ctx, "SELECT id, target, type, timeout_ms, expected_statuses, body_contains, body_not_contains, dns_server, dns_name, dns_type, dns_expected FROM sensors WHERE state = 'active' AND id IN ("+
			strings.Join(q, ",")+")", args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, target, probeType string
			var timeoutMS int
			var expStatuses, bodyContains, bodyNotContains, dnsServer, dnsName, dnsType, dnsExpected string
			if err := rows.Scan(&id, &target, &probeType, &timeoutMS, &expStatuses, &bodyContains, &bodyNotContains, &dnsServer, &dnsName, &dnsType, &dnsExpected); err != nil {
				log.Printf("db: sensor probe config skipping corrupt row: %v", err)
				continue
			}
			out[id] = SensorProbeConfig{Target: target, Type: probeType, TimeoutMS: timeoutMS,
				ExpectedStatuses: expStatuses, BodyContains: bodyContains, BodyNotContains: bodyNotContains,
				DNSServer: dnsServer, DNSName: dnsName, DNSType: dnsType, DNSExpected: dnsExpected}
		}
		return rows.Err()
	}
	for i := 0; i < len(ids); i += InQueryChunk {
		end := i + InQueryChunk
		if end > len(ids) {
			end = len(ids)
		}
		if err := fetchChunk(ids[i:end]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SensorTargetsFor returns id→target for the given sensors (one batched
// read; same contract as SensorStatusesFor).
func (db *Store) SensorTargetsFor(ctx context.Context, ids []string) (map[string]string, error) {
	return db.sensorColumnFor(ctx, ids, "target")
}

// SetSensorTags atomically replaces a sensor's tags: DELETE then INSERTs in
// ONE transaction, so a mid-loop error (or a crash) rolls back cleanly and
// the sensor is never left with a partial/empty tag set. A torn tag set is
// worse than stale tags: with alert_scope='tags' it silently changes which
// sensors alert.
func (db *Store) SetSensorTags(id string, tags []string) error {
	return db.SetSensorTagsCtx(context.Background(), id, tags)
}

// SetSensorTagsCtx is SetSensorTags on the caller's context: the DELETE +
// INSERTs run on the request's tx, so a client disconnect aborts the
// replacement instead of running it to completion on a hidden Background
// context (the Store context rule).
func (db *Store) SetSensorTagsCtx(ctx context.Context, id string, tags []string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit succeeds

	if _, err := tx.ExecContext(ctx, "DELETE FROM sensor_tags WHERE sensor_id = ?", id); err != nil {
		return err
	}
	for _, t := range tags {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO sensor_tags (sensor_id, tag) VALUES (?, ?)", id, t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// settingsTxLockKey: sentinel key of the zero-row UPDATE that pins
// SQLite's write lock at the start of every read-then-write deferred tx
// (the maintenance transitions here, the settings PUT in api.go). A
// deferred tx that starts as a READER and upgrades to a write after a
// concurrent commit fails fast with SQLITE_BUSY_SNAPSHOT (517), which
// busy_timeout does NOT retry; pinning the lock with a zero-row UPDATE
// (the \x00 prefix matches no real setting) serializes colliding writers
// into wait-then-succeed.
const settingsTxLockKey = "\x00pulsemon-txlock"

// PinSettingsWriteLock pins SQLite's write lock on the CALLER's deferred
// tx with the settingsTxLockKey sentinel (see settingsTxLockKey). A
// caller that folds a maintenance transition into its OWN transaction —
// the scheduled-maintenance reconciler — pins before the transition, the
// same way the standalone wrappers and the settings PUT handler do;
// without the pin, a deferred reader tx that upgrades after a concurrent
// commit fails fast with SQLITE_BUSY_SNAPSHOT.
func PinSettingsWriteLock(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "UPDATE settings SET value = value WHERE setting_key = ?", settingsTxLockKey)
	return err
}

// ErrNoActiveSensors is returned by EnterMaintenanceWithFreshSnapshot when
// the authoritative in-tx snapshot is 0 sensors (the pre-tx handler read was
// stale — the last active sensor was paused/deleted in between). The handler
// maps it to 400 (the same response the pre-check raises) instead of a 500.
var ErrNoActiveSensors = errors.New("no active sensors to pause")

// EnterMaintenanceInTx runs the enter transition on the CALLER's tx — no
// BeginTx, no lock pin, no Commit (the caller owns all three;  folds
// the transition into applySettingsTx's single transaction so settings and
// maintenance commit or roll back together). Same in-tx contract as
// EnterMaintenanceWithFreshSnapshot: re-check the mode flag (a concurrent
// enter that committed first wins — this call no-ops with nil ids and the
// original snapshot stands), snapshot the active ids authoritatively, fail
// closed with ErrNoActiveSensors on an empty snapshot, then pause +
// snapshot + mode flag.
func EnterMaintenanceInTx(ctx context.Context, tx *sql.Tx) ([]string, error) {
	// In-tx re-check of the mode flag (the pre-tx handler read is stale
	// under a concurrent enter — see EnterMaintenanceWithFreshSnapshot).
	var cur string
	err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = 'maintenance_mode'").Scan(&cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if cur == "1" {
		return nil, nil // already in maintenance; preserve existing snapshot
	}
	rows, err := tx.QueryContext(ctx, "SELECT id FROM sensors WHERE state = 'active' ORDER BY name")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	// the authoritative in-tx snapshot is 0 sensors — the pre-tx handler
	// read was stale (the last active sensor was paused/deleted in between).
	// Fail closed with a typed sentinel the handler maps to 400, instead of
	// marshaling "null" and stranding the whole fleet on resume.
	if len(ids) == 0 {
		return nil, ErrNoActiveSensors
	}
	snap, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	resumed, err := applyMaintenanceStmts(ctx, tx, true, ids, string(snap))
	if err != nil {
		return nil, err
	}
	return resumed, nil
}

// EnterMaintenanceWithFreshSnapshot enters maintenance mode with the
// active-sensor snapshot computed INSIDE the pause transaction itself: a
// sensor activated (or created) between a pre-tx read and the pause would
// escape the snapshot and keep probing under a mode that reads as ON
// until the next maintenance cycle. One transaction: SELECT active ids →
// pause them → write snapshot + mode flag. Returns the ids actually paused
// (the handler feeds them to the SetPaused in-memory fast path). The
// handler's earlier read survives only as a UX pre-check (400 "no active
// sensors"); this read is authoritative.
//
// The mode flag is re-checked UNDER the write lock: the handler's pre-tx
// read (maintAlreadyOn) can be stale — two concurrent enters (a
// double-click) both read "0" and both get here, and the loser's SELECT
// active ids sees 0 rows (the winner paused them all) and would marshal
// "null" over the winner's good snapshot. Leaving maintenance would then
// decode "null" as an empty restore set and resume NOTHING — the whole
// fleet stranded paused. Already ON: no-op, the original snapshot is
// preserved (re-snapshotting would also drop sensors the operator resumed
// during maintenance).
//
// the transition body lives in EnterMaintenanceInTx so the settings
// handler can fold the SAME statements into its own transaction; this
// wrapper keeps the standalone entry point (lock pin + commit) intact.
func (db *Store) EnterMaintenanceWithFreshSnapshot(ctx context.Context) ([]string, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit succeeds
	// Pin the write lock BEFORE the snapshot read: a deferred
	// reader tx that upgrades after a concurrent commit fails fast with
	// SQLITE_BUSY_SNAPSHOT, which busy_timeout does not retry. See
	// settingsTxLockKey.
	if _, err := tx.ExecContext(ctx, "UPDATE settings SET value = value WHERE setting_key = ?", settingsTxLockKey); err != nil {
		return nil, err
	}
	ids, err := EnterMaintenanceInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// LeaveMaintenanceInTx runs the leave transition on the CALLER's tx — no
// BeginTx, no lock pin, no Commit (the caller owns all three). Same
// in-tx contract as LeaveMaintenanceFromSnapshot: re-check the mode flag
// (Already OFF: no-op, changed=false — the winner's transition stands),
// read the restore-set snapshot, resume those ids, clear snapshot + mode.
// A snapshot that fails to decode is a HARD error (the caller's tx rolls
// back; mode stays ON and the value survives for inspection — the restore
// set must never be silently guessed from a failed read). A MISSING
// snapshot row is not an error (a DB predating the restore set has nothing
// to lose).
func LeaveMaintenanceInTx(ctx context.Context, tx *sql.Tx) (ids []string, changed bool, err error) {
	// In-tx re-check of the mode flag: the pre-tx handler read is stale
	// under a concurrent leave (see LeaveMaintenanceFromSnapshot).
	var cur string
	if err = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = 'maintenance_mode'").Scan(&cur); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	if cur != "1" {
		return nil, false, nil // already OFF; the winner's transition stands
	}
	var snap string
	if err = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = 'maintenance_active_ids'").Scan(&snap); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	if snap != "" {
		if err := json.Unmarshal([]byte(snap), &ids); err != nil {
			return nil, false, fmt.Errorf("maintenance snapshot is not valid JSON (%q): %w", snap, err)
		}
	}
	resumed, rerr := applyMaintenanceStmts(ctx, tx, false, ids, "")
	if rerr != nil {
		return nil, false, rerr
	}
	return resumed, true, nil
}

// LeaveMaintenanceFromSnapshot leaves maintenance mode reading the
// restore-set snapshot INSIDE the resume transaction — the mirror of
// EnterMaintenanceWithFreshSnapshot. Contract: pin the write lock →
// re-check the mode flag → SELECT snapshot → resume those ids → clear
// snapshot + mode flag, one tx; returns the ids actually resumed (the
// handler feeds them to the SetPaused in-memory fast path) and whether
// the transition RAN.
//
// The in-tx mode re-check is the symmetric mirror of the enter path's:
// the handler's pre-tx read (maintAlreadyOn) can be stale — two
// concurrent leave PUTs both read "1" and both reach here, and without
// the re-check both commit a resume and both run the handler's
// ResetAlertStates (the loser's reset pushes every down sensor's
// re-alert timer a full realert_min cycle forward). Already OFF: no-op,
// changed=false, the winner's resume + snapshot clear stand.
//
// the transition body lives in LeaveMaintenanceInTx so the settings
// handler can fold the SAME statements into its own transaction; this
// wrapper keeps the standalone entry point (lock pin + commit) intact.
func (db *Store) LeaveMaintenanceFromSnapshot(ctx context.Context) (ids []string, changed bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit succeeds
	if _, err := tx.ExecContext(ctx, "UPDATE settings SET value = value WHERE setting_key = ?", settingsTxLockKey); err != nil {
		return nil, false, err
	}
	ids, changed, err = LeaveMaintenanceInTx(ctx, tx)
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return ids, changed, nil
}

// applyMaintenanceStmts runs the transition statements on the CALLER's tx
// WITHOUT committing (both the standalone wrappers and the settings
// handler's folded transaction need the statements without a self-commit;
// the caller owns atomicity). ctx is threaded into every Exec so a dead
// request context aborts the transition mid-statement instead of parking
// on the write lock.
func applyMaintenanceStmts(ctx context.Context, tx *sql.Tx, on bool, ids []string, snapJSON string) ([]string, error) {

	state := "paused"
	modeVal := "1"
	if !on {
		state = "active"
		modeVal = "0"
		snapJSON = "" // clear the snapshot on resume
	}

	// 1. Pause/resume the sensors (chunked to stay under SQLite's param
	// limit). RETURNING id hands back the ids the UPDATE actually touched
	// — a snapshot id DELETEd (or marked 'deleting') mid-maintenance is
	// filtered out here, so the caller's paused/resumed set can never
	// contain a dead id. (The old raw-snapshot return fed dead ids into
	// the caller's SetPaused fast path, re-creating wasPaused/gens entries
	// for rows that no longer exist.)
	// History: docs/DECISIONS.md -> r-maintenance-returning
	resumed := make([]string, 0, len(ids))
	if len(ids) > 0 {
		for start := 0; start < len(ids); start += InQueryChunk {
			end := start + InQueryChunk
			if end > len(ids) {
				end = len(ids)
			}
			chunk := ids[start:end]
			q := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)+1)
			args = append(args, state)
			for j, id := range chunk {
				q[j] = "?"
				args = append(args, id)
			}
			// AND state <> 'deleting': a snapshot id may have been DELETEd
			// while maintenance was on (handler marked 'deleting', cascade
			// in flight). Reviving it to 'active' mid-cascade lets
			// syncSensors respawn a zombie loop that writes probes into a
			// row about to be deleted (FK errors, alerts, statsCache
			// churn). On the enter path this is a no-op: the snapshot is
			// built from state='active' rows in the same tx.
			rows, err := tx.QueryContext(ctx, "UPDATE sensors SET state = ? WHERE id IN ("+strings.Join(q, ",")+") AND state <> 'deleting' RETURNING id", args...)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return nil, err
				}
				resumed = append(resumed, id)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return nil, err
			}
			rows.Close()
		}
	}

	// 2. Save/clear the snapshot.
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings (setting_key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(setting_key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		"maintenance_active_ids", snapJSON, Now()); err != nil {
		return nil, err
	}

	// 3. Set the mode flag.
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings (setting_key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(setting_key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		"maintenance_mode", modeVal, Now()); err != nil {
		return nil, err
	}

	return resumed, nil
}

// AllTags returns each distinct tag with the number of sensors using it.
// ctx + error: GET /api/tags renders this query's
// result as the whole payload, so a dead ctx or transient failure must
// surface as a 500, not an empty map ("the fleet has no tags").
func (db *Store) AllTags(ctx context.Context) (map[string]int, error) {
	// (sensor_id, tag) is the PK, so each sensor_id appears exactly once per
	// tag group — COUNT(*) equals COUNT(DISTINCT sensor_id) without the
	// DISTINCT's extra dedup pass.
	rows, err := db.QueryContext(ctx, `SELECT tag, COUNT(*) FROM sensor_tags GROUP BY tag ORDER BY tag`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			// A per-row scan error is a real Store failure, not "no
			// tags": swallowing it would render a corrupt row as "the fleet
			// has no tags".
			return nil, err
		}
		out[t] = n
	}
	if err := rows.Err(); err != nil {
		// Mid-stream iteration error: same contract as the query error
		// above — the caller decides.
		return nil, err
	}
	return out, nil
}

// ImmediateTx runs fn inside a BEGIN IMMEDIATE transaction on a pinned
// connection: the write lock is acquired at BEGIN, not on the first write
// (db.Begin issues a DEFERRED begin), so two concurrent
// check-then-insert flows cannot both observe the pre-insert state — the
// setup-mode bootstrap race where N unauthenticated first-user POSTs each
// read user_count=0 and all committed. fn receives
// the pinned *sql.Conn and must run its statements through it (the
// transaction lives on that connection); ImmediateTx commits on a nil
// return and rolls back on error. The connection goes back to the pool
// when the function returns.
func (db *Store) ImmediateTx(ctx context.Context, fn func(c *sql.Conn) error) error {
	return immediateTx(ctx, db.DB, fn)
}

// ProbeImmediateTx is ImmediateTx on the capped probe-write handle (see
// NewStore / ProbeWriteTimeout): a stalled writer parks the sensor loop for
// ProbeWriteTimeout, not the main pool's 15s busy_timeout.
func (db *Store) ProbeImmediateTx(ctx context.Context, fn func(c *sql.Conn) error) error {
	return immediateTx(ctx, db.probeDB, fn)
}

// ProbeExecContext runs one statement on the capped probe-write handle.
// Same capping rationale as ProbeImmediateTx.
func (db *Store) ProbeExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return db.probeDB.ExecContext(ctx, query, args...)
}

func immediateTx(ctx context.Context, gdb *sql.DB, fn func(c *sql.Conn) error) error {
	conn, err := gdb.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close() // returns the conn to the pool
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	// rescueRollback runs the rescue ROLLBACK on a FRESH context: the
	// caller's ctx may be canceled (client disconnect) and cleanup must
	// still reach the driver. If the ROLLBACK ITSELF fails, the conn may
	// hold an open tx — pooling it wedges every later BEGIN IMMEDIATE on
	// it ("cannot start a transaction within a transaction", writes dead
	// until restart), the same failure the panic guard defends against.
	// Conn.Raw returning driver.ErrBadConn makes database/sql discard the
	// conn instead of pooling it (probe-verified Go 1.27.4: the driver
	// conn is closed, the next db.Conn fresh, and the deferred
	// conn.Close() then no-ops with "already closed"); Raw returns the
	// injected ErrBadConn on success, so only other errors are logged. A
	// false discard is cheap: a failed COMMIT auto-rolls-back in SQLite,
	// so the rescue errors "no transaction is active" on a clean conn and
	// the pool just rebuilds one — a wedge is not.
	// History: docs/DECISIONS.md → immediatetx-rollback-failure-discards-conn
	rescueRollback := func(cause string) {
		if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
			log.Printf("store: rescue ROLLBACK failed after %s: %v; discarding conn", cause, err)
			if rerr := conn.Raw(func(any) error { return driver.ErrBadConn }); rerr != nil && !errors.Is(rerr, driver.ErrBadConn) {
				log.Printf("store: conn discard after failed ROLLBACK (%s): %v", cause, rerr)
			}
		}
	}
	// A panic inside fn must not hand a conn with an OPEN transaction back
	// to the pool: net/http recovers panics per-connection, the deferred
	// conn.Close() still runs, and the next BEGIN IMMEDIATE on that pooled
	// conn fails "cannot start a transaction within a transaction" —
	// writes wedged until restart. Registered AFTER the conn.Close defer
	// so it runs BEFORE it (LIFO); the panic is re-raised for the HTTP
	// layer to log.
	//
	// s-immediatetx-goexit: `handled` also covers runtime.Goexit — a Goexit
	// unwinds fn WITHOUT an error and past recover() (recover returns nil
	// during Goexit), so the tx would ride back to the pool OPEN and wedge
	// every later BEGIN IMMEDIATE on it. The defer catches every exit that
	// did not resolve the tx itself.
	handled := false
	defer func() {
		if r := recover(); r != nil {
			rescueRollback("panic in tx function")
			panic(r)
		}
		if !handled {
			rescueRollback("tx function exited without commit (Goexit)")
		}
	}()
	if err := fn(conn); err != nil {
		handled = true
		rescueRollback("tx function error")
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		// COMMIT-side hazard: a ctx canceled at the driver skips the
		// statement, and SQLITE_BUSY after busy_timeout leaves the
		// transaction ACTIVE (SQLite semantics) — the conn would go back
		// to the pool holding the write lock with database/sql unaware.
		// The rescue is a no-op if the commit actually landed.
		rescueRollback("COMMIT failure")
		handled = true
		return err
	}
	handled = true
	return nil
}

// legacyTokenUserCount is MigrateLegacyAuthToken's in-tx UserCount read,
// swappable for tests (seam pattern): a failure here is exactly the
// transient DB error the deferral semantics exist for. It runs on the
// migration's PINNED TX CONN (M19-legacy-tx): the count decision must observe the
// same write-locked snapshot as the INSERT below it.
var legacyTokenUserCount = func(c *sql.Conn) (int, error) {
	var n int
	err := c.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

// MigrateLegacyAuthToken converts a pre-accounts auth_token setting into
// the "admin" user (the stored hash is already bcrypt, so it verifies
// exactly as before) and then clears the setting — the users table is the
// source of truth.
//
// It is an idempotent STARTUP step (runServer calls it every boot, before
// migrateAuthBootstrapped), not a versioned migration: a deferred pass
// must stay retryable, and a version stamp would commit on deferral and
// skip the retry forever — stamping a deferred pass left a token-protected
// install with 0 users and a dead token, i.e. a fully open dashboard. The
// token is destroyed ONLY on a confirmed outcome: every failure defers
// (token kept, retried next start).
//
// The WHOLE migration is ONE transaction (M19-legacy-tx): the token read, the
// user-count check, the admin INSERT (or the zero-admin promotion
// guarantee), the bootstrapped flag and the token clear commit as a unit.
// The old shape read the token and the count OUTSIDE the tx, so a
// concurrent pass that cleared the token in the window between the count
// check and the INSERT made the INSERT's subquery commit an 'admin' with
// password_hash = ” — an unusable admin plus a destroyed token is a
// locked-out dashboard. Inside the BEGIN IMMEDIATE tx the write lock makes
// the sequence atomic against concurrent migrators (the same convergent
// shape as applyMigration). A failure at any step rolls back WHOLE — a
// half-migrated state (a user without the flag, a zero-admin install with
// no credential) is the open-dashboard downgrade this migration exists to
// prevent; the token stays in place and the next boot retries.
//
// The migrated 'admin' is inserted with is_admin = 1 directly: this step
// runs AFTER InitSchema's migration list, so slot 12's oldest-user
// promotion has already passed.
func MigrateLegacyAuthToken(db *Store) error {
	migratedNewAdmin := false
	err := db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
		ctx := context.Background()
		// Token read IN the tx: an unreadable settings table must defer
		// (not read as "no token" — that would destroy the operator's
		// only credential with zero users migrated).
		var tok string
		if err := c.QueryRowContext(ctx, `SELECT value FROM settings WHERE setting_key = 'auth_token'`).Scan(&tok); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				tok = ""
			} else {
				return err
			}
		}
		if tok == "" {
			return nil // nothing to migrate
		}
		n, err := legacyTokenUserCount(c)
		if err != nil {
			return err
		}
		if n == 0 {
			migratedNewAdmin = true
			// Seed the admin with the legacy token as its hash so the
			// install stays authenticated (the user is told to set a new
			// password in Settings). The hash comes from the tx-local
			// tok, not a re-read: under the write lock no concurrent
			// clear can land between the read and the INSERT (M19-legacy-tx).
			if _, err := c.ExecContext(ctx, `INSERT INTO users (username, password_hash, is_admin, created_at)
				VALUES ('admin', ?, 1, ?)`, tok, Now()); err != nil {
				return err
			}
			// This install has been set up — mark it so the gate doesn't
			// treat a later auth-off state as a fresh install.
			if err := setSettingConn(c, "auth_bootstrapped", "1"); err != nil {
				return err
			}
		}
		// The token's owner may already exist as a plain (non-admin)
		// user — e.g. created via the CLI before any server boot, when
		// slot 12's promotion pass had no rows to promote. An existing
		// install must never end up with zero admins, so guarantee one.
		if _, err := c.ExecContext(ctx, userAdminPromoteSQL); err != nil {
			return err
		}
		// Clear the token IN the same tx: insert and clear commit as a
		// unit, so no window exists between them (M19-legacy-tx).
		return setSettingConn(c, "auth_token", "")
	})
	if err != nil {
		// The whole migration rolled back — the token is untouched and
		// this boot keeps serving with it (no open setup mode). Retry on
		// the next start.
		log.Printf("WARNING: legacy auth_token migration deferred (%v); token kept, retried next start", err)
		return nil
	}
	if migratedNewAdmin {
		log.Println("Migrated legacy auth token to the 'admin' user; set a new password in Settings")
	}
	return nil
}

// setSettingConn is SetSetting's upsert run on a pinned connection — the
// transactional paths (MigrateLegacyAuthToken) must execute their settings
// writes on the tx conn so they commit with the tx.
func setSettingConn(c *sql.Conn, key, value string) error {
	_, err := c.ExecContext(context.Background(), `INSERT INTO settings (setting_key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(setting_key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, Now())
	return err
}

// DeleteTagReturning removes one tag from every sensor and returns the
// sensor ids it came off of, atomically. A pre-SELECT + delete pair would
// leave a TOCTOU window in which a sensor gaining/losing the tag between
// the two statements made the respawn list stale (a probe loop keeping
// alert routing for a tag it no longer has, until process restart);
// DELETE ... RETURNING hands back exactly the rows removed, so the list
// is correct by construction and no window exists.
func (db *Store) DeleteTagReturning(ctx context.Context, tag string) ([]string, error) {
	rows, err := db.QueryContext(ctx, "DELETE FROM sensor_tags WHERE tag = ? RETURNING sensor_id", tag)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// GetSetting reads a key from the settings table ("" when absent).
func (db *Store) GetSetting(key string) string {
	return db.GetSettingCtx(context.Background(), key)
}

// GetSettingCtx is GetSetting on the caller's context (the Store context
// rule's autocommit twin): request-scoped readers pass r.Context() so an
// aborted request does not run the read on a hidden Background context.
func (db *Store) GetSettingCtx(ctx context.Context, key string) string {
	var v string
	if err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = ?", key).Scan(&v); err != nil {
		return ""
	}
	return v
}

// GetSettingErr is GetSetting that surfaces real Store errors: an absent key is
// ("", nil), any other failure ("", err). GetSetting's call sites keep
// their swallow-to-"" contract; this exists for paths where "unset" and
// "read failed" must not look the same — alert delivery and the
// settings GET/PUT payload (settingsPayload, 2026-11-11).
func (db *Store) GetSettingErr(key string) (string, error) {
	var v string
	err := db.QueryRow("SELECT value FROM settings WHERE setting_key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

// GetSettingErrCtx is GetSettingErr on the caller's context (the Store
// context rule): request-scoped readers pass r.Context().
func (db *Store) GetSettingErrCtx(ctx context.Context, key string) (string, error) {
	var v string
	err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

// GetAllSettings loads the whole settings table in ONE read. Snapshot
// loaders use this instead of N point reads: the settings PUT commits all
// of its keys in a single transaction, so N separate GetSetting reads can
// straddle that commit and install a HALF-APPLIED snapshot, while one
// SELECT observes a single consistent commit point. Errors propagate:
// a caller must abort, never fall back to per-key "" defaults.
//
// The no-ctx form delegates to GetAllSettingsCtx with a Background
// context (startup/CLI callers); request-scoped callers use the twin so a
// client disconnect fails fast instead of reading to completion.
func (db *Store) GetAllSettings() (map[string]string, error) {
	return db.GetAllSettingsCtx(context.Background())
}

// GetAllSettingsCtx is GetAllSettings bound to ctx (request-context
// threading): the bulk read runs under the caller's cancellation.
func (db *Store) GetAllSettingsCtx(ctx context.Context) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT setting_key, value FROM settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string, 24)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// TSLayout is the single writer-side timestamp format: UTC, ALWAYS 9
// fractional digits. Fixed width is what makes string order equal
// chronological order (time.RFC3339Nano trims trailing zeros, so "…25.13Z"
// sorted AFTER "…25.134Z"), which the string-compared retention purge and
// ORDER BY ts rely on. It still parses under time.RFC3339Nano, and rows
// written by older versions (variable width) remain readable.
const TSLayout = "2006-01-02T15:04:05.000000000Z"

// FormatTS formats t for storage in any ts column.
func FormatTS(t time.Time) string { return t.UTC().Format(TSLayout) }

// Now is FormatTS(now).
func Now() string { return FormatTS(time.Now()) }

func (db *Store) SetSetting(key, value string) error {
	return db.SetSettingCtx(context.Background(), key, value)
}

// SetSettingCtx is SetSetting bound to ctx (request-context threading).
func (db *Store) SetSettingCtx(ctx context.Context, key, value string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO settings (setting_key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(setting_key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, Now())
	return err
}

// SetSettingInTx is SetSetting through a caller's transaction (lets handleSettingsPut apply a multi-key save atomically).
// ctx is the caller's request context: every statement on the settings PUT
// apply phase runs bounded, so a client disconnect mid-handler fails fast at
// the call site instead of racing the transaction's cancellation watcher
// (TestApplyMaintenanceTxHonorsCancelledCtx pins the contract; the apply
// phase's BeginTx/txlock calls were
// already ctx-bound — the writes and the guard read below were not).
func SetSettingInTx(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO settings (setting_key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(setting_key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, Now())
	return err
}

// ---------- dashboard users (username/password auth) ----------

// UserCount returns how many dashboard accounts exist. Auth is enabled
// iff this is > 0.
func (db *Store) UserCount() (int, error) {
	var n int
	err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

// UserHash returns the stored bcrypt hash for a username ("", sql.ErrNoRows
// when absent). the no-ctx form delegates to UserHashCtx with a
// Background context; request-scoped callers use the twin.
func (db *Store) UserHash(username string) (string, error) {
	return db.UserHashCtx(context.Background(), username)
}

// UserHashCtx is UserHash bound to ctx (request-context threading).
func (db *Store) UserHashCtx(ctx context.Context, username string) (string, error) {
	var h string
	err := db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE username = ?", username).Scan(&h)
	if err != nil {
		return "", err
	}
	return h, nil
}

// SetUserPassword overwrites a user's hash. The no-ctx form delegates
// to SetUserPasswordCtx with a Background context; request-scoped callers
// use the twin.
func (db *Store) SetUserPassword(username, passwordHash string) error {
	return db.SetUserPasswordCtx(context.Background(), username, passwordHash)
}

// SetUserPasswordCtx is SetUserPassword bound to ctx (request-context
// threading).
//
// MINOR (external review, accepted risk): the UPDATE below is unconditional,
// so a delete+recreate between the handler's reauth and this write would
// overwrite the recreated hash and hand the stale request a session on the
// new account. The window is the ~120ms KDF, the attacker must already hold a
// live session AND know the current password, and it needs the admin to
// delete+recreate the same account inside that window - near-moot for a
// homelab. The correct fix (bind the UPDATE to the reauth-time hash, WHERE
// password_hash = <oldHash>) threads oldHash through reauthCurrentPassword
// (shared by setup, password change, and two L1 destructive-account endpoints)
// plus SetUserPassword / SetUserPasswordCtx and ~13 test call sites -
// disproportionate for this race.
// History: docs/DECISIONS.md → password-rebind-reauth-window.
func (db *Store) SetUserPasswordCtx(ctx context.Context, username, passwordHash string) error {
	res, err := db.ExecContext(ctx, "UPDATE users SET password_hash = ? WHERE username = ?", passwordHash, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrUserNotFound, username)
	}
	return nil
}

// RemoveUser deletes one account, refusing to delete the last one. The
// count guard lives INSIDE the DELETE so check-and-delete is one atomic
// statement: a COUNT-then-DELETE would let two concurrent removals both
// pass the count and delete the last two users, silently turning auth off.
// If the removed account was the LAST ADMIN, the
// oldest remaining user is promoted in the SAME transaction — the install
// must never be left without an admin (that would lock every
// account-management endpoint). 0 rows affected = the last user (ErrLastUser)
// or no such user (ErrUserNotFound): the sentinels keep the
// handler's error mapping exact — a mistyped name must not read as a
// successful removal.
//
// ctx bounds the transaction: the caller's request context reaches the
// DELETE + last-admin promotion, so a client disconnect fails fast instead of
// running the transaction to completion on a hidden Background context. This
// is the transactional side of the Store context rule — methods that span a
// transaction (RemoveUser, ImmediateTx, SetSettingInTx) take a
// context.Context. The settings/users autocommit helpers carry Ctx twins
// (SetSettingCtx, UserHashCtx, SetUserPasswordCtx, RemoveAllUsersCtx,
// GetAllSettingsCtx) for request-scoped callers; the no-ctx forms delegate
// with context.Background() for startup/CLI/test callers.
func (db *Store) RemoveUser(ctx context.Context, username string) error {
	return db.ImmediateTx(ctx, func(c *sql.Conn) error {
		res, err := c.ExecContext(ctx,
			"DELETE FROM users WHERE username = ? AND (SELECT COUNT(*) FROM users) > 1", username)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			if err := c.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username = ?", username).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				return fmt.Errorf("%w: %s", ErrUserNotFound, username)
			}
			return ErrLastUser
		}
		// The removed account was the last admin: hand the flag to the
		// oldest remaining user so the install is never left without an
		// admin (admin-flag fix).
		res, err = c.ExecContext(ctx, `UPDATE users SET is_admin = 1
			WHERE rowid = (SELECT rowid FROM users ORDER BY created_at ASC, username ASC LIMIT 1)
			AND (SELECT COUNT(*) FROM users WHERE is_admin = 1) = 0`)
		if err != nil {
			return err
		}
		if rows, _ := res.RowsAffected(); rows == 1 {
			log.Println("Last admin removed — promoted the oldest remaining user to admin")
		}
		return nil
	})
}

// RemoveAllUsers clears every account (the "disable authentication" path).
// the no-ctx form delegates to RemoveAllUsersCtx with a Background
// context; request-scoped callers use the twin.
func (db *Store) RemoveAllUsers() error {
	return db.RemoveAllUsersCtx(context.Background())
}

// RemoveAllUsersCtx is RemoveAllUsers bound to ctx (request-context
// threading).
func (db *Store) RemoveAllUsersCtx(ctx context.Context) error {
	_, err := db.ExecContext(ctx, "DELETE FROM users")
	return err
}

type AuthUser struct {
	Username  string `json:"username"`
	CreatedAt string `json:"created_at"`
	IsAdmin   bool   `json:"is_admin"`
}

// ListUsers returns every account, oldest first (created_at is the standard
// app timestamp, RFC3339Nano).
func (db *Store) ListUsers() ([]AuthUser, error) {
	return db.ListUsersCtx(context.Background())
}

// ListUsersCtx is ListUsers on the caller's context (the Store context
// rule's request-scoped twin — admin_handlers.go lists users per request).
func (db *Store) ListUsersCtx(ctx context.Context) ([]AuthUser, error) {
	rows, err := db.QueryContext(ctx, "SELECT username, created_at, is_admin FROM users ORDER BY created_at, username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuthUser{}
	for rows.Next() {
		var u AuthUser
		var admin int
		if err := rows.Scan(&u.Username, &u.CreatedAt, &admin); err != nil {
			return nil, err
		}
		u.IsAdmin = admin == 1
		out = append(out, u)
	}
	return out, rows.Err()
}

// ActiveSensorIDs lists the ids of every sensor currently in state 'active',
// in name order. It snapshots which sensors are running before maintenance
// mode pauses them, so resume can restore exactly that set.
func (db *Store) ActiveSensorIDs(ctx context.Context) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT id FROM sensors WHERE state = 'active' ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err // never a partial set: resume restores exactly the snapshot
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// SensorKey is one sensor's durable identity pair: the TEXT id (API
// surface, tags, events' FK) and the INTEGER sk (probes' FK key since
// the INTEGER row-layout migration).
type SensorKey struct {
	ID string
	Sk int64
}

// SensorKeys lists every sensor's (id, sk) pair, in name order. The
// retention purge walks this set: its probes branch keys on sk, its
// events branch on the TEXT id (events keep the TEXT layout).
func (db *Store) SensorKeys(ctx context.Context) ([]SensorKey, error) {
	rows, err := db.QueryContext(ctx, "SELECT id, sk FROM sensors ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []SensorKey
	for rows.Next() {
		var k SensorKey
		if err := rows.Scan(&k.ID, &k.Sk); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (db *Store) SeedSensors() error {
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	// Fresh-install demo sensors. Tuning matches the UI-created defaults in
	// the API (POST /api/sensors: 60s / 1000ms / 25% / 2) so a seeded sensor
	// and a dashboard-created one behave identically. They start PAUSED —
	// like UI-created sensors — because the targets are environment-neutral
	// placeholders (127.0.0.1: not every host runs a router or a server on
	// 192.168.1.x, and a wrong active target would fire down alerts on day
	// one). The user edits the targets and resumes. spike_mult is a
	// dashboard-only display knob (sparkline spike tint; the probe engine
	// never reads it, so it never affects status); the seed writes it
	// explicitly (3) for a stable row, below the column default of 5.
	sensors := []struct {
		name, target, tags string
	}{
		{"router", "127.0.0.1", "Networking"},
		{"server", "127.0.0.1", "Servers"},
	}

	// ONE transaction: a mid-seed failure must roll back the WHOLE seed,
	// not leave a half-seeded install (one demo sensor and no tags) — the
	// count>0 guard above re-runs the seed on the next boot only when the
	// table is empty, so a partial seed would poison every later boot.
	return db.ImmediateTx(context.Background(), func(c *sql.Conn) error {
		for _, s := range sensors {
			// A real UUID id (not the name) so seeded sensors carry the same id
			// format as every API-created sensor.
			id := NewID()
			if _, err := c.ExecContext(context.Background(), `
				INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
				VALUES (?, ?, ?, 60, 1000, 25, 2, 3, 'paused', 'up', ?)`,
				id, s.name, s.target, Now()); err != nil {
				return err
			}
			if s.tags != "" {
				if _, err := c.ExecContext(context.Background(), "INSERT OR IGNORE INTO sensor_tags (sensor_id, tag) VALUES (?, ?)", id, s.tags); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// renameBackupFile is the seam for the final rename: tests stub it to
// fail transiently, proving the retry below instead of depending on a
// real Windows file lock.
var renameBackupFile = os.Rename

// backupRenameAttempts bounds the rename retry. On Windows, replacing
// an existing dst via MoveFileEx fails with "Access is denied" when a
// concurrent BackupTo's rename has the destination momentarily
// locked; the lock clears in milliseconds, so re-trying the same
// (unique) tmp is safe. POSIX rename is atomic and never takes the
// retry path in practice — the loop only fires on error.
const backupRenameAttempts = 10
const backupRenameBackoff = 25 * time.Millisecond

// BackupTo writes a consistent, self-contained snapshot of the database
// to dst via `VACUUM INTO` (SQLite 3.27+; the bundled modernc sqlite is
// 3.4x). Unlike a plain file copy, the snapshot is valid while this store
// is actively serving WAL traffic - no stopped service needed. The
// pre-update safety copy (pulsemon.db.preupdate, see
// backupDatabasePreUpdate in update.go) uses this so the in-dashboard
// self-update can make its copy without pausing the monitor.
//
// VACUUM INTO REFUSES an existing target file ("output file already
// exists"), so the snapshot is written to a fresh sibling .tmp and
// atomically renamed into place: the Nth backup of the same dst succeeds
// and REPLACES the stale snapshot with current data — a stale snapshot
// left in place would be restored over a legitimately smaller live DB by
// a later integrity check. A VACUUM that dies mid-flight leaves
// only a .tmp orphan (cleaned below), never a truncated dst.
// The temp name carries a fresh id per backup: two concurrent backups of
// the same dst must not share one .tmp (a second VACUUM INTO would fail
// on the in-progress file, and a stray Remove from the first would delete
// the second's snapshot mid-write).
func (s *Store) BackupTo(dst string) error {
	// Stage inside a 0700 temp dir: VACUUM INTO creates the file
	// with umask-filtered permissions, so a caller running with a 0022
	// umask would expose the snapshot (the full DB — secrets included)
	// as 0644 between creation and the chmod below. Inside a private
	// staging dir the intermediate window is unreachable regardless of
	// the caller's umask. Same parent as dst, so the final rename stays
	// on one filesystem and atomic.
	stage, err := os.MkdirTemp(filepath.Dir(dst), ".pulsemon-backup-*")
	if err != nil {
		return err
	}
	// RemoveAll, not Remove: a failed VACUUM INTO can leave a journal
	// sidecar inside stage, and os.Remove on a non-empty dir fails
	// silently — leaking the .pulsemon-backup-* dir (with whatever the
	// VACUUM wrote into it). Best-effort either way; the snapshot file
	// itself is removed eagerly on every error path below.
	defer func() { _ = os.RemoveAll(stage) }()
	tmp := filepath.Join(stage, "backup."+NewID())
	if _, err := s.Exec("VACUUM INTO ?", tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// VACUUM INTO creates the file with umask-filtered permissions; the
	// snapshot holds the full DB (users, history) — pin 0600. A chmod
	// failure is fatal: the snapshot must not be renamed into place
	// world-readable.
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod backup %s: %w", tmp, err)
	}
	var renameErr error
	for attempt := 0; attempt < backupRenameAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(backupRenameBackoff)
		}
		if renameErr = renameBackupFile(tmp, dst); renameErr == nil {
			return nil
		}
	}
	// Never leave a full DB copy (secrets included) orphaned at the
	// temp name: the rename is the last step, and a failed rename
	// would otherwise strand the snapshot on disk.
	_ = os.Remove(tmp)
	return renameErr
}

// NewStoreReadOnly opens a VACUUM INTO snapshot strictly read-only, for
// consumers that must never modify the file (the pre-update backup
// verifier counts sensors in pulsemon.db.preupdate). Two properties the
// read-write NewStore shape does NOT give:
//   - writes fail with SQLITE_READONLY instead of silently turning the
//     safety copy into a writable DB;
//   - no journal sidecars: NewStore's DSN pragmas set journal_mode(WAL)
//     (itself a write) and a WAL open creates <dst>-wal/<dst>-shm beside
//     the snapshot — for a file that must survive as a clean standalone
//     snapshot, that pollutes the data dir and can strand uncheckpointed
//     WAL frames a later reader (or a plain file copy) will not see.
//
// The DSN must be a `file:` URI: modernc.org/sqlite strips the query from
// non-URI DSNs and hardcodes READWRITE|CREATE (a bare `path?mode=ro`
// opens writable — probe-verified 2026-11-25), while a `file:` DSN passes
// the query to SQLite under SQLITE_OPEN_URI, where mode=ro takes effect.
// No journal pragmas: journal_mode(WAL) is itself a write and fails on a
// read-only open. Two pragmas ARE set — busy_timeout(5000) and
// temp_store(MEMORY) — carried as driver-level `_pragma` query parameters;
// both are connection settings, not database writes: modernc applies them
// per connection after the open (newConn → applyQueryParams), while
// SQLite's URI parser ignores the unrecognized parameter (probe-verified
// go1.27.4 / modernc v1.29.1, 2026-12-04). busy_timeout bounds
// SQLITE_BUSY waits for readers sharing the file with a live writer — the
// healthz/downgrade config read runs while the server keeps writing, and
// a fail-closed reader must not turn a transient busy into a refused
// update; temp_store(MEMORY) mirrors the RW pool's dsnWithPragmas so a
// sorter on this handle never spills to a temp dir the read-only context
// may not have. History:
// docs/DECISIONS.md → m10-healthz-db-read-only.
func NewStoreReadOnly(path string) (*Store, error) {
	return newStoreReadOnly(path, false)
}

// NewStoreReadOnlyNoSidecars is the CLI-safe read-only variant. When no WAL
// file exists, immutable=1 reads the standalone DB without creating -wal or
// -shm. If a WAL exists but its SHM is missing, it refuses the open rather
// than letting SQLite create the missing file; a complete live WAL/SHM pair
// uses the normal read-only path.
func NewStoreReadOnlyNoSidecars(path string) (*Store, error) {
	_, walErr := os.Stat(path + "-wal")
	_, shmErr := os.Stat(path + "-shm")
	if walErr != nil && !os.IsNotExist(walErr) {
		return nil, walErr
	}
	if shmErr != nil && !os.IsNotExist(shmErr) {
		return nil, shmErr
	}
	if os.IsNotExist(walErr) {
		return newStoreReadOnly(path, true)
	}
	if os.IsNotExist(shmErr) {
		return nil, fmt.Errorf("cannot open %s read-only without creating the missing -shm sidecar", path)
	}
	return newStoreReadOnly(path, false)
}

func newStoreReadOnly(path string, immutable bool) (*Store, error) {
	// The path is a URI component: escape it, or a raw '?' in the path
	// splits the DSN query — "file:/d?a/pulsemon.db?mode=ro" parses as
	// path "/d" with query "a/pulsemon.db?mode=ro" and the open lands on
	// the wrong file.
	//
	// Driver note (probe-verified on modernc.org/sqlite v1.29.1,
	// 2026-11-28): for a `file:` DSN the driver hands the WHOLE string to
	// SQLite's URI parser (SQLITE_OPEN_URI), which percent-decodes the
	// path — PathEscape's %2F/%20/%23/%25 all resolve to the real file
	// (nested dirs, spaces, '#', '%' verified), and a '?'-bearing path
	// (%3F) fails loudly instead of opening a phantom. The RW constructor
	// refuses '?' paths outright (NewStore guard) because its bare-DSN
	// query split would truncate the filename.
	// ToSlash FIRST (converts Windows \ to /), THEN PathEscape —
	// the old order escaped \ to %5C before ToSlash ran, making ToSlash
	// dead code on Windows (a backslash path would open as %5C).
	dsn := "file:" + url.PathEscape(filepath.ToSlash(path)) + "?mode=ro"
	if immutable {
		// immutable is safe here only because the caller established that no
		// WAL file exists; there are no WAL frames to read or sidecars to make.
		dsn += "&immutable=1"
	}
	dsn += "&_pragma=busy_timeout(5000)&_pragma=temp_store(MEMORY)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Pool cap: this handle exists for short healthz / downgrade-config
	// reads that run WHILE the server keeps writing. A cap keeps a stuck
	// or leaked reader from growing fds and memory without bound; 2
	// covers a concurrent verifier query plus the healthz cadence (the
	// RW pool's 10 is sized for the full request path — W3-B's region).
	db.SetMaxOpenConns(2)
	// Verify the file is a readable database (mode=ro must NOT create a
	// missing file).
	if _, err := db.Exec("SELECT 1"); err != nil {
		db.Close()
		return nil, err
	}
	// probeDB aliases the main handle: Store.Close joins both Close calls
	// and *sql.DB.Close is idempotent, so nothing double-frees.
	return &Store{DB: db, probeDB: db}, nil
}

// SensorCount returns the number of configured sensors. The post-restart
// verifier (Windows restart-helper) compares it against the pre-update
// backup's count to detect a data-losing update. 'deleting' rows are
// excluded, matching the healthz count: a delete in flight at backup time
// would otherwise look like a lost sensor and trigger a spurious restore.
// History: docs/DECISIONS.md → sensor-count-excludes-deleting
func (s *Store) SensorCount() (int, error) {
	var n int
	err := s.QueryRow("SELECT COUNT(*) FROM sensors WHERE state <> 'deleting'").Scan(&n)
	return n, err
}
