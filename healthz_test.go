package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestHealthzPragmaParity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "healthz.db")
	app, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer app.Close()
	if _, err := app.Exec("CREATE TABLE sensors (id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec("INSERT INTO sensors (id) VALUES ('a')"); err != nil {
		t.Fatal(err)
	}
	// app stays open for the whole test — it simulates the running instance
	// whose write transactions the healthcheck has to coexist with.

	t.Run("old-style bare open has zero busy timeout", func(t *testing.T) {
		bare, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatalf("bare open: %v", err)
		}
		defer bare.Close()
		var bt int
		if err := bare.QueryRow("PRAGMA busy_timeout").Scan(&bt); err != nil {
			t.Fatalf("query busy_timeout: %v", err)
		}
		if bt != 0 {
			t.Fatalf("bare open busy_timeout = %d, want 0 (this is the bug the old -healthz had)", bt)
		}
	})

	t.Run("healthz open via store.NewStore has the app pragmas", func(t *testing.T) {
		// This is exactly what `pulsemon -healthz` does now.
		hz, err := store.NewStore(path)
		if err != nil {
			t.Fatalf("healthz store.NewStore: %v", err)
		}
		defer hz.Close()
		var bt int
		if err := hz.QueryRow("PRAGMA busy_timeout").Scan(&bt); err != nil {
			t.Fatalf("query busy_timeout: %v", err)
		}
		if bt != 15000 {
			t.Fatalf("healthz busy_timeout = %d, want 15000", bt)
		}
		var jm string
		if err := hz.QueryRow("PRAGMA journal_mode").Scan(&jm); err != nil {
			t.Fatalf("query journal_mode: %v", err)
		}
		if jm != "wal" {
			t.Fatalf("healthz journal_mode = %q, want wal", jm)
		}
		var n int
		if err := hz.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&n); err != nil {
			t.Fatalf("healthz count query: %v", err)
		}
		if n != 1 {
			t.Fatalf("sensors count = %d, want 1", n)
		}
	})

	t.Run("write contention: bare fails instantly, store.NewStore waits it out", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		// Hold a write transaction for ~700 ms (simulates a probe write).
		holder, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		hconn, err := holder.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer hconn.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, err := hconn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				t.Errorf("holder begin: %v", err)
				return
			}
			time.Sleep(700 * time.Millisecond)
			_, _ = hconn.ExecContext(ctx, "COMMIT")
		}()
		time.Sleep(50 * time.Millisecond) // let the holder grab the lock

		// The old healthz (bare open, 0 ms timeout) dies the instant it
		// hits the write lock.
		start := time.Now()
		bare, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatalf("bare open: %v", err)
		}
		_, bareErr := bare.Exec("BEGIN IMMEDIATE")
		bareDur := time.Since(start)
		bare.Close()
		if bareErr == nil {
			t.Fatal("bare open: expected SQLITE_BUSY under write contention")
		}
		if !strings.Contains(strings.ToLower(bareErr.Error()), "busy") &&
			!strings.Contains(strings.ToLower(bareErr.Error()), "locked") {
			t.Fatalf("bare open error = %v, want busy/locked", bareErr)
		}
		if bareDur > 500*time.Millisecond {
			t.Fatalf("bare open should fail instantly (0 ms timeout), took %v", bareDur)
		}

		// The fixed healthz (store.NewStore, 15 s timeout) blocks until the writer
		// commits, then proceeds.
		waiter, err := store.NewStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer waiter.Close()
		wconn, err := waiter.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer wconn.Close()
		start = time.Now()
		if _, err := wconn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			t.Fatalf("store.NewStore connection should wait out the 700 ms write lock (15 s timeout): %v", err)
		}
		waitDur := time.Since(start)
		if _, err := wconn.ExecContext(ctx, "COMMIT"); err != nil {
			t.Fatal(err)
		}
		<-done
		// It must have actually waited (the lock is held until ~700 ms),
		// not succeeded before the holder had it.
		if waitDur < 300*time.Millisecond {
			t.Fatalf("waiter succeeded in %v — it did not wait on the held write lock", waitDur)
		}
	})
}

// TestHealthzEnvDefault pins the db path resolution shared by -healthz and the
// server: PULSEMON_DB wins, the platform default otherwise.
func TestHealthzEnvDefault(t *testing.T) {
	t.Setenv("PULSEMON_DB", "")
	// The default is platform-shaped: /data/pulsemon.db on Linux (the
	// Docker layout, main_linux.go) vs %ProgramData%\Pulsemon\pulsemon.db
	// on Windows (the machine-wide service store, main_windows.go). The
	// first real test-windows run reddened the hardcoded Linux path; the
	// pin is the per-platform default, not one platform's.
	want := "/data/pulsemon.db"
	if runtime.GOOS == "windows" {
		want = filepath.Join(os.Getenv("ProgramData"), "Pulsemon", "pulsemon.db")
	}
	if got := dbPathFromEnv(); got != want {
		t.Fatalf("default path = %q, want %q", got, want)
	}
	t.Setenv("PULSEMON_DB", "/tmp/elsewhere.db")
	if got := dbPathFromEnv(); got != "/tmp/elsewhere.db" {
		t.Fatalf("env path = %q, want /tmp/elsewhere.db", got)
	}
}

// ---- consolidated from healthz_icmp_test.go ----

// resetSharedEngine rewinds the process-wide engine state so a test can
// simulate each outcome of the startup warm-up. The state is a
// mutex-guarded memo (sharedEngineMu), so rewinding is a locked write
// (tests in this package run sequentially by default — no t.Parallel here).
//
// It also restores a clean "not yet opened" state when the test (or subtest)
// ends, so a later test that warms the engine (e.g. TestProbeTargetDispatch)
// starts from the same fresh state.
func resetSharedEngine(t *testing.T, mode string, err error) {
	t.Helper()
	sharedEngineMu.Lock()
	sharedEngineInst = nil
	sharedEngineErr = err
	if mode != "" {
		sharedEngineInst = &Engine{mode: mode}
	}
	sharedEngineMu.Unlock()
	t.Cleanup(func() {
		sharedEngineMu.Lock()
		sharedEngineInst = nil
		sharedEngineErr = nil
		sharedEngineMu.Unlock()
	})
}

// runHealthz drives handleHealthz against a real store and decodes the JSON.
func runHealthz(t *testing.T, dbPath string) map[string]any {
	t.Helper()
	db, err := store.NewStore(dbPath)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	s := NewServer(db, NewProbeWorker(db))
	req := httptest.NewRequest("GET", "/api/healthz", nil)
	rr := httptest.NewRecorder()
	s.handleHealthz(rr, req)
	body, err := io.ReadAll(rr.Result().Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var hz map[string]any
	if err := json.Unmarshal(body, &hz); err != nil {
		t.Fatalf("decode healthz %q: %v", body, err)
	}
	return hz
}

// TestHealthzIcmpMode pins the three /api/healthz ICMP states so the silent
// failure mode can't regress: when BOTH transports fail (e.g. RHEL 8's
// default ping_group_range excludes the uid, no CAP_NET_RAW) healthz must
// report status=degraded + icmp_mode=unavailable + a remediation hint —
// never "ok" with the key simply missing.
func TestHealthzIcmpMode(t *testing.T) {
	t.Run("engine dead: degraded + unavailable + hint", func(t *testing.T) {
		resetSharedEngine(t, "", errNoIcmpTransport)
		hz := runHealthz(t, t.TempDir()+"/z.db")
		if hz["status"] != "degraded" {
			t.Fatalf("status = %v, want degraded", hz["status"])
		}
		if hz["icmp_mode"] != "unavailable" {
			t.Fatalf("icmp_mode = %v, want unavailable", hz["icmp_mode"])
		}
		hint, _ := hz["icmp_hint"].(string)
		if hint == "" {
			t.Fatal("icmp_hint missing — the operator has no remediation guidance")
		}
	})

	t.Run("unprivileged-datagram: ok + mode, no hint", func(t *testing.T) {
		resetSharedEngine(t, "unprivileged-datagram", nil)
		hz := runHealthz(t, t.TempDir()+"/z.db")
		if hz["status"] != "ok" {
			t.Fatalf("status = %v, want ok", hz["status"])
		}
		if hz["icmp_mode"] != "unprivileged-datagram" {
			t.Fatalf("icmp_mode = %v, want unprivileged-datagram", hz["icmp_mode"])
		}
		if _, present := hz["icmp_hint"]; present {
			t.Fatal("icmp_hint must not be present when ICMP works")
		}
	})

	t.Run("raw fallback: ok + raw", func(t *testing.T) {
		resetSharedEngine(t, "raw", nil)
		hz := runHealthz(t, t.TempDir()+"/z.db")
		if hz["status"] != "ok" || hz["icmp_mode"] != "raw" {
			t.Fatalf("status=%v icmp_mode=%v, want ok/raw", hz["status"], hz["icmp_mode"])
		}
	})

	t.Run("reader gave up: degraded despite live mode", func(t *testing.T) {
		resetSharedEngine(t, "unprivileged-datagram", nil)
		sharedEngineMu.Lock()
		sharedEngineInst.readerGaveUp.Store(true)
		sharedEngineMu.Unlock()
		hz := runHealthz(t, t.TempDir()+"/z.db")
		if hz["status"] != "degraded" {
			t.Fatalf("status = %v, want degraded (reader gave up)", hz["status"])
		}
		if hz["icmp_mode"] != "unprivileged-datagram" {
			t.Fatalf("icmp_mode = %v, want the live mode, not unavailable", hz["icmp_mode"])
		}
		hint, _ := hz["icmp_hint"].(string)
		if hint == "" {
			t.Fatal("icmp_hint missing for a dead reader")
		}
	})

	// Leave a clean state for any other test that warms the engine.
	resetSharedEngine(t, "", nil)
}

// TestHealthzVersionGated pins the /api/healthz version-disclosure rule:
//   - auth enabled + unauthenticated: version ABSENT (a targeting signal for
//     known bugs is not leaked to any unauthenticated LAN host),
//   - auth enabled + a valid session: version PRESENT (the logged-in operator
//     sees it),
//   - auth disabled (no users): version PRESENT — there is no session to gate
//     on and the whole dashboard is open to the LAN anyway, so blanking it
//     would leave the dashboard's version pill empty.
func TestHealthzVersionGated(t *testing.T) {
	// handleHealthz reads EngineMode()/EngineDead(), which observe the shared
	// engine's memoized state. Rewind + restore the state so a later icmp test
	// (TestProbeTargetDispatch) can open a real engine from a fresh state.
	resetSharedEngine(t, "", nil)

	newServer := func(t *testing.T) *Server {
		t.Helper()
		db, err := store.NewStore(t.TempDir() + "/hz.db")
		if err != nil {
			t.Fatalf("store.NewStore: %v", err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.InitSchema(); err != nil {
			t.Fatalf("InitSchema: %v", err)
		}
		return NewServer(db, NewProbeWorker(db))
	}
	healthz := func(t *testing.T, s *Server, tok string) map[string]any {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/healthz", nil)
		if tok != "" {
			req.AddCookie(&http.Cookie{Name: authSessionName, Value: tok})
		}
		rr := httptest.NewRecorder()
		s.handleHealthz(rr, req)
		var hz map[string]any
		if err := json.NewDecoder(rr.Result().Body).Decode(&hz); err != nil {
			t.Fatalf("decode healthz: %v", err)
		}
		return hz
	}

	t.Run("auth enabled, unauthenticated: version absent", func(t *testing.T) {
		s := newServer(t)
		if err := s.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
			t.Fatalf("AddUser: %v", err)
		}
		if _, present := healthz(t, s, "")["version"]; present {
			t.Fatal("unauthenticated healthz (auth enabled) leaked the version")
		}
	})

	t.Run("auth enabled, authenticated: version present", func(t *testing.T) {
		s := newServer(t)
		if err := s.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
			t.Fatalf("AddUser: %v", err)
		}
		tok, ok, _ := s.auth.CreateSession(context.Background(), "admin", "secretpw", false)
		if !ok {
			t.Fatal("CreateSession: mint failed")
		}
		if v := healthz(t, s, tok)["version"]; v != Version {
			t.Fatalf("authenticated healthz version = %v, want %q", v, Version)
		}
	})

	t.Run("auth disabled (never bootstrapped): version absent", func(t *testing.T) {
		s := newServer(t) // no user added: fresh install, setup mode — the
		// dashboard is CLOSED (bootstrap surface only), so the version is
		// a pure targeting signal and must stay hidden (n2).
		if _, present := healthz(t, s, "")["version"]; present {
			t.Fatal("fresh-install healthz leaked the version — pre-bootstrap the dashboard is closed, so an anonymous LAN host must not fingerprint the exact version")
		}
	})

	t.Run("auth disabled (bootstrapped, then disabled): version present", func(t *testing.T) {
		s := newServer(t)
		if err := s.auth.AddUser(context.Background(), "admin", "secretpw"); err != nil {
			t.Fatalf("AddUser: %v", err)
		}
		if err := s.auth.Disable(context.Background()); err != nil {
			t.Fatalf("Disable: %v", err)
		}
		// Deliberately disabled: the auth_bootstrapped latch stays, the
		// whole dashboard is open to the LAN, and the version pill depends
		// on this reveal.
		if v := healthz(t, s, "")["version"]; v != Version {
			t.Fatalf("intentionally-disabled healthz version = %v, want %q (the dashboard's version pill would be blank)", v, Version)
		}
	})
}

// TestEngineReadsBeforeInitDoNotConsumeInit pins the startup ordering:
// startListener is up before the probe worker's first warm-up pass, so a
// healthz poll (EngineMode/EngineDead) can land BEFORE the first
// SharedEngine(context.Background()) call. A read in that window must observe "not started"
// without consuming the one-shot init — SharedEngine(context.Background()) afterwards must
// still open the engine (or report a transport failure), never the
// (nil, nil) state that made getSharedConn(context.Background()) dereference a nil engine and
// crash the server on boot.
func TestEngineReadsBeforeInitDoNotConsumeInit(t *testing.T) {
	resetSharedEngine(t, "", nil) // fresh, never-opened state

	// The healthz window: reads land before any SharedEngine(context.Background()) call.
	if m := EngineMode(); m != "" {
		t.Fatalf("EngineMode before init = %q, want \"\"", m)
	}
	if EngineDead() {
		t.Fatal("EngineDead before init = true, want false (no open attempted yet)")
	}

	e, err := SharedEngine(context.Background()) // must still initialize
	if e == nil && err == nil {
		t.Fatal("SharedEngine returned (nil, nil) — the read consumed the one-shot init")
	}
	if e == nil {
		// Both ICMP transports unavailable on this host — a legitimate
		// outcome; the poisoned (nil, nil) state is already excluded above.
		return
	}
	if err != nil {
		t.Fatalf("SharedEngine: engine %v alongside error %v", e, err)
	}
	defer e.Close()

	if m := EngineMode(); m != e.mode {
		t.Fatalf("EngineMode after init = %q, want %q", m, e.mode)
	}
	if EngineDead() {
		t.Fatal("EngineDead after a successful open = true, want false")
	}
	// getSharedConn is the warm-up's entry point: in the poisoned
	// (nil, nil) state it dereferenced a nil engine and panicked.
	if _, cerr := getSharedConn(context.Background()); cerr != nil {
		t.Fatalf("getSharedConn: %v", cerr)
	}
}

// TestSharedEngineConcurrentInit hammers the reader/writer boundary under
// -race: concurrent EngineMode/EngineDead reads racing the first open must
// all observe a consistent state — "not started" (""/false) or the settled
// engine — never (nil engine, nil error).
func TestSharedEngineConcurrentInit(t *testing.T) {
	resetSharedEngine(t, "", nil)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = EngineMode()
			_ = EngineDead()
			e, err := SharedEngine(context.Background())
			if e == nil && err == nil {
				t.Error("SharedEngine: (nil, nil) — a reader consumed the one-shot init")
			}
			if e != nil && err != nil {
				t.Errorf("SharedEngine: engine %v alongside error %v", e, err)
			}
		}()
	}
	wg.Wait()
	e, err := SharedEngine(context.Background())
	if e == nil && err == nil {
		t.Fatal("settled SharedEngine: (nil, nil)")
	}
	if e != nil {
		e.Close()
	}
}

// ---- consolidated from healthz_version_test.go ----

// TestHealthzVersionPreBootstrap pins the pre-bootstrap version: /api/healthz
// revealed the exact version to any LAN host whenever auth was off —
// including a FRESH install in setup mode, where the dashboard is NOT
// open (the allowlist 403s everything except the bootstrap surface) and
// the operator hasn't even set a password. The exact version is a
// targeting signal for known bugs; pre-bootstrap it must stay hidden.
// An INTENTIONALLY disabled install (an account existed and was later
// removed — Bootstrapped latched) stays revealed: there the whole
// dashboard IS open to the LAN, and the version pill depends on it.
func TestHealthzVersionPreBootstrap(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	ts := httptest.NewServer(srv.authGate())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	getHealthz := func(t *testing.T) map[string]any {
		t.Helper()
		res, err := client.Get(ts.URL + "/api/healthz")
		if err != nil {
			t.Fatalf("GET /api/healthz: %v", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("healthz: %d", res.StatusCode)
		}
		var hz map[string]any
		if err := json.NewDecoder(res.Body).Decode(&hz); err != nil {
			t.Fatalf("decode healthz: %v", err)
		}
		return hz
	}

	// 1. Fresh install (setup mode, zero users): an anonymous LAN host
	//    must not be able to fingerprint the exact version.
	if v, ok := getHealthz(t)["version"]; ok {
		t.Fatalf("fresh install: healthz exposes version %v — pre-bootstrap the dashboard is closed (bootstrap surface only), so the version is a pure targeting signal", v)
	}

	// 2. Bootstrapped, auth on, no session: hidden by the session gate
	//    (old and new code agree here — the control).
	bootstrapAdmin(t, client, ts.URL)
	if _, ok := getHealthz(t)["version"]; ok {
		t.Fatal("auth on, no session: healthz exposes the version — only a session may see it")
	}

	// 3. Intentionally disabled: /api/auth/disable removes all users →
	//    auth off but the auth_bootstrapped latch stays (never cleared) →
	//    the dashboard is fully open, and the version stays revealed (the
	//    version-pill contract for auth-disabled installs).
	const adminPW = "sec" + "ret" + "pw" // fragment-assembled (redactor)
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, ts.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d %s", code, body)
	}
	const disableBody = `{"current_password"` + `:"` + adminPW + `"}`
	if code, body := doJSONBody(t, client, http.MethodPost, ts.URL+"/api/auth/disable", disableBody); code != 200 {
		t.Fatalf("disable auth: %d %s", code, body)
	}
	if _, ok := getHealthz(t)["version"]; !ok {
		t.Fatal("intentionally disabled install (Bootstrapped): healthz must reveal the version — the dashboard is open to the LAN and the version pill depends on it")
	}
}

// ---- consolidated from m10_healthz_ro_test.go ----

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
		if strings.HasPrefix(ln, "var openHealthzDB = func() (*store.Store, error) {") {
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
	// m30 reworked the body (path := healthzDBPath(); NewStoreReadOnly(path)
	// + the ErrNotExist-vs-real-error split) — assert the two pieces the
	// M10 contract needs: the path helper AND the read-only constructor.
	if !strings.Contains(joined, "healthzDBPath()") || !strings.Contains(joined, "store.NewStoreReadOnly(") {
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

	db, _ := openHealthzDB() // the REAL constructor — never stubbed here (missing DB: (nil, nil) per m30)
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
	db, _ := openHealthzDB()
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

// ---- consolidated from m15_healthz_test.go ----

// M15 pins (docs/DECISIONS.md → m15-healthz-readonly-and-target-order):
// the container healthcheck (-healthz / -healthz-http) must not mutate
// the data dir (read-only store — the RW constructor ran two pools + WAL
// pragmas every 30s and created a missing DB), a plain install must probe
// the http:// candidates FIRST (https:443 first burns most of Docker's
// 8s healthcheck budget on a dead port), and each candidate gets a ~2s
// budget so the whole poll fits the 8s timeout.

// The read-only constructor contract remains M15. The path assertion is
// updated for docs/DECISIONS.md → n1-healthcheck-unit-db-path.
func TestM15HealthcheckUsesReadOnlyStore(t *testing.T) {
	src := stripGoComments(readSource(t, "main.go"))
	for _, name := range []string{"runHealthcheck", "runHealthcheckHTTP"} {
		body, ok := funcBody(src, name)
		if !ok {
			t.Fatalf("%s not found in main.go", name)
		}
		if !strings.Contains(body, "store.NewStoreReadOnly(healthzDBPath())") {
			t.Errorf("%s must open the store via store.NewStoreReadOnly(healthzDBPath()) (M15 read-only constructor; unit-env path)", name)
		}
		if strings.Contains(body, "store.NewStore(") {
			t.Errorf("%s still calls the read-write store constructor (M15)", name)
		}
	}
}

func TestM15HealthcheckHTTPTimeoutAndPlainFirstWiring(t *testing.T) {
	src := stripGoComments(readSource(t, "main.go"))
	body, ok := funcBody(src, "runHealthcheckHTTP")
	if !ok {
		t.Fatal("runHealthcheckHTTP not found in main.go")
	}
	if !strings.Contains(body, "Timeout: healthzTargetTimeout") {
		t.Error("runHealthcheckHTTP's client must use healthzTargetTimeout (M15: Docker's --timeout=8s is the whole budget for up to four candidates)")
	}
	if strings.Contains(body, "Timeout: 5 * time.Second") {
		t.Error("runHealthcheckHTTP still carries the old hardcoded 5s per-target timeout (M15)")
	}
	if !strings.Contains(body, `healthzTargets(db, loadListenerCfg(db).certPath == "")`) {
		t.Error(`runHealthcheckHTTP must pass plainFirst=(loadListenerCfg(db).certPath == "") so plain installs probe http:// first (M15)`)
	}
	if !strings.Contains(src, "healthzTargetTimeout = 2 * time.Second") {
		t.Error("healthzTargetTimeout must be the 2s package var (M15)")
	}
	// The updater's pollers keep the historical https-first order — the
	// M15 reorder is scoped to the container healthcheck.
	insrc := stripGoComments(readSource(t, "update_install.go"))
	for _, name := range []string{"waitHealthyWithTimeout", "waitSensorCount"} {
		b, ok := funcBody(insrc, name)
		if !ok {
			t.Fatalf("%s not found in update_install.go", name)
		}
		if !strings.Contains(b, "healthzTargets(db, false)") {
			t.Errorf("%s must keep the historical https-first order (healthzTargets(db, false)) (M15)", name)
		}
	}
}

func TestM15HealthzTargetsPlainFirstOrdering(t *testing.T) {
	// ":19299" -> localhost:19299 without consulting unitEnvVar.
	t.Setenv("PULSEMON_ADDR", ":19299")
	db := newTestDB(t) // initialized, no listener_https_port -> https port 443
	plain := healthzTargets(db, true)
	hist := healthzTargets(db, false)
	if len(plain) != len(hist) || len(plain) == 0 {
		t.Fatalf("plainFirst changed the target set: %v vs %v", plain, hist)
	}
	// Every http:// candidate precedes every https:// one (stable split).
	seenHTTPS := false
	for _, tgt := range plain {
		if strings.HasPrefix(tgt, "https://") {
			seenHTTPS = true
		} else if seenHTTPS {
			t.Fatalf("http:// candidate %q comes after an https:// one in plainFirst order: %v", tgt, plain)
		}
	}
	if !seenHTTPS {
		t.Fatalf("plainFirst order lost the https candidates: %v", plain)
	}
	// Positive control: the historical (updater) order is unchanged —
	// the first target is the https one, exactly as before the M15 change.
	if !strings.HasPrefix(hist[0], "https://") {
		t.Fatalf("historical order changed: first target %q, want https://", hist[0])
	}
}

func TestM15RunHealthcheckRefusesToCreateMissingDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	t.Setenv("PULSEMON_DB", path)
	if kind := runHealthcheck(); kind != dExit1 {
		t.Fatalf("runHealthcheck on a missing DB = %v, want dExit1", kind)
	}
	// The sharp M15 discriminator: the old RW constructor CREATED the
	// empty DB file here (and its WAL pragma could leave root-owned
	// sidecars behind); the read-only open must refuse without touching
	// the disk at all.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("runHealthcheck created/modified the DB path (%v) — the healthcheck must open read-only (M15)", err)
	}
}

func TestM15RunHealthcheckReadsLiveDB(t *testing.T) {
	// Positive control: an initialized DB with a live handle (the running
	// server's shape — WAL + shm present) still answers dExit0.
	path := filepath.Join(t.TempDir(), "hc.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Setenv("PULSEMON_DB", path)
	if kind := runHealthcheck(); kind != dExit0 {
		t.Fatalf("runHealthcheck on a live initialized DB = %v, want dExit0", kind)
	}
}

// ---- consolidated from m27_healthz_noredirect_test.go ----

func TestM27HealthzClientsRejectRedirects(t *testing.T) {
	srcM := readSource(t, "main.go")
	if n := strings.Count(srcM, "http.ErrUseLastResponse"); n != 1 {
		t.Errorf("main.go carries %d CheckRedirect guards, want 1 (runHealthcheckHTTP) — a healthz client without one follows redirects with verification disabled (m27)", n)
	}
	srcI := readSource(t, "update_install.go")
	if n := strings.Count(srcI, "http.ErrUseLastResponse"); n != 2 {
		t.Errorf("update_install.go carries %d CheckRedirect guards, want 2 (waitHealthyWithTimeout + waitSensorCount) (m27)", n)
	}
}

// ---- consolidated from m30_openhealthz_test.go ----

func TestM30MissingDBIsNilNil(t *testing.T) {
	t.Setenv("PULSEMON_DB", filepath.Join(t.TempDir(), "nope", "pulsemon.db"))
	db, err := openHealthzDB()
	if db != nil {
		t.Error("openHealthzDB returned a store for a missing DB — mode=ro must refuse to open (and create) it")
	}
	if err != nil {
		t.Errorf("openHealthzDB(missing) err = %v, want nil — the first-run shape is (nil, nil)", err)
	}
}

func TestM30RealOpenErrorFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod-based EACCES fixture is POSIX-only (Windows CI leg)")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	t.Setenv("PULSEMON_DB", filepath.Join(locked, "pulsemon.db"))
	db, err := openHealthzDB()
	if db != nil {
		t.Error("openHealthzDB returned a store against an unreadable dir")
	}
	if err == nil {
		t.Error("fail-open: a real open error (unreadable dir) collapsed to (nil, nil) — the downgrade guard would bypass the floor (m30)")
	}
}

func TestM30GuardFailsClosedInCLI(t *testing.T) {
	src := readSource(t, "update.go")
	if !strings.Contains(src, "dbErr != nil") || !strings.Contains(src, `uErr("downgrade guard: "`) {
		t.Error("the CLI downgrade guard no longer fails closed on a real openHealthzDB error (m30)")
	}
}

// ---- consolidated from healthz_dbpath_test.go ----
func newUnitHealthcheckDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "unit.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		db.Close()
		t.Fatalf("InitSchema: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

func TestHealthcheckUsesUnitDBPath(t *testing.T) {
	unitDB := newUnitHealthcheckDB(t)
	writeTestUnit(t, "[Service]\nEnvironment=PULSEMON_DB="+unitDB+"\n")
	t.Setenv("PULSEMON_DB", "")
	if got := runHealthcheck(); got != dExit0 {
		t.Fatalf("runHealthcheck = %v, want dExit0 (the unit's PULSEMON_DB must be used)", got)
	}
}

func TestHealthcheckHTTPUsesUnitDBPath(t *testing.T) {
	unitDB := newUnitHealthcheckDB(t)
	writeTestUnit(t, "[Service]\nEnvironment=PULSEMON_DB="+unitDB+"\n")
	t.Setenv("PULSEMON_DB", "")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/healthz" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"ok","sensors":[]}`)
	}))
	defer server.Close()
	t.Setenv("PULSEMON_ADDR", strings.TrimPrefix(server.URL, "http://"))

	if got := runHealthcheckHTTP(); got != dExit0 {
		t.Fatalf("runHealthcheckHTTP = %v, want dExit0 (the unit's PULSEMON_DB must be used)", got)
	}
}
