package main

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"runtime"
	"strings"
	"testing"
)

func TestDispatch(t *testing.T) {
	t.Setenv("PULSEMON_TEST_NOFATAL", "1")

	// Version: prints "pulsemon <Version>" and exits 0.
	Version = "v0.1.99"
	for _, arg := range []string{"-v", "-version", "--version", "version"} {
		t.Run("version:"+arg, func(t *testing.T) {
			if k := dispatch([]string{"pulsemon", arg}); k != dExit0 {
				t.Fatalf("dispatch(%q) = %v, want dExit0", arg, k)
			}
		})
	}
	t.Run("no args starts server", func(t *testing.T) {
		if k := dispatch([]string{"pulsemon"}); k != dRunServer {
			t.Fatalf("dispatch(pulsemon) = %v, want dRunServer", k)
		}
	})
	t.Run("unknown flag rejected", func(t *testing.T) {
		if k := dispatch([]string{"pulsemon", "-invalid"}); k != dExit1 {
			t.Fatalf("dispatch(-invalid) = %v, want dExit1", k)
		}
		if k := dispatch([]string{"pulsemon", "--bogus"}); k != dExit1 {
			t.Fatalf("dispatch(--bogus) = %v, want dExit1", k)
		}
	})
	t.Run("non-flag positional rejected (n10)", func(t *testing.T) {
		// n10: an unknown non-flag positional (e.g. "help", "status") must NOT
		// silently boot the server — surface usage and exit, matching the flag path.
		if k := dispatch([]string{"pulsemon", "somedir"}); k != dExit1 {
			t.Fatalf("dispatch(somedir) = %v, want dExit1", k)
		}
		if k := dispatch([]string{"pulsemon", "help"}); k != dExit1 {
			t.Fatalf("dispatch(help) = %v, want dExit1", k)
		}
	})
}

// TestDispatchHealthzRunsForReal exercises the full -healthz dispatch against
// a real store: an empty (schemaless) store is dExit1, a seeded store is
// dExit0, and the --healthz long form behaves identically.
func TestDispatchHealthzRunsForReal(t *testing.T) {
	t.Setenv("PULSEMON_TEST_NOFATAL", "")
	path := filepath.Join(t.TempDir(), "cli.db")
	t.Setenv("PULSEMON_DB", path)

	// Empty store: store.NewStore creates the file but no schema exists, so the COUNT
	// fails — a store that isn't actually usable must not report healthy.
	if k := dispatch([]string{"pulsemon", "-healthz"}); k != dExit1 {
		t.Fatalf("healthz on schemaless store = %v, want dExit1", k)
	}

	// Seeded store: both spellings report healthy.
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	db.Close()
	if k := dispatch([]string{"pulsemon", "--healthz"}); k != dExit0 {
		t.Fatalf("healthz on seeded store = %v, want dExit0", k)
	}
}

// setTestStdin points os.Stdin at a pipe carrying s for the duration of the
// test (restored after). A pipe is not a TTY, so the stdin password forms
// read it silently — the same path a `read -s`-style caller would take.
func setTestStdin(t *testing.T, s string) {
	t.Helper()
	old := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatal(err)
	}
	w.Close()
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old })
}

// TestAuthUserAdd pins the CLI forms of `auth-user add`: the 2-arg form and
// --password-stdin read the password from stdin; the legacy 3-arg form
// still works; empty stdin and bad arg counts are refused. The store is a
// real temp DB (PULSEMON_DB), and each added user is verified by
// authenticating against it — so the stdin password actually landed.
func TestAuthUserAdd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authcli.db")
	t.Setenv("PULSEMON_DB", path)

	t.Run("2-arg form reads password from stdin", func(t *testing.T) {
		setTestStdin(t, "stdin-secret-1\n")
		if k := dispatch([]string{"pulsemon", "auth-user", "add", "alice"}); k != dExit0 {
			t.Fatalf("add alice (stdin) = %v, want dExit0", k)
		}
	})
	t.Run("--password-stdin form reads password from stdin", func(t *testing.T) {
		setTestStdin(t, "stdin-secret-2\n")
		if k := dispatch([]string{"pulsemon", "auth-user", "add", "bob", "--password-stdin"}); k != dExit0 {
			t.Fatalf("add bob --password-stdin = %v, want dExit0", k)
		}
	})
	t.Run("legacy 3-arg form still works", func(t *testing.T) {
		if k := dispatch([]string{"pulsemon", "auth-user", "add", "carol", "argv-secret-3"}); k != dExit0 {
			t.Fatalf("add carol <pass> = %v, want dExit0", k)
		}
	})
	t.Run("empty stdin is refused", func(t *testing.T) {
		setTestStdin(t, "")
		if k := dispatch([]string{"pulsemon", "auth-user", "add", "dave"}); k != dExit1 {
			t.Fatalf("add dave (empty stdin) = %v, want dExit1", k)
		}
	})
	t.Run("missing username is a usage error", func(t *testing.T) {
		if k := dispatch([]string{"pulsemon", "auth-user", "add"}); k != dExit2 {
			t.Fatalf("add (no args) = %v, want dExit2", k)
		}
	})
	t.Run("password plus flag is a usage error", func(t *testing.T) {
		if k := dispatch([]string{"pulsemon", "auth-user", "add", "erin", "x", "--password-stdin"}); k != dExit2 {
			t.Fatalf("add erin <pass> --password-stdin = %v, want dExit2", k)
		}
	})

	// Verify the three users exist and their passwords are exactly the
	// ones supplied (stdin forms included).
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	users, err := db.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, u := range users {
		names[u.Username] = true
	}
	for _, want := range []string{"alice", "bob", "carol"} {
		if !names[want] {
			t.Errorf("user %s missing after add (users: %v)", want, names)
		}
	}
	if names["dave"] || names["erin"] {
		t.Errorf("refused adds created users: %v", names)
	}
	a := NewAuthState(db)
	for user, pass := range map[string]string{
		"alice": "stdin-secret-1",
		"bob":   "stdin-secret-2",
		"carol": "argv-secret-3",
	} {
		if _, ok, _ := a.CreateSession(context.Background(), user, pass, false); !ok {
			t.Errorf("login %s with its added password failed — the stored password is wrong", user)
		}
	}
}

// TestAuthUserUnitEnvFallback pins M19.1's first half: install.sh puts
// PULSEMON_DB in the systemd unit (not the operator's shell), so
// `pulsemon auth-user add` on a standard Linux install must resolve the
// unit's PULSEMON_DB — the old shell-only dbPathFromEnv defaulted to
// /data/pulsemon.db and wrote to the wrong store while the live service
// stayed in open setup mode.
func TestAuthUserUnitEnvFallback(t *testing.T) {
	unitDB := filepath.Join(t.TempDir(), "unit.db")
	writeTestUnit(t, "[Service]\nEnvironment=PULSEMON_DB="+unitDB+"\n")
	t.Setenv("PULSEMON_DB", "")
	if k := dispatch([]string{"pulsemon", "auth-user", "add", "alice", "argv-secret"}); k != dExit0 {
		t.Fatalf("auth-user add with unit-env DB = %v, want dExit0", k)
	}
	if _, err := os.Stat(unitDB); err != nil {
		t.Fatalf("unit-env DB path not used (stat err = %v) — the CLI wrote the wrong store while the live service stayed in open setup mode", err)
	}
}

// TestAuthUserRejectsRelativeDBPath pins M19.1's second half: a relative
// PULSEMON_DB must be refused (ensureDataDir's server-side guard) — a
// relative path would put the secret-holding store in the CLI's working
// directory.
func TestAuthUserRejectsRelativeDBPath(t *testing.T) {
	dir := t.TempDir()
	orig, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	t.Setenv("PULSEMON_DB", "relative-pulsemon.db")
	stubUnitEnvBus(t, "") // no unit fallback: the shell value is the resolution
	if k := dispatch([]string{"pulsemon", "auth-user", "list"}); k != dExit1 {
		t.Fatalf("auth-user list with relative PULSEMON_DB = %v, want dExit1", k)
	}
	if _, err := os.Stat(filepath.Join(dir, "relative-pulsemon.db")); !os.IsNotExist(err) {
		t.Fatal("relative DB path was accepted — store created in the working directory")
	}
}

// TestReadPasswordLine pins the stdin reader: strips the trailing newline
// (and CR), and rejects empty input with a clear error.
func TestReadPasswordLine(t *testing.T) {
	if got, err := readPasswordLine(strings.NewReader("hunter2\n")); err != nil || got != "hunter2" {
		t.Errorf("readPasswordLine = %q, %v; want hunter2, nil", got, err)
	}
	if got, err := readPasswordLine(strings.NewReader("win-pass\r\n")); err != nil || got != "win-pass" {
		t.Errorf("CRLF input = %q, %v; want win-pass, nil", got, err)
	}
	// No trailing newline (piped printf without \n) is still fine.
	if got, err := readPasswordLine(strings.NewReader("no-newline")); err != nil || got != "no-newline" {
		t.Errorf("no-newline input = %q, %v; want no-newline, nil", got, err)
	}
	if _, err := readPasswordLine(strings.NewReader("")); err == nil {
		t.Error("empty stdin: expected an error")
	}
	if _, err := readPasswordLine(strings.NewReader("\n")); err == nil {
		t.Error("newline-only stdin: expected an error")
	}
}

// ---- consolidated from cli_usage_test.go ----

// nits-api item 3 pin: main.go carried TWO identical inline Usage: literals
// (the unknown-flag and unknown-command arms of dispatch) and BOTH omitted
// the `restart` and `sign` cases dispatch() handles. The fix is one shared
// cliUsage constant; this pin makes silent drift impossible:
//  1. AST arm — every string case dispatch() switches on must appear as a
//     token of the usage text (the inner switches switch on ints, so every
//     string case literal inside dispatch IS a dispatched command/flag).
//  2. Behavior arm — both unknown-input arms print the SAME usage text, and
//     it lists restart/sign: the two cases the old duplicated literals
//     omitted.
func TestUsageTextCoversEveryDispatchedCase(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var dispatchBody *ast.BlockStmt
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && fd.Name.Name == "dispatch" && fd.Body != nil {
			dispatchBody = fd.Body
			break
		}
	}
	if dispatchBody == nil {
		t.Fatal("dispatch() not found in main.go — the pin's anchor is gone (fail-closed)")
	}
	var cases []string
	ast.Inspect(dispatchBody, func(n ast.Node) bool {
		cl, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, expr := range cl.List {
			if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				cases = append(cases, strings.Trim(lit.Value, "\"`"))
			}
		}
		return true
	})
	if len(cases) < 7 {
		t.Fatalf("only %d string cases found in dispatch() — the pin's walk is broken (fail-closed)", len(cases))
	}
	inUsage := map[string]bool{}
	for _, tok := range strings.Fields(cliUsage) {
		inUsage[tok] = true
	}
	for _, c := range cases {
		if !inUsage[c] {
			t.Errorf("dispatch() handles %q but the usage text does not mention it", c)
		}
	}

	// Behavior arm: both unknown-input arms print the identical usage text.
	t.Setenv("PULSEMON_TEST_NOFATAL", "1")
	_, cmdOut := captureStderr(t, func() int { return int(dispatch([]string{"pulsemon", "bogus-command"})) })
	_, flagOut := captureStderr(t, func() int { return int(dispatch([]string{"pulsemon", "--bogus-flag"})) })
	usageOf := func(out string) string {
		i := strings.Index(out, "Usage:")
		if i < 0 {
			t.Fatalf("stderr has no Usage: section: %q", out)
		}
		return out[i:]
	}
	usageCmd, usageFlag := usageOf(cmdOut), usageOf(flagOut)
	if usageCmd != usageFlag {
		t.Error("the unknown-command and unknown-flag arms print different usage text — they must share one string")
	}
	for _, want := range []string{"restart", "sign"} {
		if !strings.Contains(usageCmd, want) {
			t.Errorf("usage text omits %q — the old duplicated literals did too", want)
		}
	}
}

// ---- consolidated from auth_user_readonly_test.go ----
func TestAuthUserRejectsInvalidArgsBeforeDBOpen(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown action", args: []string{"bogus"}},
		{name: "add missing user", args: []string{"add"}},
		{name: "add ambiguous password", args: []string{"add", "alice", "secret", "--password-stdin"}},
		{name: "remove missing user", args: []string{"remove"}},
		{name: "remove extra arg", args: []string{"remove", "alice", "extra"}},
		{name: "list extra arg", args: []string{"list", "extra"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "auth.db")
			t.Setenv("PULSEMON_DB", path)
			stubUnitEnvBus(t, "")
			if k := dispatch(append([]string{"pulsemon", "auth-user"}, tc.args...)); k != dExit2 {
				t.Fatalf("dispatch(%v) = %v, want dExit2", tc.args, k)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("invalid invocation created DB %s (stat err = %v)", path, err)
			}
			for _, suffix := range []string{"-wal", "-shm"} {
				if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
					t.Fatalf("invalid invocation created sidecar %s (stat err = %v)", path+suffix, err)
				}
			}
		})
	}
}

// TestAuthUserListMissingDBIsZeroUsers pins the read-only missing-file path:
// list reports an empty user set and does not create the database.
func TestAuthUserListMissingDBIsZeroUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	t.Setenv("PULSEMON_DB", path)
	stubUnitEnvBus(t, "")
	if k := dispatch([]string{"pulsemon", "auth-user", "list"}); k != dExit0 {
		t.Fatalf("auth-user list on missing DB = %v, want dExit0", k)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("auth-user list created missing DB %s (stat err = %v)", path, err)
	}
}

// TestAuthUserListDoesNotWriteDB pins M10's read-only list invariant on an
// existing store: the file bytes stay identical and no WAL/SHM sidecars appear.
func TestAuthUserListDoesNotWriteDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := NewAuthState(db).AddUser(t.Context(), "alice", "secret-password"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// Start from a clean standalone DB so the assertion covers sidecar creation,
	// not pre-existing files from the seeding connection.
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(path + suffix)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("PULSEMON_DB", path)
	stubUnitEnvBus(t, "")
	if k := dispatch([]string{"pulsemon", "auth-user", "list"}); k != dExit0 {
		t.Fatalf("auth-user list on existing DB = %v, want dExit0", k)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("auth-user list changed the database bytes")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("auth-user list created sidecar %s (stat err = %v)", path+suffix, err)
		}
	}
}

// TestAuthUserListEscapedPathDoesNotUseRWConstructor distinguishes the two
// constructors behaviorally: NewStore rejects '?' in a DB path, while the
// read-only URI constructor must escape it and still list the existing DB.
func TestAuthUserListEscapedPathDoesNotUseRWConstructor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filenames cannot contain '?', the discriminator used by this escaped-path fixture")
	}
	dir := t.TempDir()
	plain := filepath.Join(dir, "auth.db")
	db, err := store.NewStore(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := NewAuthState(db).AddUser(t.Context(), "alice", "secret-password"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	weird := filepath.Join(dir, "auth?db")
	if err := os.Rename(plain, weird); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{plain, weird} {
		for _, suffix := range []string{"-wal", "-shm"} {
			_ = os.Remove(base + suffix)
		}
	}

	t.Setenv("PULSEMON_DB", weird)
	stubUnitEnvBus(t, "")
	if k := dispatch([]string{"pulsemon", "auth-user", "list"}); k != dExit0 {
		t.Fatalf("auth-user list on escaped DB path = %v, want dExit0 (RW constructor must not be used)", k)
	}
}

// ---- consolidated from stdin_cap_test.go ----
type n5CountingReader struct {
	r io.Reader
	n int64
}

func (r *n5CountingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}

func TestReadPasswordLineBoundsNewlineFreeInput(t *testing.T) {
	input := strings.Repeat("x", 16384)
	cr := &n5CountingReader{r: strings.NewReader(input)}
	got, err := readPasswordLine(cr)
	if err != nil {
		t.Fatalf("readPasswordLine: %v", err)
	}
	if cr.n != 4096 {
		t.Fatalf("underlying reader supplied %d bytes, want the 4096-byte cap", cr.n)
	}
	if len(got) != 4096 || got != strings.Repeat("x", 4096) {
		t.Fatalf("returned password length = %d, want 4096", len(got))
	}

	if got, err := readPasswordLine(strings.NewReader("short\n")); err != nil || got != "short" {
		t.Fatalf("short-line control = %q, %v; want short, nil", got, err)
	}
}
