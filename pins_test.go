package main

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDocCommentsAttachedToDeclarations(t *testing.T) {
	var violations []string
	attachedDocs := 0

	filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		violations, attachedDocs = scanFile(t, path, violations, attachedDocs)
		return nil
	})

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Errorf("%d detached doc comment(s) — a blank line separates the comment from its declaration, so go doc / gopls ignore it:\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
	if attachedDocs < 40 {
		t.Errorf("positive control: only %d attached doc comments found — the scanner is not seeing what it should (want ≥40)", attachedDocs)
	}
}

var (
	buildTagRe = regexp.MustCompile(`^//\s*(go:build|\+build)\b`)
	// dashRuleRe: a line that is (or is framed by) a horizontal dash rule —
	// "// ----", "// ---------- label ----------", or a bare dash line.
	dashRuleRe = regexp.MustCompile(`^//\s*-{4,}.*-{4,}\s*$`)
)

func scanFile(t *testing.T, path string, violations []string, attached int) ([]string, int) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("%s: parse: %v", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: read: %v", path, err)
	}
	lines := strings.Split(string(data), "\n")

	// Top-level declaration start lines (1-based).
	declLines := map[int]bool{}
	for _, d := range f.Decls {
		switch v := d.(type) {
		case *ast.FuncDecl:
			declLines[fset.Position(v.Type.Pos()).Line] = true
		case *ast.GenDecl:
			declLines[fset.Position(v.Pos()).Line] = true
		}
	}
	// FuncDecl body line ranges — function-local comments are not doc comments.
	type span struct{ lo, hi int }
	var bodies []span
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
			bodies = append(bodies, span{fset.Position(fd.Body.Lbrace).Line, fset.Position(fd.Body.Rbrace).Line})
		}
	}
	inBody := func(l int) bool {
		for _, b := range bodies {
			if l >= b.lo && l <= b.hi {
				return true
			}
		}
		return false
	}

	for _, cg := range f.Comments {
		startLine, endLine := fset.Position(cg.Pos()).Line, fset.Position(cg.End()).Line
		if inBody(startLine) || inBody(endLine) {
			continue
		}
		// Trailing comment on a code line: code before the // on the group's line.
		if codeBeforeComment(lines[startLine-1]) {
			continue
		}
		if endLine >= len(lines) {
			continue
		}
		// Line immediately after the group (1-based endLine+1 -> 0-based endLine).
		if strings.TrimSpace(lines[endLine]) != "" {
			continue // no blank line -> attached
		}
		// First non-blank line after the gap (0-based j; 1-based line = j+1).
		j := endLine
		for j < len(lines) && strings.TrimSpace(lines[j]) == "" {
			j++
		}
		if j >= len(lines) {
			continue
		}
		next := lines[j]
		trimmed := strings.TrimSpace(next)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
			continue // comment stack; the group nearest the decl is what matters
		}
		group := commentLines(cg)
		if exempt(group) {
			continue
		}
		what := "code"
		if declLines[j+1] {
			what = "declaration"
		}
		first := strings.TrimSpace(strings.Join(group, " "))
		if len(first) > 70 {
			first = first[:70] + "…"
		}
		violations = append(violations,
			first+" @ "+path+":"+strconv.Itoa(startLine)+" (blank line before "+what+" @"+path+":"+strconv.Itoa(j+1)+")")
	}

	// Positive control: count comment groups with NO blank line after them
	// (i.e. attached to whatever follows) at top level.
	for _, cg := range f.Comments {
		startLine, endLine := fset.Position(cg.Pos()).Line, fset.Position(cg.End()).Line
		if inBody(startLine) || inBody(endLine) || endLine >= len(lines) {
			continue
		}
		if codeBeforeComment(lines[startLine-1]) {
			continue
		}
		if strings.TrimSpace(lines[endLine]) != "" {
			attached++
		}
	}
	return violations, attached
}

func commentLines(cg *ast.CommentGroup) []string {
	var out []string
	for _, c := range cg.List {
		out = append(out, strings.TrimSpace(c.Text))
	}
	return out
}

func exempt(group []string) bool {
	if buildTagRe.MatchString(group[0]) {
		return true
	}
	// Section divider: a single dash rule, a labeled dash rule, or a label
	// block framed by dash rules. Any other group is a real doc candidate.
	return dashRuleRe.MatchString(group[0]) && dashRuleRe.MatchString(group[len(group)-1])
}

func codeBeforeComment(line string) bool {
	i := strings.Index(line, "//")
	if i < 0 {
		return false
	}
	return strings.TrimSpace(line[:i]) != ""
}

// TestDocCommentNamesMatchDeclarations pins the NIT-1 naming rule: a
// top-level doc comment whose FIRST WORD is a top-level declaration name in
// its package must be the doc of THAT declaration. The blank-line test above
// cannot see this shape — a doc for symbol X stacked directly above symbol
// Y's doc attaches to Y per the Go parser (Decl.Doc takes only the nearest
// group), and X's doc is silently ignored by go doc / gopls. It also catches
// orphaned docs: a doc at EOF (or before any declaration) with nothing to
// attach to.
//
// The first-word-is-a-declaration-name gate is what keeps this false-
// positive-free: docs that begin with English words ("The …", "Both …") are
// not identifiers of any declaration and are left alone.
func TestDocCommentNamesMatchDeclarations(t *testing.T) {
	type pkgFile struct {
		path string
		data []byte
	}
	// Group non-test .go files by package directory.
	pkgs := map[string][]pkgFile{}
	var order []string
	filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: read: %v", path, err)
		}
		dir := filepath.Dir(path)
		if _, ok := pkgs[dir]; !ok {
			order = append(order, dir)
		}
		pkgs[dir] = append(pkgs[dir], pkgFile{path, data})
		return nil
	})

	identRe := regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*`)
	for _, dir := range order {
		// Pass 1: every top-level declaration name in this package.
		names := map[string]bool{}
		type parsed struct {
			path string
			fset *token.FileSet
			f    *ast.File
			data []byte
		}
		var files []parsed
		for _, pf := range pkgs[dir] {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, pf.path, pf.data, parser.ParseComments)
			if err != nil {
				t.Fatalf("%s: parse: %v", pf.path, err)
			}
			files = append(files, parsed{pf.path, fset, f, pf.data})
			for _, d := range f.Decls {
				switch v := d.(type) {
				case *ast.FuncDecl:
					names[v.Name.Name] = true
				case *ast.GenDecl:
					for _, s := range v.Specs {
						switch sp := s.(type) {
						case *ast.ValueSpec:
							for _, n := range sp.Names {
								names[n.Name] = true
							}
						case *ast.TypeSpec:
							names[sp.Name.Name] = true
						}
					}
				}
			}
		}

		// Pass 2: per file, per top-level comment group.
		for _, pf := range files {
			lines := strings.Split(string(pf.data), "\n")
			// 1-based decl start line -> the set of names the decl carries.
			declNames := map[int]map[string]bool{}
			for _, d := range pf.f.Decls {
				switch v := d.(type) {
				case *ast.FuncDecl:
					declNames[pf.fset.Position(v.Type.Pos()).Line] = map[string]bool{v.Name.Name: true}
				case *ast.GenDecl:
					m := map[string]bool{}
					for _, s := range v.Specs {
						switch sp := s.(type) {
						case *ast.ValueSpec:
							for _, n := range sp.Names {
								m[n.Name] = true
							}
						case *ast.TypeSpec:
							m[sp.Name.Name] = true
						}
					}
					declNames[pf.fset.Position(v.Pos()).Line] = m
				}
			}
			// Func bodies: function-local comments are not docs.
			type span struct{ lo, hi int }
			var bodies []span
			for _, d := range pf.f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
					bodies = append(bodies, span{pf.fset.Position(fd.Body.Lbrace).Line, pf.fset.Position(fd.Body.Rbrace).Line})
				}
			}
			inBody := func(l int) bool {
				for _, b := range bodies {
					if l >= b.lo && l <= b.hi {
						return true
					}
				}
				return false
			}

			for _, cg := range pf.f.Comments {
				startLine, endLine := pf.fset.Position(cg.Pos()).Line, pf.fset.Position(cg.End()).Line
				if inBody(startLine) || inBody(endLine) || endLine >= len(lines) {
					continue
				}
				if codeBeforeComment(lines[startLine-1]) {
					continue // trailing comment on a code line
				}
				group := commentLines(cg)
				if exempt(group) {
					continue
				}
				first := ""
				if len(group) > 0 {
					// commentLines keeps the "//" prefix — strip it before
					// the identifier match.
					first = identRe.FindString(strings.TrimLeft(group[0], "/ 	"))
				}
				if first == "" || !names[first] {
					continue // does not begin with a declaration name
				}
				// Next top-level thing after the group, skipping blanks and
				// the rest of a comment stack (only the nearest group
				// attaches). If it is not a top-level declaration start, the
				// group is an in-block doc (var-block spec, struct field,
				// interface method) — the parser attaches those to the
				// spec/field, so the naming rule does not apply.
				j := endLine
				for j < len(lines) && (strings.TrimSpace(lines[j]) == "" ||
					strings.HasPrefix(strings.TrimSpace(lines[j]), "//") ||
					strings.HasPrefix(strings.TrimSpace(lines[j]), "/*")) {
					j++
				}
				if j >= len(lines) {
					t.Errorf("orphaned doc for %s: nothing follows it @ %s:%d — a doc at EOF attaches to nothing, so go doc / gopls ignore it",
						first, pf.path, startLine)
					continue
				}
				blockNames, isDecl := declNames[j+1]
				if !isDecl {
					continue // in-block doc (spec / field / method)
				}
				if !blockNames[first] {
					var attached []string
					for n := range blockNames {
						attached = append(attached, n)
					}
					sort.Strings(attached)
					t.Errorf("doc for %s is attached to %s @ %s:%d — the parser gives a declaration only its NEAREST comment group, so this doc is invisible to go doc / gopls",
						first, strings.Join(attached, "/"), pf.path, startLine)
				}
			}
		}
	}
}

// ---- consolidated from m12_ctx_pin_test.go ----

// TestDeriveStatusHonoursCancelledContext pins the ctx contract: status derivation's
// durable-history read uses QueryContext with the caller's ctx — a
// cancelled ctx surfaces the DB error (and retains the last status)
// instead of running a context-less query that can block on a slow
// SQLite connection during shutdown.
func TestDeriveStatusHonoursCancelledContext(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	pw := seedSensor(t, db, "m12-cancel", 25, 2, 3, nil)
	c := sensorConfig{id: "m12-cancel", sk: sensorSK(t, db, "m12-cancel"), lossWarn: 25, downAfter: 2}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancelled: the query must fail fast, not block or succeed
	got := pw.deriveStatus(ctx, c, "error")
	if got != "error" {
		t.Errorf("deriveStatus with a cancelled ctx = %q, want lastStatus %q retained", got, "error")
	}
}

// TestSyncSensorsHonoursCancelledContext pins the same treatment on the
// sensor-list query: a cancelled ctx makes syncSensors return instead of
// silently reading with no deadline.
func TestSyncSensorsHonoursCancelledContext(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "m12-sync.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	pw := &ProbeWorker{db: db}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pw.syncSensors(ctx) // must return promptly without panicking
}

// ---- consolidated from m3_rearm_pin_test.go ----

// TestNextTickDelay pins the re-arm contract: the post-probe timer re-arm is a pure
// function of the post-probe state — paused holds the interval, error
// uses the capped fast-retry cadence, and recovery (fast → !fast)
// reverts to the configured interval.
func TestNextTickDelay(t *testing.T) {
	interval := 5 * time.Second
	setErrorRetryInterval(30 * time.Second)
	defer setErrorRetryInterval(30 * time.Second)

	// Normal (not paused, not error) → interval.
	if d := nextTickDelay(false, false, interval); d != interval {
		t.Errorf("normal: got %v, want %v", d, interval)
	}
	// Error → min(errorRetryInterval, interval) = 5s (never faster than user pace).
	if d := nextTickDelay(false, true, interval); d != interval {
		t.Errorf("error (fastRetry): got %v, want %v", d, interval)
	}
	// Paused → interval.
	if d := nextTickDelay(true, false, interval); d != interval {
		t.Errorf("paused: got %v, want %v", d, interval)
	}
	// Paused+error still → interval.
	if d := nextTickDelay(true, true, interval); d != interval {
		t.Errorf("paused+error: got %v, want %v", d, interval)
	}
	// Larger interval than the retry cadence: error uses the retry cadence.
	if d := nextTickDelay(false, true, 60*time.Second); d != 30*time.Second {
		t.Errorf("error, 60s interval: got %v, want %v", d, 30*time.Second)
	}
}

// ---- consolidated from m4_windgram_pin_test.go ----

// m4 source pins for ping_windows.go. The gate box is Linux: the Windows
// file is compile-verified (GOOS=windows go vet/build) and pinned at source
// level here — real Winsock handle-reuse behavior cannot be exercised
// off-Windows (see DECISIONS m4-windgram-close-race-and-random-echo-id).
func TestM4_WinDgramSynchronizesFdAndUsesPerEngineEchoID(t *testing.T) {
	src := stripGoComments(readSource(t, "ping_windows.go"))

	// Per-engine random ID, not the shared constant.
	if strings.Contains(src, "probeID") {
		t.Error("ping_windows.go must not use the shared constant probeID (cross-instance echo crosstalk); use the per-engine winDgram.id")
	}
	for _, re := range []string{
		`id:\s*newRawEchoID\(\)`,
		`PutUint16\(msg\[4:\],\s*t\.id\)`,
		`Uint16\(buf\[4:\]\)\s*==\s*t\.id`,
	} {
		if !regexp.MustCompile(re).MatchString(src) {
			t.Errorf("ping_windows.go: missing %q", re)
		}
	}

	// fd guarded by RWMutex + closed flag.
	if !regexp.MustCompile(`type winDgram struct \{[^}]*sync\.RWMutex[^}]*closed\s+bool`).MatchString(src) {
		t.Error("winDgram must carry a sync.RWMutex and a closed flag")
	}
	send := m4FuncBody(t, src, "func (t *winDgram) send(")
	if !strings.Contains(send, "t.mu.RLock()") || !strings.Contains(send, "t.closed") {
		t.Error("winDgram.send must hold t.mu.RLock across Sendto and refuse when closed")
	}
	if i, j := strings.Index(send, "t.mu.RLock()"), strings.Index(send, "windows.Sendto("); i < 0 || j < 0 || i > j {
		t.Error("winDgram.send must take the RLock BEFORE windows.Sendto")
	}
	cl := m4FuncBody(t, src, "func (t *winDgram) close()")
	if !strings.Contains(cl, "t.mu.Lock()") || !strings.Contains(cl, "t.closed = true") {
		t.Error("winDgram.close must take the write lock and set closed")
	}
	if i, j := strings.Index(cl, "t.closed = true"), strings.Index(cl, "windows.Closesocket("); i < 0 || j < 0 || i > j {
		t.Error("winDgram.close must set closed BEFORE windows.Closesocket")
	}
	rd := m4FuncBody(t, src, "func (t *winDgram) readDgram(")
	if strings.Contains(rd, "Recvfrom(t.fd") {
		t.Error("readDgram must not read t.fd unguarded: snapshot it under RLock")
	}
	if !strings.Contains(rd, "t.mu.RLock()") || !strings.Contains(rd, "t.closed") {
		t.Error("readDgram must snapshot fd/closed under t.mu.RLock before each Recvfrom")
	}
}

// m4FuncBody returns the source from the line starting with sig to the next
// top-level "\n}\n". Fail-closed: a missed signature or terminator fails
// the test instead of returning ""/the rest of the file.
func m4FuncBody(t *testing.T, src, sig string) string {
	t.Helper()
	return mustFuncBody(t, src, sig)
}

// ---- consolidated from maintainability_pin_test.go ----

// Maintainability regression pins:
// the comment diet + auth.go split + nits-test regrouping are one-time
// moves that are easy to undo by accretion. This test fails if:
//
//  1. any top-level function in the dieted files regresses to essay-
//     length comments (more comment lines than code lines, with >= 30
//     comment lines on a function with >= 20 code lines — small helpers
//     with a dense one-paragraph doc are the accepted style),
//  2. the auth.go file split is re-merged (auth_throttle.go /
//     auth_session.go / auth_handlers.go missing, or their anchor
//     symbols moved away, or auth.go ballooning back),
//  3. a nits_<date>_test.go file reappears (tests are grouped by feature,
//     not by incident batch — the ban targets the date-named dumping
//     ground. Finding-ID-named files are grandfathered adjudication-ledger
//     anchors: DECISIONS.md "Pinned by" lines reference them by name, so
//     renaming them would orphan those references. New tests are
//     feature-named.)
//

var dietedFiles = []string{
	"auth.go",
	"auth_throttle.go",
	"auth_session.go",
	"auth_handlers.go",
	"alerts.go",
	"api_sensors.go",
}

func commentLinesIn(fset *token.FileSet, groups []*ast.CommentGroup, start, end int) int {
	n := 0
	for _, g := range groups {
		sl := fset.Position(g.Pos()).Line
		el := fset.Position(g.End()).Line
		// count only the span inside the function
		if el < start || sl > end {
			continue
		}
		from, to := sl, el
		if from < start {
			from = start
		}
		if to > end {
			to = end
		}
		n += to - from + 1
	}
	return n
}

func TestDietedFilesStayBelowCommentRatioOne(t *testing.T) {
	fset := token.NewFileSet()
	for _, name := range dietedFiles {
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Doc == nil {
				continue
			}
			start := fset.Position(fd.Pos()).Line
			if fd.Doc != nil {
				start = fset.Position(fd.Doc.Pos()).Line // doc comments count too
			}
			end := fset.Position(fd.End()).Line
			total := end - start + 1
			cml := commentLinesIn(fset, f.Comments, start, end)
			if cml > total-cml && cml >= 30 && total-cml >= 20 {
				t.Errorf("%s: func %s has %d comment lines vs %d code lines (ratio > 1.0) — "+
					"the dieted style is invariant + one-clause why (history lives in "+
					"docs/DECISIONS.md and commit messages)", name, fd.Name.Name, cml, total-cml)
			}
		}
	}
}

func TestAuthSplitFilesStaySplit(t *testing.T) {
	anchors := map[string][]string{
		"auth.go":          {"type AuthState", "func NewAuthState"},
		"auth_throttle.go": {"func throttleKey", "func (a *AuthState) ClientIP", "func (a *AuthState) beginAttempt"},
		"auth_session.go":  {"func (a *AuthState) CreateSession", "func (a *AuthState) SessionUserAndRenewal"},
		"auth_handlers.go": {"func (s *Server) handleAuthLogin", "func (s *Server) requireAdmin"},
	}
	for name, syms := range anchors {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("%s: %v — the auth.go file split must not be re-merged", name, err)
		}
		for _, sym := range syms {
			if !strings.Contains(string(data), sym) {
				t.Errorf("%s: missing anchor %q — the auth.go file split must not be re-merged", name, sym)
			}
		}
	}
	// auth.go must not balloon back toward the pre-split 2503 lines.
	data, err := os.ReadFile("auth.go")
	if err != nil {
		t.Fatalf("auth.go: %v", err)
	}
	if lines := strings.Count(string(data), "\n"); lines > 1200 {
		t.Errorf("auth.go is %d lines (> 1200) — the pre-split file was 2503; keep throttle/session/handler code in its own files", lines)
	}
}

// TestDockerfileGoMatchesToolchain pins the four-place Go version pin:
// go.mod's `toolchain` line, the Dockerfile builder FROM (tag AND digest
// prefix), and the go-version in both workflow files must agree.
// GOTOOLCHAIN=local does NOT catch a drift — the toolchain line is advisory,
// so the image's Go builds the module without complaint even when the FROM
// lags (the 1.27.4/1.27.5 drift shipped exactly this way); this pin is the
// only guard. History: docs/DECISIONS.md -> dockerfile-toolchain-pin.
func TestDockerfileGoMatchesToolchain(t *testing.T) {
	mod := readSource(t, "go.mod")
	m := regexp.MustCompile(`(?m)^toolchain go(\S+)`).FindStringSubmatch(mod)
	if m == nil {
		t.Fatal("go.mod has no `toolchain` line")
	}
	wantFrom := "FROM golang:" + m[1] + "-alpine@sha256:"
	if df := readSource(t, "Dockerfile"); !strings.Contains(df, wantFrom) {
		t.Errorf("Dockerfile builder FROM does not match go.mod toolchain go%s (want prefix %q)", m[1], wantFrom)
	}
	for _, wf := range []string{".github/workflows/ci.yml", ".github/workflows/windows-release.yml"} {
		src := readSource(t, wf)
		got := regexp.MustCompile(`go-version: '([^']+)'`).FindAllStringSubmatch(src, -1)
		if len(got) == 0 {
			t.Errorf("%s: no go-version pin found", wf)
			continue
		}
		// EVERY go-version line must match: ci.yml pins the version in every
		// job, and a Contains check would pass while one job lags.
		for _, g := range got {
			if g[1] != m[1] {
				t.Errorf("%s: go-version '%s' does not match go.mod toolchain go%s", wf, g[1], m[1])
			}
		}
	}
}

// batchFileRe matches review-batch-named test files (incident IDs like
// m12_, n3_, batch4_, c1_, w2a_, minor_batch, dated nits_YYYYMMDD). The
// 2026-11-24 comment-history-relocation decision groups tests by FEATURE,
// not by review batch; the old guard only caught nits_YYYYMMDD and 61 of
// 120 test files had drifted past it (2026-12-16 consolidation).
var batchFileRe = regexp.MustCompile(`^(nits_\d{8}|[mnc]\d+_.*|batch\d+_.*|w\d+[a-z]?_.*|minor_batch|c\d+_.*)_test\.go$`)

func TestNoBatchNamedTestFiles(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if batchFileRe.MatchString(e.Name()) {
			abs, _ := filepath.Abs(e.Name())
			t.Errorf("%s: tests are grouped by feature, not by incident batch — move these tests into the feature test files; %s", e.Name(), abs)
		}
	}
}

// ---- consolidated from nitround_pins_test.go ----

// Batch pins: alert-state in-memory cache in
// front of the re-alert SELECT, and the hot-reload cert stat memo.

// TestRealertUsesAlertMemCache pins the re-alert hot path reading the
// in-memory alert-state copy instead of SELECTing alert_state every tick:
// after setAlertState seeds the cache, a steady-state error tick performs
// ZERO DB lookups; invalidation (ResetStatsFor, the clear-history path)
// forces exactly one durable re-read.
func TestRealertUsesAlertMemCache(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)

	// Seed a sensor row (alert_state has an FK to sensors).
	var id string
	if err := db.QueryRow(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, state, status)
		VALUES ('s1','s1','10.0.0.1','icmp',60,5000,50,3,'active','up') RETURNING id`).Scan(&id); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}

	lookups := 0
	orig := alertStateSelect
	t.Cleanup(func() { alertStateSelect = orig })
	alertStateSelect = func(ctx context.Context, db *store.Store, id string) (string, string, error) {
		lookups++
		return orig(ctx, db, id)
	}

	// Cold cache: one lookup seeds via the miss path (row absent ->
	// setAlertState writes DB + memory).
	c := sensorConfig{id: id, name: "s1"}
	pw.maybeRealert(context.Background(), c, "error", 0)
	if lookups != 1 {
		t.Fatalf("cold tick did %d lookups, want 1", lookups)
	}

	// Steady state (same status, inside the re-alert interval): zero DB.
	before := lookups
	pw.maybeRealert(context.Background(), c, "error", 0)
	pw.maybeRealert(context.Background(), c, "error", 0)
	if lookups != before {
		t.Fatalf("steady-state error ticks did %d alert_state lookups, want 0", lookups-before)
	}

	// Invalidation (single-sensor clear-history) forces one durable re-read.
	pw.ResetStatsFor(id)
	pw.maybeRealert(context.Background(), c, "error", 0)
	if lookups != before+1 {
		t.Fatalf("after invalidation: %d lookups, want exactly 1 more", lookups-before)
	}
}

// TestHotReloadCertStatMemo pins the certStatMemo window: while it is
// open, GetCertificate serves the cached pair without re-stating the
// files (a replacement on disk is NOT seen); once it elapses, the next
// call stats, sees the new fingerprint, and reloads.
func TestHotReloadCertStatMemo(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestCertPEM(t, certPath, keyPath)

	old := certStatMemo
	t.Cleanup(func() { certStatMemo = old })

	certStatMemo = 50 * time.Second // memo effectively frozen
	get := hotReloadCert(certPath, keyPath, nil)
	c1, err := get(nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Replace the pair on disk; inside the memo window the stat is not
	// re-taken, so the cached pair is served (the memo must be what
	// suppresses the reload — not the loader).
	writeTestCertPEM(t, certPath, keyPath)
	// Make the replacement's fingerprint change deterministic: the
	// fingerprint is (mtime, size), and on a platform with coarse clock
	// granularity (the Windows runner's system-time tick) two rapid
	// rewrites can share one filetime tick while ECDSA P-256 PEM sizes
	// collide — the post-window re-stat would then see "no change" and
	// this pin would test the clock, not the memo (run 48612317535).
	// Stamp the replacement's mtime forward — the pattern
	// TestHotReloadCertSizeFingerprint already uses.
	if err := os.Chtimes(certPath, time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("chtimes replacement: %v", err)
	}
	c2, err := get(nil)
	if err != nil {
		t.Fatalf("memo-window call: %v", err)
	}
	if !sameCert(c1, c2) {
		t.Fatal("pair changed inside the memo window — the stat memo is not applied")
	}

	// Window closed: the next call re-stats and serves the new pair.
	certStatMemo = 0
	c3, err := get(nil)
	if err != nil {
		t.Fatalf("post-window call: %v", err)
	}
	if sameCert(c1, c3) {
		t.Fatal("replaced pair never picked up after the memo window closed")
	}
}

// TestUpdateCheckDisabledOptOut pins PULSEMON_DISABLE_UPDATE_CHECK=1: the
// endpoint answers a canned no-update result (disabled:true) and makes zero
// upstream calls — the routine call-home is fully silenced.
func TestUpdateCheckDisabledOptOut(t *testing.T) {
	var hits int
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/invizen/pulsemon/releases/tag/v9.9.9"}`))
	}))
	defer gh.Close()
	oldBase := releaseBase
	releaseBase = gh.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })
	oldCache, oldFailed := updateCheckCached, updateCheckFailed
	t.Cleanup(func() { updateCheckCached, updateCheckFailed = oldCache, oldFailed })
	updateCheckCached, updateCheckFailed = nil, false

	t.Setenv("PULSEMON_DISABLE_UPDATE_CHECK", "1")
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	req := httptest.NewRequest("GET", "/api/update-check?refresh=1", nil)
	rec := httptest.NewRecorder()
	srv.handleUpdateCheck(rec, req)
	if rec.Code != 200 {
		t.Fatalf("disabled check = %d, want 200", rec.Code)
	}
	var res updateCheckResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Disabled || res.Available {
		t.Fatalf("disabled check = %+v, want disabled:true available:false", res)
	}
	if hits != 0 {
		t.Fatalf("disabled check made %d upstream calls, want 0", hits)
	}
}

// ---- consolidated from response_controller_sites_test.go ----

// nits-api item 4 regression guard: NewResponseController never returns nil
// (probe-verified: both a nil writer and a real writer yield a controller),
// so the old `if rc := ...; rc != nil` guard at every site was dead code.
// The sweep removed the guard at all eight production sites (api_sensors.go
// x5, api_settings.go x1, update_api.go x2), kept each site's
// SetWriteDeadline extension, and documented the deliberate error drop with
// a best-effort comment. This pin reds if anyone re-adds the dead guard,
// drops or reshapes away a site's deadline extension, or strips a
// best-effort comment — the refactor must not silently drift. (Counts are
// shape-agnostic: the two update_api.go sites share one function, so they
// use the method-chain form; api_sensors.go keeps the rc-receiver form its
// batch3_c2 pin requires.)
func TestResponseControllerSitesKeepDeadlineExtension(t *testing.T) {
	want := map[string]int{"api_sensors.go": 5, "api_settings.go": 1, "update_api.go": 2}
	guardShape := "if rc := http.NewResponseController(w); rc != nil"
	for f, n := range want {
		src := readSource(t, f)
		if strings.Contains(src, guardShape) {
			t.Errorf("%s: the dead `rc != nil` guard is back — NewResponseController never returns nil", f)
		}
		if sites := strings.Count(src, "http.NewResponseController(w)"); sites != n {
			t.Fatalf("%s: %d NewResponseController sites, want %d", f, sites, n)
		}
		if dl := strings.Count(src, "SetWriteDeadline"); dl != n {
			t.Errorf("%s: %d SetWriteDeadline mentions, want %d — a site lost (or gained) its deadline extension", f, dl, n)
		}
		if cm := strings.Count(src, "Best-effort"); cm != n {
			t.Errorf("%s: %d best-effort comments, want %d — a site lost its deliberate-error-drop note", f, cm, n)
		}
	}
}

// ---- consolidated from write_deadline_pins_test.go ----

// TestNewHTTPServerBaseContextCancellable pins the shutdown
// contract: the server's BaseContext returns a cancellable context, and
// the cancel func newHTTPServer returns stops it — runServer calls it
// after the 5s HTTP drain, so a handler that outlived the drain (a 30s
// sensor ping mid-probe) aborts its request context before the deferred
// db.Close() instead of running into a closed DB.
func TestNewHTTPServerBaseContextCancellable(t *testing.T) {
	srv, _, cancel := newHTTPServer(http.NewServeMux())
	ctx := srv.BaseContext(nil)
	if ctx == nil {
		t.Fatal("BaseContext returned nil")
	}
	select {
	case <-ctx.Done():
		t.Fatal("BaseContext done before cancel")
	default:
	}
	cancel()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("BaseContext not cancelled by the returned cancel func")
	}
}

// TestSensorPingExtendsWriteDeadline pins the write-deadline contract: a pulse runs
// the sensor's own timeout (up to the 30000ms API cap) plus the history
// write, so a loss on a max-timeout sensor takes just over the 30s server
// WriteTimeout before the {"lost":true} response — the handler must
// extend THIS connection's write deadline (40s), and the client gets the
// diagnostic toast instead of a broken pipe.
func TestSensorPingExtendsWriteDeadline(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES ('pingwd','pingwd','192.0.2.1',60,30000,25,1,5,'active','up','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed sensor: %v", err)
	}
	pw := NewProbeWorker(db)
	srv := NewServer(db, pw)
	orig := pw.probe
	pw.probe = func(ctx context.Context, probeType, target string, timeout time.Duration) probeOutcome {
		return probeOutcome{lost: true, ip: "192.0.2.1"}
	}
	t.Cleanup(func() { pw.probe = orig })

	req := httptest.NewRequest(http.MethodPost, "/api/sensors/pingwd/ping", nil)
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ping handler: %d, want 200, body %s", w.Code, w.Body.String())
	}
	if w.deadline.IsZero() {
		t.Fatal("ping handler set no write deadline — a max-timeout (30s) loss would trip the 30s server WriteTimeout before the response")
	}
	if rem := time.Until(w.deadline); rem < 35*time.Second || rem > 45*time.Second {
		t.Errorf("ping write deadline = %v from now, want ~40s (past the 30s timeout cap + history write)", rem)
	}
}

// TestSettingsTestExtendsWriteDeadline pins the same contract for the
// settings-test button: a test against a hanging SMTP relay runs up to
// the SMTP transport budget (~15s), which plus the pre-flight reads can
// graze the 30s server WriteTimeout — the handler extends the connection
// deadline to 45s.
func TestSettingsTestExtendsWriteDeadline(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	req := httptest.NewRequest(http.MethodPost, "/api/settings/test", strings.NewReader(`{"kind":"google_chat"}`))
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("settings-test handler: %d, want 200, body %s", w.Code, w.Body.String())
	}
	if w.deadline.IsZero() {
		t.Fatal("settings-test handler set no write deadline — a test on a hanging SMTP relay would trip the 30s server WriteTimeout")
	}
	if rem := time.Until(w.deadline); rem < 40*time.Second || rem > 50*time.Second {
		t.Errorf("settings-test write deadline = %v from now, want ~45s", rem)
	}
}

// TestDocCommentRefsResolve pins the comment policy (DECISIONS
// comment-policy-slug-pointers, 2026-12-11): docs and production comments
// cite test FUNCTION names (stable across file consolidations), never a
// nonexistent *_test.go, and production comments never carry bare
// review-batch IDs. Every cited Test* name must resolve to a real test
// function, a unique prefix of exactly one real test, or a production
// method (ProbeWorker.TestWebhook); historical names in old DECISIONS
// entries live in docRefAllowlist. Positive controls assert the scanners
// see the real tree, so a broken scanner cannot pass vacuously.
func TestDocCommentRefsResolve(t *testing.T) {
	var prodGo, testGo, docs []string
	filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "data" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		switch {
		case strings.HasSuffix(path, "_test.go"):
			testGo = append(testGo, path)
		case strings.HasSuffix(path, ".go"):
			prodGo = append(prodGo, path)
		case strings.HasPrefix(path, "docs"+string(filepath.Separator)) && strings.HasSuffix(path, ".md"):
			docs = append(docs, path)
		}
		return nil
	})
	sort.Strings(prodGo)
	sort.Strings(testGo)
	sort.Strings(docs)
	if len(prodGo) == 0 || len(testGo) == 0 || len(docs) == 0 {
		t.Fatalf("scan saw no files (prod=%d test=%d docs=%d)", len(prodGo), len(testGo), len(docs))
	}

	testRe := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]*)\(`)
	methRe := regexp.MustCompile(`(?m)^func \([^)]*\) (Test[A-Za-z0-9_]*)\(`)
	realTests := map[string]bool{}
	for _, p := range testGo {
		for _, m := range testRe.FindAllStringSubmatch(readSource(t, p), -1) {
			realTests[m[1]] = true
		}
	}
	prodMethods := map[string]bool{}
	for _, p := range prodGo {
		for _, m := range methRe.FindAllStringSubmatch(readSource(t, p), -1) {
			prodMethods[m[1]] = true
		}
	}
	if len(realTests) < 1000 {
		t.Fatalf("only %d test funcs found — scanner broken?", len(realTests))
	}
	if !prodMethods["TestWebhook"] {
		t.Fatalf("method scanner missed ProbeWorker.TestWebhook")
	}
	sample := extractGoComments(`s := "// not a comment" // real comment`)
	if len(sample) != 1 || !strings.Contains(sample[0], "real comment") {
		t.Fatalf("extractGoComments broken: %q", sample)
	}

	resolves := func(name string) bool {
		if realTests[name] || prodMethods[name] {
			return true
		}
		count, hit := 0, ""
		for r := range realTests {
			if strings.HasPrefix(r, name) && r != name {
				count++
				if count > 1 {
					return false
				}
				hit = r
			}
		}
		return count == 1 && hit != ""
	}

	refRe := regexp.MustCompile(`\bTest[A-Z][A-Za-z0-9_]*`)
	fileRe := regexp.MustCompile(`[A-Za-z0-9_]+_test\.go`)
	idRe := regexp.MustCompile(`\b(M[0-9]{1,2}|m[0-9]{1,2}|n[0-9]{1,2}|N[0-9]|F[0-9]{1,2}|C[0-9]|W2-A|R1)\b`)

	existingFiles := map[string]bool{}
	for _, p := range testGo {
		existingFiles[filepath.Base(p)] = true
	}

	var bad []string
	docsRefs := 0
	for _, p := range docs {
		src := readSource(t, p)
		for _, m := range refRe.FindAllString(src, -1) {
			docsRefs++
			if !resolves(m) && !docRefAllowlist[m] {
				bad = append(bad, p+" cites "+m+" (no such test)")
			}
		}
	}
	if docsRefs < 500 {
		t.Fatalf("docs scan only saw %d Test refs — scanner broken?", docsRefs)
	}
	for _, p := range prodGo {
		src := readSource(t, p)
		for _, m := range refRe.FindAllString(src, -1) {
			if !resolves(m) {
				bad = append(bad, p+" cites "+m+" (no such test or method)")
			}
		}
		for _, m := range fileRe.FindAllString(src, -1) {
			if !existingFiles[m] {
				bad = append(bad, p+" cites nonexistent "+m)
			}
		}
		for _, c := range extractGoComments(src) {
			for _, im := range idRe.FindAllStringIndex(c, -1) {
				// Slug form (M8-per-series-rwmutex) is allowed: the ID is
				// followed by a dash or word char. A bare ID is followed by
				// anything else (or ends the comment).
				if im[1] < len(c) {
					b := c[im[1]]
					if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' {
						continue
					}
				}
				bad = append(bad, p+" comment carries bare review ID "+c[im[0]:im[1]])
			}
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Errorf("%d unresolved doc/comment refs:\n%s", len(bad), strings.Join(bad, "\n"))
	}
}

// extractGoComments returns the // and /* */ comments in src, skipping
// string, rune, and raw-string literals (a // inside a string is data).
func extractGoComments(src string) []string {
	var out []string
	i, n := 0, len(src)
	for i < n {
		c := src[i]
		switch {
		case c == '"' || c == '\'':
			q := c
			i++
			for i < n && src[i] != q {
				if src[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case c == '`':
			i++
			for i < n && src[i] != '`' {
				i++
			}
			i++
		case c == '/' && i+1 < n && src[i+1] == '/':
			j := i
			for i < n && src[i] != '\n' {
				i++
			}
			out = append(out, src[j:i])
		case c == '/' && i+1 < n && src[i+1] == '*':
			j := i
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i > n {
				i = n
			} else {
				i += 2
			}
			out = append(out, src[j:i])
		default:
			i++
		}
	}
	return out
}

// docRefAllowlist: Test names cited in historical DECISIONS entries for
// tests since renamed or removed. The guard resolves current names only;
// every entry here was unresolved at policy adoption (2026-12-11).
var docRefAllowlist = map[string]bool{
	"TestAdminGate":                         true,
	"TestAlertGate":                         true,
	"TestApplyProviderUpdate":               true,
	"TestAuth":                              true,
	"TestAuthOffRebindingUnsetStaysOpen":    true,
	"TestAuthRefund":                        true,
	"TestAuthThrottleEdge":                  true,
	"TestCGNAT":                             true,
	"TestCheckWebhookIP":                    true,
	"TestCookie":                            true,
	"TestCookieRenewal":                     true,
	"TestDialCheckedCleartext":              true,
	"TestEnabled":                           true,
	"TestExpired":                           true,
	"TestFix_M10a":                          true,
	"TestGzip":                              true,
	"TestHourlyBudget":                      true,
	"TestHttps":                             true,
	"TestInstaller":                         true,
	"TestKnownGood":                         true,
	"TestListener":                          true,
	"TestLoginThrottle":                     true,
	"TestLoginThrottleHardCapWipesUserMaps": true,
	"TestLoginUnknownUserDoesNotRecordUserFail": true,
	"TestLossWarn": true,
	"TestM11UnhealthyPathDropsBackupWhenRestoreImpossible": true,
	"TestMaintenanceZeroActiveSensors":                     true,
	"TestNewHTTPServer":                                    true,
	"TestOriginGate":                                       true,
	"TestPerformRestartWindowsExternalBranch":              true,
	"TestPerformRestartWindowsServiceBranch":               true,
	"TestPingNow":                                          true,
	"TestProbeHTTP":                                        true,
	"TestProbeHTTPS":                                       true,
	"TestProbeM14bCancelledCtx":                            true,
	"TestProbesCoveringIndexMigration":                     true,
	"TestR1RollbackSelfSetAside":                           true,
	"TestRedirect":                                         true,
	"TestResolveICMPTargetSweep":                           true,
	"TestReviewM12WindowsRollbackSelfSetAsideShape":        true,
	"TestRunUpdate_":                                       true,
	"TestSMTP":                                             true,
	"TestSelfRestartRefusesWithoutRecovery":                true,
	"TestSelfUpdateBacksUpDBBeforeSwap":                    true,
	"TestSendSMTP":                                         true,
	"TestSession":                                          true,
	"TestSessionCookieSlide":                               true,
	"TestSessionUser":                                      true,
	"TestSettingsPutReloadsSnapshotWhenMaintenanceTxFails": true,
	"TestSetupModeAllowedHostsUnset":                       true,
	"TestShutdownAlerts":                                   true,
	"TestSmtp":                                             true,
	"TestStartListener":                                    true,
	"TestStormPartialRecoveryAlwaysAdmitted":               true,
	"TestStormRecoveryAlwaysAdmitted":                      true,
	"TestTLS":                                              true,
	"TestTestWebhook":                                      true,
	"TestThrottle":                                         true,
	"TestUpdate":                                           true,
	"TestUpdate_":                                          true,
	"TestUserLock":                                         true,
	"TestValidSession":                                     true,
	"TestValidateWebhook":                                  true,
	"TestVerifyDownloadedAsset_":                           true,
	"TestVerifyReleaseSignature_":                          true,
	"TestWindows":                                          true,
	"TestWindowsRecoveryRestart":                           true,
	"TestWindowsSelfRestartHelper":                         true,
}

// ---- NIT comment/sentinel pins (2026-12-21) ----

// TestNitRawEchoIDCommentMatchesTransports pins the rawEchoID doc:
// Windows datagram uses a per-engine random ID (winDgram.id), only
// Linux datagram keeps the fixed probeID via kernel demux. The old
// comment claimed the IP driver (Windows) demuxes by probeID too,
// contradicting ping_windows.go.
func TestNitRawEchoIDCommentMatchesTransports(t *testing.T) {
	src := readSource(t, "ping.go")
	i := strings.Index(src, "var rawEchoID = newRawEchoID()")
	if i < 0 {
		t.Fatal("var rawEchoID not found in ping.go")
	}
	comment := src[max(0, i-900):i]
	for _, want := range []string{"winDgram", "Only Linux", "kernel demuxes"} {
		if !strings.Contains(comment, want) {
			t.Errorf("rawEchoID comment missing %q: %s", want, comment)
		}
	}
	for _, bad := range []string{"IP driver (Windows)", "DATAGRAM transports keep the fixed"} {
		if strings.Contains(comment, bad) {
			t.Errorf("rawEchoID comment still claims the false Windows demux: %q", bad)
		}
	}
}

// TestNitWarmStatsUsesCurrentIndexName pins the warmStats Phase-1
// comment at the index migration 14 actually built (idx_probes_cov);
// the pre-migration name idx_probes_sensor_ts_cov must not return.
func TestNitWarmStatsUsesCurrentIndexName(t *testing.T) {
	src := readSource(t, "stats.go")
	if strings.Contains(src, "idx_probes_sensor_ts_cov") {
		t.Error("stats.go still cites the pre-migration index idx_probes_sensor_ts_cov")
	}
	if !strings.Contains(src, "idx_probes_cov") {
		t.Error("stats.go warmStats comment must cite idx_probes_cov")
	}
}

// TestNitHTTPSDowngradeBackstopUsesSentinel pins that both downgrade
// loss paths (CheckRedirect pre-dial refusal and the probeHTTP
// backstop) return the shared errHTTPSDowngrade sentinel, so
// errors.Is behaves the same on either path.
func TestNitHTTPSDowngradeBackstopUsesSentinel(t *testing.T) {
	src := readSource(t, "http.go")
	if n := strings.Count(src, "https target redirected to plain http (TLS endpoint not healthy)"); n != 1 {
		t.Errorf("downgrade message literal appears %d times in http.go, want exactly 1 (the sentinel definition)", n)
	}
	if n := strings.Count(src, "errHTTPSDowngrade"); n < 3 {
		t.Errorf("errHTTPSDowngrade referenced %d times, want definition + 2 return sites", n)
	}
}

// ---- consolidated from stale_comments_test.go ----
func TestN6StaleCommentsCorrected(t *testing.T) {
	settings := readSource(t, "api_settings.go")
	if !strings.Contains(settings, "validateWebhookURL/validateSMTPHost using the request context") {
		t.Error("api_settings.go comment does not describe request-context DNS validation")
	}
	if strings.Contains(settings, "provider triggers a 5s context.Background() DNS lookup") {
		t.Error("api_settings.go still claims validation uses context.Background")
	}

	status := readSource(t, "status.go")
	if !strings.Contains(status, "reaching this branch does not by itself") {
		t.Error("status.go comment still asserts an unconditional newest-probe loss")
	}
	if strings.Contains(status, "newest probe is a loss here") {
		t.Error("status.go retains the inaccurate newest-probe-loss comment")
	}

	alerts := readSource(t, "alerts_transport.go")
	if got := strings.Count(alerts, "History: docs/DECISIONS.md -> n4-alert-transport-hardening."); got != 2 {
		t.Errorf("alerts_transport.go n4 History pointers = %d, want 2", got)
	}
	if strings.Contains(alerts, "m16-alert-transport-hardening") {
		t.Error("alerts_transport.go retains the old History slug")
	}
	smtp := readSource(t, "smtp.go")
	if got := strings.Count(smtp, "History: docs/DECISIONS.md -> n4-alert-transport-hardening."); got != 1 {
		t.Errorf("smtp.go n4 History pointers = %d, want 1", got)
	}
	if strings.Contains(smtp, "m16-alert-transport-hardening") {
		t.Error("smtp.go retains the old History slug")
	}

	decisions := readSource(t, "docs/DECISIONS.md")
	if !strings.Contains(decisions, "later m17-watchdog-restore-exit-contract entry supersedes only the exit-code assertion.") {
		t.Error("windows triage entry does not scope the supersession to the exit-code assertion")
	}
	if strings.Contains(decisions, "restore anchor, exit 0, live DB untouched") {
		t.Error("windows triage entry retains the stale exit-code parenthetical")
	}
}
