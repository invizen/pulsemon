package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// CI & supply-chain source pins:
// the workflow files and release.sh are the pipeline's trust chain, and a
// regression here (an un-run test suite, an unpinned tool, an unverified
// executable) has no Go behavioral surface — so they are pinned at source
// level, the same way the .iss is. readSource/stripGoComments come from
// windows_service_test.go (package main, runs on the Linux gate box).

// TestCIRunsAllFrontendPins: the CI `node --test` line must reference
// EVERY .test.mjs file in web/test/ — a new suite that is not added there
// ships invisible to PRs (3 of 4 suites were never run in CI — the
// regression this pin prevents).
func TestCIRunsAllFrontendPins(t *testing.T) {
	ci := readSource(t, ".github/workflows/ci.yml")
	line := ""
	for _, l := range strings.Split(ci, "\n") {
		if strings.Contains(l, "node --test") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("ci.yml must run `node --test` for the frontend pins")
	}
	entries, err := os.ReadDir("web/test")
	if err != nil {
		t.Fatalf("read web/test: %v", err)
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".test.mjs") {
			continue
		}
		n++
		if !strings.Contains(line, "web/test/"+e.Name()) {
			t.Errorf("ci.yml node --test line does not include web/test/%s — a frontend suite invisible to CI", e.Name())
		}
	}
	if n == 0 {
		t.Fatal("web/test/ contains no .test.mjs files (the pin has nothing to guard)")
	}
}

// TestCIPinsGovulncheck: CI must install a pinned govulncheck, never
// @latest — an unpinned scanner changes its tool AND its database between
// runs, so two "identical" CI runs can disagree (release.sh already pins
// a version; CI now matches it).
func TestCIPinsGovulncheck(t *testing.T) {
	ci := readSource(t, ".github/workflows/ci.yml")
	if strings.Contains(ci, "govulncheck@latest") {
		t.Error("ci.yml must not install govulncheck@latest (unpinned scanner; release.sh pins a version)")
	}
	if m := regexp.MustCompile(`govulncheck@v[0-9]+\.[0-9]+\.[0-9]+`).FindString(ci); m == "" {
		t.Error("ci.yml must install a pinned govulncheck (govulncheck@vX.Y.Z)")
	}
}

// TestReleaseScriptRunsFullRaceSuite: release.sh must run the FULL race
// suite across ALL packages — a single-package `go test -count=1 .` would
// ship untested internal/store code and never run the race detector on the
// release path.
func TestReleaseScriptRunsFullRaceSuite(t *testing.T) {
	sh := readSource(t, "release.sh")
	// Line-anchored: the progress echo mentions the same string, so a
	// bare Contains would pass on the echo while the command regresses.
	if m := regexp.MustCompile(`(?m)^go test -race -count=1 \./\.\.\.`).FindString(sh); m == "" {
		t.Error("release.sh must RUN `go test -race -count=1 ./...` (the single-package, race-free form skips internal/store and -race)")
	}
}

// TestInnoSetupHashPinned: the Windows release workflow must verify the
// downloaded Inno Setup installer's SHA-256 BEFORE executing it — an
// unverified /SILENT execute of a third-party .exe is a supply-chain hole
// in an otherwise fully pinned pipeline.
func TestInnoSetupHashPinned(t *testing.T) {
	wf := readSource(t, ".github/workflows/windows-release.yml")
	if m := regexp.MustCompile(`[a-f0-9]{64}`).FindString(wf); m == "" {
		t.Fatal("windows-release.yml must carry a 64-hex SHA-256 for the Inno Setup installer")
	}
	if !strings.Contains(wf, "Get-FileHash") {
		t.Error("windows-release.yml must compute the installer's hash with Get-FileHash")
	}
	if !strings.Contains(wf, "-ne $expectedSha256") {
		t.Error("windows-release.yml must compare the computed hash against the pinned one (and throw on mismatch)")
	}
	// Anchor the order check to the INSTALLER download (the build step
	// above also uses Get-FileHash for the exe sidecar — the first
	// occurrence in the file is not the one under test).
	dl := strings.Index(wf, "Invoke-WebRequest")
	gh, sp := -1, -1
	if dl >= 0 {
		gh = strings.Index(wf[dl:], "Get-FileHash")
		if gh >= 0 {
			gh += dl
		}
		sp = strings.Index(wf[dl:], "Start-Process")
		if sp >= 0 {
			sp += dl
		}
	}
	if dl < 0 || gh < 0 || sp < 0 || sp < gh {
		t.Errorf("order must be download (idx %d) -> Get-FileHash (idx %d) -> Start-Process (idx %d): verify BEFORE executing", dl, gh, sp)
	}
}

// workflowJobBlock extracts one job's block from a workflow file: from
// its two-space-indented `  <name>:` line up to the next sibling job (or
// EOF). Used by the M17 pin so job-scoped assertions don't match text in
// OTHER jobs.
func workflowJobBlock(t *testing.T, src, job string) string {
	t.Helper()
	lines := strings.Split(src, "\n")
	start := -1
	for i, l := range lines {
		if l == "  "+job+":" {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("workflow has no job %q", job)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		l := lines[i]
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "	") {
			end = i // top-level key (e.g. the next jobs: section or EOF marker)
			break
		}
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && strings.HasSuffix(l, ":") {
			end = i // next sibling job
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// TestCIWindowsRuntimeTestJob pins M17#2 + M17#3: the Windows runtime
// test gate. Before M17 the only CI coverage of *_windows.go was
// `GOOS=windows go vet` (compile-only), windows-release.yml ran ZERO tests
// and built tag-labeled binaries without checking out the ref it names (a
// workflow_dispatch backfill built main's HEAD under an arbitrary VER),
// and neither job had a timeout cap. Every pin here fails on the old
// shape. (M17#3 closes only on CI's first real windows run — see the
// task's checkpoint; this pin is the source-level half.)
func TestCIWindowsRuntimeTestJob(t *testing.T) {
	ci := readSource(t, ".github/workflows/ci.yml")
	wr := readSource(t, ".github/workflows/windows-release.yml")

	// ci.yml: the test-windows job must exist on windows-2022, run the
	// full suite, and carry a job cap.
	winJob := workflowJobBlock(t, ci, "test-windows")
	if !strings.Contains(winJob, "runs-on: windows-2022") {
		t.Error("ci.yml test-windows: must run on windows-2022 (the runner that actually executes *_windows.go)")
	}
	if !strings.Contains(winJob, "timeout-minutes: 30") {
		t.Error("ci.yml test-windows: missing job timeout cap — a hung step would pin a runner for GitHub's 6h default")
	}
	if !strings.Contains(winJob, "go test -count=1 -timeout 25m ./...") {
		t.Error("ci.yml test-windows: missing the full-suite go test run (M17#3 — zero windows test execution was the gap)")
	}

	// windows-release.yml: job cap, checkout the requested ref (not the
	// default branch), and run the suite before building tag-labeled
	// binaries.
	relJob := workflowJobBlock(t, wr, "windows")
	if !strings.Contains(relJob, "timeout-minutes: 30") {
		t.Error("windows-release.yml windows: missing job timeout cap (M17)")
	}
	if !strings.Contains(relJob, "ref: ${{ github.event.inputs.version || github.ref }}") {
		t.Error("windows-release.yml windows: checkout must build the tag it names (workflow_dispatch backfill was building main's HEAD under an arbitrary VER)")
	}
	if !strings.Contains(relJob, "go test -count=1 -timeout 25m ./...") {
		t.Error("windows-release.yml windows: must run the test suite before building release artifacts (M17)")
	}
	// The test step must come BEFORE the build step — a release pipeline
	// that builds first only discovers test failures after the artifacts.
	testIdx := strings.Index(relJob, "go test -count=1")
	buildIdx := strings.Index(relJob, "go build -trimpath")
	if testIdx < 0 || buildIdx < 0 || testIdx > buildIdx {
		t.Errorf("windows-release.yml: go test (idx %d) must precede go build (idx %d)", testIdx, buildIdx)
	}
}
