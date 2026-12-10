package main

import (
	"strings"
	"testing"
)

// TestM13ServiceStartupWaitHintAndCheckpoints pins review [m13]: the SCM
// startup wait must (1) post StartPending with WaitHint 30000 (never the
// bare WaitHint-0 default shape), (2) emit CheckPoints while StartPending,
// and (3) consume Stop/Shutdown change requests during startup — closing
// stop for a clean shutdown and posting StopPending — instead of a bare
// ready/done select. Pre-fix shape: a startup exceeding the SCM's default
// window (InitSchema, warmStats, the 45s reexec bind deadline) was killed
// with Error 1053, and a stop request during startup was never read.
//
// Source-shape pin by design: the gate box is Linux and x/sys/windows/svc
// is windows-only, so Execute's protocol cannot be exercised behaviorally
// there — GOOS=windows vet/build (this commit's gate) plus CI's first
// test-windows run (M17's job) are the compile/runtime halves. Anchors
// follow TestServiceReportsRunningOnlyWhenListening's convention:
// receiver-form method anchor, comment-stripped source, and ordering
// checks search AFTER the specific anchor line (the !ok teardown arm also
// closes stop, so a file-wide presence check would pass on that arm alone).
func TestM13ServiceStartupWaitHintAndCheckpoints(t *testing.T) {
	src := stripGoComments(readSource(t, "main_windows.go"))
	i := strings.Index(src, "func (h *pulsemonHandler) Execute(")
	if i < 0 {
		t.Fatal("main_windows.go must define pulsemonHandler.Execute")
	}
	j := strings.Index(src[i:], "\n}")
	if j < 0 {
		t.Fatal("cannot find the end of pulsemonHandler.Execute")
	}
	body := src[i : i+j+2]

	// 1. StartPending carries WaitHint 30000; the bare (SCM-default-window)
	// shape must be absent everywhere in Execute.
	if strings.Contains(body, "svc.Status{State: svc.StartPending}") {
		t.Error("Execute posts StartPending without WaitHint — the SCM's default startup window kills a slow-but-progressing startup (Error 1053)")
	}
	if !strings.Contains(body, "svc.Status{State: svc.StartPending, WaitHint: 30000}") {
		t.Error("Execute must post StartPending with WaitHint: 30000 (startup budget: InitSchema + warmStats + the 45s reexec bind deadline)")
	}

	// 2. CheckPoint ticks while StartPending (re-arm the window).
	if !strings.Contains(body, "CheckPoint:") {
		t.Error("Execute never emits a svc.Status CheckPoint during startup — a startup longer than WaitHint is killed even while progressing")
	}

	// 2b. EVERY StartPending status carries the hint (R1 follow-up,
	// 2026-12-10): the 5s checkpoint tick posted a bare status whose
	// implicit WaitHint 0 overwrote the 30000 hint after the first
	// tick — the same 1053 failure one tick late. Count-matched:
	// every "State: svc.StartPending" literal must be the hinted form.
	nStart := strings.Count(body, "State: svc.StartPending")
	nHinted := strings.Count(body, "State: svc.StartPending, WaitHint: 30000")
	if nStart != nHinted {
		t.Errorf("Execute posts %d StartPending statuses but only %d carry WaitHint: 30000 — an unhinted StartPending (e.g. a checkpoint tick without the hint) resets the SCM startup window", nStart, nHinted)
	}

	// 3. The startup region (StartPending post -> Running post) keeps the
	// ready gate, consumes change requests, and its Stop arm closes stop +
	// posts StopPending.
	sp := strings.Index(body, "State: svc.StartPending, WaitHint: 30000")
	rn := strings.Index(body, "State: svc.Running,")
	if sp < 0 || rn < 0 || sp > rn {
		t.Fatalf("cannot locate the startup region (StartPending idx %d, Running idx %d)", sp, rn)
	}
	startup := body[sp:rn]
	if !strings.Contains(startup, "case <-ready:") {
		t.Error("startup region no longer selects on ready — the Running-only-when-listening contract regressed")
	}
	// "<-r:" (not "<-r") — "<-ready:" contains "<-r" as a substring.
	if !strings.Contains(startup, "<-r:") {
		t.Error("startup wait does not consume SCM change requests — a Stop/Shutdown during startup is never read (SCM retry -> 1053 kill)")
	}
	stopArm := strings.Index(startup, "case svc.Stop, svc.Shutdown:")
	if stopArm < 0 {
		t.Fatal("startup region has no svc.Stop/svc.Shutdown arm")
	}
	armEnd := strings.Index(startup[stopArm:], "case <-tick.C:")
	if armEnd < 0 {
		armEnd = len(startup) - stopArm
	}
	arm := startup[stopArm : stopArm+armEnd]
	if !strings.Contains(arm, "close(stop)") {
		t.Error("the startup Stop/Shutdown arm does not close(stop) — runServer never gets the shutdown request during startup")
	}
	if !strings.Contains(arm, "StopPending") {
		t.Error("the startup Stop/Shutdown arm does not post StopPending — the SCM keeps its stop timer running against the draining service")
	}
}
