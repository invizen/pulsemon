// M8 regression pins: (3) the smtpConnDeadline budget must be created BEFORE
// the smtpSem select so a queued send has a time bound on the queue wait;
// (2) scheduleAlertRetry's backdate must be jittered so a mass failure does
// not re-alert in lockstep.
package main

import (
	"strings"
	"testing"
)

// M8 #3: in sendSMTPWith, the smtpConnDeadline budget (context.WithTimeout)
// must be created BEFORE the smtpSem select. Previously the semaphore was
// acquired first, so a send queued behind 8 in-flight jobs had no time bound
// on the queue wait (ctx may be Background) — an unbounded stall that broke
// the alert-retry-budget invariant.
func TestSMTPBudgetPrecedesSemaphore(t *testing.T) {
	// readSource normalizes CRLF (a Windows autocrlf checkout) — see
	// windows_service_test.go.
	s := readSource(t, "smtp.go")
	budgetIdx := strings.Index(s, "context.WithTimeout(ctx, smtpConnDeadline)")
	semIdx := strings.Index(s, "smtpSem <- struct{}{}")
	if budgetIdx < 0 || semIdx < 0 {
		t.Fatalf("budget/semaphore not found in sendSMTPWith (budget=%d sem=%d)", budgetIdx, semIdx)
	}
	if budgetIdx > semIdx {
		t.Fatalf("smtpSem is acquired before the smtpConnDeadline budget \u2014 the queue wait is unbounded (M8 #3)")
	}
}

// M8 #2: scheduleAlertRetry's backdate must go through retryJitter, so N
// sensors that fail at once do not all re-alert at the same instant (the
// zero-jitter herd).
func TestScheduleAlertRetryBackdateUsesJitter(t *testing.T) {
	s := readSource(t, "alerts_state.go")
	// Isolate the scheduleAlertRetry body. Fail-closed: a missed anchor or
	// terminator is a test failure, never a silent rest-of-file scan (the
	// retryJitter calls in the later recovery functions would satisfy it).
	body := mustFuncBody(t, s, "func (pw *ProbeWorker) scheduleAlertRetry(")
	if !strings.Contains(body, "retryJitter(alertRetryAfter)") {
		t.Fatalf("scheduleAlertRetry does not jitter its backdate \u2014 a mass failure re-alerts in lockstep (M8 #2)")
	}
}
