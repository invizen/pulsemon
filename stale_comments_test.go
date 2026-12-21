package main

import (
	"strings"
	"testing"
)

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
