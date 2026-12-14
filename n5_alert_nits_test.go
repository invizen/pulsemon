package main

import (
	"strings"
	"testing"
)

// Review n5: six alerting/SMTP edge cleanups — unbounded SMTP port, an
// unreachable tls_mode default arm, a hardcoded DNS timeout, a double
// timestamp parse on the re-alert cache miss, an unused arm parameter,
// and eagerly formatted provider bodies.
// History: docs/DECISIONS.md -> n-batch-20261214-n5-alert-nits

func TestN5SMTPPortUpperBound(t *testing.T) {
	get := func(k string) (string, error) {
		switch k {
		case "smtp_port":
			return "70000", nil // above the TCP ceiling: must fall back
		default:
			return "", nil
		}
	}
	cfg, err := smtpConfigFromGet(get)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 587 {
		t.Errorf("smtp port 70000 -> %d, want the 587 fallback (the upper bound must hold)", cfg.Port)
	}
	get2 := func(k string) (string, error) {
		if k == "smtp_port" {
			return "465", nil
		}
		return "", nil
	}
	cfg2, err := smtpConfigFromGet(get2)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Port != 465 {
		t.Errorf("smtp port 465 -> %d, want 465 (positive control)", cfg2.Port)
	}
}

func TestN5AlertNits(t *testing.T) {
	smtp := readSource(t, "smtp.go")
	if strings.Contains(smtp, "errSMTPPermanentConfig, cfg.TLS") {
		t.Error("smtp.go still carries the unreachable tls_mode default arm in sendSMTPWith (n5)")
	}
	if !strings.Contains(smtp, `smtp: unknown tls_mode %q`) {
		t.Error("smtpDial's fail-closed backstop for an out-of-domain tls_mode is gone (n5)")
	}

	wh := readSource(t, "webhook.go")
	if !strings.Contains(wh, "context.WithTimeout(ctx, webhookLookupTimeout)") {
		t.Error("validateSMTPHost no longer rides webhookLookupTimeout (n5)")
	}

	as := readSource(t, "alerts_state.go")
	if strings.Contains(as, "lastTs") {
		t.Error("maybeRealert still carries the raw last_ts text — the miss path must parse once (n5)")
	}
	if n := strings.Count(as, "parseTSForRealert("); n != 2 {
		t.Errorf("alerts_state.go calls parseTSForRealert %d times, want 2 (definition + the single miss-path parse) (n5)", n)
	}

	st := readSource(t, "alerts_storm.go")
	if strings.Contains(st, "armStormFlushLocked(dir stormDir, now time.Time)") {
		t.Error("armStormFlushLocked still takes the unused now parameter (n5)")
	}
	if !strings.Contains(st, "func (pw *ProbeWorker) armStormFlushLocked(dir stormDir)") {
		t.Error("armStormFlushLocked signature changed unexpectedly (n5)")
	}
	// Provider bodies format lazily, inside each provider's goroutine:
	// each formatter appears exactly once (the positive control for
	// "not pre-computed before the dests loop").
	if n := strings.Count(st, "stormSummaryMarkdown(entries, googleChatMax"); n != 1 {
		t.Errorf("google_chat summary formatted %d times, want 1 (lazy, in-case) (n5)", n)
	}
	if n := strings.Count(st, "stormSummaryMarkdown(entries, discordContentMax"); n != 1 {
		t.Errorf("discord summary formatted %d times, want 1 (lazy, in-case) (n5)", n)
	}
	if n := strings.Count(st, "stormSummaryPlain(entries, 0, dir)"); n != 1 {
		t.Errorf("smtp summary formatted %d times, want 1 (lazy, in-case) (n5)", n)
	}
}