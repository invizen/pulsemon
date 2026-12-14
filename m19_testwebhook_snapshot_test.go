package main

import (
	"strings"
	"testing"
)

// m19: TestWebhook reads ONE context-carrying settings snapshot — no
// per-key context-less reads (torn pairs against a concurrent
// PUT /api/settings), no discarded smtp_host query.
// History: docs/DECISIONS.md -> m-batch-20261214-m19-testwebhook-snapshot.
func TestM19TestWebhookSnapshot(t *testing.T) {
	src := readSource(t, "alerts_transport.go")
	i := strings.Index(src, "func (pw *ProbeWorker) TestWebhook")
	if i < 0 {
		t.Fatal("TestWebhook not found")
	}
	rest := src[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j+1]
	}
	if !strings.Contains(rest, "getAllSettingsCtx(pw.db, ctx)") {
		t.Fatal("TestWebhook does not read a ctx-carrying snapshot")
	}
	if strings.Contains(rest, "getSettingErr(pw.db") {
		t.Fatal("per-key context-less read still present in TestWebhook")
	}
	if strings.Contains(rest, "getAllSettings(pw.db)") {
		t.Fatal("redundant context-less bulk read still present in TestWebhook")
	}
}
