package main

// Pins for finding N1's dead-weight removals: the vestigial serve
// goroutine+channel wrappers in main.go (equivalent to returning
// srv.Serve directly), the duplicated restart-helper spawn shape in
// listener_linux.go (now one builder), and the two dead symbols whose
// replacements carry the live contracts — AuthState.CookieRenewalDue
// (SessionUserAndRenewal does the job; the duplicate had already drifted:
// it stamped cookieIssued and skipped the max-age gate) and
// Store.DeleteTag (DeleteTagReturning is the production path). The
// behavioral coverage moved WITH the symbols: cookie_secure_test.go,
// session_cookie_slide_test.go and api_context_test.go now ride the
// replacements.

import (
	"strings"
	"testing"
)

func TestMainGoServeWrappersRemoved(t *testing.T) {
	src := readSource(t, "main.go")
	if strings.Contains(src, "errCh := make(chan error, 1)") {
		t.Fatal("main.go still carries the vestigial serve goroutine+channel wrapper (N1)")
	}
	if !strings.Contains(src, "return srv.Serve(ln)") {
		t.Fatal("the non-TLS serve path does not return srv.Serve(ln) directly (N1)")
	}
	if !strings.Contains(src, `return srv.ServeTLS(ln, "", "")`) {
		t.Fatal("the TLS serve path does not return srv.ServeTLS directly (N1)")
	}
}

func TestRestartHelperSpawnShapeShared(t *testing.T) {
	src := readSource(t, "listener_linux.go")
	if !strings.Contains(src, "func newRestartHelperCmd() *exec.Cmd") {
		t.Fatal("the shared restart-helper command builder is missing (N1)")
	}
	// Builder definition + startRestartHelper + requestRestart call sites.
	if n := strings.Count(src, "newRestartHelperCmd()"); n < 3 {
		t.Fatalf("newRestartHelperCmd appears %d times, want >= 3 (definition + two callers)", n)
	}
	if strings.Contains(src, `strings.HasPrefix(kv, "SYSTEMD_EXEC_PID=")`) {
		t.Fatal("requestRestart still inlines the SYSTEMD_EXEC_PID env filter (N1)")
	}
}

func TestDeadAuthAndStoreSymbolsRemoved(t *testing.T) {
	as := readSource(t, "auth_session.go")
	if strings.Contains(as, "func (a *AuthState) CookieRenewalDue") {
		t.Fatal("the dead CookieRenewalDue duplicate is back — SessionUserAndRenewal is the single source (N1)")
	}
	if !strings.Contains(as, "func (a *AuthState) SessionUserAndRenewal") {
		t.Fatal("SessionUserAndRenewal is missing from auth_session.go")
	}
	src := readSource(t, "internal/store/store.go")
	if strings.Contains(src, "func (db *Store) DeleteTag(ctx") {
		t.Fatal("the dead DeleteTag duplicate is back — DeleteTagReturning is the single source (N1)")
	}
	if !strings.Contains(src, "func (db *Store) DeleteTagReturning(ctx") {
		t.Fatal("DeleteTagReturning is missing from store.go")
	}
}
