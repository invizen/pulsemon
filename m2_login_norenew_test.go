// m2_login_norenew_test.go — M2 pins (source-shape: the session-renewal
// race has no cheap in-process seam): /api/auth/login is on the noRenew
// list, and handleAuthLogin drops every prior carried session token after
// CreateSession succeeds.
package main

import (
	"strings"
	"testing"
)

func TestM2LoginIsNoRenew(t *testing.T) {
	src := readSource(t, "api_middleware.go")
	i := strings.Index(src, "noRenew := r.URL.Path ==")
	if i < 0 {
		t.Fatal("noRenew list not found (pin anchor drifted)")
	}
	window := src[i : i+300]
	if !strings.Contains(window, `"/api/auth/login"`) {
		t.Fatal("/api/auth/login missing from noRenew — a renewal Set-Cookie for the old token ships ahead of the new one")
	}
}

func TestM2LoginDropsPriorSessions(t *testing.T) {
	src := readSource(t, "auth_handlers.go")
	i := strings.Index(src, "func (s *Server) handleAuthLogin(")
	if i < 0 {
		t.Fatal("handleAuthLogin not found (pin anchor drifted)")
	}
	end := strings.Index(src[i:], "\nfunc ")
	body := src[i : i+end]
	j := strings.Index(body, "s.auth.loginSuccess")
	k := strings.Index(body, "s.setAuthCookie")
	if j < 0 || k < 0 || j > k {
		t.Fatal("handleAuthLogin anchors drifted")
	}
	mid := body[j:k]
	if !strings.Contains(mid, "sessionCookieValues(r)") || !strings.Contains(mid, "DropSession(") {
		t.Fatal("handleAuthLogin does not drop prior session tokens — the aged cookie keeps working and the old session is never revoked")
	}
}
