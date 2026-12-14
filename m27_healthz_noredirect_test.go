package main

// Batch-7 m27: the three localhost healthz clients (runHealthcheckHTTP,
// waitHealthyWithTimeout, waitSensorCount) run with InsecureSkipVerify
// and no CheckRedirect — a 3xx from anything answering on :443 would be
// followed up to 10 hops to arbitrary hosts with verification disabled.
// All three now return http.ErrUseLastResponse.
// History: docs/DECISIONS.md -> m-batch-20261214-m27-healthz-noredirect.

import (
	"strings"
	"testing"
)

func TestM27HealthzClientsRejectRedirects(t *testing.T) {
	srcM := readSource(t, "main.go")
	if n := strings.Count(srcM, "http.ErrUseLastResponse"); n != 1 {
		t.Errorf("main.go carries %d CheckRedirect guards, want 1 (runHealthcheckHTTP) — a healthz client without one follows redirects with verification disabled (m27)", n)
	}
	srcI := readSource(t, "update_install.go")
	if n := strings.Count(srcI, "http.ErrUseLastResponse"); n != 2 {
		t.Errorf("update_install.go carries %d CheckRedirect guards, want 2 (waitHealthyWithTimeout + waitSensorCount) (m27)", n)
	}
}