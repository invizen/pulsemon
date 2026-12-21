package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// m16-update-deadline-windows-errno: the entry write deadline must cover the
// fetch/download/verify/install failure path, and Windows lock errors must
// retain the restart-pending contract instead of becoming a generic 500.
type m16DeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (r *m16DeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadline = deadline
	return nil
}

func TestM16UpdateDeadlineEntryBudget(t *testing.T) {
	// GET returns before any Server field is touched, so a nil-field Server
	// is sufficient and keeps this pin independent of update network seams.
	srv := &Server{}
	rec := &m16DeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	srv.handleUpdate(rec, httptest.NewRequest(http.MethodGet, "/api/update", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if rec.deadline.IsZero() {
		t.Fatal("handleUpdate did not set a write deadline")
	}
	if remaining := rec.deadline.Sub(before); remaining < 200*time.Second {
		t.Fatalf("entry write deadline = %v, want at least 200s for slow update failure responses", remaining)
	}
}

func TestM16WindowsLockedPrevErrnoMapping(t *testing.T) {
	// The locked-image behavior is Windows-only. This source pin covers both
	// errno paths; the remote gate also runs Windows vet and build.
	w := readSource(t, "update_windows.go")
	for _, errno := range []string{
		"errors.Is(rerr, windows.ERROR_SHARING_VIOLATION)",
		"errors.Is(rerr, windows.ERROR_USER_MAPPED_FILE)",
	} {
		if !strings.Contains(w, errno) {
			t.Errorf("backupBinary must map %s to errUpdateRestartPending", errno)
		}
	}
}
