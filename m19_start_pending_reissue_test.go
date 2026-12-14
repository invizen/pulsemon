// m19_start_pending_reissue_test.go — M19 pin (source-shape: the stop
// loop is Windows-only and has no Linux behavioral surface — same
// treatment as the .iss / workflow pins). The 60s stop loop must
// RE-ISSUE ControlService(Stop) once the service reaches RUNNING:
// a stop requested during SERVICE_START_PENDING answered 1061 without
// queueing, so the old loop polled a service that was never told to
// stop and timed out.
package main

import (
	"strings"
	"testing"
)

func TestWindowsStopLoopReissuesOnRunning(t *testing.T) {
	src := readSource(t, "update_windows.go")
	runAt := strings.Index(src, "var stopWindowsServiceFn")
	if runAt < 0 {
		t.Fatal("stopWindowsServiceFn not found (pin anchor drifted)")
	}
	body := src[runAt:]
	if end := strings.Index(body, "\nfunc "); end > 0 {
		body = body[:end]
	}
	if !strings.Contains(body, "st.CurrentState == windows.SERVICE_RUNNING") {
		t.Fatal("the stop loop does not re-issue ControlService(Stop) on SERVICE_RUNNING — a stop requested during START_PENDING is never queued and the loop times out at 60s")
	}
	// The re-issue must sit INSIDE the polling loop (after QueryServiceStatus).
	q := strings.Index(body, "windows.QueryServiceStatus")
	r := strings.Index(body, "st.CurrentState == windows.SERVICE_RUNNING")
	if q < 0 || r < 0 || r < q {
		t.Fatal("the RUNNING re-issue must follow the QueryServiceStatus poll")
	}
}
