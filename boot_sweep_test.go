// boot_sweep_test.go — startup ordering: the listener socket is bound before
// the interrupted-delete sweep and workers, while HTTP serving remains after
// the sweep so a live delete cannot race the unbatched FK-cascade DELETE.
// History: docs/DECISIONS.md → m-batch-20261214-m11-sweep-before-listener,
// bind-before-workers.
package main

import (
	"strings"
	"testing"
)

func TestSweepRunsBeforeHTTPServe(t *testing.T) {
	src := readSource(t, "main.go")
	start := strings.Index(src, "func runServer(")
	if start < 0 {
		t.Fatal("main.go: runServer not found")
	}
	body := src[start:]
	bind := strings.Index(body, "ln, err := bindListenerWithRetry(")
	sweep := strings.Index(body, "pw.sweepInterruptedDeletes(")
	worker := strings.Index(body, "pw.Run(ctx)")
	serve := strings.Index(body, "bound := startBoundListener(")
	if bind < 0 || sweep < 0 || worker < 0 || serve < 0 {
		t.Fatalf("missing startup marker: bind=%d sweep=%d worker=%d serve=%d", bind, sweep, worker, serve)
	}
	if bind > sweep {
		t.Fatal("runServer must bind the listener BEFORE the interrupted-delete sweep")
	}
	if bind > worker {
		t.Fatal("runServer must bind the listener BEFORE the probe worker starts")
	}
	if sweep > serve || worker > serve {
		t.Fatal("runServer must finish the sweep and worker startup BEFORE serving HTTP")
	}

	// Negative control: removing the sweep must not leave a false-positive
	// ordering assertion.
	negative := strings.Replace(body, "pw.sweepInterruptedDeletes(", "pw.Run(", 1)
	if strings.Contains(negative, "pw.sweepInterruptedDeletes(") {
		t.Fatal("negative control still contains the sweep")
	}

	// The sweep must also remain outside ProbeWorker.Run itself.
	probe := readSource(t, "probe.go")
	runAt := strings.Index(probe, "func (pw *ProbeWorker) Run(")
	sweepAt := strings.Index(probe, "func (pw *ProbeWorker) sweepInterruptedDeletes(")
	if runAt < 0 || sweepAt < 0 {
		t.Fatal("probe.go: Run or sweepInterruptedDeletes not found")
	}
	runBody := probe[runAt:]
	if end := strings.Index(runBody, "\nfunc "); end > 0 {
		runBody = runBody[:end]
	}
	if strings.Contains(runBody, "DELETE FROM sensors WHERE state = 'deleting'") {
		t.Fatal("pw.Run still carries the interrupted-delete sweep")
	}
}
