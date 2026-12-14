// boot_sweep_test.go — M11 ordering pin: the interrupted-delete sweep
// runs in runServer BEFORE startListener binds, so the unbatched
// FK-cascade DELETE can never race a live DELETE /api/sensors/{id}.
package main

import (
	"strings"
	"testing"
)

func TestSweepRunsBeforeListenerBinds(t *testing.T) {
	src := readSource(t, "main.go")
	sweep := strings.Index(src, "pw.sweepInterruptedDeletes(")
	listen := strings.Index(src, "bound := startListener(")
	if sweep < 0 {
		t.Fatal("main.go: runServer does not call pw.sweepInterruptedDeletes")
	}
	if listen < 0 {
		t.Fatal("main.go: startListener call not found (pin anchor drifted)")
	}
	if sweep > listen {
		t.Fatal("runServer must sweep interrupted deletes BEFORE startListener binds — the sweep would race live sensor deletes")
	}
	// Negative control: pw.Run must NOT carry the sweep anymore (it ran
	// concurrently with the HTTP server — the original defect).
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
		t.Fatal("pw.Run still carries the interrupted-delete sweep — it races the live HTTP server")
	}
}
