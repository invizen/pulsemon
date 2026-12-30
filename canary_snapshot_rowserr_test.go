package main

import (
	"context"
	"errors"
	"log"
	"strings"
	"testing"
)

// canarySnapshotActive must not swallow a mid-stream rows.Err(): a
// silently truncated baseline drops sensors from the recovery digest AND
// from the dg.stillDown clear, suppressing their eventual recovery cards.
// The seam follows the warmChunkRowsErrSeam discipline (a mid-stream read
// fault is not otherwise drivable); the positive control proves the seam
// drives the branch.
// History: docs/DECISIONS.md -> canary-snapshot-rows-err

func TestCanarySnapshotRowsErrLogged(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	fcSensor(t, db, "c1", "sensor-one", "active")

	calls := 0
	canarySnapshotRowsErrSeam = func() error {
		calls++
		return errors.New("injected: mid-stream fault")
	}
	t.Cleanup(func() { canarySnapshotRowsErrSeam = nil })

	var lines []string
	old := log.Writer()
	log.SetOutput(&logWriter{add: func(l string) { lines = append(lines, l) }})
	t.Cleanup(func() { log.SetOutput(old) })

	out := pw.canarySnapshotActive(context.Background())
	if calls != 1 {
		t.Fatalf("seam calls = %d, want 1", calls)
	}
	found := false
	for _, l := range lines {
		if strings.Contains(l, "active-sensor snapshot interrupted") {
			found = true
		}
	}
	if !found {
		t.Fatal("rows.Err() interruption not logged")
	}
	if len(out) != 1 || out[0].id != "c1" {
		t.Fatalf("baseline = %v, want the rows read before the fault", out)
	}
}

func TestCanarySnapshotChecksRowsErr(t *testing.T) {
	src := readSource(t, "canary.go")
	i := strings.Index(src, "func (pw *ProbeWorker) canarySnapshotActive(")
	if i < 0 {
		t.Fatal("canarySnapshotActive not found")
	}
	rest := src[i:]
	body := rest
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		body = rest[:j+1]
	}
	if !strings.Contains(body, "rows.Err()") {
		t.Error("canarySnapshotActive does not check rows.Err()")
	}
}
