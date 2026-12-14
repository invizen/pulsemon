package main

// Batch-7 m34: the Dockerfile created /app/empty-data world-writable
// (default 0755) — a bind-mounted volume inheriting that mode lets any
// container user write the data dir. The mkdir now carries -m 0700.
// History: docs/DECISIONS.md -> m-batch-20261214-m34-dockerfile-emptydata.

import (
	"strings"
	"testing"
)

func TestM34DockerfileEmptyDataMode(t *testing.T) {
	src := readSource(t, "Dockerfile")
	if !strings.Contains(src, "RUN mkdir -m 0700 -p /app/empty-data") {
		t.Error("Dockerfile no longer creates /app/empty-data with -m 0700 (m34)")
	}
	if strings.Contains(src, "RUN mkdir -p /app/empty-data") {
		t.Error("the bare (world-writable) mkdir is back (m34)")
	}
}