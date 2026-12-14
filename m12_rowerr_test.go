package main

import (
	"strings"
	"testing"
)

// m12: the warmStats publish existence re-check fails OPEN on a
// mid-scan cursor error (rows.Err), symmetric with its query-error path
// — silently stopping would discard warmed 24h series for every
// remaining live sensor in the chunk.
// History: docs/DECISIONS.md -> m-batch-20261214-m12-rowerr-failopen.
func TestM12RowErrFailOpenShape(t *testing.T) {
	src := readSource(t, "stats.go")
	i := strings.Index(src, "rerr := rows.Err()")
	if i < 0 {
		t.Fatal("publish re-check never inspects rows.Err()")
	}
	rest := src[i:]
	if !strings.Contains(rest, "aliveAll = true") {
		t.Fatal("cursor error does not fail open (no aliveAll = true)")
	}
	if !strings.Contains(rest, "ctx.Err() == nil") {
		t.Fatal("cursor-error check not gated on a live ctx")
	}
}
