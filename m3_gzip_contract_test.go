// m3_gzip_contract_test.go — M3 pins: gzipResponseWriter obeys the
// io.Writer contract on bodyless statuses (ErrBodyNotAllowed, not
// (0, nil)), a zero-length write commits nothing, and Flush before any
// body write does not commit Content-Encoding: gzip.
package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestM3BypassWriteRejectsBody(t *testing.T) {
	g := &gzipResponseWriter{ResponseWriter: httptest.NewRecorder(), bypass: true}
	n, err := g.Write([]byte("x"))
	if err != http.ErrBodyNotAllowed || n != 0 {
		t.Fatalf("bypass Write = (%d, %v), want (0, http.ErrBodyNotAllowed) — (0, nil) claims 'all written' and stalls io.Copy loops", n, err)
	}
}

func TestM3ZeroLengthWriteCommitsNothing(t *testing.T) {
	rec := httptest.NewRecorder()
	g := &gzipResponseWriter{ResponseWriter: rec}
	if n, err := g.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if g.gz != nil {
		t.Fatal("zero-length write borrowed the gzip writer")
	}
	if rec.Header().Get("Content-Encoding") != "" {
		t.Fatal("zero-length write committed Content-Encoding before any body byte")
	}
}

func TestM3FlushBeforeBodyCommitsNothing(t *testing.T) {
	rec := httptest.NewRecorder()
	g := &gzipResponseWriter{ResponseWriter: rec}
	g.Flush()
	if rec.Header().Get("Content-Encoding") != "" {
		t.Fatal("Flush before any body write committed Content-Encoding: gzip and borrowed the ~800 KB writer")
	}
	if g.gz != nil {
		t.Fatal("Flush before any body write created the gzip writer")
	}
}
