package main

import (
	"io"
	"strings"
	"testing"
)

type n5CountingReader struct {
	r io.Reader
	n int64
}

func (r *n5CountingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}

func TestReadPasswordLineBoundsNewlineFreeInput(t *testing.T) {
	input := strings.Repeat("x", 16384)
	cr := &n5CountingReader{r: strings.NewReader(input)}
	got, err := readPasswordLine(cr)
	if err != nil {
		t.Fatalf("readPasswordLine: %v", err)
	}
	if cr.n != 4096 {
		t.Fatalf("underlying reader supplied %d bytes, want the 4096-byte cap", cr.n)
	}
	if len(got) != 4096 || got != strings.Repeat("x", 4096) {
		t.Fatalf("returned password length = %d, want 4096", len(got))
	}

	if got, err := readPasswordLine(strings.NewReader("short\n")); err != nil || got != "short" {
		t.Fatalf("short-line control = %q, %v; want short, nil", got, err)
	}
}
