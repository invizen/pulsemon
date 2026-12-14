// m5_maxbytes_test.go — M5 pin: valid JSON followed by >1 MiB of
// trailing data must surface as 413 (via *http.MaxBytesError), not a
// generic 400 "trailing data" wrap; ordinary trailing garbage stays 400.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestM5TrailingDataOverLimitIs413(t *testing.T) {
	// Whitespace trailing data keeps the scanner on the READ path (a
	// syntax-bad byte would 400 before the limit is reached) — exactly
	// the finding's case: valid JSON + >1 MiB of trailing data.
	body := `{"a":1}` + strings.Repeat(" ", 5000)
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	mlr := http.MaxBytesReader(nil, r.Body, 1024)
	var v map[string]any
	dec := json.NewDecoder(mlr)
	err := decodeJSONBody(dec, &v)
	if err == nil {
		t.Fatal("decodeJSONBody accepted >1 MiB of trailing data")
	}
	code, _ := requestBodyErr(err)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("requestBodyErr = %d, want 413 — the *http.MaxBytesError was wrapped into a generic 400", code)
	}
}

func TestM5TrailingGarbageStays400(t *testing.T) {
	body := `{"a":1} garbage`
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	var v map[string]any
	dec := json.NewDecoder(r.Body)
	err := decodeJSONBody(dec, &v)
	if err == nil {
		t.Fatal("decodeJSONBody accepted trailing garbage")
	}
	code, _ := requestBodyErr(err)
	if code != http.StatusBadRequest {
		t.Fatalf("requestBodyErr = %d, want 400 for ordinary trailing garbage", code)
	}
	if errors.Is(err, io.EOF) {
		t.Fatal("trailing-garbage error must not be io.EOF")
	}
}
