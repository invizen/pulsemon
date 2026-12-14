// m8_maint_decode_test.go — M8 pin (source-shape): maint_api.go's POST
// and PATCH go through decodeJSONBody + requestBodyErr like every other
// JSON handler — no direct dec.Decode, no raw err.Error() leak, trailing
// garbage rejected, >1 MiB surfaced as 413.
package main

import (
	"strings"
	"testing"
)

func TestM8MaintUsesSharedDecode(t *testing.T) {
	src := readSource(t, "maint_api.go")
	if strings.Contains(src, "dec.Decode(&req)") {
		t.Fatal("maint_api.go still calls dec.Decode directly — trailing garbage accepted, MaxBytesError wrapped into 400, raw err leaked")
	}
	if n := strings.Count(src, "decodeJSONBody(dec, &req)"); n != 2 {
		t.Fatalf("decodeJSONBody used %d times, want 2 (POST + PATCH)", n)
	}
	if n := strings.Count(src, "requestBodyErr(err)"); n < 2 {
		t.Fatal("maint_api.go does not map decode errors through requestBodyErr on both handlers")
	}
}
