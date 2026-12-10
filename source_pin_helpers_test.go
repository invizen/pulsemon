package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// topLevelDeclRe matches a column-0 Go declaration keyword (gofmt'd source).
var topLevelDeclRe = regexp.MustCompile(`\n(func|type|var|const)\b`)

// funcBodyFailClosed returns the text of the top-level Go function whose
// signature starts with sig: from sig to the first column-0 closing brace
// ("\n}\n"). It FAILS CLOSED: a missing signature, a missing terminator, or
// an empty slice is an error — never "the rest of the file". The old
// `if end := Index(body, "\n}\n"); end > 0 { body = body[:end] }` idiom
// silently kept the whole remaining file when the terminator missed (e.g.
// an unnormalized CRLF checkout), so a Contains check could pass on text
// from a LATER function. Feed it readSource output (CRLF-normalized). It also
// rejects a body that spills into the next column-0 declaration (this
// function's own terminator missed and the next function's end matched).
func funcBodyFailClosed(src, sig string) (string, error) {
	i := strings.Index(src, sig)
	if i < 0 {
		return "", fmt.Errorf("signature %q not found", sig)
	}
	j := strings.Index(src[i:], "\n}\n")
	if j <= 0 {
		return "", fmt.Errorf("end of %q (\"\\n}\\n\") not found — refusing to scan the rest of the file", sig)
	}
	body := src[i : i+j]
	if strings.TrimSpace(body) == "" {
		return "", fmt.Errorf("empty body for %q", sig)
	}
	// Spill guard: if THIS function's closing brace is not at column 0
	// (e.g. "} " with trailing junk), "\n}\n" matches the NEXT function's end
	// and the slice swallows a later declaration — the same fail-open as a
	// missed trim, one function wider.
	if topLevelDeclRe.MatchString(body[len(sig):]) {
		return "", fmt.Errorf("%q: body spills into the next top-level declaration — own terminator missed", sig)
	}
	return body, nil
}

// mustFuncBody is funcBodyFailClosed with t.Fatal on any miss.
func mustFuncBody(t *testing.T, src, sig string) string {
	t.Helper()
	body, err := funcBodyFailClosed(src, sig)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// TestFuncBodyFailClosed pins the helper itself: it isolates exactly one
// function, and every miss is an error rather than a rest-of-file slice.
func TestFuncBodyFailClosed(t *testing.T) {
	lf := "package p\n\nfunc a() {\n\tx()\n}\n\nfunc b() {\n\ty()\n}\n"

	body, err := funcBodyFailClosed(lf, "func a(")
	if err != nil {
		t.Fatalf("LF source: %v", err)
	}
	if !strings.Contains(body, "x()") || strings.Contains(body, "y()") {
		t.Fatalf("body of a() must hold x() and NOT b()'s y(); got %q", body)
	}

	// Unnormalized CRLF: the terminator is "\r\n}\r\n", so "\n}\n" misses.
	// Must be an error, not the whole rest of the file.
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	if got, err := funcBodyFailClosed(crlf, "func a("); err == nil {
		t.Fatalf("CRLF source must fail closed, got body %q", got)
	}
	// ...and the readSource-style normalization makes it work again.
	if _, err := funcBodyFailClosed(strings.ReplaceAll(crlf, "\r\n", "\n"), "func a("); err != nil {
		t.Fatalf("normalized CRLF source: %v", err)
	}

	// This function's own closing brace missed (trailing space): the next
	// "\n}\n" belongs to b(). Must be an error, not a body that includes b().
	spill := strings.Replace(lf, "\tx()\n}\n", "\tx()\n} \n", 1)
	if got, err := funcBodyFailClosed(spill, "func a("); err == nil {
		t.Fatalf("own-terminator miss must fail closed, got body %q", got)
	}
	// ...also when the next declaration is a type, not a func (the
	// ActiveSensorIDs → SensorKey shape).
	spillType := "package p\n\nfunc a() {\n\tx()\n} \n\ntype T struct {\n\tF int\n}\n"
	if got, err := funcBodyFailClosed(spillType, "func a("); err == nil {
		t.Fatalf("own-terminator miss before a type decl must fail closed, got %q", got)
	}

	if _, err := funcBodyFailClosed(lf, "func missing("); err == nil {
		t.Fatal("missing signature must be an error")
	}
	// No terminator at all (truncated file).
	if _, err := funcBodyFailClosed("func a() {\n\tx()\n", "func a("); err == nil {
		t.Fatal("missing terminator must be an error")
	}
}
