package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// nits-api item 3 pin: main.go carried TWO identical inline Usage: literals
// (the unknown-flag and unknown-command arms of dispatch) and BOTH omitted
// the `restart` and `sign` cases dispatch() handles. The fix is one shared
// cliUsage constant; this pin makes silent drift impossible:
//  1. AST arm — every string case dispatch() switches on must appear as a
//     token of the usage text (the inner switches switch on ints, so every
//     string case literal inside dispatch IS a dispatched command/flag).
//  2. Behavior arm — both unknown-input arms print the SAME usage text, and
//     it lists restart/sign: the two cases the old duplicated literals
//     omitted.
func TestUsageTextCoversEveryDispatchedCase(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var dispatchBody *ast.BlockStmt
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && fd.Name.Name == "dispatch" && fd.Body != nil {
			dispatchBody = fd.Body
			break
		}
	}
	if dispatchBody == nil {
		t.Fatal("dispatch() not found in main.go — the pin's anchor is gone (fail-closed)")
	}
	var cases []string
	ast.Inspect(dispatchBody, func(n ast.Node) bool {
		cl, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, expr := range cl.List {
			if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				cases = append(cases, strings.Trim(lit.Value, "\"`"))
			}
		}
		return true
	})
	if len(cases) < 7 {
		t.Fatalf("only %d string cases found in dispatch() — the pin's walk is broken (fail-closed)", len(cases))
	}
	inUsage := map[string]bool{}
	for _, tok := range strings.Fields(cliUsage) {
		inUsage[tok] = true
	}
	for _, c := range cases {
		if !inUsage[c] {
			t.Errorf("dispatch() handles %q but the usage text does not mention it", c)
		}
	}

	// Behavior arm: both unknown-input arms print the identical usage text.
	t.Setenv("PULSEMON_TEST_NOFATAL", "1")
	_, cmdOut := captureStderr(t, func() int { return int(dispatch([]string{"pulsemon", "bogus-command"})) })
	_, flagOut := captureStderr(t, func() int { return int(dispatch([]string{"pulsemon", "--bogus-flag"})) })
	usageOf := func(out string) string {
		i := strings.Index(out, "Usage:")
		if i < 0 {
			t.Fatalf("stderr has no Usage: section: %q", out)
		}
		return out[i:]
	}
	usageCmd, usageFlag := usageOf(cmdOut), usageOf(flagOut)
	if usageCmd != usageFlag {
		t.Error("the unknown-command and unknown-flag arms print different usage text — they must share one string")
	}
	for _, want := range []string{"restart", "sign"} {
		if !strings.Contains(usageCmd, want) {
			t.Errorf("usage text omits %q — the old duplicated literals did too", want)
		}
	}
}
