package main

// Batch-7 m33: release.sh's ELF check accepted EITHER architecture's
// magic for BOTH builds (an amd64 artifact passed the arm64 leg), and a
// missing RELEASE_NOTES.md only failed `gh release create` AFTER the tag
// push had already triggered windows-release.yml. The check is now
// per-architecture and the notes file is asserted before tag/push.
// History: docs/DECISIONS.md -> m-batch-20261214-m33-relnotes-first.

import (
	"strings"
	"testing"
)

func TestM33ReleaseGates(t *testing.T) {
	src := readSource(t, "release.sh")
	iAssert := strings.Index(src, "[[ -s RELEASE_NOTES.md ]]")
	iTag := strings.Index(src, "git tag -a")
	iPush := strings.Index(src, `git push origin "$VERSION"`)
	if iAssert < 0 {
		t.Error("RELEASE_NOTES.md assert not found — a missing notes file would fail AFTER the tag push (m33)")
	}
	if iTag < 0 || iPush < 0 {
		t.Fatal("tag/push anchors not found — update this pin")
	}
	if iAssert > iTag || iAssert > iPush {
		t.Errorf("assert@%d runs after tag@%d/push@%d — it must gate both (m33)", iAssert, iTag, iPush)
	}
	// Per-architecture ELF check: the old either/or accepted the wrong
	// architecture's magic for either build.
	if strings.Contains(src, `ARM aarch64\|x86-64`) {
		t.Error("the either/or ELF check is back — an amd64 artifact passes the arm64 leg (m33)")
	}
	if !strings.Contains(src, `'x86-64'`) || !strings.Contains(src, `'ARM aarch64'`) {
		t.Error("per-architecture ELF expectations not found (m33)")
	}
}