package main

import (
	"strings"
	"testing"
)

// Review n6: updater/script cleanups — an unused scratch dir and a stale
// signature comment in release.sh, a double hash and mismatched usage
// text in the signer, an ignored executable-resolution error in the
// restart helper, and a .prev restore that could resurrect an unrelated
// stale copy when dst never existed.
// History: docs/DECISIONS.md -> n-batch-20261214-n6-updater-nits

func TestN6ReleaseScriptNits(t *testing.T) {
	sh := readSource(t, "release.sh")
	// The unused scratch-dir pair is gone (paraphrased: the pin's absence
	// token must not appear in this file's own comments).
	if strings.Contains(sh, `mktemp -d`) {
		t.Error("release.sh still creates an unused scratch dir (n6)")
	}
	if !strings.Contains(sh, "MANIFEST message") {
		t.Error("release.sh's signature comment still describes raw-bytes signing (n6)")
	}
}

func TestN6SignerNits(t *testing.T) {
	src := readSource(t, "update.go")
	// One hash of the release binary feeds both the manifest and the
	// printed digest (the verify path keeps its own).
	if n := strings.Count(src, "sha256.Sum256(binBytes)"); n != 2 {
		t.Errorf("update.go hashes binBytes %d times, want 2 (release + verify paths) (n6)", n)
	}
	// Both usage lines agree with the 4-arg release check.
	want := "release <file> <keyfile> <tag> <asset-name>|verify <file> [tag asset-name]"
	if n := strings.Count(src, want); n != 2 {
		t.Errorf("update.go has %d usage lines in the 4-arg form, want 2 (n6)", n)
	}
}

func TestN6RestartHelperReturnsExeError(t *testing.T) {
	src := readSource(t, "listener_linux.go")
	if !strings.Contains(src, "exe, err := os.Executable()") ||
		!strings.Contains(src, "return nil, fmt.Errorf(\"restart helper: resolve own executable: %w\", err)") {
		t.Error("newRestartHelperCmd still swallows the executable-resolution error (n6)")
	}
}

func TestN6InstallBinaryHadDstGuard(t *testing.T) {
	src := readSource(t, "update_install.go")
	if !strings.Contains(src, "hadDst := true") || !strings.Contains(src, "hadDst = false") {
		t.Fatal("installBinary no longer tracks whether dst existed before the swap (n6)")
	}
	// The restore must sit behind the hadDst guard.
	i := strings.Index(src, "if hadDst {")
	j := strings.Index(src, "os.Rename(prev, dst)")
	if i < 0 || j < 0 || j < i {
		t.Error("the .prev restore is not guarded by hadDst — a stale copy can resurrect over a never-installed dst (n6)")
	}
}