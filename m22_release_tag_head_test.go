// m22_release_tag_head_test.go — M22 pin (source-shape: release.sh has
// no Go behavioral surface): the tag-reuse branch must verify the local
// tag points at HEAD before reusing it.
package main

import (
	"strings"
	"testing"
)

// TestReleaseTagReuseChecksHEAD (M22): reusing an existing local tag is
// safe ONLY when it points at HEAD — a fix commit after a failed publish
// would otherwise ship Linux artifacts from HEAD under a tag that
// windows-release.yml and the source tarballs resolve to the older commit.
func TestReleaseTagReuseChecksHEAD(t *testing.T) {
	sh := readSource(t, "release.sh")
	if !strings.Contains(sh, "does not point to HEAD") {
		t.Error("release.sh tag-reuse branch must verify refs/tags/$VERSION points at HEAD")
	}
	if !strings.Contains(sh, "refs/tags/$VERSION^{commit}") {
		t.Error("release.sh must dereference the tag's commit for the HEAD comparison")
	}
}
