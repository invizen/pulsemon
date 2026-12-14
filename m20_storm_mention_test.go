package main

import (
	"strings"
	"testing"
)

// m20: the storm summary mention neutralizer (\u200b insertion) applies
// to DISCORD ONLY — on Google Chat it corrupts copy-pasteable URLs
// containing @here/@everyone (the single Google Chat card omits it).
// History: docs/DECISIONS.md -> m-batch-20261214-m20-storm-mention-scope.
func TestM20StormMentionScope(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "db@here", target: "https://host/x", oldState: "up", state: "error"},
	}
	chat := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	if strings.Contains(chat, "\u200b") {
		t.Fatal("Google Chat storm summary carries \\u200b mention neutralization")
	}
	if !strings.Contains(chat, "db@here") {
		t.Fatal("Google Chat summary lost the name")
	}
	discord := stormSummaryMarkdown(entries, 0, stormDirOutage, true)
	if !strings.Contains(discord, "\u200b") {
		t.Fatal("Discord storm summary missing mention neutralization")
	}
}
