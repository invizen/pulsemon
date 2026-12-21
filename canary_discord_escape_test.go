package main

import (
	"strings"
	"testing"
)

func TestCanaryDigestMarkdownDiscordEscapesSpoilersWithoutChangingGoogleChat(t *testing.T) {
	raw := "||@everyone|| _x_"
	dg := canaryDigest{stillDown: []canarySensorRef{{name: raw}}}

	discord := canaryDigestMarkdown(dg, true)
	wantDiscord := "\\|\\|@\u200beveryone\\|\\| \\_x\\_"
	if !strings.Contains(discord, wantDiscord) {
		t.Fatalf("Discord digest did not escape spoiler pipes and Markdown while neutralizing mentions:\n got: %q\nwant substring: %q", discord, wantDiscord)
	}

	google := canaryDigestMarkdown(dg, false)
	if !strings.Contains(google, "||@everyone||") {
		t.Fatalf("Google Chat digest must keep literal spoiler pipes and mention text: %q", google)
	}
	if strings.Contains(google, "\\|") {
		t.Fatalf("Google Chat digest must not use Discord-only pipe escaping: %q", google)
	}
}
