package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// m10 pins: the Markdown alert paths percent-encode the provider-markup
// characters in the target (< > | [ ] *), and every webhook card fits its
// provider's rune cap. validURL accepts all six characters in the URL path
// (probe-verified 2026-12-05, 2048-byte ceiling), so the render path is the
// gate. Telegram keeps alertTarget + html.EscapeString (its pins require the
// raw <b> escaped as markup, not percent-encoded); SMTP stays plain.
// History: docs/DECISIONS.md → m10-target-markup-caps

func TestAlertDisplayTargetEncodesMarkup(t *testing.T) {
	got := alertDisplayTarget("https://host/<users/all>|[x](y)*")
	for _, raw := range []string{"<", ">", "|", "[", "]", "*"} {
		if strings.Contains(got, raw) {
			t.Errorf("alertDisplayTarget left a raw %q: %q", raw, got)
		}
	}
	for _, want := range []string{"%3Cusers/all%3E", "%7C", "%5Bx%5D", "%2A"} {
		if !strings.Contains(got, want) {
			t.Errorf("alertDisplayTarget missing %q: %q", want, got)
		}
	}
	// Controls: ordinary URL characters pass through untouched (the query is
	// stripped by the alertTarget composition, _ ~ . - are kept), and the
	// credential strip still applies.
	if c := alertDisplayTarget("https://nas.lan/health~check_a-b.c?x=1"); c != "https://nas.lan/health~check_a-b.c" {
		t.Errorf("ordinary target altered (want query stripped, _ ~ . - kept): %q", c)
	}
	if c := alertDisplayTarget("https://admin:secret@host/<b>"); c != "https://host/%3Cb%3E" {
		t.Errorf("credential strip + encode: want https://host/%%3Cb%%3E, got %q", c)
	}
}

func TestCardsEncodeTargetMarkup(t *testing.T) {
	target := "https://host/<users/all>[x](y)"
	// Google Chat card + re-alert (cardFor / cardForRe) — the finding's
	// uncited-verbatim site: <users/all> is a Google Chat mass mention.
	for _, card := range []string{
		cardFor("up", "error", "s1", target, 0),
		cardForRe("error", "s1", target, 0),
	} {
		if strings.Contains(card, "<users/all>") || strings.Contains(card, "[x](y)") {
			t.Errorf("google_chat card carries raw markup from the target: %q", card)
		}
		if !strings.Contains(card, "%3Cusers/all%3E") || !strings.Contains(card, "%5Bx%5D") {
			t.Errorf("google_chat card missing encoded target: %q", card)
		}
		if !strings.Contains(card, "State") || !strings.Contains(card, "s1") {
			t.Errorf("google_chat card lost the state/sensor lines: %q", card)
		}
	}
	// Discord card + re-alert.
	for _, card := range []string{
		discordCard("up", "error", "s1", target, 0),
		discordCardRe("error", "s1", target, 0),
	} {
		if strings.Contains(card, "<users/all>") || strings.Contains(card, "[x](y)") {
			t.Errorf("discord card carries raw markup from the target: %q", card)
		}
		if !strings.Contains(card, "%3Cusers/all%3E") {
			t.Errorf("discord card missing encoded target: %q", card)
		}
	}
	// Storm summary (Markdown) — the finding's second location.
	entries := []stormEntry{{id: "a", name: "s1", target: target, oldState: "up", state: "error"}}
	md := stormSummaryMarkdown(entries, googleChatMax, stormDirOutage, false)
	if strings.Contains(md, "<users/all>") || strings.Contains(md, "[x](y)") {
		t.Errorf("storm markdown carries raw markup from the target: %q", md)
	}
	if !strings.Contains(md, "%3Cusers/all%3E") {
		t.Errorf("storm markdown missing encoded target: %q", md)
	}
}

func TestCardsFitProviderCaps(t *testing.T) {
	long := "https://host/" + strings.Repeat("a", 2035)  // 2048 bytes — validURL's ceiling
	stars := "https://host/" + strings.Repeat("*", 2035) // encodes 3x past every cap
	amps := "https://host/" + strings.Repeat("&", 2035)  // telegram's escape expands 5x

	cases := []struct {
		name string
		card string
		cap  int
	}{
		{"google_chat plain-long", cardFor("up", "error", "s1", long, 0), googleChatMax},
		{"google_chat stars", cardFor("up", "error", "s1", stars, 0), googleChatMax},
		{"google_chat_re stars", cardForRe("error", "s1", stars, 0), googleChatMax},
		{"discord plain-long", discordCard("up", "error", "s1", long, 0), discordContentMax},
		{"discord stars", discordCard("up", "error", "s1", stars, 0), discordContentMax},
		{"discord_re plain-long", discordCardRe("error", "s1", long, 0), discordContentMax},
		{"telegram ampersands", telegramCard("up", "error", "s1", amps, 0), telegramTextMax},
		{"telegram_re ampersands", telegramCardRe("error", "s1", amps, 0), telegramTextMax},
	}
	for _, c := range cases {
		if n := utf8.RuneCountInString(c.card); n > c.cap {
			t.Errorf("%s: card is %d runes, cap %d", c.name, n, c.cap)
		}
		// The truncation hits the TARGET: the sensor and state lines survive.
		if !strings.Contains(c.card, "s1") || !strings.Contains(c.card, "State") {
			t.Errorf("%s: truncated card lost the sensor/state lines: %q", c.name, c.card)
		}
	}
	// Controls: an ordinary target is NOT truncated — the card carries it
	// whole, with no ellipsis (the pins cannot pass by truncating everything).
	short := "https://nas.lan/health"
	if c := discordCard("up", "error", "s1", short, 0); !strings.Contains(c, short) || strings.Contains(c, "…") {
		t.Errorf("ordinary target was truncated or ellipsized: %q", c)
	}
	// And the over-cap cards actually ellipsize (the truncation happened,
	// not a vacuous fit).
	if c := discordCard("up", "error", "s1", long, 0); !strings.Contains(c, "…") {
		t.Errorf("discord card with a 2048-byte target should be truncated with an ellipsis: %q", c)
	}
}
