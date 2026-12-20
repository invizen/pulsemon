package main

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"unicode/utf8"
)

// discordContentMax / telegramTextMax / googleChatMax are the providers'
// message-content limits (the text field, not the whole request): Discord
// 2,000 characters, Telegram sendMessage 4,096, Google Chat 4,096.
// Exceeding them is a non-retryable HTTP 400 — the provider rejects the
// WHOLE message — so an unbounded storm summary (a 50-sensor rack outage
// easily exceeds 2,000) silently dropped the operator's only outage
// alert. The formatters cap their output per provider; the overflow is
// reported as a "… and N more" footer. Vars so a test can shrink them
// without rendering 40-sensor bodies.
var (
	discordContentMax = 2000
	telegramTextMax   = 4096
	googleChatMax     = 4096
)

// truncateSummaryLines renders a storm summary: header, then one line per
// sensor, capped at maxRunes (0 = uncapped). When the next line would push
// the body over the cap, the remaining lines are replaced with a
// "… and N more" footer — the body stays under the provider's limit, so
// the post is accepted and the operator sees the outage (the first N lines
// name the sensors; the header still counts ALL of them). The cap is on
// RUNES, not bytes: the summaries are operator-facing prose and the
// provider limits are character-based.
func truncateSummaryLines(header string, lines []string, maxRunes int) string {
	var b strings.Builder
	b.WriteString(header)
	runes := utf8.RuneCountInString(header)
	shown := 0
	// when everything fits, no footer is needed — so no footer space is
	// reserved. Reserving it unconditionally (even for the last line)
	// dropped a line that fit and wrote "… and 1 more" for it.
	if maxRunes > 0 {
		total := runes
		for _, line := range lines {
			total += 1 + utf8.RuneCountInString(line)
		}
		if total <= maxRunes {
			maxRunes = 0 // fits whole: take the uncapped path
		}
	}
	// The worst-case footer (the "\n… and N more" at the FULL line count)
	// is reserved up front: without the reservation a body ending exactly
	// at maxRunes gets the footer appended on top, the "capped" output
	// exceeds the provider's limit, and the provider rejects the WHOLE
	// summary with a non-retryable HTTP 400.
	limit := maxRunes - utf8.RuneCountInString(fmt.Sprintf("\n… and %d more", len(lines)))
	for _, line := range lines {
		lineRunes := utf8.RuneCountInString(line)
		if maxRunes > 0 && runes+1+lineRunes > limit {
			fmt.Fprintf(&b, "\n… and %d more", len(lines)-shown)
			break
		}
		b.WriteString("\n")
		b.WriteString(line)
		runes += 1 + lineRunes
		shown++
	}
	return b.String()
}

// stormSummaryLine renders one entry as a readable transition for the
// non-Markdown summary paths (Telegram HTML, SMTP plain), with the same
// hygiene as the per-sensor cards: credentials stripped. Mention
// tokens are NOT neutralized here: those paths carry the name verbatim, and
// the invisible \u200b discordMentionSafe injects is pointless there and
// corrupts copy-paste in email clients / renders as tofu in non-UTF-8
// readers. The Markdown path (stormSummaryMarkdown)
// builds its own line so it can escape the name without escaping the URL
// target
func stormSummaryLine(e stormEntry, dir stormDir) string {
	target := capStormTarget(alertTarget(e.target))
	if dir == stormDirRealert {
		// A re-alert entry has no transition to show (oldState ==
		// state): render "still <state> (re-alert)" like the per-sensor
		// re-alert cards, not a bogus "error → error" line.
		return fmt.Sprintf("%s: still %s (re-alert) (%s)", e.name, e.state, target)
	}
	return fmt.Sprintf("%s: %s → %s (%s)", e.name, e.oldState, e.state, target)
}

// stormLineTargetMax caps the target shown on ONE storm-summary line.
// validURL admits 2048-byte targets: a single such line alone exceeds
// Discord's 2000-char cap, so truncateSummaryLines emitted "… and N more"
// with ZERO sensor names — the operator's only outage alert named nobody.
// 160 runes keeps any realistic URL readable and bounds each line.
const stormLineTargetMax = 160

// capStormTarget truncates a (credential-stripped) target to
// stormLineTargetMax runes with an ellipsis. It runs BEFORE markup
// encoding so no percent-escape sequence can be split.
func capStormTarget(s string) string {
	if utf8.RuneCountInString(s) <= stormLineTargetMax {
		return s
	}
	return string([]rune(s)[:stormLineTargetMax-1]) + "…"
}

// stormDisplayTarget is alertDisplayTarget with the per-line storm cap.
func stormDisplayTarget(target string) string {
	return alertMarkupReplacer.Replace(capStormTarget(alertTarget(target)))
}

// stormSummaryCountNoun is the header's verb phrase per direction: a down
// storm is a batch of state changes, a recovery storm a batch of recovered
// sensors (a partial recovery's line shows "error → warning" verbatim), a
// re-alert storm a batch of sensors still in error (re-alerts are
// error-only — doProbe never re-alerts warning).
func stormSummaryCountNoun(dir stormDir) string {
	switch dir {
	case stormDirRecovery:
		return "recovered"
	case stormDirRealert:
		return "still error"
	}
	return "changed state"
}

// stormSummaryMarkdown renders the summary for google_chat / discord.
// maxRunes is the destination provider's content cap (googleChatMax /
// discordContentMax); 0 = uncapped (see truncateSummaryLines).
func stormSummaryMarkdown(entries []stormEntry, maxRunes int, dir stormDir, discord bool) string {
	// Google Chat bolds with a single *; Discord with a double **. The shared
	// summary must read as BOLD on both — Discord parses a single * as italics,
	// contradicting the per-sensor discordCard's **bold** (and its "no *italic*
	// emphasis" note).
	bold := "*"
	if discord {
		bold = "**"
	}
	header := stormSummaryHeader("⚠️ "+bold+"pulsemon: alert storm — %d sensors changed state (coalesced to limit alert noise)"+bold,
		"✅ "+bold+"pulsemon: recovery storm — %d sensors recovered (coalesced to limit alert noise)"+bold,
		"🔁 "+bold+"pulsemon: re-alert storm — %d sensors still error (coalesced to limit alert noise)"+bold, dir, len(entries))
	lines := make([]string, len(entries))
	// Escape the emphasis chars in the NAME only (free text — a name like
	// db_primary_01 would otherwise render "primary" in italics, and a raw *
	// in the name renders as literal formatting). The mention neutralizer
	// (\u200b insertion) applies to DISCORD ONLY: on Google Chat it corrupts
	// copy-pasteable URLs containing @here/@everyone (the single Google
	// Chat card deliberately omits it), and Google Chat's mass-mention
	// surface is the URL shape alertDisplayTarget already percent-encodes.
	// The TARGET is a URL/hostname: mdEscape would inject backslashes into
	// _ and ~ and break the clickable link — it is mention-neutralized and
	// markup-percent-encoded (alertDisplayTarget) exactly like the
	// per-sensor discordCard/discordCardRe on Discord, where a target path
	// like https://example.com/@everyone would mass-ping the channel on
	// clients that ignore allowed_mentions.parse = []. The emphasis markers
	// come from the format string.
	// History: docs/DECISIONS.md -> m-batch-20261214-m20-storm-mention-scope.
	neutralize := discordMentionSafe
	if !discord {
		neutralize = func(s string) string { return s }
	}
	// s-discord-spoiler-escape: Discord names also carry the pipe escape.
	nameEsc := mdEscape
	if discord {
		nameEsc = discordEscape
	}
	for i, e := range entries {
		if dir == stormDirRealert {
			lines[i] = bold + nameEsc(neutralize(e.name)) + ": still " + e.state + " (re-alert) (" + neutralize(stormDisplayTarget(e.target)) + ")" + bold
		} else {
			lines[i] = bold + nameEsc(neutralize(e.name)) + ": " + e.oldState + " → " + e.state + " (" + neutralize(stormDisplayTarget(e.target)) + ")" + bold
		}
	}
	return truncateSummaryLines(header, lines, maxRunes)
}

// stormSummaryHTML renders the summary for telegram (html-escaped).
// maxRunes is the provider cap (telegramTextMax); 0 = uncapped. The cap is
// measured on the ESCAPED output — that is what Telegram counts.
func stormSummaryHTML(entries []stormEntry, maxRunes int, dir stormDir) string {
	header := html.EscapeString(stormSummaryHeader(
		"⚠️ pulsemon: alert storm — %d sensors changed state (coalesced to limit alert noise)",
		"✅ pulsemon: recovery storm — %d sensors recovered (coalesced to limit alert noise)",
		"🔁 pulsemon: re-alert storm — %d sensors still error (coalesced to limit alert noise)", dir, len(entries)))
	lines := make([]string, len(entries))
	for i, e := range entries {
		lines[i] = html.EscapeString(stormSummaryLine(e, dir))
	}
	return truncateSummaryLines(header, lines, maxRunes)
}

// stormSummaryPlain renders the summary for SMTP (plain text).
// maxRunes is 0 in production (email has no practical limit).
func stormSummaryPlain(entries []stormEntry, maxRunes int, dir stormDir) string {
	header := stormSummaryHeader(
		"pulsemon: alert storm — %d sensors changed state (coalesced to limit alert noise)",
		"pulsemon: recovery storm — %d sensors recovered (coalesced to limit alert noise)",
		"pulsemon: re-alert storm — %d sensors still error (coalesced to limit alert noise)", dir, len(entries))
	lines := make([]string, len(entries))
	for i, e := range entries {
		lines[i] = stormSummaryLine(e, dir)
	}
	return truncateSummaryLines(header, lines, maxRunes)
}

// stormSummaryHeader picks the direction's header format and fills in the
// sensor count (the per-sensor lines follow in the formatters).
func stormSummaryHeader(down, recoveryFmt, realertFmt string, dir stormDir, n int) string {
	switch dir {
	case stormDirRecovery:
		return fmt.Sprintf(recoveryFmt, n)
	case stormDirRealert:
		return fmt.Sprintf(realertFmt, n)
	}
	return fmt.Sprintf(down, n)
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// recoveryTitle picks the alert headline for the new status: a full
// recovery reads "recovered", an error -> warning improvement reads
// "partial recovery".
func recoveryTitle(oldState, state string) string {
	if state == "up" {
		return "recovered"
	}
	if state == "warning" && oldState == "error" {
		return "partial recovery"
	}
	return state
}

// statusIcon maps a sensor state to the alert-card emoji, matching the
// dashboard's icon language (check-circle / warning / x-circle / pause-circle).
func statusIcon(state string) string { return statusIcons[state] }

var statusIcons = map[string]string{"up": "✅", "warning": "⚠️", "error": "❌", "paused": "⏸️"}

// alertTarget renders a sensor's target for third-party alert payloads,
// stripping any userinfo AND the query/fragment from the RAW string: a
// target like https://admin:***@nas.lan/health must not go verbatim into
// the Discord/Telegram/Chat/SMTP card (the password would be readable in
// the channel), and a ?token=… is a credential carrier too. Raw-string,
// not net/url: a malformed target (legacy or hand-edited rows) fails
// Parse, and a "return verbatim" fallback would ship the credentials — the
// exact leak this function exists to prevent; and u.String() would
// percent-encode the path. No authority (bare IP/hostname) → nothing to
// strip. The authority ends at the first '/', '?' or '#' (a raw '?'/'#'
// cannot sit inside userinfo — RFC 3986), and userinfo ends at the LAST
// '@' in the authority (net/url permits a raw '@'; cutting at the first
// '@' left a password fragment in the card).
// parse-failure redaction, target-query-redaction.
func alertTarget(target string) string {
	// trim leading whitespace so a legacy whitespace-prefixed URL still
	// strips its credentials (authorityStart expects the scheme at offset 0).
	target = strings.TrimLeft(target, " \t")
	prefix := authorityStart(target)
	if prefix < 0 {
		return target
	}
	rest := target[prefix:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}

	// Cut the userinfo (to and including the LAST '@' in the authority)
	// and the query/fragment (from the first '?'/'#' of the remainder —
	// after the userinfo cut the remainder starts at host[:port], which
	// cannot contain '?'/'#', so the first one is the true start).
	out := rest
	if at := strings.LastIndexByte(rest[:end], '@'); at >= 0 {
		out = rest[at+1:]
	}
	if q := strings.IndexAny(out, "?#"); q >= 0 {
		out = out[:q]
	}
	return target[:prefix] + out
}

// authorityStart returns the offset just past "scheme://" (or a leading
// "//" for a scheme-relative URL) — where the authority
// (userinfo@host[:port]) begins — or -1 when the string has no
// authority (bare IP, hostname, path). The scheme check mirrors
// net/url's grammar (a letter, then [A-Za-z0-9+.-]*), so the boundary
// matches what neturl.Parse would have used.
func authorityStart(target string) int {
	if i := strings.Index(target, "://"); i > 0 && validScheme(target[:i]) {
		return i + 3
	}
	if strings.HasPrefix(target, "//") {
		return 2
	}
	return -1
}

// validScheme mirrors net/url's scheme grammar: a letter followed by any
// run of letters, digits, '+', '-', '.'.
func validScheme(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	for j := 1; j < len(s); j++ {
		c := s[j]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// discordMentionSafe neutralizes Discord mention tokens in free text
// a sensor named "@everyone" (or a target path
// containing the token) would fire a mass mention to the whole channel
// when the card posts. A zero-width space inserted right AFTER the @
// breaks the token for Discord's mention parser while keeping the @
// visible in the rendered card (replacing the @ entirely would render
// "@everyone" as "‌everyone" with no @).
// Belt-and-braces with the payload's allowed_mentions.parse = []:
// this covers clients/imports that ignore allowed_mentions.
func discordMentionSafe(s string) string {
	s = strings.ReplaceAll(s, "@everyone", "@\u200beveryone")
	s = strings.ReplaceAll(s, "@here", "@\u200bhere")
	return s
}

// alertMarkupReplacer / alertDisplayTarget: the Markdown alert paths
// percent-encode the six characters that form provider markup syntax —
// < > (Google Chat mentions <users/all> and masked links <url|text>,
// Discord <@user> mentions), | (the masked-link separator), [ ] (Discord /
// Google Chat [text](url) link syntax) and * (Discord emphasis).
// validURL accepts all six in the URL path (probe-verified 2026-12-05:
// <users/all>, <https://evil|text>, a|b, [x](y), *, <b>bold</b> all parse
// and pass the save-time gate), so the render path is the gate.
// Percent-encoding keeps the URL valid and auto-linkable — unlike mdEscape's
// backslashes, which break the link — and is display-only: the stored
// target and the probe target are untouched. Telegram (HTML-escaped) and
// SMTP (plain text) keep alertTarget: their carriers have no Markdown
// parser, and the Telegram pins require the raw <b> to arrive escaped as
// markup rather than percent-encoded.
// History: docs/DECISIONS.md → m10-target-markup-caps
var alertMarkupReplacer = strings.NewReplacer(
	"<", "%3C",
	">", "%3E",
	"|", "%7C",
	"[", "%5B",
	"]", "%5D",
	"*", "%2A",
)

func alertDisplayTarget(target string) string {
	return alertMarkupReplacer.Replace(alertTarget(target))
}

// fitCardTarget renders an alert card with the given target and re-renders
// with the target truncated when the card would exceed the provider's rune
// cap (maxRunes; 0 = uncapped, e.g. SMTP). The truncation binary-searches
// the LONGEST rune prefix of the RAW target whose RENDERED form (with the
// ellipsis) fits: display/markup/HTML encoding happens INSIDE render, so
// the measurement matches what the provider actually receives. The old
// shape measured the overflow in ESCAPED runes but subtracted it from the
// UNESCAPED length — Telegram's 5x escape expansion clamped keep to 0 and
// wiped the whole target, and percent-encoded Discord/Chat targets could
// be sliced mid-%XX. The truncation hits the TARGET only: the
// Sensor/State lines stay intact, so the operator never loses the state
// because the URL was long. A 2048-byte target (validURL's ceiling)
// overflows the Discord 2000 cap by itself; the markup chars encode up to
// 3x and Telegram's escape up to 5x, so the cap is load-bearing for every
// webhook provider. History: docs/DECISIONS.md ->
// m-batch-20261214-m17-rendered-fit.
//
// Callers MUST pass an alertTarget-processed target (credentials/query
// stripped). The search measures target PREFIXES and alertTarget strips
// userinfo only when the '@' lands inside the probed prefix, so rendered-fit
// is non-monotonic across the '@': searching a RAW target can converge
// strictly inside the userinfo and ship the password on the card. Stripping
// once up front makes every prefix credential-free. History:
// docs/DECISIONS.md -> c2-cardfit-credential-leak.
func fitCardTarget(target string, maxRunes int, render func(string) string) string {
	if maxRunes <= 0 {
		return render(target)
	}
	// s-cardfit-single-render: render ONCE — the old shape measured and
	// returned with two render() calls on the fast path.
	out := render(target)
	if utf8.RuneCountInString(out) <= maxRunes {
		return out
	}
	rs := []rune(target)
	lo, hi := 0, len(rs) // longest mid with render(rs[:mid]+"…") <= maxRunes
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if utf8.RuneCountInString(render(string(rs[:mid])+"…")) <= maxRunes {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return render(string(rs[:lo]) + "…")
}

// mdEscape backslash-escapes the Markdown metacharacters that
// validSensorName permits: the emphasis characters * _ ~ ` (a sensor named
// db_primary_01 would otherwise render with "primary" italicized) and the
// link brackets [ ] (a sensor named "[click here](https://evil.example)" is
// legal input and would otherwise render as a masked hyperlink in the
// Discord/Google Chat cards and storm summary). The parens are deliberately
// unescaped: with the brackets neutralized no link syntax can form, so
// escaping them would be noise.
//
// Applied to SENSOR NAMES ONLY, never to targets: a target is a URL/hostname
// whose path may legally contain _ and ~, and backslash-escaping those
// injects visible backslashes into the URL and breaks the clickable link.
//
// Applied ONLY to the Markdown (google_chat/discord) builders — the
// Telegram (HTML) and SMTP (plain) paths carry the data verbatim.
func mdEscape(s string) string {
	return mdReplacer.Replace(s)
}

// mdReplacer is the single-pass table behind mdEscape: strings.Replacer
// applies all six mappings in one scan (no per-character intermediate
// allocations a ReplaceAll loop would make). Each replacement output carries
// a backslash, which is not itself a source character, so the single pass
// cannot re-escape its own output.
var mdReplacer = strings.NewReplacer(
	"*", "\\*",
	"_", "\\_",
	"~", "\\~",
	"`", "\\`",
	"[", "\\[",
	"]", "\\]",
)

// discordEscape is mdEscape plus Discord's spoiler delimiter: a sensor
// named ||x|| renders as a spoiler on Discord cards. The pipe is escaped
// ONLY on the Discord paths — Google Chat has no spoiler syntax and shows
// a literal backslash for an unknown escape, so the shared mdReplacer
// stays pipe-free. History: docs/DECISIONS.md -> s-discord-spoiler-escape.
func discordEscape(s string) string {
	return strings.ReplaceAll(mdEscape(s), "|", "\\|")
}

func cardFor(oldState, state, name, target string, rttMs float64) string {
	return fitCardTarget(alertTarget(target), googleChatMax,
		func(t string) string { return cardForBody(oldState, state, name, alertDisplayTarget(t), rttMs, false) })
}

func cardForRe(state, name, target string, rttMs float64) string {
	return fitCardTarget(alertTarget(target), googleChatMax,
		func(t string) string { return cardForBody(state, state, name, alertDisplayTarget(t), rttMs, true) })
}

// cardForBody renders the Google Chat card. The target arrives already
// display-processed (alertDisplayTarget: credentials stripped, markup
// percent-encoded, cap applied); the name is escaped here (free text).
func cardForBody(oldState, state, name, target string, rttMs float64, reAlert bool) string {
	name = mdEscape(name)
	icon := statusIcon(state)
	if icon == "" {
		icon = "✅"
	}
	var card string
	if reAlert {
		card = fmt.Sprintf("%s *pulsemon: still %s (re-alert)*\n*Sensor*: %s\n*Target*: %s\n*State*: *%s* — no change, re-notifying",
			icon, state, name, target, state)
	} else {
		title := recoveryTitle(oldState, state)
		card = fmt.Sprintf("%s *pulsemon: %s*\n*Sensor*: %s\n*Target*: %s\n*State*: *%s*",
			icon, title, name, target, state)
	}
	if rttMs > 0 {
		card += fmt.Sprintf("\n*Ping*: %d ms", int(rttMs+0.5))
	}
	return card
}

// Discord uses Markdown (**bold**, no *italic* emphasis); the card is plain
// content. Same information, Discord-flavored. name/target are sanitized
// first: credentials stripped, mention tokens neutralized and
// markup percent-encoded.
func discordCard(oldState, state, name, target string, rttMs float64) string {
	return fitCardTarget(alertTarget(target), discordContentMax,
		func(t string) string {
			return discordCardBody(oldState, state, name, discordMentionSafe(alertDisplayTarget(t)), rttMs, false)
		})
}

func discordCardRe(state, name, target string, rttMs float64) string {
	return fitCardTarget(alertTarget(target), discordContentMax,
		func(t string) string {
			return discordCardBody(state, state, name, discordMentionSafe(alertDisplayTarget(t)), rttMs, true)
		})
}

// discordCardBody renders the Discord card. The target arrives already
// display-processed (mention-neutralized + alertDisplayTarget + cap); the
// name is escaped here (free text).
func discordCardBody(oldState, state, name, target string, rttMs float64, reAlert bool) string {
	name = discordEscape(discordMentionSafe(name))
	icon := statusIcon(state)
	if icon == "" {
		icon = "✅"
	}
	var card string
	if reAlert {
		card = fmt.Sprintf("%s **pulsemon: still %s (re-alert)**\n**Sensor:** %s\n**Target:** %s\n**State:** %s — no change, re-notifying", icon, state, name, target, state)
	} else {
		title := recoveryTitle(oldState, state)
		card = fmt.Sprintf("%s **pulsemon: %s**\n**Sensor:** %s\n**Target:** %s\n**State:** %s", icon, title, name, target, state)
	}
	if rttMs > 0 {
		card += fmt.Sprintf("\n**Ping:** %d ms", int(rttMs+0.5))
	}
	return card
}
