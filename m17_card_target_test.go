// m17_card_target_test.go — M17 pins: fitCardTarget measures the
// RENDERED card (binary search over the raw target's rune prefixes), so
// (1) Telegram's 5x HTML escape can no longer clamp the keep to 0 and
// wipe the target, and (2) percent-encoded Discord/Chat targets are
// never sliced mid-%XX.
package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTelegramCardKeepsPrefixOnEscapeBloat(t *testing.T) {
	amps := "https://host/" + strings.Repeat("&", 2035) // validURL's ceiling
	card := telegramCard("up", "error", "s1", amps, 0)
	if n := utf8.RuneCountInString(card); n > telegramTextMax {
		t.Fatalf("telegram card = %d runes, cap %d", n, telegramTextMax)
	}
	// Pre-fix: over measured in ESCAPED runes (~5x) subtracted from the
	// UNESCAPED length -> keep clamped to 0 -> the whole target wiped.
	if n := strings.Count(card, "&amp;"); n < 100 {
		t.Fatalf("telegram card retained only %d escaped ampersands — the escaped-vs-unescaped mismatch wiped the target", n)
	}
	if !strings.Contains(card, "https://host/") {
		t.Fatal("telegram card lost the target prefix")
	}
}

func TestDiscordCardNoMidEscapeSlice(t *testing.T) {
	stars := "https://host/" + strings.Repeat("*", 2035) // encodes 3x past the cap
	card := discordCard("up", "error", "s1", stars, 0)
	if n := utf8.RuneCountInString(card); n > discordContentMax {
		t.Fatalf("discord card = %d runes, cap %d", n, discordContentMax)
	}
	// Every % must open a complete %XX escape — pre-fix rune-slicing of
	// the percent-encoded target produced fragments like "...%2…".
	for i := 0; i < len(card); i++ {
		if card[i] != '%' {
			continue
		}
		if i+2 >= len(card) || !isEscapeHex(card[i+1]) || !isEscapeHex(card[i+2]) {
			lo, hi := i-6, i+7
			if lo < 0 {
				lo = 0
			}
			if hi > len(card) {
				hi = len(card)
			}
			t.Fatalf("mid-escape slice at %d: %q", i, card[lo:hi])
		}
	}
}

func isEscapeHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
