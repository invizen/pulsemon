package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"pulsemon/internal/store"
)

// Telegram uses HTML parse mode (<b>bold</b>). The card carries the same
// information as the Discord/Google Chat cards, HTML-flavored.
func TestTelegramCard(t *testing.T) {
	c := telegramCard("up", "error", "zenkub1", "192.168.1.10", 0)
	for _, want := range []string{
		"❌", "<b>pulsemon: error</b>",
		"<b>Sensor:</b> zenkub1", "<b>Target:</b> 192.168.1.10",
		"<b>State:</b> error",
	} {
		if !strings.Contains(c, want) {
			t.Fatalf("telegramCard missing %q in:\n%s", want, c)
		}
	}
	// No RTT for a down ICMP sensor: no <b>Ping:</b> line.
	if strings.Contains(c, "<b>Ping:</b>") {
		t.Fatalf("unexpected Ping line in down card:\n%s", c)
	}
}

func TestTelegramCardWithRTT(t *testing.T) {
	c := telegramCard("up", "warning", "nas", "10.0.0.5", 120.4)
	if !strings.Contains(c, "<b>Ping:</b> 120 ms") {
		t.Fatalf("expected Ping line, got:\n%s", c)
	}
}

func TestTelegramCardRe(t *testing.T) {
	c := telegramCardRe("error", "zenkub1", "192.168.1.10", 0)
	for _, want := range []string{
		"❌", "re-alert", "<b>State:</b> error",
	} {
		if !strings.Contains(c, want) {
			t.Fatalf("telegramCardRe missing %q in:\n%s", want, c)
		}
	}
}

func TestTelegramCardIcons(t *testing.T) {
	cases := map[string]string{
		"up":      "✅",
		"warning": "⚠️",
		"error":   "❌",
	}
	for state, icon := range cases {
		c := telegramCard("up", state, "s", "t", 0)
		if !strings.Contains(c, icon) {
			t.Fatalf("state %s: expected icon %s in:\n%s", state, icon, c)
		}
	}
}

// TestTelegramCardEscapesAmpersandInTarget pins the &-escaping contract:
// a raw & in the URL reaching the card would make Telegram's HTML parse
// mode reject the message
// with 400 "can't parse entities", silently dropping the alert. Since the
// query/fragment redaction,
// the query never reaches the card at all — the stronger guarantee: the
// target comes back query-free, so no & from it (escaped or not) can
// appear. The escape layer itself stays pinned by the markup test below
// (path-level & and <b> are escaped, not dropped).
func TestTelegramCardEscapesAmpersandInTarget(t *testing.T) {
	target := "https://host.lan/health?service=a&check=1"
	for _, c := range []string{
		telegramCard("up", "error", "zenkub1", target, 0),
		telegramCardRe("error", "zenkub1", target, 0),
	} {
		// The query (credential carrier) is redacted from the card.
		if !strings.Contains(c, "<b>Target:</b> https://host.lan/health") {
			t.Fatalf("expected the query-free target in:\n%s", c)
		}
		if strings.Contains(c, "service=a") || strings.Contains(c, "check=1") {
			t.Fatalf("query string reached the card:\n%s", c)
		}
		// And no unescaped & from it can break Telegram HTML parsing.
		if strings.Contains(c, "a&check") {
			t.Fatalf("unescaped & reached the card:\n%s", c)
		}
	}
}

// TestTelegramCardEscapesMarkupInTarget locks the other half: url.Parse
// (and thus validURL) accepts raw markup in the URL path (verified on
// Go 1.26: https://host.lan/<b>bold</b> parses fine), so an unescaped
// target would inject live <b> markup into the Telegram card. It must be
// escaped to &lt;b&gt; instead.
func TestTelegramCardEscapesMarkupInTarget(t *testing.T) {
	target := "https://host.lan/<b>bold</b>"
	for _, c := range []string{
		telegramCard("up", "error", "zenkub1", target, 0),
		telegramCardRe("error", "zenkub1", target, 0),
	} {
		if !strings.Contains(c, "&lt;b&gt;bold&lt;/b&gt;") {
			t.Fatalf("expected escaped markup in:\n%s", c)
		}
		if strings.Contains(c, "<b>bold</b>") {
			t.Fatalf("unescaped markup injected into the card:\n%s", c)
		}
		// The card's own intentional tags must survive escaping.
		if !strings.Contains(c, "<b>Sensor:</b> zenkub1") {
			t.Fatalf("intentional card tags were damaged:\n%s", c)
		}
	}
}

// TestResolveDestinationsResolvesTelegramChatID:
// the chat_id is resolved up front, alongside the URL, and carried on the
// dest — the delivery goroutines must never re-read it live.
func TestResolveDestinationsResolvesTelegramChatID(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("telegram_enabled", "1")
	_ = db.SetSetting("telegram_url", "https://api.telegram.org/botTEST/sendMessage")
	_ = db.SetSetting("telegram_chat_id", "111222")
	pw := NewProbeWorker(db)
	dests, ok := pw.resolveDestinations()
	if !ok {
		t.Fatal("resolveDestinations: ok=false with a readable DB")
	}
	if len(dests) != 1 {
		t.Fatalf("dests = %d, want 1 (the configured telegram provider)", len(dests))
	}
	if dests[0].p.Kind != "telegram" || dests[0].chatID != "111222" {
		t.Fatalf("dest = {%s chatID=%q}, want telegram with chatID = the configured value",
			dests[0].p.Kind, dests[0].chatID)
	}
}

// TestTelegramDeliveryFailsClosedOnChatIDReadError: a transient
// settings-read
// failure on telegram_chat_id must never post an empty chat_id — which
// Telegram answers 400 and the storm-summary path (no retry) would drop.
// Pre-snapshot the chat_id was re-read LIVE in the delivery goroutine via
// the swallow-to-"" GetSetting, so a DB lock at delivery time posted
// {"chat_id": ""}. The snapshot moves that read to LOAD time: a failing
// chat_id read aborts the load and KEEPS the last good snapshot, so the
// delivery path always carries the last known-good chat_id (or no provider
// at all) — never an empty one.
func TestTelegramDeliveryFailsClosedOnChatIDReadError(t *testing.T) {
	// The cleartext client's dial-time SSRF check (dialCheckedCleartext)
	// refuses loopback by design; the kept-good chat_id must actually reach
	// the endpoint, so swap in a plain dialer (same seam as the healthy-path
	// test below).
	transport := webhookClientCleartext.Transport.(*http.Transport)
	origDial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { transport.DialContext = origDial })

	db := newTestDB(t)
	_ = db.SetSetting("telegram_enabled", "1")
	var reqCount int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reqCount, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_ = db.SetSetting("telegram_url", srv.URL)
	_ = db.SetSetting("telegram_chat_id", "111222")

	// Healthy first load: the snapshot carries the resolved chat_id.
	pw := NewProbeWorker(db)
	if dests, _ := pw.resolveDestinations(); len(dests) != 1 || dests[0].chatID != "111222" {
		t.Fatalf("initial snapshot did not resolve the telegram chat_id (dests=%v)", dests)
	}

	// Now a transient DB lock on the settings reload: the reload must KEEP
	// the last good snapshot (with the valid chat_id), never install a
	// half-read state with an empty chat_id. Injected on the bulk seam
	// (getAllSettings) — every snapshot key
	// (Enabled/HasURL included, not just URL/chat_id) is evaluated from
	// that ONE read, so a failure anywhere in the load aborts it.
	orig := getAllSettings
	getAllSettings = func(db *store.Store) (map[string]string, error) {
		return nil, errors.New("simulated transient DB lock")
	}
	defer func() { getAllSettings = orig }()
	pw.reloadAlertSettings()

	// The snapshot kept the last good state: the telegram dest is still
	// present with the VALID chat_id (not an empty one).
	dests, ok := pw.resolveDestinations()
	if !ok || len(dests) != 1 || dests[0].chatID != "111222" {
		t.Fatalf("reload with a failing chat_id read lost the last good snapshot (ok=%v dests=%v)", ok, dests)
	}
	// Delivery uses the kept chat_id — it reaches the endpoint exactly once,
	// with the valid chat_id (never empty).
	if pw.sendWebhookDeliver("s1", "s1", "10.0.0.1", "up", "error", 0, false) != deliveryOK {
		t.Fatal("sendWebhookDeliver reported not-delivered with a kept-good chat_id")
	}
	if n := atomic.LoadInt32(&reqCount); n != 1 {
		t.Fatalf("endpoint received %d request(s); want 1 (the kept-good chat_id delivers)", n)
	}
}

// TestTelegramDeliveryPostsResolvedChatID: the POST
// carries the chat_id resolved in resolveDestinations — the healthy-path
// half of the fail-closed contract above. The cleartext client's dial-time
// SSRF check (dialCheckedCleartext) refuses loopback by design, so the test
// swaps in a plain dialer — the same seam idiom the SMTP delivery test uses
// for smtpDial.
func TestTelegramDeliveryPostsResolvedChatID(t *testing.T) {
	transport := webhookClientCleartext.Transport.(*http.Transport)
	origDial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { transport.DialContext = origDial })

	db := newTestDB(t)
	_ = db.SetSetting("telegram_enabled", "1")
	var mu sync.Mutex
	var gotChatID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		gotChatID, _ = payload["chat_id"].(string)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_ = db.SetSetting("telegram_url", srv.URL)
	_ = db.SetSetting("telegram_chat_id", "111222")
	pw := NewProbeWorker(db)

	if pw.sendWebhookDeliver("s1", "s1", "10.0.0.1", "up", "error", 0, false) != deliveryOK {
		t.Fatal("sendWebhookDeliver reported not-delivered with a working endpoint")
	}
	mu.Lock()
	defer mu.Unlock()
	if gotChatID != "111222" {
		t.Fatalf("POST chat_id = %q, want the resolved %q", gotChatID, "111222")
	}
}

// ---- consolidated from telegram_settings_test.go ----

// The Telegram provider persists its non-URL field (chat_id) through the
// shared applyProviderUpdate path, and rejects unknown extra keys so a
// client can't write arbitrary settings keys.
func TestApplyProviderUpdateTelegramChatID(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	cid := "123456789"
	if err := srv.applyProviderUpdate("telegram", strPtr("https://api.telegram.org/botT/sendMessage"), boolPtr(true), map[string]string{"chat_id": cid}); err != nil {
		t.Fatalf("applyProviderUpdate telegram: %v", err)
	}
	if got := db.GetSetting("telegram_chat_id"); got != cid {
		t.Fatalf("telegram_chat_id = %q, want %q", got, cid)
	}
	if got := db.GetSetting("telegram_url"); got == "" {
		t.Fatal("telegram_url not saved")
	}
	if got := db.GetSetting("telegram_enabled"); got != "1" {
		t.Fatalf("telegram_enabled = %q, want 1", got)
	}
}

func TestApplyProviderUpdateRejectsUnknownExtra(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))

	// "chat_id" is valid for telegram; "evil" is not.
	if err := srv.applyProviderUpdate("telegram", strPtr("https://api.telegram.org/botT/sendMessage"), nil, map[string]string{"evil": "x"}); err == nil {
		t.Fatal("expected unknown extra key to be rejected, got nil")
	}
	if got := db.GetSetting("telegram_evil"); got != "" {
		t.Fatalf("telegram_evil should not be written, got %q", got)
	}
}

func TestTelegramHasURL(t *testing.T) {
	db := newTestDB(t)
	// No url, no chat_id → false.
	if telegramHasURL(db) {
		t.Fatal("expected false with no config")
	}
	// URL only (no chat_id) → false: a URL alone can't deliver.
	db.SetSetting("telegram_url", "https://api.telegram.org/botT/sendMessage")
	if telegramHasURL(db) {
		t.Fatal("expected false with URL but no chat_id")
	}
	// Both → true.
	db.SetSetting("telegram_chat_id", "123")
	if !telegramHasURL(db) {
		t.Fatal("expected true with URL and chat_id")
	}
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

// ---- consolidated from m17_card_target_test.go ----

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
