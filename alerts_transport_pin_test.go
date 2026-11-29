package main

import (
	"errors"
	"testing"
)

// --- m11: resolveDestsGet skips an unconfigured provider, keeps the rest ---

// TestResolveDestsGetSkipsEmptyTelegramChatID: a missing telegram_chat_id
// must skip ONLY the telegram provider — the other configured providers
// (google_chat, discord) must still be resolved. (Pre-fix `return nil, err`
// on empty chat_id would abort the whole loop.)
func TestResolveDestsGetSkipsEmptyTelegramChatID(t *testing.T) {
	get := func(k string) (string, error) {
		switch k {
		case "google_chat_enabled":
			return "1", nil
		case "google_chat_url":
			return "https://chat.googleapis.com/v1/spaces/s/messages?key=K", nil
		case "discord_enabled":
			return "1", nil
		case "discord_url":
			return "https://discord.com/api/webhooks/123/abc", nil
		case "telegram_enabled":
			return "1", nil
		case "telegram_url":
			return "https://api.telegram.org/botT/sendMessage", nil
		case "telegram_chat_id":
			return "", nil
		}
		return "", nil
	}
	dests, err := resolveDestsGet(get)
	if err != nil {
		t.Fatalf("resolveDestsGet(empty chat_id) = err %v, want nil", err)
	}
	var kinds []string
	for _, d := range dests {
		kinds = append(kinds, d.p.Kind)
	}
	// Telegram is skipped; google_chat and discord remain.
	if len(kinds) != 2 {
		t.Fatalf("dests = %v, want exactly 2 (google_chat + discord)", kinds)
	}
	for _, k := range kinds {
		if k == "telegram" {
			t.Errorf("telegram must be skipped on empty chat_id, got %v", kinds)
		}
	}
}

// TestResolveDestsGetTelegramReadErrorFailsLoud: a chat_id read ERROR must
// abort the load (fail-loud), not be swallowed into a skip.
func TestResolveDestsGetTelegramReadErrorFailsLoud(t *testing.T) {
	get := func(k string) (string, error) {
		switch k {
		case "google_chat_enabled":
			return "1", nil
		case "google_chat_url":
			return "https://chat.googleapis.com/v1/spaces/s/messages?key=K", nil
		case "telegram_enabled":
			return "1", nil
		case "telegram_url":
			return "https://api.telegram.org/botT/sendMessage", nil
		case "telegram_chat_id":
			return "", errors.New("stub read error")
		}
		return "", nil
	}
	_, err := resolveDestsGet(get)
	if err == nil {
		t.Fatal("resolveDestsGet(read error) = nil, want a fail-loud error")
	}
}
