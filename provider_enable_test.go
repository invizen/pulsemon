package main

import (
	"context"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

// QA 2026-12-24 finding 3.3: enabling a destination with no URL must be
// refused server-side too (the instant toggle used to store a
// silently-dead provider).
func TestApplyProviderUpdateEnableRequiresURL(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := applyProviderUpdateInTx(ctx, tx, "telegram", nil, boolPtr(true), nil, nil); err == nil ||
		!strings.Contains(err.Error(), "cannot be enabled without a URL") {
		t.Fatalf("enable without stored URL: %v, want 'cannot be enabled without a URL'", err)
	}
	if err := applyProviderUpdateInTx(ctx, tx, "telegram", strPtr("https://api.telegram.org/botT/sendMessage"), boolPtr(true), nil, nil); err != nil {
		t.Fatalf("enable with URL: %v, want nil", err)
	}
}

func TestApplyProviderUpdateEnableUsesStoredURL(t *testing.T) {
	db := newTestDB(t)
	if _, err := db.Exec(`INSERT INTO settings (setting_key, value, updated_at)
		VALUES ('discord_url', 'https://discord.com/api/webhooks/1/x', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := applyProviderUpdateInTx(context.Background(), tx, "discord", nil, boolPtr(true), nil, nil); err != nil {
		t.Fatalf("enable with stored URL (url omitted): %v, want nil", err)
	}
}
