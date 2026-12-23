package main

// Regression pin for external-review batch 3, MIN-8
// (docs/DECISIONS.md -> smtp-host-change-in-tx-reentry): the host-change
// password-reentry rule must be re-checked against the LIVE in-tx state;
// the pre-tx guard ran on a pre-BeginTx snapshot.

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestGuardSMTPHostChangeInTx(t *testing.T) {
	db := fcDB(t)
	if err := db.SetSetting("smtp_host", "old.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("smtp_password", "secret"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	newHost := "new.example.com"
	// Host change, password omitted -> sentinel (400).
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &newHost, map[string]string{}); !errors.Is(err, errSMTPHostChangeNeedsPassword) {
		t.Errorf("host change without re-entry: %v, want errSMTPHostChangeNeedsPassword", err)
	}
	// Host change, masked password ("keep stored") -> sentinel.
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &newHost, map[string]string{"password": strings.Repeat("\u2022", 8)}); !errors.Is(err, errSMTPHostChangeNeedsPassword) {
		t.Errorf("host change with masked password: %v, want errSMTPHostChangeNeedsPassword", err)
	}
	// Host change, real re-entered password -> nil.
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &newHost, map[string]string{"password": "***"}); err != nil {
		t.Errorf("host change with re-entry: %v, want nil", err)
	}
	// Same host (not a change) -> nil.
	same := "old.example.com"
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &same, map[string]string{}); err != nil {
		t.Errorf("same host: %v, want nil", err)
	}
	// No host field in this PUT -> nil.
	if err := guardSMTPHostChangeInTx(context.Background(), tx, nil, map[string]string{}); err != nil {
		t.Errorf("no host field: %v, want nil", err)
	}
	// Clearing the host is not a host change -> nil.
	clear := ""
	if err := guardSMTPHostChangeInTx(context.Background(), tx, &clear, map[string]string{}); err != nil {
		t.Errorf("cleared host: %v, want nil", err)
	}
}
