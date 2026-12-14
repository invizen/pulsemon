package main

import (
	"context"
	"strings"
	"testing"
)

// Review n2: three request-path DB calls still ran on context.Background()
// despite the Store context rule (store.go: Ctx twins for autocommit
// helpers, ctx-taking transactional methods): SetSensorTags, ListUsers,
// and the tlsPayload -> loadListenerCfg -> GetSetting chain. The fix adds
// the Ctx twins and threads r.Context() through the request path.
// History: docs/DECISIONS.md -> n-batch-20261214-n2-ctx-twins

func TestN2CtxTwinsFailOnCancelledContext(t *testing.T) {
	_, db := fixServerWithDB(t) // migrated schema
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := db.ListUsersCtx(ctx); err == nil {
		t.Error("ListUsersCtx on a cancelled context: want an error, got nil (the read must ride the request ctx)")
	}
	if err := db.SetSensorTagsCtx(ctx, "no-such-id", []string{"x"}); err == nil {
		t.Error("SetSensorTagsCtx on a cancelled context: want an error, got nil (the tx must ride the request ctx)")
	}
	// Positive control: the live ctx on the same store works.
	if _, err := db.ListUsersCtx(context.Background()); err != nil {
		t.Errorf("ListUsersCtx on a live context: %v", err)
	}
}

func TestN2RequestPathThreadsCtx(t *testing.T) {
	// The users roster rides the request ctx.
	ah := readSource(t, "auth_handlers.go")
	if !strings.Contains(ah, "ListUsersCtx(r.Context())") {
		t.Error("auth_handlers.go still calls the Background ListUsers (n2)")
	}
	// The TLS payload chain rides the request ctx at BOTH callers.
	ts := readSource(t, "tls_settings.go")
	if n := strings.Count(ts, "tlsPayloadCtx(r.Context())"); n != 2 {
		t.Errorf("tls_settings.go has %d tlsPayloadCtx(r.Context()) callers, want 2 (PUT + DELETE responses)", n)
	}
	if strings.Contains(ts, `"tls":        s.tlsPayload(),`) || strings.Contains(ts, `"tls": s.tlsPayload(),`) {
		t.Error("tls_settings.go still builds a response payload via the Background tlsPayload (n2)")
	}
	// The twins exist and the no-ctx forms delegate (the rule's shape).
	st := readSource(t, "internal/store/store.go")
	for _, twin := range []string{"func (db *Store) ListUsersCtx(", "func (db *Store) SetSensorTagsCtx(", "func (db *Store) GetSettingCtx("} {
		if !strings.Contains(st, twin) {
			t.Errorf("store.go is missing the Ctx twin %q (n2)", twin)
		}
	}
}