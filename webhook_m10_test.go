package main

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateWebhookURLCapsLengthAndPort(t *testing.T) {
	ok := "https://example.com/" + strings.Repeat("a", 2048-len("https://example.com/"))
	if _, _, err := validateWebhookURLNoDNS(ok); err != nil {
		t.Fatalf("2048-byte URL rejected: %v", err)
	}
	if _, _, err := validateWebhookURLNoDNS(ok + "a"); err == nil {
		t.Fatal("2049-byte URL accepted; want a length-cap rejection")
	}
	for _, u := range []string{"https://example.com:0/x", "https://example.com:99999/x", "https://203.0.113.9:70000/"} {
		if _, _, err := validateWebhookURLNoDNS(u); err == nil {
			t.Errorf("%s accepted; a port outside 1-65535 fails every delivery", u)
		}
	}
	for _, u := range []string{"https://example.com:443/x", "https://example.com:65535/", "https://example.com/"} {
		if _, _, err := validateWebhookURLNoDNS(u); err != nil {
			t.Errorf("%s rejected: %v", u, err)
		}
	}
}

func TestProviderExtraFieldCaps(t *testing.T) {
	long := strings.Repeat("x", 257)
	fine := strings.Repeat("x", 256)
	cases := []struct {
		kind, key string
	}{{"telegram", "chat_id"}, {"smtp", "username"}, {"smtp", "password"}}
	for _, c := range cases {
		if err := validateProviderUpdateNoDNS(c.kind, nil, nil, map[string]string{c.key: fine}, nil); err != nil {
			t.Errorf("%s.%s at the 256B cap rejected: %v", c.kind, c.key, err)
		}
		if err := validateProviderUpdateNoDNS(c.kind, nil, nil, map[string]string{c.key: long}, nil); err == nil {
			t.Errorf("%s.%s of 257 bytes accepted; want a length-cap rejection", c.kind, c.key)
		}
	}
}

type m10CountingResolver struct {
	n   atomic.Int32
	ips []net.IP
}

func (r *m10CountingResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	r.n.Add(1)
	if r.ips != nil {
		return r.ips, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// dialChecked's lookup is bounded (webhookLookupTimeout) even when the
// caller's ctx has no deadline: a hung resolver must not pin the delivery.
func TestDialCheckedLookupBounded(t *testing.T) {
	origR, origT := webhookResolver, webhookLookupTimeout
	webhookResolver, webhookLookupTimeout = &m10CountingResolver{}, 100*time.Millisecond
	t.Cleanup(func() { webhookResolver, webhookLookupTimeout = origR, origT })
	done := make(chan error, 1)
	go func() {
		_, err := dialChecked(context.Background(), "tcp", "hang.test:443")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("dialChecked returned nil error from a hung resolver")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dialChecked lookup is unbounded: still blocked 2s past a 100ms lookup timeout")
	}
}

// dialCheckedCleartext must not hit DNS for an IP literal (parity with
// dialChecked's net.ParseIP fast path).
func TestDialCheckedCleartextIPLiteralSkipsDNS(t *testing.T) {
	r := &m10CountingResolver{ips: []net.IP{net.ParseIP("10.0.0.9")}}
	orig := webhookResolver
	webhookResolver = r
	t.Cleanup(func() { webhookResolver = orig })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = dialCheckedCleartext(ctx, "tcp", "10.0.0.9:9")
	if n := r.n.Load(); n != 0 {
		t.Fatalf("resolver called %d times for an IP literal", n)
	}
}
