// M11 regression pins: rapid TLS PUT/DELETEs must schedule at most ONE restart
// (the atomic guard), and DELETE must remove key.pem before cert.pem so a
// partial failure never orphans the private key.
package main

import (
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestScheduleTLSRestartDeduplicates pins M11 #1: only the FIRST rapid
// scheduleTLSRestart() schedules a restart; the rest are dropped by the atomic
// guard. Without the guard, two fast TLS changes schedule two independent
// restarts whose first SIGTERM/re-exec can fire mid-rename of the second
// install (booting onto a mismatched key/cert pair).
func TestScheduleTLSRestartDeduplicates(t *testing.T) {
	atomic.StoreInt32(&tlsRestartPending, 0)
	oldFn := tlsRestartFn
	var calls int32
	tlsRestartFn = func() restartOutcome {
		atomic.AddInt32(&calls, 1)
		return restartOutcome{}
	}
	defer func() {
		tlsRestartFn = oldFn
		atomic.StoreInt32(&tlsRestartPending, 0)
	}()

	scheduleTLSRestart()
	scheduleTLSRestart() // deduplicated
	scheduleTLSRestart() // deduplicated

	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&calls) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // let any (incorrect) second/third fire

	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("restart calls = %d, want 1 (rapid TLS changes scheduled multiple restarts)", n)
	}
}

// TestTLSSettingsDeleteRemovesKeyBeforeCert pins M11 #4 (source shape):
// handleTLSSettingsDelete must remove key.pem BEFORE cert.pem, so if the cert
// removal fails the key is still present (a retry completes) and the private
// key is never orphaned on disk.
func TestTLSSettingsDeleteRemovesKeyBeforeCert(t *testing.T) {
	src, err := os.ReadFile("tls_settings.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	keyIdx := strings.Index(s, `os.Remove(filepath.Join(dir, "key.pem"))`)
	certIdx := strings.Index(s, `os.Remove(filepath.Join(dir, "cert.pem"))`)
	if keyIdx < 0 || certIdx < 0 {
		t.Fatalf("key/cert removal not found in handleTLSSettingsDelete (key=%d cert=%d)", keyIdx, certIdx)
	}
	if keyIdx > certIdx {
		t.Fatalf("DELETE removes cert.pem before key.pem \u2014 a partial failure orphans the private key and 409s the retry")
	}
}
