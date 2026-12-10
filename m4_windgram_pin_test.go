package main

import (
	"regexp"
	"strings"
	"testing"
)

// m4 source pins for ping_windows.go. The gate box is Linux: the Windows
// file is compile-verified (GOOS=windows go vet/build) and pinned at source
// level here — real Winsock handle-reuse behavior cannot be exercised
// off-Windows (see DECISIONS m4-windgram-close-race-and-random-echo-id).
func TestM4_WinDgramSynchronizesFdAndUsesPerEngineEchoID(t *testing.T) {
	src := stripGoComments(readSource(t, "ping_windows.go"))

	// Per-engine random ID, not the shared constant.
	if strings.Contains(src, "probeID") {
		t.Error("ping_windows.go must not use the shared constant probeID (cross-instance echo crosstalk); use the per-engine winDgram.id")
	}
	for _, re := range []string{
		`id:\s*newRawEchoID\(\)`,
		`PutUint16\(msg\[4:\],\s*t\.id\)`,
		`Uint16\(buf\[4:\]\)\s*==\s*t\.id`,
	} {
		if !regexp.MustCompile(re).MatchString(src) {
			t.Errorf("ping_windows.go: missing %q", re)
		}
	}

	// fd guarded by RWMutex + closed flag.
	if !regexp.MustCompile(`type winDgram struct \{[^}]*sync\.RWMutex[^}]*closed\s+bool`).MatchString(src) {
		t.Error("winDgram must carry a sync.RWMutex and a closed flag")
	}
	send := m4FuncBody(t, src, "func (t *winDgram) send(")
	if !strings.Contains(send, "t.mu.RLock()") || !strings.Contains(send, "t.closed") {
		t.Error("winDgram.send must hold t.mu.RLock across Sendto and refuse when closed")
	}
	if i, j := strings.Index(send, "t.mu.RLock()"), strings.Index(send, "windows.Sendto("); i < 0 || j < 0 || i > j {
		t.Error("winDgram.send must take the RLock BEFORE windows.Sendto")
	}
	cl := m4FuncBody(t, src, "func (t *winDgram) close()")
	if !strings.Contains(cl, "t.mu.Lock()") || !strings.Contains(cl, "t.closed = true") {
		t.Error("winDgram.close must take the write lock and set closed")
	}
	if i, j := strings.Index(cl, "t.closed = true"), strings.Index(cl, "windows.Closesocket("); i < 0 || j < 0 || i > j {
		t.Error("winDgram.close must set closed BEFORE windows.Closesocket")
	}
	rd := m4FuncBody(t, src, "func (t *winDgram) readDgram(")
	if strings.Contains(rd, "Recvfrom(t.fd") {
		t.Error("readDgram must not read t.fd unguarded: snapshot it under RLock")
	}
	if !strings.Contains(rd, "t.mu.RLock()") || !strings.Contains(rd, "t.closed") {
		t.Error("readDgram must snapshot fd/closed under t.mu.RLock before each Recvfrom")
	}
}

// m4FuncBody returns the source from the line starting with sig to the next
// top-level "\n}\n". Fail-closed: a missed signature or terminator fails
// the test instead of returning ""/the rest of the file.
func m4FuncBody(t *testing.T, src, sig string) string {
	t.Helper()
	return mustFuncBody(t, src, sig)
}
