// downloadAsset/fetchRelease must not (a) remove the
// temp file while f is still open (Windows sharing violation strands the temp),
// (b) leave an unchecked f.Close() error, or (c) decode an unbounded body.

package main

import (
	"context"
	"fmt"
	"net/http"

	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFetchReleaseBodyLimitRejected(t *testing.T) {
	body := `{"tag_name":"v9.9.9","assets":[],"padding":"` + strings.Repeat("x", 3<<20) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	defer srv.Close()
	oldBase := releaseBase
	releaseBase = srv.URL + "/releases"
	t.Cleanup(func() { releaseBase = oldBase })
	client := newUpdaterClient(30 * time.Second)
	_, err := fetchRelease(context.Background(), client, "latest")
	if err == nil {
		t.Fatal("fetchRelease accepted a 3 MiB release payload — body must be capped (2 MiB)")
	}
}

func TestDownloadAssetErrorLeavesNoTempFile(t *testing.T) {
	// Deliberately lie about Content-Length: body is 50 bytes, header says 100.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.Write([]byte(strings.Repeat("y", 50)))
	}))
	defer srv.Close()
	dir := t.TempDir()
	_, err := downloadAsset(context.Background(), srv.URL+"/asset", dir)
	if err == nil {
		t.Fatal("downloadAsset must fail on the Content-Length mismatch")
	}
	matches, err := filepath.Glob(filepath.Join(dir, "pulsemon-update-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("after error, temp files left behind: %v", matches)
	}
}

func TestDownloadAssetCreatesStagedFile(t *testing.T) {
	payload := []byte("m10-ok-payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		w.Write(payload)
	}))
	defer srv.Close()
	dir := t.TempDir()
	got, err := downloadAsset(context.Background(), srv.URL+"/asset", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(got)
	if filepath.Dir(got) != dir {
		t.Fatalf("staged in %s; want %s", filepath.Dir(got), dir)
	}
	b, err := os.ReadFile(got)
	if err != nil || string(b) != string(payload) {
		t.Fatalf("staged content = %q (err=%v); want the payload", b, err)
	}
}

func TestDownloadAssetClosesBeforeRemove_SourceShape(t *testing.T) {
	// Every os.Remove(f.Name()) in downloadAsset must be preceded by a
	// f.Close() so the handle is not open at remove time (Windows sharing).
	src, err := os.ReadFile("update_verify.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, "func downloadAsset(ctx context.Context, ")
	end := strings.Index(text[start:], "\nfunc ")
	if start < 0 || end < 0 {
		t.Fatal("downloadAsset not found")
	}
	fn := text[start : start+end]
	// every line with os.Remove(f.Name()) must have a f.Close() within the
	// preceding 3 lines.
	lines := strings.Split(fn, "\n")
	for i, ln := range lines {
		if strings.Contains(ln, "os.Remove(f.Name())") {
			window := ""
			for j := i - 3; j < i; j++ {
				if j >= 0 {
					window += lines[j] + "\n"
				}
			}
			if !strings.Contains(window, "f.Close()") {
				t.Errorf("line %d: os.Remove without a preceding f.Close() in the window:\n%s", i+1, window+"  "+ln)
			}
		}
	}
	if !strings.Contains(fn, "if err := f.Close(); err != nil") {
		t.Error("downloadAsset must check f.Close()'s error on the success path")
	}
}
