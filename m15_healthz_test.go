package main

// M15 pins (docs/DECISIONS.md → m15-healthz-readonly-and-target-order):
// the container healthcheck (-healthz / -healthz-http) must not mutate
// the data dir (read-only store — the RW constructor ran two pools + WAL
// pragmas every 30s and created a missing DB), a plain install must probe
// the http:// candidates FIRST (https:443 first burns most of Docker's
// 8s healthcheck budget on a dead port), and each candidate gets a ~2s
// budget so the whole poll fits the 8s timeout.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

func TestM15HealthcheckUsesReadOnlyStore(t *testing.T) {
	src := stripGoComments(readSource(t, "main.go"))
	for _, name := range []string{"runHealthcheck", "runHealthcheckHTTP"} {
		body, ok := funcBody(src, name)
		if !ok {
			t.Fatalf("%s not found in main.go", name)
		}
		if !strings.Contains(body, "store.NewStoreReadOnly(dbPathFromEnv())") {
			t.Errorf("%s must open the store via store.NewStoreReadOnly(dbPathFromEnv()) (M15: the RW constructor opens two pools, runs WAL pragmas every 30s, and creates a missing DB)", name)
		}
		if strings.Contains(body, "store.NewStore(") {
			t.Errorf("%s still calls the read-write store constructor (M15)", name)
		}
	}
}

func TestM15HealthcheckHTTPTimeoutAndPlainFirstWiring(t *testing.T) {
	src := stripGoComments(readSource(t, "main.go"))
	body, ok := funcBody(src, "runHealthcheckHTTP")
	if !ok {
		t.Fatal("runHealthcheckHTTP not found in main.go")
	}
	if !strings.Contains(body, "Timeout: healthzTargetTimeout") {
		t.Error("runHealthcheckHTTP's client must use healthzTargetTimeout (M15: Docker's --timeout=8s is the whole budget for up to four candidates)")
	}
	if strings.Contains(body, "Timeout: 5 * time.Second") {
		t.Error("runHealthcheckHTTP still carries the old hardcoded 5s per-target timeout (M15)")
	}
	if !strings.Contains(body, `healthzTargets(db, loadListenerCfg(db).certPath == "")`) {
		t.Error(`runHealthcheckHTTP must pass plainFirst=(loadListenerCfg(db).certPath == "") so plain installs probe http:// first (M15)`)
	}
	if !strings.Contains(src, "healthzTargetTimeout = 2 * time.Second") {
		t.Error("healthzTargetTimeout must be the 2s package var (M15)")
	}
	// The updater's pollers keep the historical https-first order — the
	// M15 reorder is scoped to the container healthcheck.
	insrc := stripGoComments(readSource(t, "update_install.go"))
	for _, name := range []string{"waitHealthyWithTimeout", "waitSensorCount"} {
		b, ok := funcBody(insrc, name)
		if !ok {
			t.Fatalf("%s not found in update_install.go", name)
		}
		if !strings.Contains(b, "healthzTargets(db, false)") {
			t.Errorf("%s must keep the historical https-first order (healthzTargets(db, false)) (M15)", name)
		}
	}
}

func TestM15HealthzTargetsPlainFirstOrdering(t *testing.T) {
	// ":19299" -> localhost:19299 without consulting unitEnvVar.
	t.Setenv("PULSEMON_ADDR", ":19299")
	db := newTestDB(t) // initialized, no listener_https_port -> https port 443
	plain := healthzTargets(db, true)
	hist := healthzTargets(db, false)
	if len(plain) != len(hist) || len(plain) == 0 {
		t.Fatalf("plainFirst changed the target set: %v vs %v", plain, hist)
	}
	// Every http:// candidate precedes every https:// one (stable split).
	seenHTTPS := false
	for _, tgt := range plain {
		if strings.HasPrefix(tgt, "https://") {
			seenHTTPS = true
		} else if seenHTTPS {
			t.Fatalf("http:// candidate %q comes after an https:// one in plainFirst order: %v", tgt, plain)
		}
	}
	if !seenHTTPS {
		t.Fatalf("plainFirst order lost the https candidates: %v", plain)
	}
	// Positive control: the historical (updater) order is unchanged —
	// the first target is the https one, exactly as before the M15 change.
	if !strings.HasPrefix(hist[0], "https://") {
		t.Fatalf("historical order changed: first target %q, want https://", hist[0])
	}
}

func TestM15RunHealthcheckRefusesToCreateMissingDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	t.Setenv("PULSEMON_DB", path)
	if kind := runHealthcheck(); kind != dExit1 {
		t.Fatalf("runHealthcheck on a missing DB = %v, want dExit1", kind)
	}
	// The sharp M15 discriminator: the old RW constructor CREATED the
	// empty DB file here (and its WAL pragma could leave root-owned
	// sidecars behind); the read-only open must refuse without touching
	// the disk at all.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("runHealthcheck created/modified the DB path (%v) — the healthcheck must open read-only (M15)", err)
	}
}

func TestM15RunHealthcheckReadsLiveDB(t *testing.T) {
	// Positive control: an initialized DB with a live handle (the running
	// server's shape — WAL + shm present) still answers dExit0.
	path := filepath.Join(t.TempDir(), "hc.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	t.Setenv("PULSEMON_DB", path)
	if kind := runHealthcheck(); kind != dExit0 {
		t.Fatalf("runHealthcheck on a live initialized DB = %v, want dExit0", kind)
	}
}
