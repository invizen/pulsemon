// Batch-1 source-shape pins: m4 (downgradeGuard fails closed on a DB read
// error) and m6 (SharedEngine does not cache a cancelled-ctx failure and
// publishes the engine only after its reader starts).
package main

import (
	"regexp"
	"testing"
)

// m4: downgradeGuard must read the version floor via GetSettingErr (which
// surfaces real Store errors) and fail CLOSED on any non-nil error, rather
// than GetSetting (which swallows a transient SQLite read error to "" and
// would let a downgrade slip through on a flaky DB).
func TestDowngradeGuardFailsClosedOnReadError(t *testing.T) {
	src := readSource(t, "update_install.go")
	if !regexp.MustCompile(`db\.GetSettingErr\(maxVersionSeenSetting\)`).MatchString(src) {
		t.Fatal("downgradeGuard must read the floor via GetSettingErr, not the error-swallowing GetSetting")
	}
	// The err path must return an error (fail closed), not fall through to
	// the "no floor" no-op.
	if !regexp.MustCompile(`if err != nil \{[\s\S]*?return fmt\.Errorf\("downgrade guard`).MatchString(src) {
		t.Fatal("downgradeGuard must return an error when GetSettingErr fails (fail closed on the anti-downgrade control)")
	}
}

// m6: SharedEngine must (a) NOT cache sharedEngineErr when the caller's ctx
// was cancelled (a short-timeout PingNow at boot must not brick ICMP for the
// process lifetime), and (b) start e.run() BEFORE publishing
// sharedEngineInst (a concurrent reader must never see an engine whose reader
// has not started).
func TestSharedEngineCancelAndPublishOrder(t *testing.T) {
	src := readSource(t, "ping.go")
	// (a) the error cache is gated on ctx.Err() == nil.
	if !regexp.MustCompile(`if ctx\.Err\(\) == nil \{[\s\S]*?sharedEngineErr = err`).MatchString(src) {
		t.Fatal("SharedEngine must not cache sharedEngineErr when the caller ctx was cancelled (ctx.Err() != nil)")
	}
	// (b) e.run() is called before sharedEngineInst = e.
	runIdx := regexp.MustCompile(`e\.run\(\)`).FindStringIndex(src)
	pubIdx := regexp.MustCompile(`sharedEngineInst = e`).FindStringIndex(src)
	if runIdx == nil || pubIdx == nil {
		t.Fatalf("SharedEngine: e.run() (idx=%v) and sharedEngineInst = e (idx=%v) both required", runIdx, pubIdx)
	}
	if runIdx[0] > pubIdx[0] {
		t.Fatal("SharedEngine publishes sharedEngineInst BEFORE e.run() — a concurrent reader can get an engine whose reader has not started")
	}
}
