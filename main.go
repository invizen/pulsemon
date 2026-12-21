package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"pulsemon/internal/store"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	// MAJOR-2: the Docker image is FROM scratch (no /usr/share/zoneinfo),
	// so without the embedded tz database time.Local is hard-UTC and the
	// TZ environment variable cannot help — maintenance/DND windows
	// ("minutes from server-local midnight") would silently run in UTC.
	// ~450 KB; native installs are unaffected either way.
	_ "time/tzdata"
)

// listenAddr is the HTTP listen address. Override with PULSEMON_ADDR — a full
// "host:port" (e.g. ":9299" for all interfaces on 9299, "127.0.0.1:9299" for
// localhost only, or "10.0.0.5:9299" for a specific interface). Port 8080 was
// the original default but is heavily claimed on homelab boxes (Traefik,
// Pi-hole, reverse proxies); 9299 is the new default.
func listenAddr() string {
	if a := os.Getenv("PULSEMON_ADDR"); a != "" {
		return a
	}
	return ":9299"
}

// dbPathFromEnv returns the database path: PULSEMON_DB if set, else the
// platform default (the Docker /data volume on Linux, %ProgramData%\Pulsemon
// on Windows — see defaultDBPath in main_linux.go / main_windows.go).
func dbPathFromEnv() string {
	if p := os.Getenv("PULSEMON_DB"); p != "" {
		return p
	}
	return defaultDBPath()
}

// certFatal is the failure path for a TLS misconfiguration (partial env
// config, a configured-but-unreadable pair, an in-place-but-unloadable
// pair); stubbed in tests so log.Fatalf (which exits) does not kill the
// test process.
var certFatal = func(msg string) { log.Fatal(msg) }

// certPaths returns the TLS certificate/key pair to serve HTTPS with, or
// ("", "") for plain HTTP. Both PULSEMON_CERT and PULSEMON_KEY must be set
// together — a cert without a key (or vice versa) is a misconfiguration
// worth failing on at startup, not a half-working listener.
func certPaths() (string, string) {
	cert := os.Getenv("PULSEMON_CERT")
	key := os.Getenv("PULSEMON_KEY")
	if cert == "" && key == "" {
		return "", "" // plain HTTP
	}
	if cert == "" || key == "" {
		certFatal("CRITICAL: PULSEMON_CERT and PULSEMON_KEY must be set together")
	}
	return cert, key
}

// dispatchKind is the outcome of dispatching os.Args.
type dispatchKind int

const (
	dRunServer dispatchKind = iota
	dExit0
	dExit1
	dExit2
)

// cliUsage is the ONE usage text both unknown-input paths print (unknown
// flag, unknown command) — a single literal kills the drift risk the old
// duplicated Fprint blocks carried. Every case dispatch() handles must
// appear here: TestUsageTextCoversEveryDispatchedCase reds on drift (the
// old shape omitted restart and sign from BOTH copies).
const cliUsage = "Usage:\n" +
	"  pulsemon            start the monitor + dashboard\n" +
	"  pulsemon update [check|rollback|watchdog|VERSION] [--restart]  self-update (check only, roll back the last update, or pin a version); --restart also restarts the service\n" +
	"  pulsemon restart            apply a config that needs a fresh process (listener/TLS)\n" +
	"  pulsemon sign genkey|release       release-signing maintainer tool (run on the trusted release host)\n" +
	"  pulsemon auth-user add <user> [<password>]   create a dashboard account (first account enables auth); no <password> (or --password-stdin) reads it from stdin\n" +
	"  pulsemon auth-user remove <user>       delete a dashboard account\n" +
	"  pulsemon auth-user list                list dashboard accounts\n" +
	"  pulsemon -healthz | --healthz         verify the store is usable\n" +
	"  pulsemon -healthz-http | --healthz-http   verify the RUNNING server answers /api/healthz (container healthcheck)\n" +
	"  pulsemon -v | -version | --version | version   print the build version and exit\n"

// dispatch parses the command line and executes any non-server command.
// Only dRunServer means "fall through and start the HTTP server". Keeping it
// out of main() makes the arg handling testable (see cli_test.go); the one
// side effect that must live in main is os.Exit, so the caller exits with the
// kind's status.
func dispatch(args []string) dispatchKind {
	if len(args) <= 1 {
		return dRunServer
	}
	switch args[1] {
	case "update":
		// runUpdate returns its exit code instead of calling os.Exit
		// itself (os.Exit skips deferred cleanup of the downloaded temp
		// file); main() exits with the mapped status.
		switch runUpdate(args[2:]) {
		case 0:
			return dExit0
		case 2:
			return dExit2
		default:
			return dExit1
		}
	case "-healthz", "--healthz":
		return runHealthcheck()
	case "-healthz-http", "--healthz-http":
		// The HTTP form of the healthcheck (K2): verifies the RUNNING
		// server answers /api/healthz, not just that the store opens.
		return runHealthcheckHTTP()
	case "restart":
		// Apply a config that needs a fresh process (listener/TLS).
		return runRestartCommand()
	case "auth-user":
		// Dashboard accounts: pulsemon auth-user add|remove|list [NAME]
		return runAuthUser(args[2:])
	case "sign":
		// Release-signing maintainer tool: pulsemon sign genkey|release.
		// Not part of the update path; run on the trusted release host.
		switch runSignRelease(args[2:]) {
		case 0:
			return dExit0
		default:
			return dExit1
		}
	case "-v", "-version", "--version", "version":
		fmt.Println("pulsemon", Version)
		return dExit0
	}
	// Anything else must be a known flag. Unknown flags (pulsemon -invalid,
	// pulsemon --foo) previously fell through to a normal server start — the
	// operator's typo silently booted a dashboard instead of surfacing an
	// error.
	if strings.HasPrefix(args[1], "-") {
		fmt.Fprintf(os.Stderr, "pulsemon: unknown flag %q\n\n", args[1])
		fmt.Fprint(os.Stderr, cliUsage)
		if os.Getenv("PULSEMON_TEST_NOFATAL") == "" {
			os.Exit(1)
		}
		return dExit1
	}
	// an unknown NON-flag positional (e.g. "help", "status") must not
	// silently boot the server — surface usage and exit, matching the flag
	// path above.
	fmt.Fprintf(os.Stderr, "pulsemon: unknown command %q\n\n", args[1])
	fmt.Fprint(os.Stderr, cliUsage)
	if os.Getenv("PULSEMON_TEST_NOFATAL") == "" {
		os.Exit(1)
	}
	return dExit1
}

// runHealthcheck opens the store READ-ONLY (store.NewStoreReadOnly) so a
// container healthcheck never mutates the data dir: the RW constructor
// opened TWO pools and executed PRAGMA journal_mode(WAL) — a write lock —
// every 30s, and created an empty DB if the file was missing (running
// -healthz as root on a non-root install can leave root-owned -wal/-shm
// sidecars). NewStoreReadOnly carries busy_timeout(5000) as a
// per-connection pragma (bounds SQLITE_BUSY waits against the live
// writer), aliases probeDB to the main handle (one pool, zero writes),
// and refuses to create a missing file — a server that has not created
// its DB is not healthy. The COUNT additionally proves the schema exists.
// The CLI healthchecks use the unit-env DB fallback; server startup deliberately
// keeps dbPathFromEnv.
// History: docs/DECISIONS.md → n1-healthcheck-unit-db-path
// History: docs/DECISIONS.md → m15-healthz-readonly-and-target-order
func runHealthcheck() dispatchKind {
	db, err := store.NewStoreReadOnly(healthzDBPath())
	if err != nil {
		log.Printf("healthz: open: %v", err)
		return dExit1
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&n); err != nil {
		log.Printf("healthz: query: %v", err)
		return dExit1
	}
	return dExit0
}

// healthzTargetTimeout bounds each candidate endpoint probed by
// runHealthcheckHTTP (Docker's --timeout=8s is the whole budget for
// up to four candidates). History: docs/DECISIONS.md → m15-healthz-readonly-and-target-order
var healthzTargetTimeout = 2 * time.Second

// runHealthcheckHTTP is the HTTP form of the container healthcheck (K2): the plain -healthz flag only opens the store, so a
// wedged HTTP server (listener dead, handler panic-loop) still reports
// "healthy" to the container runtime. This flag does a real GET against the
// running server's /api/healthz and exits 0 ONLY when the pulsemon healthz
// payload comes back, polling every configured (scheme, port) candidate the
// same way the updater does (once a cert is installed the plain port is
// deliberately not bound). TLS verification is skipped for the same reason
// the updater skips it: the question is "is the server answering", not "is
// the certificate trusted" — a self-signed homelab cert must pass.
//
// the store is opened READ-ONLY (see runHealthcheck), the per-target
// timeout is healthzTargetTimeout (Docker's --timeout=8s is the whole
// budget and up to four candidates are polled), and a plain install (no
// cert configured) probes the http:// candidates FIRST — https:443 first
// would burn most of the 8s budget on a port nothing listens on.
// The CLI healthchecks use the unit-env DB fallback; server startup deliberately
// keeps dbPathFromEnv.
// History: docs/DECISIONS.md → n1-healthcheck-unit-db-path
// History: docs/DECISIONS.md → m15-healthz-readonly-and-target-order
func runHealthcheckHTTP() dispatchKind {
	db, err := store.NewStoreReadOnly(healthzDBPath())
	if err != nil {
		log.Printf("healthz-http: open: %v", err)
		return dExit1
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sensors").Scan(&n); err != nil {
		log.Printf("healthz-http: query: %v", err)
		return dExit1
	}
	client := &http.Client{
		Timeout: healthzTargetTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		// A 3xx from whatever answers :443 must NOT be followed: the
		// client skips TLS verification, so a redirect to an arbitrary
		// host would leak the probe to a third party unverified. Take
		// the last response as-is (the healthz contract already treats
		// a foreign answer as "not pulsemon").
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, t := range healthzTargets(db, loadListenerCfg(db).certPath == "") {
		resp, gerr := client.Get(t + "/api/healthz")
		if gerr != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && healthzPayloadOK(string(body)) {
			return dExit0
		}
	}
	log.Printf("healthz-http: no configured endpoint answered /api/healthz with the pulsemon payload")
	return dExit1
}

// tlsKeyPairOK pre-validates the cert+key pair the listener is about to
// serve. tls.LoadX509KeyPair reads both files and parses the key — so an
// encrypted or corrupt key is caught HERE, at startup, with a clear
// message, instead of surfacing mid-handshake from ServeTLS after the
// 30s bind-retry window. The pair is returned (not discarded), so
// startListener seeds the hot-reload callback with it — the first handshake
// serves the validated pair even if a cert renewal is mid-write when the
// first client connects.
func tlsKeyPairOK(cert, key string) (*tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &pair, nil
}

// newHTTPServer builds the production HTTP server: the read/idle/write
// timeouts and header cap that protect the listener from slowloris-style
// abuse.
//
// The server-level WriteTimeout (30s) bounds how long any handler may take
// to write its response: a client that never reads would otherwise pin the
// connection (and its goroutine) indefinitely. The slow writers — POST
// /api/update (~60s download+install), a max-timeout (30s) sensor ping,
// and a settings test against a hanging SMTP relay — each extend their
// own connection's deadline via http.ResponseController, so they are not
// cut off mid-work.
//
// The returned cancel func stops the server's BaseContext: runServer
// calls it after srv.Shutdown's 5s drain so a handler that OUTLIVED the
// drain (a 30s ping mid-probe) aborts its request context before the
// deferred db.Close() instead of running into a closed DB.
//
// Factored out of runServer so a test can pin the exact values.
func newHTTPServer(handler http.Handler) (*http.Server, context.Context, context.CancelFunc) {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// Per-request contexts derive from baseCtx, so baseCancel aborts
		// every in-flight handler (their r.Context() cancels) — the
		// shutdown's last word on a handler that outlived the drain.
		BaseContext: func(net.Listener) context.Context { return baseCtx },
	}, baseCtx, baseCancel
}

// reexecBindDeadline bounds a re-exec child's bind retries. The parent's
// shutdown is structurally bounded at 20s (the 5s HTTP-drain + 10s
// probe-worker + 3s alert pre-drain + 2s alert cleanup-drain backstops in
// runServer); 45s covers that worst case with margin so a slow parent
// release never loses the race.
// A var (not const) so tests can shorten it.
var reexecBindDeadline = 45 * time.Second

// bindFatal is the failure path for a bind that will not succeed; stubbed
// in tests so log.Fatalf (which exits) does not kill the test process.
// (Same pattern as certFatal.)
var bindFatal = func(msg string) { log.Fatal(msg) }

// bindServeWithRetry runs bind — which serves the server on a fresh
// listener and blocks until it stops — and retries failed BINDS while a
// re-exec parent may still hold the port. A successful serve and a clean
// shutdown (http.ErrServerClosed) are both normal exits. Any other error:
// fail immediately when not re-exec'ing (a port conflict or permission
// error will not resolve on its own), or at the deadline when re-exec'ing —
// UNLESS stop has closed: a shutdown in flight makes the bind failure moot,
// and bindFatal's os.Exit(1) would skip runServer's deferred db.Close().
func bindServeWithRetry(retry bool, stop <-chan struct{}, label string, bind func() error) {
	deadline := time.Now().Add(reexecBindDeadline)
	for {
		select {
		case <-stop:
			log.Printf("bind (%s) interrupted by shutdown", label)
			return
		default:
		}
		err := bind()
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return
		}
		if !retry || time.Now().After(deadline) {
			// if shutdown was requested while the bind is failing, return
			// gracefully instead of fatal-ing (the process is going away).
			select {
			case <-stop:
				log.Printf("bind (%s) interrupted by shutdown", label)
				return
			default:
			}
			bindFatal("Listen (" + label + "): " + err.Error())
			// bindFatal exits in production (log.Fatal); tests override it
			// to not-exit — return so we never fall through to the retry select.
			return
		}
		select {
		case <-stop:
			log.Printf("bind (%s) interrupted by shutdown", label)
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// boundListenerAddr holds the address THIS process binds, set by
// startListener before the bind: pulsemon binds exactly ONE listener
// (TLS replaces plain on restart), so the TLS test-bind probe must not
// reject a target port equal to the live bind address — the restart
// REPLACES the socket. Empty until the first bind.
// History: docs/DECISIONS.md ->
// m-batch-20261214-m14-live-listener-probe.
var boundListenerAddr atomic.Value

// tlsPairFatalMsg returns the certFatal message for an unservable
// CONFIGURED TLS pair, or "" when TLS is off, the pair is loadable, or
// PULSEMON_ALLOW_PLAINTEXT_FALLBACK=1 opts into warn-and-serve-plain.
// runServer calls it BEFORE any worker starts (a certFatal mid-WAL-write
// used to terminate the process with the probe worker and maint scheduler
// already writing, no ctx cancel, no db.Close); startListener re-runs the
// same checks so its fail-closed contract (and the test stubs on
// certFatal) are unchanged. The duplication is deliberate: startListener
// keeps its exact historical shape.
// History: docs/DECISIONS.md -> m-batch-20261214-m29-validate-before-workers.
func tlsPairFatalMsg(db *store.Store) string {
	cfg := loadListenerCfg(db)
	if cfg.certPath == "" {
		return ""
	}
	var missing string
	if _, err := os.Stat(cfg.certPath); err != nil {
		missing = cfg.certPath + ": " + err.Error()
	} else if _, err := os.Stat(cfg.keyPath); err != nil {
		missing = cfg.keyPath + ": " + err.Error()
	}
	if missing != "" {
		if os.Getenv("PULSEMON_ALLOW_PLAINTEXT_FALLBACK") == "1" {
			return ""
		}
		return "CRITICAL: TLS is configured (" + cfg.source + ") but " + missing + " — fix the files, or set PULSEMON_ALLOW_PLAINTEXT_FALLBACK=1 to serve plain HTTP in the meantime"
	}
	if _, perr := tls.LoadX509KeyPair(cfg.certPath, cfg.keyPath); perr != nil {
		return fmt.Sprintf("TLS: %s + %s are in place but cannot be loaded: %v", cfg.certPath, cfg.keyPath, perr)
	}
	return ""
}

// startListener starts the HTTP (and, when a TLS pair is in place,
// HTTPS) listener in the background and wires its fatal errors to
// log.Fatalf.
//
// HTTPS is served on the configured TLS port; the plain-HTTP port is
// NOT bound when TLS is active — the dashboard is reachable only over
// TLS. This is deliberate: a box that uploaded a cert must not stay
// reachable in plaintext at all.
//
// When PULSEMON_RESTARTING is set (we are the child of a re-exec), the
// bind may fail for up to ~30s while the parent still holds the port;
// bindServeWithRetry retries it until reexecBindDeadline instead of
// dying (a shutdown landing in that window wins and exits cleanly).
//
// srv.Addr and srv.TLSConfig are configured SYNCHRONOUSLY, before the
// serve goroutine spawns: srv.Shutdown reads both, and a concurrent
// write from the goroutine is a data race.
// startListener binds and serves until stop fires. It reports whether the port
// was actually bound: on the shutdown-before-bind path it returns
// false, and callers (the Windows SCM onReady) must not report a service that
// never bound its socket.
func startListener(srv *http.Server, db *store.Store, stop <-chan struct{}) bool {
	setup, err := prepareListener(srv, db, stop)
	if err != nil {
		return false
	}
	ln, err := bindListenerWithRetry(setup.retry, stop, func() (net.Listener, error) {
		return net.Listen("tcp", setup.addr)
	})
	if err != nil {
		bindFatal("Listen (" + setup.label + "): " + err.Error())
		return false
	}
	if ln == nil {
		return false
	}
	return startBoundListener(setup, ln)
}

// listenerSetup is the validated listener configuration shared by the
// early-bind and serve phases. Binding and serving are deliberately separate:
// runServer can hold the socket before starting any database workers.
// History: docs/DECISIONS.md → bind-before-workers.
type listenerSetup struct {
	srv   *http.Server
	addr  string
	tlsOn bool
	retry bool
	stop  <-chan struct{}
	label string
}

// prepareListener validates TLS and configures srv without binding a socket.
// The caller owns the listener lifecycle after this returns.
func prepareListener(srv *http.Server, db *store.Store, stop <-chan struct{}) (listenerSetup, error) {
	cfg := loadListenerCfg(db)
	setup := listenerSetup{
		srv:   srv,
		retry: os.Getenv("PULSEMON_RESTARTING") == "1",
		stop:  stop,
	}
	// The env var marks THIS process as a re-exec child; leaving it set
	// leaks it into every child this process spawns.
	os.Unsetenv("PULSEMON_RESTARTING")

	tlsOn := false
	if cfg.certPath != "" {
		var missing string
		if _, err := os.Stat(cfg.certPath); err != nil {
			missing = cfg.certPath + ": " + err.Error()
		} else if _, err := os.Stat(cfg.keyPath); err != nil {
			missing = cfg.keyPath + ": " + err.Error()
		}
		if missing != "" {
			if os.Getenv("PULSEMON_ALLOW_PLAINTEXT_FALLBACK") == "1" {
				log.Printf("WARNING: TLS is configured (%s) but %s is not readable; PULSEMON_ALLOW_PLAINTEXT_FALLBACK=1 — serving plain HTTP until it is in place", cfg.source, missing)
			} else {
				msg := "CRITICAL: TLS is configured (" + cfg.source + ") but " + missing + " — fix the files, or set PULSEMON_ALLOW_PLAINTEXT_FALLBACK=1 to serve plain HTTP in the meantime"
				certFatal(msg)
				return setup, errors.New(msg)
			}
		} else {
			pair, perr := tlsKeyPairOK(cfg.certPath, cfg.keyPath)
			if perr != nil {
				msg := fmt.Sprintf("TLS: %s + %s are in place but cannot be loaded: %v", cfg.certPath, cfg.keyPath, perr)
				certFatal(msg)
				return setup, errors.New(msg)
			}
			// ServeTLS natively advertises h2 + http/1.1 ALPN. GetCertificate
			// re-reads the pair when its fingerprint changes.
			srv.TLSConfig = &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: hotReloadCert(cfg.certPath, cfg.keyPath, pair),
			}
			tlsOn = true
		}
	}
	addr := listenAddr()
	if tlsOn {
		addr = httpsAddrFor(cfg.httpsPort)
		log.Println("Starting server on " + addr + " (TLS, cert " + cfg.source + ")")
	} else {
		log.Println("Starting server on " + addr)
	}
	srv.Addr = addr
	// Record the address this process binds for the TLS test-bind probe.
	// History: docs/DECISIONS.md -> m-batch-20261214-m14-live-listener-probe.
	boundListenerAddr.Store(addr)
	setup.addr = addr
	setup.tlsOn = tlsOn
	setup.label = addr
	if tlsOn {
		setup.label = "TLS: " + addr
	}
	return setup, nil
}

// bindListenerWithRetry binds one socket without serving it. A nil listener
// and nil error means shutdown landed before the first successful bind.
// History: docs/DECISIONS.md → bind-before-workers.
func bindListenerWithRetry(retry bool, stop <-chan struct{}, bind func() (net.Listener, error)) (net.Listener, error) {
	deadline := time.Now().Add(reexecBindDeadline)
	for {
		select {
		case <-stop:
			return nil, nil
		default:
		}
		ln, err := bind()
		if err == nil {
			return ln, nil
		}
		if !retry || time.Now().After(deadline) {
			select {
			case <-stop:
				return nil, nil
			default:
			}
			return nil, err
		}
		select {
		case <-stop:
			return nil, nil
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// serveListenerWithRetry serves an already-bound listener. If a later serve
// fails in re-exec mode, it binds a fresh socket before trying again; the
// first successful bind is still the onReady signal.
func serveListenerWithRetry(setup listenerSetup, ln net.Listener, signalBound func()) {
	first := true
	bindServeWithRetry(setup.retry, setup.stop, setup.label, func() error {
		var current net.Listener
		if first {
			first = false
			current = ln
		} else {
			var err error
			current, err = net.Listen("tcp", setup.addr)
			if err != nil {
				return err
			}
		}
		signalBound()
		defer current.Close()
		if setup.tlsOn {
			return setup.srv.ServeTLS(current, "", "")
		}
		return setup.srv.Serve(current)
	})
}

// startBoundListener starts serving a socket that bindListenerWithRetry
// already owns. It reports whether the first bind completed before stop.
func startBoundListener(setup listenerSetup, ln net.Listener) bool {
	bound := make(chan struct{})
	var boundOnce sync.Once
	signalBound := func() { boundOnce.Do(func() { close(bound) }) }
	go serveListenerWithRetry(setup, ln, signalBound)
	select {
	case <-bound:
		return true
	case <-setup.stop:
		_ = ln.Close()
		return false
	}
}

// listenTLS binds and serves TLS on a fresh listener; returns when the
// server is shut down. ServeTLS(ln, "", "") uses srv.TLSConfig (set
// synchronously by startListener) and natively advertises h2 + http/1.1
// ALPN. signalBound marks the first successful bind (startListener's
// onReady gate waits on it). The listener is always closed so a retry
// after a failed serve does not leak a socket.
func listenTLS(srv *http.Server, addr string, signalBound func()) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	signalBound() // the socket is bound — the server is reachable
	defer ln.Close()
	return srv.ServeTLS(ln, "", "")
}

// certFingerprint is the change-detector fingerprint for the cert/key pair.
// mtime alone is NOT enough: an in-place writer (acme.sh deploy, cp >) can
// finish writing within the SAME coarse mtime tick (the kernel stamps mtime
// from the ~1-4ms coarse clock) as the mid-write stat, so an mtime-only
// fingerprint can permanently pin a failed reload. Size catches the common
// half-written file (short read → short stat); the same-size-same-tick race
// that size cannot see is bounded by certReloadRetry, which re-attempts the
// reload on a backoff even when the fingerprint is unchanged.
type certFingerprint struct {
	certMT, keyMT time.Time
	certSz, keySz int64
}

// certReloadRetry bounds how long a failed reload may go un-retried while the
// fingerprint stays unchanged (the coarse-mtime-tick in-place-write race).
// A var (not const) so tests can shorten it.
var certReloadRetry = 10 * time.Second

// certStatMemo is the (mtime, size) fingerprint memo window for the
// GetCertificate hot-reload path: a burst of handshakes (short-lived
// connections) costs one stat pair per window, not two syscalls per
// handshake. A replaced pair lands at most one window late.
var certStatMemo = 1 * time.Second

// hotReloadCert returns a tls.Config.GetCertificate that serves the pair at
// (certPath, keyPath), re-loading it whenever either file's (mtime, size)
// fingerprint changes. A failed reload (half-written file, transient mismatch)
// keeps the LAST GOOD pair instead of failing every handshake. While the files
// stay broken it is NOT re-parsed + re-logged on every handshake: the failure
// is logged once per fingerprint change, and re-attempts run on the
// certReloadRetry backoff — so a permanently broken pair costs one log line,
// while a repair that lands inside the same mtime tick as the half-written
// state (in-place write, coarse timestamp granularity) is still picked up
// within the backoff instead of pinning a dead pair forever.
// The initial load failure surfaces as a handshake error (the
// pair was already validated by tlsKeyPairOK before serve starts, so this
// only bites on a genuinely broken file at runtime).
func hotReloadCert(certPath, keyPath string, seed *tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var (
		mu      sync.Mutex
		cached  *tls.Certificate
		seen    certFingerprint
		due     bool // a failed reload is due for a backoff re-attempt
		retryAt time.Time
	)
	statFP := func() certFingerprint {
		var fp certFingerprint
		if fi, err := os.Stat(certPath); err == nil {
			fp.certMT, fp.certSz = fi.ModTime(), fi.Size()
		}
		if fi, err := os.Stat(keyPath); err == nil {
			fp.keyMT, fp.keySz = fi.ModTime(), fi.Size()
		}
		return fp
	}
	if seed != nil {
		cached = seed
		seen = statFP() // fingerprint of the just-validated pair: the first handshake serves the seed without re-reading
	}
	fpMemo, fpMemoAt := certFingerprint{}, time.Time{}
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		// Fingerprint memoized under the same mutex for certStatMemo: the
		// hot path stops being two stats per handshake; a burst of
		// handshakes costs one stat pair per window.
		fp := fpMemo
		if time.Since(fpMemoAt) >= certStatMemo {
			fp = statFP()
			fpMemo, fpMemoAt = fp, time.Now()
		}
		if cached != nil && fp == seen && (!due || time.Now().Before(retryAt)) {
			return cached, nil
		}
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			if cached != nil {
				// Log once per fingerprint change, not once per
				// (re)attempt: the backoff re-attempt of the SAME
				// broken fingerprint stays silent.
				if fp != seen {
					log.Printf("tls: cert reload from %s/%s failed (%v) — keeping the previous pair", certPath, keyPath, err)
				}
				seen = fp
				due, retryAt = true, time.Now().Add(certReloadRetry)
				return cached, nil
			}
			return nil, err
		}
		cached = &pair
		seen = fp
		due = false
		return cached, nil
	}
}

// authUserUsage is the single usage string for `pulsemon auth-user` (the
// add forms: <user> <pass> is the legacy argv form; <user> alone or with
// --password-stdin reads the password from stdin).
const authUserUsage = "usage: pulsemon auth-user add <username> [<password>|--password-stdin] | remove <username> | list"

// authAddArgs is the parsed `auth-user add` argument set.
type authAddArgs struct {
	user      string
	pass      string
	fromStdin bool // password comes from stdin (one line)
	err       error
}

// parseAuthAddArgs accepts the three add forms:
//
//	add <user> <pass>           legacy (password in argv — insecure, warned)
//	add <user>                  password from stdin (one line)
//	add <user> --password-stdin  password from stdin (one line)
//
// Anything else is a usage error (dExit2 at the call site).
func parseAuthAddArgs(args []string) authAddArgs {
	usage := errors.New("usage: pulsemon auth-user add <username> [<password>|--password-stdin]")
	stdinFlag := false
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--password-stdin" {
			stdinFlag = true
			continue
		}
		rest = append(rest, a)
	}
	switch len(rest) {
	case 1:
		// No password in argv: it comes from stdin. The explicit flag is
		// accepted too (redundant, but explicit intent is good).
		return authAddArgs{user: rest[0], fromStdin: true}
	case 2:
		if stdinFlag {
			return authAddArgs{err: usage} // <user> <pass> + flag is ambiguous
		}
		return authAddArgs{user: rest[0], pass: rest[1]}
	default:
		return authAddArgs{err: usage}
	}
}

// readPasswordLine reads one line from r, stripping the trailing newline
// (and CR). An empty result is an error up front: it would otherwise hit
// the weak-password gate with a confusing message. The 4096-byte reader
// bound prevents an unbounded newline-free allocation; existing password
// validation still rejects overlong credentials.
// History: docs/DECISIONS.md → n5-sensor-tags-and-stdin-cap
func readPasswordLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("empty password on stdin")
	}
	return line, nil
}

// runAuthUser manages dashboard accounts from the host:
//
//	pulsemon auth-user add <username> <password>      (legacy; password in argv)
//	pulsemon auth-user add <username>                 (password from stdin, one line)
//	pulsemon auth-user add <username> --password-stdin (password from stdin, one line)
//	pulsemon auth-user remove <username>
//	pulsemon auth-user list
//
// add on an open (no-users) dashboard is what enables authentication.
// remove is refused for the last remaining user — `auth-user remove` on
// the final account errors, and the "disable authentication" action in the
// dashboard (which removes all users) is the explicit off-switch.
//
// The 3-arg form keeps the password in argv (visible in `ps` and shell
// history), so it warns; the stdin forms are the recommended path. When
// the stdin forms read from a TTY they warn that the input will be echoed
// (x/term is not a dependency, so there is no echo suppression).
func runAuthUser(args []string) dispatchKind {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, authUserUsage)
		return dExit2
	}

	// Validate the complete invocation before resolving or opening the DB.
	// History: docs/DECISIONS.md → auth-user-cli-readonly.
	// In particular, a typo or a missing argument must not create a root-owned
	// database, run migrations, or start SQLite hygiene for a CLI typo.
	action := args[0]
	var addArgs authAddArgs
	switch action {
	case "add":
		addArgs = parseAuthAddArgs(args[1:])
		if addArgs.err != nil {
			fmt.Fprintln(os.Stderr, addArgs.err.Error())
			return dExit2
		}
		if addArgs.fromStdin {
			// A pipe/file stdin (the normal case) is read silently; a TTY
			// would echo — say so, since there is no echo suppression
			// (x/term is not a dependency).
			if fi, serr := os.Stdin.Stat(); serr == nil && fi.Mode()&os.ModeCharDevice != 0 {
				fmt.Fprintln(os.Stderr, "warning: reading the password from the terminal; it will be echoed")
			}
			line, rerr := readPasswordLine(os.Stdin)
			if rerr != nil {
				fmt.Fprintln(os.Stderr, "auth-user add: password from stdin:", rerr)
				return dExit1
			}
			addArgs.pass = line
		} else {
			fmt.Fprintln(os.Stderr, "warning: the password is visible in `ps` and shell history — prefer `pulsemon auth-user add <username>` (password from stdin) or `--password-stdin`")
		}
	case "remove":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: pulsemon auth-user remove <username>")
			return dExit2
		}
	case "list":
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "usage: pulsemon auth-user list")
			return dExit2
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown auth-user action %q\n%s\n", action, authUserUsage)
		return dExit2
	}

	// M19-auth-dbpath: install.sh puts PULSEMON_DB in the systemd unit, not in the
	// operator's shell — dbPathFromEnv (shell env only, default
	// /data/pulsemon.db) opened the WRONG store on standard Linux
	// installs: `pulsemon auth-user add` either failed or wrote to the
	// wrong DB while the live service stayed in open setup mode.
	// healthzDBPath adds the unit-env fallback the updater's CLI already
	// uses; the absolute-path guard mirrors ensureDataDir's server-side
	// rejection (a relative path would put the secret-holding store in
	// the CLI's working directory).
	dbPath := healthzDBPath()
	if !filepath.IsAbs(dbPath) {
		fmt.Fprintf(os.Stderr, "auth-user: PULSEMON_DB must be an absolute path (got %q) — refusing to create the secret-holding store in the working directory\n", dbPath)
		return dExit1
	}

	if action == "list" {
		// list is a pure read: never chmod, create, migrate, or checkpoint the
		// live database. A missing DB is simply an empty user set.
		if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
			fmt.Println("No dashboard users — authentication is disabled.")
			return dExit0
		} else if err != nil {
			log.Printf("auth-user list: stat: %v", err)
			return dExit1
		}
		db, err := store.NewStoreReadOnlyNoSidecars(dbPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fmt.Println("No dashboard users — authentication is disabled.")
				return dExit0
			}
			log.Printf("auth-user list: open: %v", err)
			return dExit1
		}
		defer db.Close()
		users, err := db.ListUsers()
		if err != nil {
			log.Printf("auth-user list: %v", err)
			return dExit1
		}
		if len(users) == 0 {
			fmt.Println("No dashboard users — authentication is disabled.")
			return dExit0
		}
		for _, u := range users {
			fmt.Println(u.Username)
		}
		return dExit0
	}

	// The same data-dir hardening the server applies in ensureDataDir:
	// this CLI path opens (and may CREATE) the secret-holding store before
	// any server boot, so without the umask + file-tightening pass,
	// `pulsemon auth-user add` on a fresh install leaves 0644
	// world-readable pulsemon.db/-wal/-shm (bcrypt hashes, webhook/SMTP
	// secrets) on multi-user Linux hosts.
	hardenDataPath(dbPath)

	db, err := store.NewStore(dbPath)
	if err != nil {
		log.Printf("auth-user: open: %v", err)
		return dExit1
	}
	defer db.Close()
	// The users table is created by InitSchema (the server runs it on
	// startup); run it here too so the CLI works on a store that has
	// never had a server boot (idempotent).
	if err := db.InitSchema(); err != nil {
		log.Printf("auth-user: schema: %v", err)
		return dExit1
	}
	// Legacy-token migration (the server's startup step, also run here so
	// a CLI-driven account on a pre-server legacy install doesn't strand
	// the token or leave a zero-admin install).
	if err := store.MigrateLegacyAuthToken(db); err != nil {
		log.Printf("auth-user: legacy token migration: %v", err)
	}
	a := NewAuthState(db)
	if action == "add" {
		if err := a.AddUser(context.Background(), addArgs.user, addArgs.pass); err != nil {
			fmt.Fprintln(os.Stderr, "auth-user add:", err)
			return dExit1
		}
		if n, _ := db.UserCount(); n == 1 {
			fmt.Println("Dashboard authentication is now ENABLED —", addArgs.user, "can log in at the dashboard URL.")
		} else {
			fmt.Println("User added:", addArgs.user)
		}
		return dExit0
	}

	if err := a.RemoveUser(context.Background(), args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "auth-user remove:", err)
		return dExit1
	}
	if n, _ := db.UserCount(); n == 0 {
		fmt.Println("Dashboard authentication is now DISABLED — no users remain.")
	} else {
		fmt.Println("User removed:", args[1])
	}
	return dExit0
}

// startupAuthMigrations is the post-InitSchema auth boot sequence: the
// legacy-token migration (idempotent, EVERY boot — a deferral must stay
// retryable, which a version stamp would make impossible) and then the
// bootstrapped latch (which bails while a token is pending).
func startupAuthMigrations(db *store.Store) {
	if err := store.MigrateLegacyAuthToken(db); err != nil {
		log.Printf("WARNING: legacy auth_token migration failed: %v", err)
	}
	migrateAuthBootstrapped(db)
}

// migrateAuthBootstrapped marks legacy installs as bootstrapped so the
// setup-mode gate (authGate) only applies to genuinely fresh installs.
//
// v0.3.10 incident: an install that predates the setup-mode gate and ran
// with auth off — zero users, no auth_bootstrapped flag — is indistinguishable
// from a fresh install, and upgrading it locked the dashboard to the
// bootstrap surface (prod zenweb). The discriminator is probe history: a
// legacy install has rows in probes; a fresh install has none. A legacy
// install keeps its documented "auth off = fully open" behavior; a fresh
// install stays in setup mode until the first account exists.
//
// A PENDING legacy token bails the latch: stamping auth_bootstrapped=1 on a
// 0-user install opens the dashboard (auth off) on top of a token-protected
// install whose migration deferred, and the latch is monotonic. The token
// migration stamps the flag itself on success, so a successful boot still
// latches. A token READ failure bails too: fail closed, not open.
//
// Idempotent: once a user exists or the flag is set, it is a no-op.
func migrateAuthBootstrapped(db *store.Store) {
	if tok, err := db.GetSettingErr("auth_token"); err != nil || tok != "" {
		return
	}
	n, err := db.UserCount()
	if err != nil || n > 0 {
		return
	}
	if db.GetSetting("auth_bootstrapped") == "1" {
		return
	}
	// EXISTS short-circuits on the first row; COUNT(*) would scan the whole
	// probes table just to decide "any history?".
	var hasProbes bool
	if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM probes)").Scan(&hasProbes); err != nil || !hasProbes {
		return
	}
	if err := db.SetSetting("auth_bootstrapped", "1"); err != nil {
		log.Printf("WARNING: failed to set auth_bootstrapped flag: %v", err)
		return
	}
	log.Println("Legacy install (probe history, no accounts): keeping auth off — dashboard stays fully open")
}

func main() {
	// Self-update, healthcheck, and version are dispatched before the server
	// starts; unknown flags are rejected there (see dispatch). The data dir
	// is ensured in runServer (the only path that opens the DB), NOT here —
	// a `-version`/`update`/`healthz` invocation must work on a host where
	// the default data dir can't be created (non-root, /data absent);
	// fatalling at process start broke the whole CLI surface (v0.3.20 verification catch).
	switch dispatch(os.Args) {
	case dExit0:
		return
	case dExit1:
		os.Exit(1)
	case dExit2:
		os.Exit(2)
	}

	// Platform entry point: a signal-driven loop on Linux, the Windows service
	// control manager on Windows. Both funnel into runServer (main_linux.go /
	// main_windows.go).
	runMain()
}

// runServer starts the DB, binds the HTTP listener before any background
// worker, serves after the interrupted-delete sweep, then blocks until stop
// is closed and performs the clean shutdown sequence. Bind failures are
// returned so the deferred db.Close runs before the platform entry point exits.
// onReady is called once the listener is bound and serving.
// History: docs/DECISIONS.md → bind-before-workers.
func runServer(stop <-chan struct{}, onReady func()) error {
	// Ensure the platform data dir exists before the DB opens. On Linux this
	// also refuses a RELATIVE PULSEMON_DB — a hard startup error,
	// because a relative path would put the DB (and its secrets) in the
	// process's working directory. This lives here (not in main) so the
	// -version/update/healthz CLI dispatch works on hosts where the default
	// data dir can't be created.
	if err := ensureDataDir(); err != nil {
		log.Fatalf("pulsemon: %v", err)
	}

	db, err := store.NewStore(dbPathFromEnv())
	if err != nil {
		log.Fatalf("Failed to open DB: %v", err)
	}
	defer db.Close()

	if err := db.InitSchema(); err != nil {
		log.Fatalf("Failed to init schema: %v", err)
	}

	// Legacy-install migration (v0.3.10 incident): pre-setup-mode installs
	// that ran with auth off must stay fully open — see
	// startupAuthMigrations (token migration first: a pending token must
	// not have the bootstrapped latch stamped on top of it).
	startupAuthMigrations(db)
	// Anti-downgrade bookkeeping: record this version as the
	// highest this install has ever run (monotonic, best-effort). The
	// self-update paths (CLI + dashboard) refuse release tags below this
	// floor — a replayed old build under a newer-looking tag must not
	// install over a box that has already run something newer.
	bumpMaxVersionSeen(db)

	if err := db.SeedSensors(); err != nil {
		log.Printf("Warning: failed to seed sensors: %v", err)
	}

	// Probe trust bundle (PULSEMON_CA_FILE) must be in place before the
	// first probe runs (see initProbeCA).
	if err := initProbeCA(); err != nil {
		log.Fatalf("FATAL: %v", err)
	}

	pw := NewProbeWorker(db)
	ctx, cancel := context.WithCancel(context.Background())
	// Track the worker so shutdown can wait for it: Run returns only after
	// every per-sensor probe loop has exited (see ProbeWorker.Run), which is
	// the guarantee that no probe write is in flight when we close the DB.
	workerDone := make(chan struct{})
	// Validate the TLS pair BEFORE any worker starts writing: the
	// certFatal inside startListener used to fire only after pw.Run and
	// the maint scheduler were already running, so log.Fatal terminated
	// mid-WAL-write with no ctx cancel and no db.Close. Production
	// certFatal exits here with a quiet DB; the stubbed-fatal test path
	// is unchanged (startListener re-runs the check).
	// History: docs/DECISIONS.md ->
	// m-batch-20261214-m29-validate-before-workers.
	if msg := tlsPairFatalMsg(db); msg != "" {
		certFatal(msg)
	}
	server := NewServer(db, pw)
	srv, baseCtx, baseCancel := newHTTPServer(server.authGate())
	// Hand the server-lifetime context to the Server so request cleanup
	// finishes before the deferred DB close. These defers also make early
	// bind failures cancel their contexts before db.Close runs.
	server.shutdownCtx = baseCtx
	defer baseCancel()
	defer cancel()

	setup, err := prepareListener(srv, db, stop)
	if err != nil {
		return err
	}
	// Bind before the delete sweep, probe worker, or maintenance scheduler:
	// a bind failure must not leave background writers running, and a re-exec
	// child must wait for the parent's socket before doing any of that work.
	ln, err := bindListenerWithRetry(setup.retry, stop, func() (net.Listener, error) {
		return net.Listen("tcp", setup.addr)
	})
	if err != nil {
		return fmt.Errorf("listen (%s): %w", setup.label, err)
	}
	if ln == nil {
		return nil
	}
	defer ln.Close()

	// Finish interrupted sensor deletions after the socket is bound but
	// before any worker or HTTP handler can write. Serving remains gated on
	// this sweep; binding alone does not expose handlers to a live delete.
	// History: docs/DECISIONS.md -> m-batch-20261214-m11-sweep-before-listener,
	// bind-before-workers.
	pw.sweepInterruptedDeletes(ctx)
	go func() {
		defer close(workerDone)
		pw.Run(ctx)
	}()

	// Scheduled-maintenance reconciler (maint_sched.go): shares the
	// worker's ctx — cancel() at shutdown stops it — and schedDone keeps
	// its in-flight reconcile out of the deferred db.Close(). Started
	// here, NOT in NewServer: handler tests build servers directly and
	// must never spawn the loop.
	schedDone := make(chan struct{})
	go func() {
		defer close(schedDone)
		server.StartMaintScheduler(ctx)
	}()
	// Auth off (set up, then all accounts deleted) with no
	// PULSEMON_ALLOWED_HOSTS means the dashboard is fully open to any
	// reachable host — including a DNS-rebinding page reading
	// /api/sensors (targets + creds) and /api/settings (SMTP user,
	// Telegram chat ID). Warn loudly so the operator knows the exposure
	// and can set the allowlist.
	if server.auth.Bootstrapped() && !server.auth.Enabled() && len(server.allowedHosts) == 0 {
		log.Println("WARNING: auth is off (all accounts deleted) and PULSEMON_ALLOWED_HOSTS is unset — the dashboard is fully open to any reachable host, including DNS-rebinding reads of sensor targets and settings. Set PULSEMON_ALLOWED_HOSTS to restrict it.")
	}
	// Setup mode (no account ever created): the first-account endpoint is
	// open to LAN-shaped Hosts on EVERY interface this process listens on.
	// The host-shape gate stops rebinding pages (public-zone Hosts), not
	// direct-IP access — on a VPS or port-forwarded host, anyone who can
	// reach the IP can win the admin account. The operator closes the
	// window by creating the account (or binding a specific interface
	// with PULSEMON_ADDR).
	if !server.auth.Bootstrapped() {
		log.Println("WARNING: setup mode — no dashboard account exists yet; the first-account endpoint is open on every interface this process listens on. Create the account now (pulsemon auth-user add) to close it.")
	}
	// authGate re-checks the enabled state (user count) per request: a
	// host `pulsemon auth-user add/remove` must take effect on the very
	// next request without a restart.
	// Serve only after the interrupted-delete sweep and worker startup.
	// startBoundListener reports whether the already-bound socket was
	// serving when stop fired; onReady must remain gated on that result.
	bound := startBoundListener(setup, ln)
	if bound && onReady != nil {
		// report Running only for a port that actually bound — on
		// the shutdown-before-serve path startBoundListener returns false and the
		// SCM would otherwise claim a service that never served.
		onReady()
	}

	<-stop
	log.Println("Shutting down...")

	// 1. Stop the HTTP server FIRST: the listener closes immediately, and
	// every ACTIVE handler (dashboard polls, settings tests, sensor edits)
	// drains up to 5s while the DB is still open and the probe worker is
	// still alive. Stopping it LAST would leave a handler slower than the
	// 5s drain budget — an SMTP test
	// against a hanging server runs up to ~25s (10s dial + 15s conn
	// deadline), a webhook test up to its 10s client timeout, a plain DB
	// read blocked on a write lock just as easily — running past the
	// deferred db.Close() below and answering with "sql: Database is
	// closed". Stopping the worker/alerts first was never a dependency of
	// any handler: they read the DB (open until the very end) and the
	// in-memory stats cache (frozen once the worker stops, still
	// readable).
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	// log.Printf (NOT Fatalf): a shutdown error must not exit before the
	// deferred db.Close() runs — an aborted Close can leave the WAL in a
	// state the next boot has to recover from.
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("Server shutdown error: %v", err)
		// The drain budget expired with handlers still in flight:
		// Shutdown alone leaves those connections OPEN — force-close the
		// listener and every remaining connection so no handler can
		// outlive the shutdown (baseCancel below aborts their request
		// contexts; Close makes the sockets go away even for a handler
		// that ignores them).
		srv.Close()
	}
	// A handler that outlived the 5s drain (a 30s-timeout sensor ping
	// mid-probe, a settings test on a hanging relay) would otherwise run
	// into the deferred db.Close(); cancel the BaseContext so its request
	// context aborts now.
	baseCancel()
	log.Println("Server exited")

	// 2. Stop background probing so no new probe writes start, and wait for
	// in-flight probes to finish (Run blocks until its sensor loops exit).
	cancel()
	select {
	case <-workerDone:
		log.Println("Probe worker stopped")
	case <-time.After(10 * time.Second):
		// Probes are cancellable (the loop ctx threads through doProbe into
		// DNS + the transport), so a cancelled worker returns well within
		// this budget even for a 30s-timeout sensor mid-probe. If it ever
		// fires, a goroutine is stuck beyond its ctx — the DB close below
		// would abort an in-flight write, so log it loudly.
		log.Println("WARNING: probe worker did not stop in 10s; in-flight probes may be aborted")
	}

	// The maintenance reconciler shares the worker's ctx (cancel() above);
	// give an in-flight reconcile its moment to finish before the deferred
	// db.Close(). Its work is two settings reads plus at most one small
	// transition tx — well inside the budget.
	select {
	case <-schedDone:
	case <-time.After(5 * time.Second):
		log.Println("WARNING: maintenance scheduler did not stop in 5s")
	}

	// 3+4. Alert drain + abort: the final-tick deliveries get a bounded
	// pre-abort drain to LAND, then StopAlerts aborts what is genuinely
	// hung, then a short cleanup drain (see shutdownAlerts — the order is
	// load-bearing: an aborted final-tick recovery is permanently lost).
	shutdownAlerts(pw)
	return nil
}
