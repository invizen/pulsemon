package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBindListenerWithRetryReturnsBindError(t *testing.T) {
	want := errors.New("bind failed")
	ln, err := bindListenerWithRetry(false, make(chan struct{}), func() (net.Listener, error) {
		return nil, want
	})
	if ln != nil {
		t.Fatal("bind error returned a listener")
	}
	if !errors.Is(err, want) {
		t.Fatalf("bind error = %v, want %v", err, want)
	}
}

func TestBindListenerWithRetryHonorsShutdownBeforeBind(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	called := false
	ln, err := bindListenerWithRetry(true, stop, func() (net.Listener, error) {
		called = true
		return nil, errors.New("must not dial after stop")
	})
	if ln != nil || err != nil {
		t.Fatalf("shutdown before bind returned (%v, %v), want (nil, nil)", ln, err)
	}
	if called {
		t.Fatal("bind was attempted after shutdown")
	}
}

func TestStartBoundListenerServesPreboundSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("bound-ok"))
	})
	srv := &http.Server{Handler: mux}
	stop := make(chan struct{})
	defer close(stop)
	defer srv.Close()
	setup := listenerSetup{srv: srv, addr: ln.Addr().String(), stop: stop, label: ln.Addr().String()}
	bound := make(chan bool, 1)
	go func() { bound <- startBoundListener(setup, ln) }()
	select {
	case ok := <-bound:
		if !ok {
			t.Fatal("pre-bound listener was not reported bound")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("startBoundListener did not report the pre-bound socket")
	}
	resp, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "bound-ok" {
		t.Fatalf("response body = %q, want bound-ok", body)
	}
	_ = srv.Shutdown(context.Background())
}

func TestStartBoundListenerShutdownReleasesPreboundSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	srv := &http.Server{Handler: http.NewServeMux()}
	stop := make(chan struct{})
	close(stop)
	setup := listenerSetup{srv: srv, addr: addr, stop: stop, label: addr}
	if startBoundListener(setup, ln) {
		t.Fatal("shutdown before serving reported a bound server")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		probe, err := net.Listen("tcp", addr)
		if err == nil {
			_ = probe.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pre-bound socket was not released: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunServerReturnsBindFailure(t *testing.T) {
	src := readSource(t, "main.go")
	start := strings.Index(src, "func runServer(")
	if start < 0 {
		t.Fatal("runServer not found")
	}
	body := src[start:]
	if !strings.Contains(body, "onReady func()) error {") {
		t.Fatal("runServer must return bind failures to its platform entry point")
	}
	if !strings.Contains(body, `return fmt.Errorf("listen (%s): %w"`) {
		t.Fatal("runServer must return the listener bind error")
	}
}
