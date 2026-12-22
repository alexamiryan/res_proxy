package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"resproxy/wgbridge/internal/testproxy"
)

// stopChain takes the active chain away and nothing else: the SOCKS front keeps its port and refuses, and there is
// nothing left to probe (a check of the old chain would open the gate).
func TestStopChainKeepsTheFront(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	defer target.Close()
	host := strings.TrimPrefix(target.URL, "http://")
	up, err := testproxy.Start("127.0.0.1:0", "socks5", "user", "pass")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	h, ps, _ := net.SplitHostPort(up.Addr())
	p, _ := strconv.Atoi(ps)
	s := newState()
	s.gate = newGate(false)
	defer s.stopAll()
	srv := &server{state: s}
	e := endpoint{Host: h, Port: p, Protocol: "SOCKS5", Username: "user", Password: "pass"}
	if _, err := s.start(e, "", "tok"); err != nil {
		t.Fatal(err)
	}
	port, err := s.startSocks("hev", "secret", true)
	if err != nil {
		t.Fatal(err)
	}
	s.setGate(true)
	if code, body := socksGet(t, port, "hev", "secret", host); code != 0 || body != "hello" {
		t.Fatalf("before: code %d body %q", code, body)
	}

	if _, err := srv.dispatch(request{Cmd: "stopChain"}); err != nil {
		t.Fatal(err)
	}
	if s.gate.isOpen() {
		t.Fatal("the gate stayed open")
	}
	s.setGate(true)
	if code, _ := socksGet(t, port, "hev", "secret", host); code == 0 {
		t.Fatal("a connection went out without a chain")
	}
	if _, err := srv.dispatch(request{Cmd: "probe"}); err == nil {
		t.Fatal("the probe still works")
	}

	// The next chain comes up behind the same front.
	if _, err := s.start(e, "", "tok"); err != nil {
		t.Fatal(err)
	}
	s.setGate(true)
	if code, body := socksGet(t, port, "hev", "secret", host); code != 0 || body != "hello" {
		t.Fatalf("after: code %d body %q", code, body)
	}
}
