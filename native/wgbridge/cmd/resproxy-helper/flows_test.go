package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"resproxy/wgbridge/internal/testproxy"
)

// Stability review S2: a completed dial isn't an answered connection. Targets that accept and read but never reply
// count as unanswered; slow replies as answered; flows that never send as neither.
func TestFlowOutcomes(t *testing.T) {
	old := unansweredAfter
	unansweredAfter = 400 * time.Millisecond
	defer func() { unansweredAfter = old }()

	// A target per behaviour: "silent" reads and never writes, "slow" answers after 200 ms.
	listen := func(serve func(net.Conn)) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); serve(c) }()
			}
		}()
		return ln.Addr().String()
	}
	silent := listen(func(c net.Conn) { io.Copy(io.Discard, c) })
	silent2 := listen(func(c net.Conn) { io.Copy(io.Discard, c) })
	slow := listen(func(c net.Conn) {
		b := make([]byte, 64)
		c.Read(b)
		time.Sleep(200 * time.Millisecond)
		c.Write([]byte("hi"))
		time.Sleep(time.Second)
	})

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
	if _, err := s.start(endpoint{Host: h, Port: p, Protocol: "SOCKS5", Username: "user", Password: "pass"}, "", "tok"); err != nil {
		t.Fatal(err)
	}
	s.setGate(true)
	sp, err := s.startSocks("hev", "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	open := func(target string) (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sp))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		br := bufio.NewReader(c)
		c.Write([]byte{5, 1, 2})
		var m [2]byte
		io.ReadFull(br, m[:])
		c.Write(append(append(append([]byte{1, 3}, "hev"...), 6), "secret"...))
		io.ReadFull(br, m[:])
		host, pstr, _ := net.SplitHostPort(target)
		pn, _ := strconv.Atoi(pstr)
		req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
		req = binary.BigEndian.AppendUint16(req, uint16(pn))
		c.Write(req)
		var rep [10]byte
		if _, err := io.ReadFull(br, rep[:]); err != nil || rep[1] != 0 {
			t.Fatalf("connect %s: %v %v", target, rep, err)
		}
		return c, br
	}
	counts := func() (int64, int64, int64) {
		st := s.status()
		return st["conns"].(int64), st["answered"].(int64), st["unanswered"].(int64)
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if cond() {
				return
			}
		}
		conns, a, u := counts()
		t.Fatalf("%s: conns %d answered %d unanswered %d", what, conns, a, u)
	}

	// Idle preconnection: dialled, never sends: counts as a dial only, even past the timeout.
	idle, _ := open(silent)
	time.Sleep(600 * time.Millisecond)
	if conns, a, u := counts(); conns != 1 || a != 0 || u != 0 {
		t.Fatalf("idle flow: conns %d answered %d unanswered %d", conns, a, u)
	}

	// Two silent targets that read the request: unanswered once each after the timeout, while still open.
	c1, _ := open(silent)
	c2, _ := open(silent2)
	c1.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	c2.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	waitFor("silent flows unanswered", func() bool { _, a, u := counts(); return u == 2 && a == 0 })
	if st := s.status(); st["failedHosts"].(int) < 1 {
		t.Fatalf("unanswered hosts not in failedHosts: %v", st["failedHosts"])
	}
	// Closing them doesn't count them again.
	c1.Close()
	c2.Close()
	idle.Close()
	time.Sleep(200 * time.Millisecond)
	if _, a, u := counts(); u != 2 || a != 0 {
		t.Fatalf("after close: answered %d unanswered %d", a, u)
	}

	// Slow first reply within the timeout: answered, never unanswered.
	c3, br3 := open(slow)
	c3.Write([]byte("hello"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(br3, b); err != nil {
		t.Fatal(err)
	}
	waitFor("slow flow answered", func() bool { _, a, _ := counts(); return a == 1 })
	time.Sleep(600 * time.Millisecond)
	c3.Close()
	time.Sleep(100 * time.Millisecond)
	if _, a, u := counts(); a != 1 || u != 2 {
		t.Fatalf("slow flow: answered %d unanswered %d", a, u)
	}

	// Sent, then closed by the client before the timeout without a reply: unanswered at close.
	c4, _ := open(silent)
	c4.Write([]byte("x"))
	time.Sleep(50 * time.Millisecond)
	c4.Close()
	waitFor("closed flow unanswered", func() bool { _, _, u := counts(); return u == 3 })

	// Waiting flows we drop ourselves (the gate closes for a new IP) get no outcome.
	c5, _ := open(silent)
	c5.Write([]byte("x"))
	time.Sleep(50 * time.Millisecond)
	s.setGate(false)
	time.Sleep(600 * time.Millisecond)
	if _, a, u := counts(); u != 3 || a != 1 {
		t.Fatalf("dropped flow counted: answered %d unanswered %d", a, u)
	}
}

// A flow gets one outcome whichever of reply, timeout and close come first and in any order.
func TestFlowOneOutcome(t *testing.T) {
	old := unansweredAfter
	unansweredAfter = 30 * time.Millisecond
	defer func() { unansweredAfter = old }()
	s := newState()
	for i := 0; i < 200; i++ {
		f := s.newFlow("h")
		f.sent()
		go f.got()
		go f.closed()
		if i%2 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if a, u := s.answered.Load(), s.unanswered.Load(); a+u != 200 {
		t.Fatalf("answered %d + unanswered %d != 200", a, u)
	}
	// Server speaks first (no upload): answered.
	f := s.newFlow("h")
	f.got()
	f.closed()
	if s.answered.Load()+s.unanswered.Load() != 201 {
		t.Fatal("server-first flow not answered once")
	}
}
