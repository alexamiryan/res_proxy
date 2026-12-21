package chain

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A chain that doesn't end in a proxy (here: no hops) reports the target's own answers as a RefusedError, like a
// proxy's refusal, so the apps don't repair a working chain because of a closed port or an unknown name (B1).
func TestTargetFailuresWithoutProxyAreRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	c, err := Build(Spec{Hops: []Hop{}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	var re *RefusedError
	if _, err := c.Dial(context.Background(), closed); !errors.As(err, &re) {
		t.Fatalf("closed port: want RefusedError, got %T %v", err, err)
	}
	if _, err := c.Dial(context.Background(), "no-such-name.invalid:80"); !errors.As(err, &re) {
		t.Fatalf("unknown name: want RefusedError, got %T %v", err, err)
	}
	// Not a target's answer: a timeout.
	if targetFailure(context.DeadlineExceeded) {
		t.Fatal("a timeout is not the target's answer")
	}
	// gVisor's text inside an OpError (WireGuard / tailnet netstacks).
	if !targetFailure(&net.OpError{Op: "connect", Err: errors.New("connection was refused")}) {
		t.Fatal("netstack refusal")
	}
	// A DNS server the chain couldn't reach stays a hop failure, even when that dial was refused.
	if targetFailure(lookupError("x.example", &net.OpError{Op: "connect", Err: errors.New("connection was refused")})) {
		t.Fatal("a DNS server that can't be reached is a hop failure")
	}
}

// A host with control characters never reaches an upstream (CRLF in an HTTP CONNECT line, H5).
func TestBadTargetHostsAreRefused(t *testing.T) {
	for _, h := range []string{"", "a b", "a\r\nX-Injected: 1", "a\x7f", "a\x00b", strings.Repeat("a", 256)} {
		if ValidTargetHost(h) {
			t.Fatalf("%q accepted", h)
		}
	}
	for _, h := range []string{"example.com", "10.0.0.1", "2001:db8::1", "nas", "_srv.example"} {
		if !ValidTargetHost(h) {
			t.Fatalf("%q refused", h)
		}
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	got := make(chan bool, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
		got <- err == nil
	}()
	_, err := DialUpstream(context.Background(), (&net.Dialer{}).DialContext, Endpoint{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: "HTTP"}, "a.example HTTP/1.1\r\nX: 1:443", nil)
	var re *RefusedError
	if !errors.As(err, &re) {
		t.Fatalf("want RefusedError, got %v", err)
	}
	select {
	case <-got:
		t.Fatal("the proxy was dialled")
	case <-time.After(200 * time.Millisecond):
	}
	c, _ := Build(Spec{}, Env{})
	if _, err := c.Dial(context.Background(), "a\r\nb:80"); !errors.As(err, &re) {
		t.Fatalf("chain: want RefusedError, got %v", err)
	}
}

// A proxy whose CONNECT reply header never ends can't make us read without limit (H7).
func TestHttpConnectHeaderIsBounded(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		buf := make([]byte, 4096)
		b.Read(buf)
		b.Write([]byte("HTTP/1.1 200 OK\r\n"))
		line := []byte("X-Pad: " + strings.Repeat("x", 1000) + "\r\n")
		for i := 0; i < 200; i++ {
			if _, err := b.Write(line); err != nil {
				return
			}
		}
		b.Close()
	}()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := httpConnect(a, Endpoint{}, "example.com:443", nil); err == nil {
		t.Fatal("a 200 KB header was accepted")
	}
	io.Copy(io.Discard, a)
}

// A chain request without a hops key is an error, not a direct chain (H8).
func TestParseSpecNeedsHops(t *testing.T) {
	if _, err := ParseSpec([]byte(`{"cmd":"chain","hop":[{"kind":"PROXY"}]}`)); err == nil {
		t.Fatal("missing hops accepted")
	}
	if _, err := ParseSpec([]byte(`{"hops":null}`)); err == nil {
		t.Fatal("null hops accepted")
	}
	s, err := ParseSpec([]byte(`{"hops":[],"dns":["1.1.1.1"]}`))
	if err != nil || len(s.Hops) != 0 || len(s.DNS) != 1 {
		t.Fatalf("direct chain: %+v %v", s, err)
	}
	s, err = ParseSpec([]byte(`{"hops":[{"kind":"PROXY","proxy":{"host":"h","port":1}}]}`))
	if err != nil || len(s.Hops) != 1 || s.Hops[0].Proxy.Host != "h" {
		t.Fatalf("proxy chain: %+v %v", s, err)
	}
}
