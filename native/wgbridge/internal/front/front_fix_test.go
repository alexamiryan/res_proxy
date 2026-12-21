package front

// Audit fixes (docs/audit-2026-12: B1, H4, H8).

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"resproxy/wgbridge/internal/chain"
)

type closeSpy struct {
	net.Conn
	closed *atomic.Bool
}

func (c closeSpy) Close() error { c.closed.Store(true); return c.Conn.Close() }
func (c closeSpy) CloseWrite() error {
	return c.Conn.(*net.TCPConn).CloseWrite()
}

type spyDialer struct{ closed *atomic.Bool }

func (d spyDialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	c, err := net.Dial("tcp", target)
	if err != nil {
		return nil, err
	}
	return closeSpy{c, d.closed}, nil
}

func connect(t *testing.T, f *Front, user, pass, host string, port int) (net.Conn, byte) {
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(f.Port()))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	c.Write([]byte{5, 1, 2})
	io.CopyN(io.Discard, br, 2)
	c.Write(append(append(append([]byte{1, byte(len(user))}, user...), byte(len(pass))), pass...))
	var a [2]byte
	io.ReadFull(br, a[:])
	if a[1] != 0 {
		return c, 0xff
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(port>>8), byte(port))
	c.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(br, rep[:]); err != nil {
		t.Fatal(err)
	}
	return c, rep[1]
}

// A server that neither sends nor closes after our FIN (a long poll, an idle keep-alive, a proxy that doesn't pass
// half-closes on): once the app's connection is gone and the chain was replaced, the upstream connection is closed.
func TestUpstreamClosedWhenClientLeavesAndChainIsReplaced(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); time.Sleep(time.Hour) }() // ignores EOF, never closes
		}
	}()
	f, err := Start("u", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var closed atomic.Bool
	f.SetDialer(spyDialer{&closed})
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	pn, _ := strconv.Atoi(port)
	c, code := connect(t, f, "u", "p", "127.0.0.1", pn)
	if code != 0 {
		t.Fatalf("reply %d", code)
	}
	c.Close()        // the app went away
	f.SetDialer(nil) // and the chain was replaced ("open connections of the old one are closed")
	time.Sleep(2 * time.Second)
	t.Logf("upstream connection closed 2 s after the client left and the chain was replaced: %v", closed.Load())
	if !closed.Load() {
		t.Fatal("upstream still open")
	}
}

// Without a chain change, the second direction gets drainTimeout after the first ended, then both close.
func TestHalfOpenPairIsDrainedThenClosed(t *testing.T) {
	old := drainTimeout
	drainTimeout = 300 * time.Millisecond
	defer func() { drainTimeout = old }()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); time.Sleep(time.Hour) }()
		}
	}()
	f, err := Start("u", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var closed atomic.Bool
	f.SetDialer(spyDialer{&closed})
	pn := ln.Addr().(*net.TCPAddr).Port
	c, code := connect(t, f, "u", "p", "127.0.0.1", pn)
	if code != 0 {
		t.Fatalf("reply %d", code)
	}
	c.(*net.TCPConn).CloseWrite() // the app is done sending; the server never answers
	time.Sleep(time.Second)
	if !closed.Load() {
		t.Fatal("half-open pair kept")
	}
	c.Close()
}

// A front without credentials isn't started: any app on the device could use it.
func TestEmptyCredentialsRefused(t *testing.T) {
	for _, up := range [][2]string{{"", ""}, {"u", ""}, {"", "p"}} {
		if f, err := Start(up[0], up[1]); err == nil {
			f.Close()
			t.Fatalf("started with %q / %q", up[0], up[1])
		}
	}
}

// A domain with control characters is refused before any dial.
func TestControlCharactersInDomainRefused(t *testing.T) {
	f, err := Start("u", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var closed atomic.Bool
	f.SetDialer(spyDialer{&closed})
	c, code := connect(t, f, "u", "p", "a.example HTTP/1.1\r\nX-Injected: 1", 443)
	c.Close()
	if code != 4 {
		t.Fatalf("reply %#x, want 4", code)
	}
}

// A closed port behind a chain whose last layer isn't a proxy (here: no hops) is a target failure (reply 4), not
// ReplyHop ("a hop failed", which the app counts against the chain's health and repairs on).
func TestClosedPortIsATargetFailureWithoutAProxy(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	f, err := Start("u", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ch, err := chain.Build(chain.Spec{}, chain.Env{})
	if err != nil {
		t.Fatal(err)
	}
	f.SetDialer(ch)
	c, code := connect(t, f, "u", "p", "127.0.0.1", port)
	c.Close()
	msg, _, _ := f.LastError()
	t.Logf("reply %#x, LastError %q", code, msg)
	if code != 4 || msg != "" {
		t.Fatalf("reply %#x, LastError %q: want 4 and no hop error", code, msg)
	}
}
