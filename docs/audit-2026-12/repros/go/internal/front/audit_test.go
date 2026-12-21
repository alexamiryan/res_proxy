package front

// Audit repro tests (not part of the repo). Each test PASSES when the behaviour it describes is present.

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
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
// half-closes on): the app's connection is gone and the chain was replaced, but the upstream connection and the
// handler's goroutines stay until the far side does something.
func TestAuditUpstreamOutlivesClientAndChain(t *testing.T) {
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
	c.Close()         // the app went away
	f.SetDialer(nil) // and the chain was replaced ("open connections of the old one are closed")
	time.Sleep(2 * time.Second)
	t.Logf("upstream connection closed 2 s after the client left and the chain was replaced: %v", closed.Load())
	if closed.Load() {
		t.Fatal("closed (not the finding)")
	}
}

// Empty credentials are accepted as a valid login when the front was started with empty ones.
func TestAuditEmptyCredentialsAccepted(t *testing.T) {
	f, err := Start("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, code := connect(t, f, "", "", "example.com", 80)
	c.Close()
	t.Logf("reply with empty login: %#x (0x80 = authenticated, no chain)", code)
	if code != ReplyHop {
		t.Fatal("login refused")
	}
}

type osDialer struct{}

func (osDialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", target)
}

// The front answers ReplyHop ("a hop failed", counted against the chain's health by the app) for a plain target
// failure when the last layer isn't a proxy: here a closed port, dialled the way a VPN-last / exit-last / hop-less
// chain's base dialer reports it (a raw error, not a chain.RefusedError).
func TestAuditClosedPortIsReportedAsHopFailure(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	f, err := Start("u", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.SetDialer(osDialer{})
	c, code := connect(t, f, "u", "p", "127.0.0.1", port)
	c.Close()
	msg, _, _ := f.LastError()
	t.Logf("reply %#x, LastError %q", code, msg)
	if code != ReplyHop {
		t.Fatal("not a hop failure")
	}
}
