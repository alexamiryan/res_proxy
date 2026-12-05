package front

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"resproxy/wgbridge/internal/chain"
	"resproxy/wgbridge/internal/testproxy"
)

// socksConnect speaks SOCKS5 with a login to the front and returns the reply code (and the conn when it is 0).
func socksConnect(t *testing.T, port int, user, pass, target string) (byte, net.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte{5, 1, 2})
	b := make([]byte, 2)
	io.ReadFull(c, b)
	if b[1] != 2 {
		t.Fatalf("method %d", b[1])
	}
	msg := append([]byte{1, byte(len(user))}, user...)
	msg = append(append(msg, byte(len(pass))), pass...)
	c.Write(msg)
	io.ReadFull(c, b)
	if b[1] != 0 {
		c.Close()
		return 0xff, nil
	}
	host, ps, _ := net.SplitHostPort(target)
	p, _ := strconv.Atoi(ps)
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(p>>8), byte(p))
	c.Write(req)
	r := make([]byte, 10)
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatal(err)
	}
	if r[1] != 0 {
		c.Close()
		return r[1], nil
	}
	return 0, c
}

func echoServer(t *testing.T) string {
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
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

type errDialer struct{ err error }

func (d errDialer) Dial(ctx context.Context, target string) (net.Conn, error) { return nil, d.err }

func TestFront(t *testing.T) {
	echo := echoServer(t)
	f, err := Start("u", "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// No chain: refused as a hop failure, never dialled directly.
	if code, _ := socksConnect(t, f.Port(), "u", "secret", echo); code != ReplyHop {
		t.Fatalf("no chain: reply %d", code)
	}
	// Wrong login.
	if code, _ := socksConnect(t, f.Port(), "u", "nope", echo); code != 0xff {
		t.Fatalf("bad login accepted")
	}

	// A chain through a SOCKS5 test proxy.
	px, err := testproxy.Start("127.0.0.1:0", "socks5", "user", "pw")
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	host, ps, _ := net.SplitHostPort(px.Addr())
	port, _ := strconv.Atoi(ps)
	ch, err := chain.Build(chain.Spec{Hops: []chain.Hop{{Kind: chain.KindProxy, Proxy: &chain.Endpoint{Host: host, Port: port, Protocol: "SOCKS5", Username: "user", Password: "pw-1"}}}}, chain.Env{})
	if err != nil {
		t.Fatal(err)
	}
	f.SetDialer(ch)
	code, c := socksConnect(t, f.Port(), "u", "secret", echo)
	if code != 0 {
		t.Fatalf("through the proxy: reply %d", code)
	}
	c.Write([]byte("hello\n"))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if line != "hello\n" {
		t.Fatalf("echo %q", line)
	}
	// A chain swap closes the old chain's connections.
	f.SetDialer(ch)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("old connection still open after the chain changed")
	}

	// The proxy can't reach the target: a target failure (1–8).
	if code, _ := socksConnect(t, f.Port(), "u", "secret", "127.0.0.1:1"); code < 1 || code > 8 {
		t.Fatalf("unreachable target: reply %d", code)
	}

	// Wrong proxy password: ReplyAuth, with the text kept.
	bad, _ := chain.Build(chain.Spec{Hops: []chain.Hop{{Kind: chain.KindProxy, Proxy: &chain.Endpoint{Host: host, Port: port, Protocol: "SOCKS5", Username: "user", Password: "wrong"}}}}, chain.Env{})
	f.SetDialer(bad)
	if code, _ := socksConnect(t, f.Port(), "u", "secret", echo); code != ReplyAuth {
		t.Fatalf("bad proxy login: reply %d", code)
	}
	if msg, code, _ := f.LastError(); code != "auth" || msg == "" {
		t.Fatalf("last error %q %q", msg, code)
	}

	// A hop that fails (proxy down, VPN gone, …): ReplyHop with its text.
	f.SetDialer(errDialer{chain.WithCode("vpn", errors.New("VPN: handshake failed"))})
	if code, _ := socksConnect(t, f.Port(), "u", "secret", echo); code != ReplyHop {
		t.Fatalf("hop failure: reply %d", code)
	}
	if msg, code, _ := f.LastError(); code != "vpn" || !strings.Contains(msg, "handshake") {
		t.Fatalf("last error %q %q", msg, code)
	}
	f.SetDialer(errDialer{&chain.RefusedError{Msg: "can't resolve x"}})
	if code, _ := socksConnect(t, f.Port(), "u", "secret", echo); code != 4 {
		t.Fatalf("refused: reply %d", code)
	}
}

// Rule chains: "<user>/<id>" dials chain id only; unknown ids are refused (never the default chain), failures stay
// out of the default chain's LastError, and SetNamed(id, nil) closes its connections.
func TestFrontNamed(t *testing.T) {
	echo := echoServer(t)
	f, err := Start("u", "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	direct, err := chain.Build(chain.Spec{}, chain.Env{})
	if err != nil {
		t.Fatal(err)
	}
	f.SetDialer(direct)
	if code, _ := socksConnect(t, f.Port(), "u/work", "secret", echo); code != ReplyHop {
		t.Fatalf("unknown rule chain: reply %#x", code)
	}
	if msg, _, _ := f.LastError(); msg != "" {
		t.Fatalf("rule chain failure reached LastError: %q", msg)
	}
	f.SetNamed("work", errDialer{errors.New("vpn down")})
	if code, _ := socksConnect(t, f.Port(), "u/work", "secret", echo); code != ReplyHop {
		t.Fatalf("failing rule chain: reply %#x", code)
	}
	if msg, _, _ := f.LastError(); msg != "" {
		t.Fatalf("rule chain failure reached LastError: %q", msg)
	}
	other, _ := chain.Build(chain.Spec{}, chain.Env{})
	f.SetNamed("work", other)
	code, c := socksConnect(t, f.Port(), "u/work", "secret", echo)
	if code != 0 {
		t.Fatalf("rule chain: reply %#x", code)
	}
	c.Write([]byte("hi"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hi" {
		t.Fatalf("echo %q %v", b, err)
	}
	if code, _ := socksConnect(t, f.Port(), "x/work", "secret", echo); code != 0xff {
		t.Fatalf("wrong user accepted: %#x", code)
	}
	if got := f.Named(); len(got) != 1 || got[0] != "work" {
		t.Fatalf("named %v", got)
	}
	f.SetNamed("work", nil)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(b); err == nil {
		t.Fatal("connection survived its chain's removal")
	}
	// The default chain still works.
	if code, c2 := socksConnect(t, f.Port(), "u", "secret", echo); code != 0 {
		t.Fatalf("default: %#x", code)
	} else {
		c2.Close()
	}
}
