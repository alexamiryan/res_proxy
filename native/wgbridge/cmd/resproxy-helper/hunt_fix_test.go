package main

import (
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"resproxy/wgbridge/internal/chain"
)

func echoServer(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go chain.AcceptLoop(ln, func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 16)
		for {
			n, err := c.Read(b)
			if err != nil {
				return
			}
			c.Write(b[:n])
		}
	})
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// A site taken off DIRECT: its open connection ends, it would go on with the real IP. One whose rule stays is kept.
func TestRuleEditDropsReroutedConnections(t *testing.T) {
	srv := &server{state: newState()}
	s := srv.state
	defer s.stopAll()
	port, err := s.startSocks("u", "p", false)
	if err != nil {
		t.Fatal(err)
	}
	target := echoServer(t)
	rules := func(raw string) {
		t.Helper()
		if _, err := srv.dispatch(request{Cmd: "rules", Raw: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	echo := func(c net.Conn, r io.Reader) error {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("hi")); err != nil {
			return err
		}
		_, err := io.ReadFull(r, make([]byte, 2))
		return err
	}
	rules(`{"rules":[{"match":["127.0.0.1"],"target":"DIRECT"}]}`)
	c, br, code := socksOpen(t, port, "u", "p", "127.0.0.1", target)
	if code != 0 {
		t.Fatalf("reply %d", code)
	}
	defer c.Close()
	if err := echo(c, br); err != nil {
		t.Fatal(err)
	}
	rules(`{"rules":[{"match":["127.0.0.1"],"target":"DIRECT"},{"match":["other.example"],"target":"BLOCK"}]}`)
	if err := echo(c, br); err != nil {
		t.Fatalf("a connection whose rule didn't change was dropped: %v", err)
	}
	rules(`{"rules":[{"match":["other.example"],"target":"BLOCK"}]}`)
	if err := echo(c, br); err == nil {
		t.Fatal("the connection still goes out directly after its rule is gone")
	}
}

// An idle connection must stay cheap: a browser keeps hundreds open and the iOS extension has 50 MB in all. Without the
// pooled buffers it was ~87 KB here (both ends of the test's sockets included).
func TestIdleConnectionMemory(t *testing.T) {
	s := newState()
	defer s.stopAll()
	if _, err := s.startChain(chain.Spec{Hops: []chain.Hop{}}, "tok"); err != nil {
		t.Fatal(err)
	}
	s.gate.set(true)
	port, err := s.startSocks("u", "p", false)
	if err != nil {
		t.Fatal(err)
	}
	target := echoServer(t)
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse
	}
	const n = 100
	before := heap()
	for range n {
		c, br, code := socksOpen(t, port, "u", "p", "127.0.0.1", target)
		if code != 0 {
			t.Fatalf("reply %d", code)
		}
		defer c.Close()
		c.Write([]byte{1})
		io.ReadFull(br, make([]byte, 1))
	}
	per := (int64(heap()) - int64(before)) / n
	t.Logf("%d bytes per idle connection", per)
	if per > 65<<10 {
		t.Fatalf("%d bytes per idle connection", per)
	}
}
