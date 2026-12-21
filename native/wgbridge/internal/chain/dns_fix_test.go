package chain

// Audit fixes (docs/audit-2026-12, H1–H3): DNS through the chain.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"resproxy/wgbridge/internal/testproxy"
)

// nodataServer answers every query over TCP with RCODE 0 and no records (a name that has no A / AAAA).
func nodataServer(t *testing.T, n *atomic.Int32, delay time.Duration) string {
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
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				io.ReadFull(c, q)
				var m dnsmessage.Message
				if m.Unpack(q) != nil {
					return
				}
				n.Add(1)
				time.Sleep(delay)
				m.Header.Response = true
				out, _ := m.Pack()
				binary.BigEndian.PutUint16(l[:], uint16(len(out)))
				c.Write(append(l[:], out...))
			}()
		}
	}()
	return ln.Addr().String()
}

// Two DNS servers, the first one dead. A name the second server answers with "no records" is the name's problem
// (RefusedError, reply 4), not a broken hop because of the first server's network error.
func TestNodataAfterDeadServerIsATargetFailure(t *testing.T) {
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	var n atomic.Int32
	good := nodataServer(t, &n, 0)

	// Control: only the working server → a target failure.
	c1, err := Build(Spec{DNS: []string{good}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c1.Dial(context.Background(), "norecords.test:80")
	var re *RefusedError
	if !errors.As(err, &re) {
		t.Fatalf("control: want RefusedError, got %v", err)
	}
	t.Logf("one working server:        %v (RefusedError = target failure)", err)

	c2, err := Build(Spec{DNS: []string{deadAddr, good}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c2.Dial(context.Background(), "norecords.test:80")
	t.Logf("dead server + working one: %v", err)
	if !errors.As(err, &re) {
		t.Fatalf("want RefusedError (target failure), got %v", err)
	}
	if n.Load() < 3 {
		t.Fatalf("the working server wasn't asked (%d)", n.Load())
	}
}

// Lookups of the same uncached name are coalesced: N connections opened at once make one DNS exchange, not N
// connections through the chain.
func TestParallelLookupsAreCoalesced(t *testing.T) {
	var n atomic.Int32
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dns := serveSlowA(t, ln, &n)
	r, err := newResolver([]string{dns}, osDialT, osDialT)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.lookup(context.Background(), "cdn.example.com") }()
	}
	wg.Wait()
	t.Logf("50 parallel lookups of one name → %d DNS queries / connections", n.Load())
	if n.Load() > 2 {
		t.Fatalf("not coalesced: %d queries", n.Load())
	}
	// Different names: at most maxLookups at once.
	n.Store(0)
	var peak, cur atomic.Int32
	r2, _ := newResolver([]string{dns}, func(ctx context.Context, target string) (net.Conn, error) {
		if c := cur.Add(1); c > peak.Load() {
			peak.Store(c)
		}
		c, err := osDialT(ctx, target)
		if err != nil {
			cur.Add(-1)
			return nil, err
		}
		return &countedConn{Conn: c, cur: &cur}, nil
	}, osDialT)
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); r2.lookup(context.Background(), "n"+strconv.Itoa(i)+".example.com") }(i)
	}
	wg.Wait()
	if peak.Load() > maxLookups {
		t.Fatalf("%d DNS connections at once, want at most %d", peak.Load(), maxLookups)
	}
}

type countedConn struct {
	net.Conn
	cur  *atomic.Int32
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.cur.Add(-1) })
	return c.Conn.Close()
}

func osDialT(ctx context.Context, target string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", target)
}

func serveSlowA(t *testing.T, ln net.Listener, n *atomic.Int32) string {
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				io.ReadFull(c, q)
				var m dnsmessage.Message
				if m.Unpack(q) != nil {
					return
				}
				n.Add(1)
				time.Sleep(200 * time.Millisecond)
				m.Header.Response = true
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				}}
				out, _ := m.Pack()
				binary.BigEndian.PutUint16(l[:], uint16(len(out)))
				c.Write(append(l[:], out...))
			}()
		}
	}()
	return ln.Addr().String()
}

// SetProxy (a new session / exit IP) drops the resolver's DoH connection: later lookups travel through the NEW
// proxy session.
func TestDoHConnectionMovesWithSetProxy(t *testing.T) {
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		var m dnsmessage.Message
		if m.Unpack(q) != nil {
			http.Error(w, "bad", 400)
			return
		}
		m.Header.Response = true
		if m.Questions[0].Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
			}}
		}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	doh.EnableHTTP2 = true
	doh.StartTLS()
	defer doh.Close()

	px, err := testproxy.Start("127.0.0.1:0", "socks5", "user", "sess")
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	h, ps, _ := net.SplitHostPort(px.Addr())
	p, _ := strconv.Atoi(ps)
	ep := Endpoint{Host: h, Port: p, Protocol: "SOCKS5", Username: "user", Password: "sess-OLD"}
	c, err := Build(Spec{Hops: []Hop{{Kind: KindProxy, Proxy: &ep}}, DNS: []string{doh.URL + "/dns-query"}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(doh.Certificate())
	c.res.(*resolver).doh.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}

	if _, err := c.res.lookup(context.Background(), "one.example"); err != nil {
		t.Fatal(err)
	}
	ep.Password = "sess-NEW"
	if err := c.SetProxy(ep); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"two.example", "three.example"} {
		if _, err := c.res.lookup(context.Background(), name); err != nil {
			t.Fatal(err)
		}
	}
	used := px.Used()
	t.Logf("proxy logins: %v", used)
	if !strings.Contains(strings.Join(used, " "), "sess-NEW") {
		t.Fatal("DNS stayed on the old session")
	}
}

// Sound: an HTTP/1.0 "200 Connection established" (no Content-Length) doesn't make httpConnect eat or wait for
// tunnel data.
func TestHttp10ConnectReplyIsFine(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		br := make([]byte, 4096)
		b.Read(br)
		b.Write([]byte("HTTP/1.0 200 Connection established\r\n\r\nPAYLOAD"))
	}()
	a.SetDeadline(time.Now().Add(3 * time.Second))
	c, err := httpConnect(a, Endpoint{}, "example.com:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 7)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, []byte("PAYLOAD")) {
		t.Fatalf("payload %q %v", got, err)
	}
}
