package chain

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"resproxy/wgbridge/internal/testproxy"
)

// echo starts a TCP server that answers "hi" to every connection.
func echo(t *testing.T) string {
	t.Helper()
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
			io.WriteString(c, "hi")
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func readHi(t *testing.T, c net.Conn, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, _ := io.ReadAll(c)
	if string(b) != "hi" {
		t.Fatalf("got %q", b)
	}
}

// dnsServer answers every A query over TCP with ip, and counts queries.
func dnsServer(t *testing.T, ip [4]byte, n *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveDns(t, ln, ip, n)
}

func serveDns(t *testing.T, ln net.Listener, ip [4]byte, n *atomic.Int32) string {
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
				m.Header.Response = true
				if m.Questions[0].Name.String() == "nx.test." {
					m.Header.RCode = dnsmessage.RCodeNameError
				} else if m.Questions[0].Type == dnsmessage.TypeA {
					m.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: ip},
					}}
				}
				out, _ := m.Pack()
				binary.BigEndian.PutUint16(l[:], uint16(len(out)))
				c.Write(append(l[:], out...))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestDnsOverTls(t *testing.T) {
	addr := echo(t)
	_, port, _ := net.SplitHostPort(addr)
	// httptest's certificate is valid for 127.0.0.1.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	cfg, roots := ts.TLS.Clone(), x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	dot := serveDns(t, ln, [4]byte{127, 0, 0, 1}, &queries)
	old := dotRoots
	defer func() { dotRoots = old }()
	dotRoots = roots
	c, err := Build(Spec{DNS: []string{"tls://" + dot}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.Dial(context.Background(), "service.test:"+port)
	readHi(t, conn, err)
	if queries.Load() != 1 {
		t.Fatalf("queries %d", queries.Load())
	}
	// An untrusted certificate is refused, never answered from.
	dotRoots = x509.NewCertPool()
	c2, _ := Build(Spec{DNS: []string{"tls://" + dot}}, Env{})
	if _, err := c2.Dial(context.Background(), "other.test:"+port); err == nil {
		t.Fatal("resolved over TLS with an untrusted certificate")
	}
	for _, bad := range []string{"tls://", "tls://a b", "quic://x"} {
		if _, err := Build(Spec{DNS: []string{bad}}, Env{}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDirectChain(t *testing.T) {
	addr := echo(t)
	c, err := Build(Spec{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Last() != "" {
		t.Fatal(c.Kinds())
	}
	conn, err := c.Dial(context.Background(), addr)
	readHi(t, conn, err)
}

func TestProxyChainAndSwap(t *testing.T) {
	addr := echo(t)
	for _, mode := range []string{"http", "socks5"} {
		p, err := testproxy.Start("127.0.0.1:0", mode, "user", "pass")
		if err != nil {
			t.Fatal(err)
		}
		host, port, _ := net.SplitHostPort(p.Addr())
		pn, _ := strconv.Atoi(port)
		ep := Endpoint{Host: host, Port: pn, Protocol: map[string]string{"http": "HTTP", "socks5": "SOCKS5"}[mode], Username: "user", Password: "pass"}
		c, err := Build(Spec{Hops: []Hop{{Kind: KindProxy, Proxy: &ep}}}, Env{})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := c.Dial(context.Background(), addr)
		readHi(t, conn, err)
		bad := ep
		bad.Password = "nope"
		if err := c.SetProxy(bad); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Dial(context.Background(), addr); ErrorCode(err) != "auth" {
			t.Fatalf("%s: want auth error after swap, got %v", mode, err)
		}
		c.Close()
		p.Close()
	}
}

func TestCustomDnsResolvesThroughChain(t *testing.T) {
	addr := echo(t)
	_, port, _ := net.SplitHostPort(addr)
	var queries atomic.Int32
	dns := dnsServer(t, [4]byte{127, 0, 0, 1}, &queries)
	var dialled []string
	osDial := func(ctx context.Context, network, a string) (net.Conn, error) {
		dialled = append(dialled, a)
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}
	c, err := Build(Spec{DNS: []string{dns}}, Env{OS: osDial})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.Dial(context.Background(), "service.test:"+port)
	readHi(t, conn, err)
	conn, err = c.Dial(context.Background(), "service.test:"+port)
	readHi(t, conn, err)
	if queries.Load() != 1 {
		t.Fatalf("want one cached query, got %d", queries.Load())
	}
	// The name itself never reached a dialer (nothing past the chain may resolve it), only addresses.
	for _, a := range dialled {
		if strings.Contains(a, "service.test") {
			t.Fatalf("name dialled: %v", dialled)
		}
	}
	if _, err := c.Dial(context.Background(), "nx.test:80"); err == nil || !errors.As(err, new(*RefusedError)) {
		t.Fatalf("want refused for NXDOMAIN, got %v", err)
	}
	if _, err := Build(Spec{DNS: []string{"dns.example"}}, Env{}); err == nil {
		t.Fatal("a DNS hostname must be refused")
	}
}

// A DNS server the chain can't reach means a broken hop (the app repairs), not a site that doesn't exist.
func TestUnreachableDnsIsAHopFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	c, err := Build(Spec{DNS: []string{dead}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Dial(context.Background(), "service.test:80")
	if err == nil || errors.As(err, new(*RefusedError)) || ErrorCode(err) == "refused" {
		t.Fatalf("want a hop failure, got %v", err)
	}
}

type fakeExit struct {
	up    atomic.Bool
	dials []string
}

func (f *fakeExit) DialExit(ctx context.Context, node, network, addr string) (net.Conn, error) {
	f.dials = append(f.dials, addr)
	if node != "n1" {
		return nil, errors.New("another exit node")
	}
	if !f.up.Load() {
		return nil, errors.New("exit node unreachable")
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func TestExitChainFailsClosed(t *testing.T) {
	addr := echo(t)
	noOS := func(ctx context.Context, network, a string) (net.Conn, error) {
		t.Errorf("OS dialled %s: an exit-node chain must never go direct", a)
		return nil, errors.New("no")
	}
	if _, err := Build(Spec{Hops: []Hop{{Kind: KindExit, ExitNode: "n1"}}}, Env{OS: noOS}); ErrorCode(err) != "exit" {
		t.Fatalf("want exit error without a tailnet, got %v", err)
	}
	ex := &fakeExit{}
	ex.up.Store(true)
	c, err := Build(Spec{Hops: []Hop{{Kind: KindExit, ExitNode: "n1"}}}, Env{OS: noOS, Exit: ex})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.Dial(context.Background(), addr)
	readHi(t, conn, err)
	ex.up.Store(false)
	if _, err := c.Dial(context.Background(), addr); err == nil {
		t.Fatal("dial succeeded with the exit node gone")
	}
	// Names go to 1.1.1.1 over TCP through the exit node, never the OS resolver.
	ex.dials = nil
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c.Dial(ctx, "example.com:443")
	if len(ex.dials) == 0 || !strings.HasSuffix(ex.dials[0], ":53") {
		t.Fatalf("want a DNS query through the exit node first, got %v", ex.dials)
	}
}

func TestBuildRejects(t *testing.T) {
	ep := &Endpoint{Host: "127.0.0.1", Port: 1, Protocol: "HTTP"}
	for name, s := range map[string]Spec{
		"two proxies":    {Hops: []Hop{{Kind: KindProxy, Proxy: ep}, {Kind: KindProxy, Proxy: ep}}},
		"after proxy":    {Hops: []Hop{{Kind: KindProxy, Proxy: ep}, {Kind: KindVPN, WG: "x"}}},
		"empty proxy":    {Hops: []Hop{{Kind: KindProxy, Proxy: &Endpoint{}}}},
		"bad vpn":        {Hops: []Hop{{Kind: KindVPN, WG: "[Interface]\nPrivateKey = short\n"}}},
		"unknown":        {Hops: []Hop{{Kind: "TOR"}}},
		"vpn after exit": {Hops: []Hop{{Kind: KindExit, ExitNode: "n1"}, {Kind: KindVPN, WG: "x"}}},
	} {
		if c, err := Build(s, Env{Exit: &fakeExit{}}); err == nil {
			c.Close()
			t.Errorf("%s: built", name)
		}
	}
}
