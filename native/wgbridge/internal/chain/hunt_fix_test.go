package chain

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeSocks is a SOCKS5 proxy (no login) that dials 127.0.0.1:port whatever the host; while silent it accepts
// connections and never answers.
func fakeSocks(t *testing.T, silent *atomic.Bool, conns *atomic.Int64) Endpoint {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go AcceptLoop(ln, func(c net.Conn) {
		defer c.Close()
		conns.Add(1)
		if silent.Load() {
			io.Copy(io.Discard, c)
			return
		}
		b := make([]byte, 300)
		io.ReadFull(c, b[:3])
		c.Write([]byte{5, 0})
		io.ReadFull(c, b[:4])
		n := 4
		if b[3] == 3 {
			io.ReadFull(c, b[:1])
			n = int(b[0])
		}
		io.ReadFull(c, b[:n+2])
		up, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", binary.BigEndian.Uint16(b[n:n+2])))
		if err != nil {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(up, c)
		io.Copy(c, up)
	})
	a := ln.Addr().(*net.TCPAddr)
	return Endpoint{Host: "127.0.0.1", Port: a.Port, Protocol: "SOCKS5"}
}

func answerA(q []byte, ip [4]byte) (string, []byte) {
	var m dnsmessage.Message
	m.Unpack(q)
	m.Response = true
	if m.Questions[0].Type == dnsmessage.TypeA {
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: ip}}}
	}
	b, _ := m.Pack()
	return m.Questions[0].Name.String(), b
}

// fakeDoH answers every name; names starting with "slow" only after a while.
func fakeDoH(t *testing.T) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		name, b := answerA(q, [4]byte{127, 0, 0, 1})
		if strings.HasPrefix(name, "slow") {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}
		w.Write(b)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	old := dotRoots
	dotRoots = pool
	t.Cleanup(func() { srv.Close(); dotRoots = old })
	return srv.URL
}

func lookupFor(c *Chain, name string, d time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	_, err := c.res.lookup(ctx, name)
	return err
}

// A proxy that accepts and stays silent for a while must not use up DoH's connections for good.
func TestDoHRecoversFromASilentProxy(t *testing.T) {
	var silent atomic.Bool
	var conns atomic.Int64
	silent.Store(true)
	ep := fakeSocks(t, &silent, &conns)
	c, err := Build(Spec{Hops: []Hop{{Kind: KindProxy, Proxy: &ep}}, DNS: []string{fakeDoH(t)}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if lookupFor(c, fmt.Sprintf("a%d.example", i), 300*time.Millisecond) == nil {
			t.Fatal("a lookup worked during the outage")
		}
	}
	silent.Store(false)
	deadline := time.Now().Add(14 * time.Second)
	for i := 0; ; i++ {
		if lookupFor(c, fmt.Sprintf("b%d.example", i), 3*time.Second) == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("DoH never came back")
		}
	}
}

// After a rotation no lookup may use the old session, not even while a query is still running on it.
func TestDoHLeavesTheOldSession(t *testing.T) {
	var silent atomic.Bool
	var oldN, newN atomic.Int64
	ep1, ep2 := fakeSocks(t, &silent, &oldN), fakeSocks(t, &silent, &newN)
	c, err := Build(Spec{Hops: []Hop{{Kind: KindProxy, Proxy: &ep1}}, DNS: []string{fakeDoH(t)}}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	if err := lookupFor(c, "warm.example", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	go lookupFor(c, "slow.example", 5*time.Second)
	time.Sleep(200 * time.Millisecond)
	c.SetProxy(ep2)
	if err := lookupFor(c, "a.example", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if newN.Load() == 0 {
		t.Fatal("the lookup went through the old session")
	}
}

// A dial without a deadline ends by itself, and one its caller gave up on ends at once.
func TestUpstreamDialIsBounded(t *testing.T) {
	var silent atomic.Bool
	var conns atomic.Int64
	silent.Store(true)
	ep := fakeSocks(t, &silent, &conns)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := DialUpstream(ctx, (&net.Dialer{}).DialContext, ep, "example.com:80", nil)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("cancelled dial: %v after %v", err, time.Since(start))
	}
	ctx, cancel = bounded(context.Background())
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("no deadline")
	}
}

type splitNet struct {
	dns     string
	ip      netip.Addr
	dialled chan string
}

func (s splitNet) TailnetDNSConfig() ([]string, map[string][]string) {
	return []string{s.dns}, map[string][]string{"corp.example.com.": {s.dns}}
}

func (s splitNet) DialTailnet(ctx context.Context, addr string) (net.Conn, bool, error) {
	ap, _ := netip.ParseAddrPort(addr)
	switch {
	case addr == s.dns:
		c, err := net.Dial("tcp", addr)
		return c, true, err
	case ap.Addr() == s.ip:
		s.dialled <- addr
		a, _ := net.Pipe()
		return a, true, nil
	}
	return nil, false, nil
}

// A split-DNS name's tailnet address is dialled through the tailnet; the proxy never hears of it. A public name with
// the same answer isn't (it could otherwise reach the user's devices).
func TestSplitDNSNamesGoToTheTailnet(t *testing.T) {
	ip := [4]byte{100, 64, 0, 9}
	dl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()
	go AcceptLoop(dl, func(c net.Conn) {
		defer c.Close()
		var l [2]byte
		io.ReadFull(c, l[:])
		q := make([]byte, binary.BigEndian.Uint16(l[:]))
		io.ReadFull(c, q)
		_, b := answerA(q, ip)
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	})
	var silent atomic.Bool
	var proxied atomic.Int64
	ep := fakeSocks(t, &silent, &proxied)
	dial := func(ts splitNet, host string) error {
		c, err := Build(Spec{Hops: []Hop{{Kind: KindProxy, Proxy: &ep}}, DNS: []string{"tailnet"}}, Env{Tailnet: ts})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = c.Dial(ctx, host+":1")
		return err
	}
	ts := splitNet{dns: dl.Addr().String(), ip: netip.AddrFrom4(ip), dialled: make(chan string, 4)}
	if err := dial(ts, "git.corp.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(ts.dialled) != 1 || proxied.Load() != 0 {
		t.Fatalf("tailnet dials %d, proxy connections %d", len(ts.dialled), proxied.Load())
	}
	dial(ts, "evil.example.org")
	if len(ts.dialled) != 1 {
		t.Fatal("a public name reached a tailnet device")
	}
	// The device isn't reachable: a target failure, still nothing for the proxy.
	proxied.Store(0)
	ts.ip = netip.Addr{}
	var refused *RefusedError
	if err := dial(ts, "git.corp.example.com"); !errors.As(err, &refused) || proxied.Load() != 0 {
		t.Fatalf("%v, proxy connections %d", err, proxied.Load())
	}
}

type flakyListener struct {
	net.Listener
	fails atomic.Int64
}

func (f *flakyListener) Accept() (net.Conn, error) {
	if f.fails.Add(-1) >= 0 {
		return nil, errors.New("accept: too many open files")
	}
	return f.Listener.Accept()
}

func TestAcceptLoopSurvivesErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &flakyListener{Listener: ln}
	f.fails.Store(2)
	ended := make(chan struct{})
	go func() {
		AcceptLoop(f, func(c net.Conn) { c.Write([]byte("x")); c.Close() })
		close(ended)
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("the listener is dead: %v", err)
	}
	ln.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop didn't end with the listener")
	}
}

const testWG = `[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Address = 10.9.0.2/32
DNS = 10.9.0.1
[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
Endpoint = 127.0.0.1:9
AllowedIPs = 0.0.0.0/0
`

// Stopping the VPN while names are looked up through it: no panic (it killed the whole process), no new dials, and the
// caller of Stop doesn't wait for lookups in flight.
func TestWGStopWhileResolving(t *testing.T) {
	for range 25 {
		c, err := Build(Spec{Hops: []Hop{{Kind: KindVPN, WG: testWG}}}, Env{})
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		for i := range 100 {
			go func() {
				for k := 0; ; k++ {
					select {
					case <-stop:
						return
					default:
					}
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
					c.Dial(ctx, fmt.Sprintf("n%d-%d.example.com:443", i, k))
					cancel()
				}
			}()
		}
		time.Sleep(15 * time.Millisecond)
		start := time.Now()
		c.Close()
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("Close took %v", d)
		}
		if _, err := c.Dial(context.Background(), "10.9.0.1:80"); err == nil {
			t.Fatal("dialled through a stopped VPN")
		}
		close(stop)
		select {
		case <-c.wg.Dev.Wait():
		case <-time.After(20 * time.Second):
			t.Fatal("the device was never closed")
		}
	}
}
