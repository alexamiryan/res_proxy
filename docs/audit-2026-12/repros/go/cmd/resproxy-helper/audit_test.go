package main

// Audit repro tests (not part of the repo). Each test PASSES when the problem it describes is present.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"resproxy/wgbridge/internal/chain"
)

// recSocks: a no-auth SOCKS5 proxy that records the CONNECT hosts it is asked for and answers "host unreachable".
type recSocks struct {
	ln    net.Listener
	mu    sync.Mutex
	hosts []string
}

func newRecSocks(t *testing.T) *recSocks {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recSocks{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				var h [2]byte
				if _, err := io.ReadFull(br, h[:]); err != nil {
					return
				}
				io.CopyN(io.Discard, br, int64(h[1]))
				c.Write([]byte{5, 0})
				var req [4]byte
				if _, err := io.ReadFull(br, req[:]); err != nil {
					return
				}
				host := ""
				switch req[3] {
				case 1:
					b := make([]byte, 4)
					io.ReadFull(br, b)
					host = net.IP(b).String()
				case 3:
					l, _ := br.ReadByte()
					b := make([]byte, l)
					io.ReadFull(br, b)
					host = string(b)
				}
				io.CopyN(io.Discard, br, 2)
				r.mu.Lock()
				r.hosts = append(r.hosts, host)
				r.mu.Unlock()
				c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
			}()
		}
	}()
	return r
}

func (r *recSocks) endpoint() endpoint {
	h, ps, _ := net.SplitHostPort(r.ln.Addr().String())
	p, _ := strconv.Atoi(ps)
	return endpoint{Host: h, Port: p, Protocol: "SOCKS5"}
}

func (r *recSocks) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hosts...)
}

// While the tailnet node is starting / restarting (tailnetDown), only IP literals are held back. MagicDNS names and
// bare device names fall through to the default chain: the proxy is asked to connect to the tailnet's internal name.
func TestAuditTailnetNamesReachProxyWhileNodeIsDown(t *testing.T) {
	up := newRecSocks(t)
	s := newState()
	defer s.stopAll()
	if _, err := s.startChain(chain.Spec{Hops: []chain.Hop{{Kind: chain.KindProxy, Proxy: ptr(up.endpoint())}}}, "tok"); err != nil {
		t.Fatal(err)
	}
	sp, err := s.startSocks("hev", "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	s.setTailnet(tailnetDown{}) // what tailnetStart / tailnetStop{keepRoute} install

	c, _, code := socksOpen(t, sp, "hev", "secret", "100.100.1.2", 22)
	c.Close()
	if code != 4 {
		t.Fatalf("tailnet IP while down: reply %d, want 4", code)
	}
	for _, name := range []string{"nas.tail1234.ts.net", "nas"} {
		c, _, _ := socksOpen(t, sp, "hev", "secret", name, 443)
		c.Close()
	}
	got := up.seen()
	t.Logf("CONNECT hosts the upstream proxy saw: %q", got)
	if len(got) != 2 {
		t.Fatalf("expected the two tailnet names to reach the proxy (the finding), proxy saw %q", got)
	}
}

func ptr[T any](v T) *T { return &v }

// state has no lifecycle lock: two overlapping starts both pass stopUpstream, both build, and the loser's listener
// and chain (a WireGuard device, when there is a VPN hop) are never closed, not even by stopAll.
func TestAuditConcurrentStartsLeakListenerAndChain(t *testing.T) {
	up := newRecSocks(t)
	spec := chain.Spec{Hops: []chain.Hop{{Kind: chain.KindProxy, Proxy: ptr(up.endpoint())}}}
	s := newState()
	var mu sync.Mutex
	var ports []int
	for i := 0; i < 200; i++ {
		var wg sync.WaitGroup
		for j := 0; j < 2; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if p, err := s.startChain(spec, "tok"); err == nil {
					mu.Lock()
					ports = append(ports, p)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}
	s.stopAll()
	leaked := 0
	for _, p := range ports {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), time.Second)
		if err == nil {
			c.Close()
			leaked++
		}
	}
	t.Logf("%d of %d local proxies still accept connections after stopAll", leaked, len(ports))
	if leaked == 0 {
		t.Fatal("no leak seen in 200 rounds (the race didn't hit)")
	}
}

// speedTest ignores http.NewRequest's error: a base URL that doesn't parse gives a nil request and client.Do panics.
// In the iOS extension a Go panic ends the whole tunnel process.
func TestAuditSpeedTestBadBasePanics(t *testing.T) {
	defer func() {
		r := recover()
		t.Logf("recovered: %v", r)
		if r == nil {
			t.Fatal("no panic")
		}
	}()
	runSpeedTest(func(ctx context.Context, addr string) (net.Conn, error) { return nil, io.EOF }, speedArgs{Base: "https://speed.example.com\x7f"})
}

// fetch returns up to 16 MiB of body inside one reply. Chrome drops a native-messaging host whose message is over
// 1 MiB (the port closes; the helper and with it the local proxy exit).
func TestAuditFetchReplyExceedsNativeMessagingLimit(t *testing.T) {
	big := strings.Repeat(`{"hostname":"se-got-wg-001","active":true},`, 30000) // ~1.3 MB of JSON
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, big) }))
	defer srv.Close()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go serve(inR, outW)
	defer inW.Close()
	req, _ := json.Marshal(map[string]any{"id": 1, "cmd": "fetch", "url": srv.URL})
	binary.Write(inW, binary.LittleEndian, uint32(len(req)))
	inW.Write(req)
	var n uint32
	if err := binary.Read(outR, binary.LittleEndian, &n); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, outR)
	t.Logf("body %d bytes → native message of %d bytes (Chrome's limit for host → extension: %d)", len(big), n, 1<<20)
	if n <= 1<<20 {
		t.Fatal("reply fits")
	}
}

// A SOCKS5 domain is passed on as it came. With an HTTP upstream it lands unescaped in the CONNECT request line and
// Host header: CR LF in it adds header lines to the request the proxy gets.
func TestAuditDomainWithCRLFReachesHttpProxyRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- string(b[:n])
	}()
	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(ps)
	s := newState()
	defer s.stopAll()
	if _, err := s.startChain(chain.Spec{Hops: []chain.Hop{{Kind: chain.KindProxy, Proxy: &endpoint{Host: h, Port: p, Protocol: "HTTP", Username: "u", Password: "pw"}}}}, "tok"); err != nil {
		t.Fatal(err)
	}
	sp, err := s.startSocks("hev", "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sp))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	host := "a.example HTTP/1.1\r\nX-Injected: 1\r\nX-Rest: "
	msg := []byte{5, 1, 2, 1, 3, 'h', 'e', 'v', 6, 's', 'e', 'c', 'r', 'e', 't', 5, 1, 0, 3, byte(len(host))}
	msg = append(append(msg, host...), 1, 187)
	cl.Write(msg)
	select {
	case req := <-got:
		t.Logf("request the HTTP proxy received:\n%q", req)
		if !strings.Contains(req, "\r\nX-Injected: 1\r\n") {
			t.Fatal("no injected header line")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy got nothing")
	}
}

// Only a proxy's refusal (and an answered DNS lookup) is a RefusedError. With a chain that doesn't end in a proxy
// (VPN last, exit node last, no hops) the last layer's dial error comes back raw, so a closed port or a dead host is
// counted as a chain failure: connFails / failedHosts, which the iOS health loop repairs on (>= 3 failures to >= 2
// hosts, no success for 20 s). Shown with a hop-less chain; the VPN / exit paths return c.base's error the same way.
func TestAuditTargetFailuresCountAsChainFailuresWithoutAProxy(t *testing.T) {
	closed := func() uint16 {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		p := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		return uint16(p)
	}
	s := newState()
	defer s.stopAll()
	if _, err := s.startChain(chain.Spec{}, "tok"); err != nil {
		t.Fatal(err)
	}
	sp, err := s.startSocks("hev", "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"127.0.0.1", "localhost", "127.0.0.1"} {
		c, _, code := socksOpen(t, sp, "hev", "secret", h, closed())
		c.Close()
		if code != 1 {
			t.Fatalf("reply %d, want 1 (general failure)", code)
		}
	}
	st := s.status()
	t.Logf("after 3 connections to closed ports: conns=%v connFails=%v failedHosts=%v lastError=%q", st["conns"], st["connFails"], st["failedHosts"], st["lastError"])
	if st["connFails"].(int64) != 3 || st["failedHosts"].(int) != 2 {
		t.Fatal("not counted as chain failures (not the finding)")
	}
}
