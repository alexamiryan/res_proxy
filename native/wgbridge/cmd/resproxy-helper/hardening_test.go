package main

// Hardening from the December 2026 audit (docs/audit-2026-12: A2, A10, B1–B3, H5, H6, H8, H9).

import (
	"bufio"
	"bytes"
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

// While the tailnet node is starting / restarting (tailnetDown), MagicDNS names and bare device names it last knew are
// held back like tailnet addresses (reply 4): the proxy never sees the tailnet's internal names (A10).
func TestTailnetNamesHeldBackWhileNodeIsDown(t *testing.T) {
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
	// What the app sends from its saved tailnet.json (or the node left behind in this process).
	if _, err := extraCmds["tailnetNames"](s, request{Cmd: "tailnetNames", Raw: []byte(`{"suffix":"Tail1234.ts.net.","names":["NAS","laptop.","bad.name"]}`)}); err != nil {
		t.Fatal(err)
	}
	s.setTailnet(s.tailnetDown()) // what tailnetStart / tailnetStop{keepRoute} install

	c, _, code := socksOpen(t, sp, "hev", "secret", "100.100.1.2", 22)
	c.Close()
	if code != 4 {
		t.Fatalf("tailnet IP while down: reply %d, want 4", code)
	}
	for _, name := range []string{"nas.tail1234.ts.net", "nas", "LAPTOP.", "x.tail1234.ts.net."} {
		c, _, code := socksOpen(t, sp, "hev", "secret", name, 443)
		c.Close()
		if code != 4 {
			t.Fatalf("%s while down: reply %d, want 4", name, code)
		}
	}
	// Other names still go the usual way.
	c, _, _ = socksOpen(t, sp, "hev", "secret", "example.com", 443)
	c.Close()
	got := up.seen()
	t.Logf("CONNECT hosts the upstream proxy saw: %q", got)
	if len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("proxy saw %q, want only example.com", got)
	}
	// An empty update (a node without a netmap yet) keeps what is known.
	s.tsNames.set("", nil)
	if !s.tailnetDown().matches("nas") {
		t.Fatal("names forgotten")
	}
}

func ptr[T any](v T) *T { return &v }

// Overlapping starts are serialised: no listener or chain (a WireGuard device, with a VPN hop) is left behind after
// stopAll (B3).
func TestConcurrentStartsLeaveNothingBehind(t *testing.T) {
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
	if leaked != 0 {
		t.Fatalf("%d listeners leaked", leaked)
	}
}

// A speed test base URL that doesn't parse is an error, not a panic (in the iOS extension a Go panic ends the whole
// tunnel process) (H6).
func TestSpeedTestBadBaseIsAnError(t *testing.T) {
	for _, base := range []string{"https://speed.example.com\x7f", "ftp://x", "nonsense"} {
		r := runSpeedTest(func(ctx context.Context, addr string) (net.Conn, error) { return nil, io.EOF }, speedArgs{Base: base})
		if r.Error == "" {
			t.Fatalf("%q: no error", base)
		}
	}
}

// fetch never sends a reply over Chrome's 1 MiB native-message limit (Chrome would drop the port and the helper, and
// the local proxy with it, would exit): a body over the cap is an error with code tooLarge (B2).
func TestFetchReplyStaysUnderNativeMessagingLimit(t *testing.T) {
	big := strings.Repeat(`{"hostname":"se-got-wg-001","active":true},`, 30000) // ~1.3 MB of JSON
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/small" {
			io.WriteString(w, big[:300<<10])
			return
		}
		io.WriteString(w, big)
	}))
	defer srv.Close()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go serve(inR, outW)
	defer inW.Close()
	read := func() map[string]any {
		t.Helper()
		var n uint32
		if err := binary.Read(outR, binary.LittleEndian, &n); err != nil {
			t.Fatal(err)
		}
		if n > 1<<20 {
			t.Fatalf("native message of %d bytes", n)
		}
		b := make([]byte, n)
		io.ReadFull(outR, b)
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	send := func(v map[string]any) {
		req, _ := json.Marshal(v)
		binary.Write(inW, binary.LittleEndian, uint32(len(req)))
		inW.Write(req)
	}
	for _, max := range []int{0, 900 << 10, 5 << 20} {
		send(map[string]any{"id": 1, "cmd": "fetch", "url": srv.URL, "max": max})
		if m := read(); m["ok"] != false || m["code"] != "tooLarge" {
			t.Fatalf("max %d: %v", max, m["code"])
		}
	}
	small := srv.URL + "/small"
	send(map[string]any{"id": 2, "cmd": "fetch", "url": small, "max": 900 << 10})
	if m := read(); m["ok"] != true {
		t.Fatalf("small body: %v", m)
	}
	// A reply that would still be too large (it can't be with fetch's cap, but whatever builds it) is replaced.
	var out bytes.Buffer
	(&server{out: &out}).reply(map[string]any{"id": 7, "ok": true, "body": strings.Repeat("x", 2<<20)})
	var n uint32
	binary.Read(&out, binary.LittleEndian, &n)
	if n > 1<<20 || !strings.Contains(out.String(), `"tooLarge"`) {
		t.Fatalf("oversized reply sent (%d bytes)", n)
	}
}

// A SOCKS5 domain with CR LF is refused (reply 4) before anything reaches an HTTP upstream's CONNECT line (H5).
func TestDomainWithCRLFNeverReachesHttpProxy(t *testing.T) {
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
	cl.SetDeadline(time.Now().Add(5 * time.Second))
	rep := make([]byte, 2+2+10)
	if _, err := io.ReadFull(cl, rep); err != nil {
		t.Fatal(err)
	}
	if rep[0] != 5 || rep[2] != 1 || rep[3] != 0 || rep[5] != 4 {
		t.Fatalf("replies % x, want login ok then reply 4", rep)
	}
	select {
	case req := <-got:
		t.Fatalf("the HTTP proxy got a request: %q", req)
	case <-time.After(300 * time.Millisecond):
	}
}

// With a chain that doesn't end in a proxy (VPN last, exit node last, no hops) a closed port is the target's failure
// (reply 5), not counted in connFails / failedHosts, which the iOS health loop repairs on (B1).
func TestTargetFailuresDontCountAsChainFailuresWithoutAProxy(t *testing.T) {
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
		if code != 5 {
			t.Fatalf("reply %d, want 5 (refused by the target)", code)
		}
	}
	st := s.status()
	t.Logf("after 3 connections to closed ports: conns=%v connFails=%v failedHosts=%v lastError=%q", st["conns"], st["connFails"], st["failedHosts"], st["lastError"])
	if st["connFails"].(int64) != 0 || st["failedHosts"].(int) != 0 {
		t.Fatal("counted as chain failures")
	}
}

// A2: a holding gate (iOS) closes when the upstream stops and when a new chain starts: the new chain carries apps'
// traffic only after the tunnel checked its exit IP. The Chrome helper's gate stays open.
func TestGateClosesAcrossStopAndNewChain(t *testing.T) {
	s := newState()
	s.gate = newGate(false) // as bridge_ios.go's init
	if _, err := s.startChain(chain.Spec{}, "t1"); err != nil {
		t.Fatal(err)
	}
	s.setGate(true) // the first connection's IP passed the check
	s.stopAll()     // teardown: Bridge.call("stop")
	if s.gate.isOpen() {
		t.Fatal("gate still open after stop")
	}
	s.setGate(true)
	if _, err := s.startChain(chain.Spec{}, "t2"); err != nil { // a reconnect without a stop
		t.Fatal(err)
	}
	if s.gate.isOpen() {
		t.Fatal("gate open for a new chain before its check")
	}
	s.stopAll()
	chrome := newState()
	defer chrome.stopAll()
	if _, err := chrome.startChain(chain.Spec{}, "t"); err != nil {
		t.Fatal(err)
	}
	chrome.stopAll()
	if !chrome.gate.isOpen() {
		t.Fatal("the Chrome helper's gate closed")
	}
}

// H8: a chain request without "hops" is refused (not a direct chain); empty SOCKS credentials and an empty token are
// refused.
func TestMissingHopsAndEmptyCredentialsRefused(t *testing.T) {
	srv := &server{state: newState()}
	defer srv.state.stopAll()
	for _, raw := range []string{`{"cmd":"chain","token":"t","hop":[]}`, `{"cmd":"ruleChain","chain":"c1"}`} {
		var req request
		json.Unmarshal([]byte(raw), &req)
		req.Raw = []byte(raw)
		if out := srv.call(req); out["ok"] != false {
			t.Fatalf("%s accepted: %v", raw, out)
		}
	}
	raw := `{"cmd":"chain","token":"t","hops":[]}`
	if out := srv.call(request{Cmd: "chain", Raw: []byte(raw)}); out["ok"] != true {
		t.Fatalf("direct chain refused: %v", out)
	}
	if _, err := srv.state.startSocks("", "", false); err == nil {
		t.Fatal("SOCKS front without credentials")
	}
	if _, err := srv.state.startChain(chain.Spec{}, ""); err == nil {
		t.Fatal("local proxy without a token")
	}
}

// H9: the local proxy refuses an empty token even if one was ever set; helper.log isn't readable by others.
func TestEmptyTokenNeverAuthorizes(t *testing.T) {
	s := newState()
	r, _ := http.NewRequest("CONNECT", "http://example.com:443", nil)
	r.Header.Set("Proxy-Authorization", "Basic cmVzcHJveHk6") // "resproxy:"
	if s.authorized(r) {
		t.Fatal("empty token authorized")
	}
}
