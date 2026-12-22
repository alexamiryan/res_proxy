package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resproxy/wgbridge/internal/chain"
)

// state is everything the helper runs: local proxy and the chain (WireGuard, exit node, proxy; internal/chain).
type state struct {
	// life serialises what starts and stops the upstream (start, chain, stop, rule chains that share its VPN): two
	// overlapping starts used to both build, and the loser's listener and chain (a second WireGuard device on the same
	// key) were never closed.
	life    sync.Mutex
	mu      sync.Mutex
	ln      net.Listener
	token   string
	ch      *chain.Chain
	exit    chain.ExitDialer // iOS: the tailnet node's exit-node dialer, set while it runs
	socks   *socksServer     // iOS: the relay hev talks to
	gate    *gate            // iOS: closed until the exit IP passed the check; the Chrome helper keeps it open
	tailnet tailnetRouter    // iOS: asked first for every SOCKS connection; nil = no tailnet
	ts      tailnetConns
	tsNames tailnetNames // tailnet names known while the node is down (tailnet.go)
	rules   ruleState    // site rules (rules.go)
	// dns: iOS light Direct tunnel with tailnet DNS: answers apps' DNS sent to localDNSAddr (localdns.go); nil = off.
	dns atomic.Pointer[dnsHandler]
	// dnsAssocs: UDP associations of the local DNS server open now (maxDNSAssocs).
	dnsAssocs atomic.Int32
	// Local DNS server (localdns.go): queries answered, failed (SERVFAIL), the last failure.
	dnsN, dnsFail, dnsPublic atomic.Int64
	dnsErr                   atomic.Pointer[string]

	conns  sync.Map // net.Conn → struct{}
	down   atomic.Int64
	up     atomic.Int64
	ok     atomic.Int64
	failed atomic.Int64
	// Flow outcomes (flows.go): cumulative, never reset.
	answered, unanswered atomic.Int64
	drops                atomic.Int64 // bumped whenever we drop connections ourselves (gate, rotation, stop)
	rttMs                atomic.Int64 // EWMA × 1000
	failMu               sync.Mutex
	fails                []hostFail
	lastErr              atomic.Value
}

type hostFail struct {
	at   time.Time
	host string
}

func newState() *state { return &state{gate: newGate(true)} }

// start (re)starts the upstream as the chain [VPN?, proxy] (the Chrome extension's command).
func (s *state) start(up endpoint, wgConf, token string) (int, error) {
	if up.Host == "" || up.Port == 0 {
		s.stopUpstream()
		return 0, errors.New("proxy host or port is empty")
	}
	var spec chain.Spec
	if wgConf != "" {
		spec.Hops = append(spec.Hops, chain.Hop{Kind: chain.KindVPN, WG: wgConf})
	}
	spec.Hops = append(spec.Hops, chain.Hop{Kind: chain.KindProxy, Proxy: &up})
	return s.startChain(spec, token)
}

// startChain (re)starts the upstream: local proxy and the chain. A running SOCKS front (iOS) keeps its port and
// credentials, so hev keeps running and its fake-IP DNS table stays valid; its connections through the old chain
// are dropped, and new ones are refused until this returns.
func (s *state) startChain(spec chain.Spec, token string) (int, error) {
	if token == "" {
		return 0, errors.New("the local proxy needs a token")
	}
	s.life.Lock()
	defer s.life.Unlock()
	s.stopUpstreamLocked()
	s.mu.Lock()
	exit := s.exit
	s.mu.Unlock()
	ch, err := chain.Build(spec, chain.Env{Exit: exit, OnRtt: s.recordRtt})
	if err != nil {
		return 0, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ch.Close()
		return 0, err
	}
	s.mu.Lock()
	s.ln, s.token, s.ch = ln, token, ch
	s.mu.Unlock()
	// Counters are per start: the extension takes them as the session's traffic.
	s.down.Store(0)
	s.up.Store(0)
	s.ok.Store(0)
	s.failed.Store(0)
	// Flow outcomes too: the extension takes every counter here as starting from zero at each start (its baseline).
	// The old chain's flows were dropped (drops bumped), so none of them counts after this.
	s.answered.Store(0)
	s.unanswered.Store(0)
	go s.accept(ln)
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (s *state) setUpstream(up endpoint) error {
	s.mu.Lock()
	ch := s.ch
	s.mu.Unlock()
	if ch == nil {
		return nil // nothing running: the next start brings its own endpoint
	}
	if err := ch.SetProxy(up); err != nil {
		return err
	}
	// Connections on the old session would keep its IP: drop them (like the Android relay).
	s.closeConns()
	s.mu.Lock()
	ss := s.socks
	s.mu.Unlock()
	if ss != nil {
		ss.closeConns()
	}
	return nil
}

func (s *state) closeConns() {
	s.drops.Add(1)
	s.conns.Range(func(k, _ any) bool {
		k.(net.Conn).Close()
		s.conns.Delete(k)
		return true
	})
}

// stopUpstream stops the local proxy and WireGuard and drops every proxied connection. The SOCKS front keeps
// listening but refuses connections until the next start (never through an old, possibly unchained upstream).
func (s *state) stopUpstream() {
	s.life.Lock()
	defer s.life.Unlock()
	s.stopUpstreamLocked()
}

// stopUpstreamLocked: stopUpstream with s.life held. A holding gate (iOS) closes: whatever runs next carries apps'
// traffic only after the tunnel checked its exit IP and opened it again.
func (s *state) stopUpstreamLocked() {
	if s.gate.holds {
		s.setGate(false)
	}
	s.drops.Add(1)
	s.mu.Lock()
	ln, ch, ss := s.ln, s.ch, s.socks
	s.ln, s.ch = nil, nil
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	if ss != nil {
		ss.closeConns()
	}
	s.closeConns()
	if ch != nil {
		ch.Close()
	}
}

// stopAll stops everything, the SOCKS front included.
func (s *state) stopAll() {
	s.life.Lock()
	defer s.life.Unlock()
	s.drops.Add(1)
	s.mu.Lock()
	ss := s.socks
	s.socks = nil
	s.mu.Unlock()
	if ss != nil {
		ss.stop()
	}
	s.ts.closeAll()
	s.stopRules()
	s.stopUpstreamLocked()
}

// route is the chain for one connection. Fails while the upstream is stopped or rebuilding (never an old or
// shorter chain).
func (s *state) route() (*chain.Chain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil || s.ch == nil {
		return nil, errRebuilding
	}
	return s.ch, nil
}

var errRebuilding = errors.New("upstream is not running")

func (s *state) recordRtt(d time.Duration) {
	ms := d.Seconds() * 1000
	for {
		old := s.rttMs.Load()
		var next float64
		if old == 0 {
			next = ms
		} else {
			next = float64(old)/1000*0.7 + ms*0.3
		}
		if s.rttMs.CompareAndSwap(old, int64(next*1000)) {
			return
		}
	}
}

func (s *state) probe() (int, error) {
	ch, err := s.route()
	if err != nil {
		return 0, errors.New("helper proxy is not running")
	}
	return ch.Probe()
}

func (s *state) status() map[string]any {
	out := map[string]any{
		"down": s.down.Load(), "up": s.up.Load(), "conns": s.ok.Load(), "connFails": s.failed.Load(),
		"answered": s.answered.Load(), "unanswered": s.unanswered.Load(),
	}
	if v := s.rttMs.Load(); v > 0 {
		out["rttMs"] = float64(v) / 1000
	}
	if e, ok := s.lastErr.Load().(string); ok && e != "" {
		out["lastError"] = e
	}
	s.failMu.Lock()
	cut := time.Now().Add(-60 * time.Second)
	hosts := map[string]bool{}
	kept := s.fails[:0]
	for _, f := range s.fails {
		if f.at.After(cut) {
			kept = append(kept, f)
			hosts[f.host] = true
		}
	}
	s.fails = kept
	s.failMu.Unlock()
	out["failedHosts"] = len(hosts)
	out["gateOpen"] = s.gate.isOpen()
	// Tailnet bytes are in hev's totals but aren't proxy usage: the tunnel subtracts them.
	out["tailnetUp"] = s.ts.up.Load()
	out["tailnetDown"] = s.ts.down.Load()
	// DIRECT and rule-chain bytes: also in hev's totals, not the default chain's usage.
	if s.dns.Load() != nil {
		out["dnsQueries"], out["dnsFailed"], out["dnsPublic"] = s.dnsN.Load(), s.dnsFail.Load(), s.dnsPublic.Load()
		if e := s.dnsErr.Load(); e != nil {
			out["dnsError"] = *e
		}
	}
	out["rulesUp"] = s.rules.up.Load()
	out["rulesDown"] = s.rules.down.Load()
	s.rules.mu.Lock()
	rcs := map[string]any{}
	for id, rc := range s.rules.chains {
		rcs[id] = map[string]any{"gateOpen": rc.gate.isOpen(), "chain": rc.ch.Kinds()}
	}
	skipped := s.rules.skipped
	s.rules.mu.Unlock()
	out["ruleChains"] = rcs
	out["rulesSkipped"] = skipped
	s.mu.Lock()
	ch, ss := s.ch, s.socks
	s.mu.Unlock()
	var wg *chain.WG
	if ch != nil {
		wg = ch.WG()
		out["chain"] = ch.Kinds()
	}
	if ss != nil {
		// The SOCKS front's own counters span upstream restarts (they belong to hev's side).
		out["socksAccepted"] = ss.accepted.Load()
		out["socksOpen"] = ss.open.Load()
		out["staleFakeIps"] = ss.staleFake.Load()
	}
	if wg != nil {
		out["vpnBuffersCapped"] = wg.Tuned
		if hs := wg.Handshake(); !hs.IsZero() {
			out["handshakeAgeSec"] = int(time.Since(hs).Seconds())
			out["handshakeAt"] = hs.Unix() // changes on every renewal (normally every 2 min)
		}
	}
	return out
}

func (s *state) vpnPing(ip string) (int, error) {
	ch, err := s.route()
	if err != nil || ch.WG() == nil {
		return 0, errors.New("no VPN running")
	}
	return ch.WG().Ping(ip)
}

// ---------- local proxy ----------

func (s *state) accept(ln net.Listener) { chain.AcceptLoop(ln, s.serveConn) }

func (s *state) authorized(r *http.Request) bool {
	h := r.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(h[len(prefix):])
	if err != nil {
		return false
	}
	s.mu.Lock()
	token := s.token
	s.mu.Unlock()
	if token == "" {
		return false
	}
	want := "resproxy:" + token
	return subtle.ConstantTimeCompare(b, []byte(want)) == 1
}

func (s *state) serveConn(c net.Conn) {
	s.conns.Store(c, struct{}{})
	defer func() {
		s.conns.Delete(c)
		c.Close()
	}()
	// Request headers are bounded (they are read before the token is checked); bodies and tunnels aren't.
	lr := &io.LimitedReader{R: c}
	br := bufio.NewReader(lr)
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Minute))
		lr.N = 64<<10 + int64(br.Buffered())
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		lr.N = math.MaxInt64
		c.SetReadDeadline(time.Time{})
		if !s.authorized(req) {
			io.Copy(io.Discard, req.Body)
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ResProxy\"\r\nContent-Length: 0\r\n\r\n")
			continue // Chrome answers the challenge on the same connection.
		}
		if req.Method == http.MethodConnect {
			s.tunnel(c, br, req.Host)
			return
		}
		s.forward(c, req)
		return
	}
}

func (s *state) dialTarget(target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, _, _ := net.SplitHostPort(target)
	ch, err := s.route()
	if err != nil {
		return nil, err
	}
	up, err := ch.Dial(ctx, target)
	if err != nil {
		var refused *refusedError
		if !errors.As(err, &refused) {
			s.failed.Add(1)
			s.lastErr.Store(err.Error())
			s.recordFailedHost(host)
		}
		return nil, err
	}
	s.ok.Add(1)
	return up, nil
}

func (s *state) tunnel(c net.Conn, br *bufio.Reader, target string) {
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	up, err := s.dialTarget(target)
	if err != nil {
		// Not the target or the error text (it names the site): helper.log stays on disk.
		log.Printf("CONNECT failed (%s)", connectFailKind(err))
		fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	s.conns.Store(up, struct{}{})
	defer func() { s.conns.Delete(up); up.Close() }()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// Bytes the client sent right after the CONNECT (e.g. TLS ClientHello) may sit in br.
	s.pipe(c, br, up, s.newFlow(hostOf(target)))
}

func connectFailKind(err error) string {
	var refused *refusedError
	if errors.As(err, &refused) {
		return "target"
	}
	if c := errorCode(err); c != "" {
		return c
	}
	return "chain"
}

// forward handles a plain-HTTP request (absolute URI): one request per connection, Connection: close.
func (s *state) forward(c net.Conn, req *http.Request) {
	if req.URL == nil || req.URL.Host == "" {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	target := req.URL.Host
	if !strings.Contains(target, ":") || strings.HasSuffix(target, "]") {
		target = net.JoinHostPort(req.URL.Hostname(), "80")
	}
	up, err := s.dialTarget(target)
	if err != nil {
		fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	s.conns.Store(up, struct{}{})
	defer func() { s.conns.Delete(up); up.Close() }()
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Set("Connection", "close")
	req.Close = true
	f := s.newFlow(hostOf(target))
	defer f.closed()
	cw := &flowWriter{countWriter{w: up, n: &s.up}, f.sent}
	if err := req.Write(cw); err != nil {
		return
	}
	copyPooled(&flowWriter{countWriter{w: c, n: &s.down}, f.got}, up)
}

// pipe relays a default-chain connection; f (nil = not tracked) gets its outcome.
func (s *state) pipe(c net.Conn, br *bufio.Reader, up net.Conn, f *flow) {
	defer f.closed()
	pipeFlow(c, br, up, &s.up, &s.down, f)
}

func hostOf(target string) string {
	if h, _, err := net.SplitHostPort(target); err == nil {
		return h
	}
	return target
}

// pipeCounted copies both ways, counting the client's upload in upN and its download in downN as the bytes flow
// (tunnels stay open for minutes), not when they close.
func pipeCounted(c net.Conn, br *bufio.Reader, up net.Conn, upN, downN *atomic.Int64) {
	pipeFlow(c, br, up, upN, downN, nil)
}

func pipeFlow(c net.Conn, br *bufio.Reader, up net.Conn, upN, downN *atomic.Int64, f *flow) {
	var sent, got func()
	if f != nil {
		sent, got = f.sent, f.got
	}
	done := make(chan struct{}, 2)
	go func() {
		copyPooled(&flowWriter{countWriter{w: up, n: upN}, sent}, br)
		closeWrite(up)
		done <- struct{}{}
	}()
	go func() {
		copyPooled(&flowWriter{countWriter{w: c, n: downN}, got}, up)
		closeWrite(c)
		done <- struct{}{}
	}()
	<-done
	// One side finished: give the other a moment to drain, then don't keep a half-open pair around.
	dl := time.Now().Add(30 * time.Second)
	c.SetDeadline(dl)
	up.SetDeadline(dl)
	<-done
}

// copyBufs: relay copy buffers, shared instead of 32 KB per connection and direction.
var copyBufs = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// copyPooled copies with a pooled buffer. src is wrapped to hide its WriteTo (TCP connections and bufio have one),
// with which io.CopyBuffer ignores the buffer and allocates its own 32 KB.
func copyPooled(dst io.Writer, src io.Reader) {
	buf := copyBufs.Get().(*[]byte)
	io.CopyBuffer(dst, struct{ io.Reader }{src}, *buf)
	copyBufs.Put(buf)
}

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}
