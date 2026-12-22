package main

// SOCKS5 front and traffic gate, used by the iOS packet tunnel (hev-socks5-tunnel → this relay → upstream), the
// counterpart of Android's LocalSocksServer + TrafficGate. The Chrome helper doesn't start it, and its gate stays open.

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resproxy/wgbridge/internal/chain"
)

// gate: closed until the exit IP passed the reputation check. While closed, new connections wait up to
// gateHold, then are refused; closing it drops the connections that are open.
type gate struct {
	mu   sync.Mutex
	open bool
	ch   chan struct{} // closed while the gate is open
	// holds: a gate that starts closed (iOS). It closes again whenever the upstream stops or a new chain starts, so a
	// new chain never carries apps' traffic before the tunnel checked its exit IP. The Chrome helper's stays open.
	holds bool
}

const gateHold = 8 * time.Second

func newGate(open bool) *gate {
	g := &gate{ch: make(chan struct{}), holds: !open}
	if open {
		g.open = true
		close(g.ch)
	}
	return g
}

func (g *gate) set(open bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if open == g.open {
		return
	}
	g.open = open
	if open {
		close(g.ch)
	} else {
		g.ch = make(chan struct{})
	}
}

func (g *gate) isOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open
}

func (g *gate) wait(d time.Duration) bool {
	g.mu.Lock()
	ch := g.ch
	g.mu.Unlock()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
		return true
	case <-t.C:
		return false
	}
}

type socksServer struct {
	ln         net.Listener
	user, pass string
	lanDirect  atomic.Bool
	conns      sync.Map     // net.Conn → struct{}, apps' connections and their upstreams (dropped when the gate closes)
	accepted   atomic.Int64 // connections hev opened, answered or not
	open       atomic.Int64 // apps' connections open right now
	staleFake  atomic.Int64 // CONNECTs to fake IPs hev no longer maps to a name
}

// startSocks starts the SOCKS5 front on 127.0.0.1 (random port, username/password auth). If it already runs with
// the same credentials it keeps its port (hev, configured with them, keeps running): only lanDirect is updated.
func (s *state) startSocks(user, pass string, lanDirect bool) (int, error) {
	if user == "" || pass == "" {
		return 0, errors.New("the SOCKS front needs a username and a password")
	}
	s.mu.Lock()
	old := s.socks
	if old != nil && old.user == user && old.pass == pass {
		old.lanDirect.Store(lanDirect)
		s.mu.Unlock()
		return old.ln.Addr().(*net.TCPAddr).Port, nil
	}
	s.socks = nil
	s.mu.Unlock()
	// No upstream is fine (tailnet-only tunnel, or the proxy is being rebuilt): route() refuses proxy targets then.
	if old != nil {
		old.stop()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	ss := &socksServer{ln: ln, user: user, pass: pass}
	ss.lanDirect.Store(lanDirect)
	s.mu.Lock()
	s.socks = ss
	s.mu.Unlock()
	go chain.AcceptLoop(ln, func(c net.Conn) { s.serveSocks(ss, c) })
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (ss *socksServer) stop() {
	ss.ln.Close()
	ss.closeConns()
}

func (ss *socksServer) closeConns() {
	ss.conns.Range(func(k, _ any) bool {
		k.(net.Conn).Close()
		ss.conns.Delete(k)
		return true
	})
}

// setGate opens or closes the traffic gate; closing drops apps' open connections (the IP is new or bad).
func (s *state) setGate(open bool) {
	s.gate.set(open)
	if !open {
		s.drops.Add(1)
		s.mu.Lock()
		ss := s.socks
		s.mu.Unlock()
		if ss != nil {
			ss.closeConns()
		}
	}
}

func socksReply(c net.Conn, code byte) {
	c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

func (s *state) serveSocks(ss *socksServer, c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Username / password only (always set: any app on the device can reach this port).
	if !strings.Contains(string(methods), "\x02") {
		c.Write([]byte{5, 0xff})
		return
	}
	c.Write([]byte{5, 2})
	var v [2]byte
	if _, err := io.ReadFull(br, v[:]); err != nil {
		return
	}
	u := make([]byte, v[1])
	if _, err := io.ReadFull(br, u); err != nil {
		return
	}
	var pl [1]byte
	if _, err := io.ReadFull(br, pl[:]); err != nil {
		return
	}
	p := make([]byte, pl[0])
	if _, err := io.ReadFull(br, p); err != nil {
		return
	}
	if subtle.ConstantTimeCompare(u, []byte(ss.user)) != 1 || subtle.ConstantTimeCompare(p, []byte(ss.pass)) != 1 {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		var a [4]byte
		if _, err := io.ReadFull(br, a[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(a).String()
	case 4:
		var a [16]byte
		if _, err := io.ReadFull(br, a[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(a).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return
		}
		h := make([]byte, l[0])
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		host = string(h)
		if !validHost(host) {
			socksReply(c, 4) // control characters would end up in an HTTP proxy's CONNECT line
			return
		}
	default:
		socksReply(c, 8)
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb[:])
	if h := s.dns.Load(); h != nil {
		if req[1] == 3 {
			s.serveDNSUDP(c, br, *h)
			return
		}
		if req[1] == 1 && host == localDNSAddr && port == 53 {
			s.serveDNSTCP(c, br, *h)
			return
		}
	}
	if req[1] != 1 {
		// UDP ASSOCIATE / BIND: not relayed (apps fall back to TCP; DNS is answered by hev's fake-IP DNS).
		socksReply(c, 7)
		return
	}
	// Tailnet first: not internet (no gate, no exit IP, not proxy health or usage), and a bare MagicDNS name like
	// `nas` would otherwise be a "local name".
	if r := s.tailnetRoute(host); r != nil {
		s.serveTailnet(c, br, r, host, int(port))
		return
	}
	// hev opened it, whichever way it goes (the tunnel's engine-stall check counts these).
	ss.accepted.Add(1)
	// Site rules: DIRECT, BLOCK or another chain, decided before the default chain's gate (rules.go).
	if t := s.matchRule(host); t != "" && !isFakeIP(host) {
		s.serveRule(c, br, t, host, int(port))
		return
	}
	ss.conns.Store(c, struct{}{})
	ss.open.Add(1)
	defer func() {
		ss.open.Add(-1)
		ss.conns.Delete(c)
	}()
	if isFakeIP(host) {
		// Only hev hands these out; one it couldn't map back to a name (its table was reset, or the app cached the
		// address past its TTL) is useless to any proxy.
		ss.staleFake.Add(1)
		socksReply(c, 4)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	// Gate: hold new connections while the IP is being checked, then refuse.
	if !s.gate.wait(gateHold) {
		socksReply(c, 2)
		return
	}
	var up net.Conn
	var err error
	// LAN-direct flows don't go through the chain: their outcome says nothing about it.
	f := s.newFlow(host)
	if ss.lanDirect.Load() && isLanTarget(host) {
		up, err = dialLan(host, int(port))
		if errors.Is(err, errNotLan) {
			up, err = s.dialTarget(target)
		} else {
			f = nil
		}
	} else {
		up, err = s.dialTarget(target)
	}
	if err != nil {
		var refused *refusedError
		if errors.As(err, &refused) {
			socksReply(c, 5)
		} else {
			socksReply(c, 1)
		}
		return
	}
	ss.conns.Store(up, struct{}{})
	defer func() { ss.conns.Delete(up); up.Close() }()
	// The gate may have closed while we were dialing.
	if !s.gate.isOpen() {
		socksReply(c, 2)
		return
	}
	c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	s.pipe(c, br, up, f)
}

// ---------- LAN targets (bypassLan): private addresses and local names go direct ----------

var privatePrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func isPrivate(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() {
		return false // never: a loopback target is another app's local server, not the LAN
	}
	for _, p := range privatePrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// isLocalName: single-label names and the usual local suffixes. Public names are never resolved locally.
func isLocalName(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" {
		return false
	}
	if !strings.Contains(h, ".") {
		return true
	}
	for _, sfx := range []string{".local", ".lan", ".internal", ".home", ".home.arpa", ".localdomain", ".intranet", ".corp"} {
		if strings.HasSuffix(h, sfx) {
			return true
		}
	}
	return false
}

// fakeIPRange is hev's mapdns network (Hev.fakeNet in ios/Tunnel/Native.swift; they must agree). Not 100.64/10: that's
// Tailscale's range.
var fakeIPRange = netip.MustParsePrefix("198.19.0.0/16")

// isFakeIP: an address from hev's fake-IP DNS range. hev normally sends the hostname instead.
func isFakeIP(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && fakeIPRange.Contains(a.Unmap())
}

func isLanTarget(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		// hev's fake-IP range only arrives as an address when mapping failed: not LAN.
		if fakeIPRange.Contains(a.Unmap()) {
			return false
		}
		return isPrivate(a)
	}
	return isLocalName(host)
}

var errNotLan = errors.New("not a LAN target")

func dialLan(host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ip := host
	if _, err := netip.ParseAddr(host); err != nil {
		addrs, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, &refusedError{Msg: "can't resolve " + host}
		}
		a, err := netip.ParseAddr(addrs[0])
		if err != nil || !isPrivate(a) {
			// A "local" name that resolves publicly goes through the proxy like any other.
			return nil, errNotLan
		}
		ip = addrs[0]
	}
	d := net.Dialer{}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}
