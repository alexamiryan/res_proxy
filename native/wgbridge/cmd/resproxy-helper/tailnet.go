package main

// Tailnet routing in the SOCKS front (iOS). The node itself (tsnet, internal/tailnet) is only linked into the iOS
// build (tailnet_ios.go); the Chrome helper never has one, so its relay never routes to a tailnet.
//
// Tailnet targets are decided before everything else: they are not internet traffic, so they skip the traffic gate,
// the fake-IP and LAN checks and the proxy, aren't dropped when the exit IP changes and aren't proxy usage.

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// tailnetRouter is what the relay asks for each connection.
type tailnetRouter interface {
	// matches: host (IP literal or name) is a tailnet target.
	matches(host string) bool
	// dial connects to it through the tailnet; a *refusedError when the device can't be reached.
	dial(ctx context.Context, host string, port int) (net.Conn, error)
}

var (
	tsCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	tsULA   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// inTailnetRange: an IP literal in Tailscale's ranges (100.64/10, fd7a:115c:a1e0::/48). Names need the node.
func inTailnetRange(host string) bool {
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	a = a.Unmap()
	return tsCGNAT.Contains(a) || tsULA.Contains(a)
}

// tailnetDown: the tailnet is on but its node isn't running (yet): tailnet addresses fail fast (reply 4) instead of
// going to the proxy with a 100.x address.
type tailnetDown struct{}

func (tailnetDown) matches(host string) bool { return inTailnetRange(host) }
func (tailnetDown) dial(context.Context, string, int) (net.Conn, error) {
	return nil, &refusedError{Msg: "tailnet is not connected"}
}

// tailnetConns: connections relayed to the tailnet, kept apart from the proxy's (closeConns, gate, health, usage).
type tailnetConns struct {
	conns    sync.Map // net.Conn → struct{}
	up, down atomic.Int64
}

func (t *tailnetConns) closeAll() {
	t.conns.Range(func(k, _ any) bool {
		k.(net.Conn).Close()
		t.conns.Delete(k)
		return true
	})
}

// setTailnet installs the router the relay asks first (nil = no tailnet: everything goes the usual way).
func (s *state) setTailnet(r tailnetRouter) {
	s.mu.Lock()
	s.tailnet = r
	s.mu.Unlock()
}

func (s *state) tailnetRoute(host string) tailnetRouter {
	s.mu.Lock()
	r := s.tailnet
	s.mu.Unlock()
	if r != nil && r.matches(host) {
		return r
	}
	return nil
}

// serveTailnet relays one SOCKS connection to a tailnet device. The SOCKS front must be running, but the upstream
// needn't be (proxy down, rebuilding, tailnet-only tunnel).
func (s *state) serveTailnet(c net.Conn, br *bufio.Reader, r tailnetRouter, host string, port int) {
	t := &s.ts
	t.conns.Store(c, struct{}{})
	defer t.conns.Delete(c)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := r.dial(ctx, host, port)
	cancel()
	if err != nil {
		socksReply(c, 4) // host unreachable: the device is offline or unknown
		return
	}
	t.conns.Store(up, struct{}{})
	defer func() { t.conns.Delete(up); up.Close() }()
	c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeCounted(c, br, up, &t.up, &t.down)
}
