package tailnet

// Hardening from the December 2026 audit (docs/audit-2026-12: A9, C1–C3, I1–I5, the login URL in the logs).

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// A9: an address in 100.64/10 that the node still has in its table but tsnet no longer routes (a peer removed since
// the last refresh) is refused, never dialled with a plain OS socket.
func TestStaleCgnatNeverGoesToOS(t *testing.T) {
	a, _ := twoNodes(t, true)
	gone := netip.MustParseAddr("100.64.99.99")
	a.mu.Lock()
	a.addrs[gone] = true // what a.addrs holds between a peer's removal and the next refresh
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := a.dialPeer(ctx, "tcp", "100.64.99.99:80")
	if c != nil {
		c.Close()
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		t.Fatalf("dialled with the OS: %v", err)
	}
	if !errors.Is(err, errNotRouted) {
		t.Fatalf("want errNotRouted, got %v", err)
	}
	// A real peer still works through the netstack (closed port: refused by the peer).
	b := a.Status().Peers[0].IPs[0]
	if _, err := a.dialPeer(context.Background(), "tcp", net.JoinHostPort(b, "9")); errors.Is(err, errNotRouted) {
		t.Fatalf("real peer: %v", err)
	}
	// The push probe takes the same path.
	if _, err := a.probePush(context.Background(), "100.64.99.99"); !errors.Is(err, errNotRouted) {
		t.Fatalf("probePush: want errNotRouted, got %v", err)
	}
}

// I1: a connection from the node's own address (any app on the phone can reach it through the relay) is neither an
// own device's share nor an own push.
func TestSelfDialIsNotOwnDevice(t *testing.T) {
	_, b := twoNodes(t, false) // the other node is another user's
	self := b.Status().IPs[0]
	if err := b.SendShare(context.Background(), self, testLink); err == nil {
		t.Fatal("share to self accepted")
	}
	if len(b.TakeShares()) != 0 {
		t.Fatal("self share queued")
	}
	if err := b.AcceptPushes(time.Now().Add(time.Minute), "Tablet", "android"); err != nil {
		t.Fatal(err)
	}
	b.SendPush(context.Background(), self, `{"v":1}`)
	if p := b.TakePushes(); len(p) != 0 {
		t.Fatalf("self push queued: %+v", p)
	}
}

// C1: a device shared in from another tailnet (other MagicDNS suffix) gets no bare name, so an own "nas" always wins.
func TestShortNamesOnlyForOwnTailnet(t *testing.T) {
	a := netip.MustParseAddr
	own, evil := a("100.64.0.3"), a("100.99.0.9")
	st := &ipnstate.Status{
		BackendState:   "Running",
		TailscaleIPs:   []netip.Addr{a("100.64.0.2")},
		CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "tail1.ts.net"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			key.NewNode().Public(): {DNSName: "nas.tail1.ts.net.", TailscaleIPs: []netip.Addr{own}},
			key.NewNode().Public(): {DNSName: "nas.evil-corp.ts.net.", TailscaleIPs: []netip.Addr{evil}},
			key.NewNode().Public(): {DNSName: "router.evil-corp.ts.net.", TailscaleIPs: []netip.Addr{evil}},
			key.NewNode().Public(): {DNSName: "printer.tail1.ts.net.", TailscaleIPs: []netip.Addr{a("100.64.0.7")}, ShareeNode: true},
		},
	}
	n := &Node{}
	for i := 0; i < 200; i++ {
		n.apply(st)
		if ip, ok := n.resolve("nas"); !ok || ip != own {
			t.Fatalf("dial nas → %v %v", ip, ok)
		}
		if ips, _ := n.Lookup("nas"); len(ips) != 1 || ips[0] != own {
			t.Fatalf("DNS nas → %v", ips)
		}
	}
	if n.IsTailnetHost("router") || n.IsTailnetHost("printer") {
		t.Fatal("bare name for a device that isn't this tailnet's own")
	}
	if ip, ok := n.resolve("router.evil-corp.ts.net"); !ok || ip != evil {
		t.Fatal("the full name of a shared-in device still works")
	}
	suffix, names := n.Names()
	if suffix != "tail1.ts.net" || strings.Join(names, " ") != "nas" {
		t.Fatalf("Names = %q %v", suffix, names)
	}
}

// C2: only private subnet routes are used; public, loopback, link-local, multicast and Tailscale-range prefixes are
// refused.
func TestPublicRoutesRefused(t *testing.T) {
	a, p := netip.MustParseAddr, netip.MustParsePrefix
	rs := views.SliceOf([]netip.Prefix{p("0.0.0.0/1"), p("128.0.0.0/1"), p("8.8.8.8/32"), p("::/1"), p("8000::/1"), p("100.0.0.0/8"),
		p("127.0.0.0/8"), p("169.254.0.0/16"), p("224.0.0.0/4"), p("fe80::/10"), p("10.0.0.0/7"), p("192.168.7.0/24"), p("fd12::/48")})
	st := &ipnstate.Status{BackendState: "Running", TailscaleIPs: []netip.Addr{a("100.64.0.2")},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			key.NewNode().Public(): {DNSName: "r.tail1.ts.net.", TailscaleIPs: []netip.Addr{a("100.64.0.3")}, PrimaryRoutes: &rs},
		}}
	n := &Node{acceptRoutes: true}
	n.apply(st)
	if got := strings.Join(n.Status().Routes, " "); got != "192.168.7.0/24 fd12::/48" {
		t.Fatalf("accepted routes: %q", got)
	}
	for _, h := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700::1111", "127.0.0.1", "169.254.169.254", "11.0.0.1"} {
		if n.IsTailnetHost(h) {
			t.Errorf("%s routed into the tailnet", h)
		}
	}
	if !n.IsTailnetHost("192.168.7.9") {
		t.Error("private route not used")
	}
}

// C2: the exit node is ready for an address only if the exit node itself routes it; another peer's more specific
// route (an approved 0.0.0.0/1 or 1.1.1.1/32) doesn't count.
func TestExitReadyNeedsTheExitNodeToRoute(t *testing.T) {
	p := netip.MustParsePrefix
	ip := netip.MustParseAddr("1.1.1.1")
	n := &Node{exitID: "exit1"}
	n.peerRoutes = []peerRoute{
		{id: "exit1", allowed: []netip.Prefix{p("100.64.0.5/32"), p("0.0.0.0/0"), p("::/0")}},
		{id: "exit2", allowed: []netip.Prefix{p("100.64.0.6/32"), p("0.0.0.0/0")}},
	}
	if !n.exitPeerRoutes(ip) {
		t.Fatal("exit node routes 1.1.1.1")
	}
	n.peerRoutes = append(n.peerRoutes, peerRoute{id: "router", allowed: []netip.Prefix{p("100.64.0.7/32"), p("0.0.0.0/1")}})
	if n.exitPeerRoutes(ip) {
		t.Fatal("another peer's 0.0.0.0/1 takes 1.1.1.1: not the exit node's")
	}
	n.routeAllOff = true
	if !n.exitPeerRoutes(ip) {
		t.Fatal("with subnet routes off, the exit node routes it")
	}
	n.routeAllOff = false
	n.peerRoutes = n.peerRoutes[:1]
	n.exitID = "exit2"
	if n.exitPeerRoutes(netip.MustParseAddr("2606:4700::1111")) {
		t.Fatal("exit2 has no IPv6 default route")
	}
	n.exitID = "gone"
	if n.exitPeerRoutes(ip) {
		t.Fatal("an exit node that isn't in the netmap isn't ready")
	}
}

// C3: dials to tailnet-looking targets that aren't devices share one refresh at a time, at most one a second.
func TestRefreshStormIsThrottled(t *testing.T) {
	a, _ := twoNodes(t, true)
	before := a.refreshes.Load()
	var wg sync.WaitGroup
	start := time.Now()
	const N = 300
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a.dialPeer(context.Background(), "tcp", fmt.Sprintf("nope%d:80", i%250))
		}(i)
	}
	wg.Wait()
	n := a.refreshes.Load() - before
	allowed := int64(time.Since(start).Seconds()) + 3 // on-demand ones plus the poller's own
	t.Logf("%d refused dials: %d refreshes in %v", N, n, time.Since(start).Round(time.Millisecond))
	if n > allowed {
		t.Fatalf("%d refreshes, want at most %d", n, allowed)
	}
	// Addresses don't refresh at all while the peer table is fresh.
	a.refresh()
	before = a.refreshes.Load()
	for i := 0; i < 50; i++ {
		a.dialPeer(context.Background(), "tcp", fmt.Sprintf("100.64.200.%d:80", i+1))
	}
	if got := a.refreshes.Load() - before; got > 1 {
		t.Fatalf("%d refreshes for addresses with a fresh peer table", got)
	}
}

// A dial on a node that was closed fails quickly (the relay may still hold it during a restart).
func TestDialAfterCloseFailsFast(t *testing.T) {
	a, _ := twoNodes(t, true)
	peer := a.Status().Peers[0].IPs[0]
	a.Close()
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := a.Dial(ctx, peer, 9)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("dial after Close worked")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("dial after Close hangs")
	}
}

// I2: at most pushMaxConns senders at a time on the push listener (each may hold 1 MB for 30 s).
func TestPushListenerLimitsConnections(t *testing.T) {
	a, b := twoNodes(t, false)
	if err := b.AcceptPushes(time.Now().Add(time.Minute), "Tablet", "ios"); err != nil {
		t.Fatal(err)
	}
	target := netip.AddrPortFrom(netip.MustParseAddr(b.Status().IPs[0]), PushPort)
	chunk := make([]byte, 64<<10)
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := a.netstackDial(ctx, target)
			if err != nil {
				return
			}
			c.SetWriteDeadline(time.Now().Add(3 * time.Second))
			c.Write(chunk)
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}()
	}
	wg.Wait()
	time.Sleep(time.Second)
	buf := make([]byte, 8<<20)
	buf = buf[:runtime.Stack(buf, true)]
	held := strings.Count(string(buf), "tailnet.(*Node).servePush(")
	t.Logf("%d senders connected, %d being served", len(conns), held)
	if held > pushMaxConns {
		t.Fatalf("%d pushes served at once, want at most %d", held, pushMaxConns)
	}
	for _, c := range conns {
		c.Close()
	}
}

// I2: a full queue never drops an own device's push for another device's.
func TestQueuePushKeepsOwnPushes(t *testing.T) {
	n := &Node{}
	for i := 0; i < pushMaxKept; i++ {
		if !n.queuePush(Push{From: "own", Own: true, Data: fmt.Sprint(i)}) {
			t.Fatal("own push refused")
		}
	}
	if n.queuePush(Push{From: "stranger"}) {
		t.Fatal("a stranger's push evicted an own one")
	}
	n.TakePushes()
	n.queuePush(Push{From: "stranger", Data: "s1"})
	n.queuePush(Push{From: "own", Own: true, Data: "o1"})
	n.queuePush(Push{From: "own", Own: true, Data: "o2"})
	n.queuePush(Push{From: "own", Own: true, Data: "o3"}) // drops the stranger's
	var got []string
	for _, p := range n.TakePushes() {
		got = append(got, p.Data)
	}
	if strings.Join(got, " ") != "o1 o2 o3" {
		t.Fatalf("queue %v", got)
	}
}

// I4: the push window is judged by the wall clock when a sender connects.
func TestPushWindowUsesWallClock(t *testing.T) {
	n := &Node{}
	n.pushes.until = time.UnixMilli(time.Now().Add(-time.Second).UnixMilli())
	if n.windowOpen() {
		t.Fatal("window open after its end")
	}
	n.pushes.until = time.UnixMilli(time.Now().Add(time.Minute).UnixMilli())
	if !n.windowOpen() {
		t.Fatal("window closed before its end")
	}
}

// I3: a reachable peer that refuses the port isn't a failure of the node (the apps restart a node whose dials fail).
func TestRefusedDialDoesNotCountAsNodeFailure(t *testing.T) {
	a, b := twoNodes(t, true) // a (phone) has no inbound: every port is refused
	ip := a.Status().IPs[0]
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := b.Dial(ctx, ip, 22+i)
		cancel()
		t.Logf("dial %s:%d: %v", ip, 22+i, err)
	}
	if st := b.Status(); st.DialFails != 0 {
		t.Fatalf("dialFails=%d dialError=%q", st.DialFails, st.DialError)
	}
}

// I5: the state survives a damaged file (the copy is used) and the wrong key is still refused.
func TestEncryptedStoreRecoversFromDamagedFile(t *testing.T) {
	dir := t.TempDir()
	k := make([]byte, 32)
	crand.Read(k)
	s, err := newEncryptedStore(dir, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteState("k", []byte("node-key")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, storeFile)
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, raw[:len(raw)/2], 0o600) // cut off
	s2, err := newEncryptedStore(dir, k)
	if err != nil {
		t.Fatalf("damaged file: %v", err)
	}
	if got, _ := s2.ReadState("k"); string(got) != "node-key" {
		t.Fatalf("recovered %q", got)
	}
	if fixed, _ := os.ReadFile(path); len(fixed) != len(raw) {
		t.Fatal("the file wasn't repaired")
	}
	other := make([]byte, 32)
	crand.Read(other)
	if _, err := newEncryptedStore(dir, other); err == nil {
		t.Fatal("opened with the wrong key")
	}
	// An empty file with no copy (killed before the first write finished): a fresh state.
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, storeFile), nil, 0o600)
	if _, err := newEncryptedStore(dir2, k); err != nil {
		t.Fatalf("empty file: %v", err)
	}
}

// The login URL never reaches the logs.
func TestLoginURLIsRedacted(t *testing.T) {
	var got []string
	logf := redactAuthURL(func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) })
	logf("To start this tsnet server, restart with TS_AUTHKEY set, or go to: %s", "https://login.tailscale.com/a/abc123")
	logf("RegisterReq: got response; nodeKeyExpired=%v, machineAuthorized=%v; authURL=%v", false, false, "https://hs.example/register/xyz")
	logf("magicsock: home is now derp-1 (https://derp1.example)")
	if strings.Contains(got[0], "abc123") || strings.Contains(got[1], "xyz") {
		t.Fatalf("login URL logged: %q", got)
	}
	if !strings.Contains(got[2], "https://derp1.example") {
		t.Fatalf("other lines changed: %q", got[2])
	}
}
