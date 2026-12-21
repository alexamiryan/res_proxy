package tailnet

// Audit repro tests (not part of the repo).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// A1: an address in 100.64/10 that the node still has in its table but tsnet no longer routes (a peer removed since
// the last refresh) is dialled by tsnet with a plain OS socket: dialPeer skips the viaTailnet check for it.
func TestAuditStaleCgnatGoesToOS(t *testing.T) {
	a, _ := twoNodes(t, true)
	gone := netip.MustParseAddr("100.64.99.99")
	a.mu.Lock()
	a.addrs[gone] = true // what a.addrs holds between a peer's removal and the next refresh
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	via := a.viaTailnet(ctx, netip.AddrPortFrom(gone, 80))
	c, err := a.dialPeer(ctx, "tcp", "100.64.99.99:80")
	if c != nil {
		c.Close()
	}
	var op *net.OpError
	errors.As(err, &op)
	t.Logf("viaTailnet=%v err=%v", via, err)
	if op != nil {
		t.Logf("OpError.Op=%q (std net.Dialer says \"dial\", gVisor's gonet says \"connect\")", op.Op)
	}
	if via {
		t.Fatal("tsnet says it routes it")
	}
	if op == nil || op.Op != "dial" {
		t.Fatalf("not an OS dial error: %T %v", err, err)
	}
	// For comparison: a real peer through the netstack to a closed port.
	b := a.Status().Peers[0].IPs[0]
	_, err = a.dialPeer(context.Background(), "tcp", net.JoinHostPort(b, "9"))
	errors.As(err, &op)
	t.Logf("real peer, closed port: err=%v op=%q", err, op.Op)
}

// A2: the node can dial itself; WhoIs then says "own device", so anything that can reach the outbound front (any app on
// the phone, through the relay) can put a chain in its own inbox / push with Own=true.
func TestAuditSelfDialIsOwnDevice(t *testing.T) {
	_, b := twoNodes(t, false) // the other node is another user's
	self := b.Status().IPs[0]
	err := b.SendShare(context.Background(), self, testLink)
	t.Logf("share to self (%s): err=%v inbox=%+v", self, err, b.shares.items)
	if err := b.AcceptPushes(time.Now().Add(time.Minute), "Tablet", "android"); err != nil {
		t.Fatal(err)
	}
	err = b.SendPush(context.Background(), self, `{"v":1}`)
	p := b.TakePushes()
	t.Logf("push to self: err=%v pushes=%+v", err, p)
	if len(p) != 1 || !p[0].Own {
		t.Fatal("self push not taken as own")
	}
}

// A3: short names. A device shared in from another tailnet (other MagicDNS suffix) gets a bare name, and when it has
// the same first label as an own device, which of them gets it is map-iteration luck.
func TestAuditShortNameHijack(t *testing.T) {
	a := netip.MustParseAddr
	own, evil := a("100.64.0.3"), a("100.99.0.9")
	st := &ipnstate.Status{
		BackendState:   "Running",
		TailscaleIPs:   []netip.Addr{a("100.64.0.2")},
		CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "tail1.ts.net"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			key.NewNode().Public(): {DNSName: "nas.tail1.ts.net.", TailscaleIPs: []netip.Addr{own}},
			key.NewNode().Public(): {DNSName: "nas.evil-corp.ts.net.", TailscaleIPs: []netip.Addr{evil}, ShareeNode: false},
			key.NewNode().Public(): {DNSName: "router.evil-corp.ts.net.", TailscaleIPs: []netip.Addr{evil}},
		},
	}
	n := &Node{}
	wins := map[netip.Addr]int{}
	dnsWins := map[netip.Addr]int{}
	for i := 0; i < 400; i++ {
		n.apply(st)
		ip, _ := n.resolve("nas")
		wins[ip]++
		ips, _ := n.Lookup("nas")
		dnsWins[ips[0]]++
	}
	t.Logf("dial \"nas\": own %d, foreign %d; DNS \"nas\": own %d, foreign %d", wins[own], wins[evil], dnsWins[own], dnsWins[evil])
	ip, ok := n.resolve("router")
	t.Logf("IsTailnetHost(router)=%v resolve(router)=%v %v", n.IsTailnetHost("router"), ip, ok)
	if wins[evil] == 0 || !ok {
		t.Fatal("not reproduced")
	}
}

// A4: which routes are taken.
func TestAuditPublicRoutes(t *testing.T) {
	a, p := netip.MustParseAddr, netip.MustParsePrefix
	rs := views.SliceOf([]netip.Prefix{p("0.0.0.0/1"), p("128.0.0.0/1"), p("8.8.8.8/32"), p("::/1"), p("8000::/1"), p("100.0.0.0/8"),
		p("127.0.0.0/8"), p("169.254.0.0/16"), p("224.0.0.0/4"), p("fe80::/10")})
	st := &ipnstate.Status{BackendState: "Running", TailscaleIPs: []netip.Addr{a("100.64.0.2")},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			key.NewNode().Public(): {DNSName: "r.tail1.ts.net.", TailscaleIPs: []netip.Addr{a("100.64.0.3")}, PrimaryRoutes: &rs},
		}}
	n := &Node{acceptRoutes: true}
	n.apply(st)
	t.Logf("accepted routes: %v", n.Status().Routes)
	for _, h := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700::1111", "100.100.100.100", "100.64.77.77", "127.0.0.1", "169.254.169.254"} {
		_, ok := n.resolve(h)
		t.Logf("  %-18s IsTailnetHost=%v resolve ok=%v", h, n.IsTailnetHost(h), ok)
	}
}

// A5: every connection to a tailnet-looking target that isn't a device makes a full refresh (Status of all peers +
// DNSConfig), with nothing limiting how many run at once.
func TestAuditRefreshStorm(t *testing.T) {
	a, _ := twoNodes(t, true)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	g0 := runtime.NumGoroutine()
	peak := g0
	var wg sync.WaitGroup
	start := time.Now()
	const N = 300
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a.dialPeer(context.Background(), "tcp", fmt.Sprintf("100.64.200.%d:80", i%250+1))
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		select {
		case <-done:
			runtime.ReadMemStats(&after)
			t.Logf("%d refused dials: %v, %d allocations, %.1f MB allocated, goroutines %d -> peak %d (1 peer in this tailnet)",
				N, time.Since(start).Round(time.Millisecond), after.Mallocs-before.Mallocs,
				float64(after.TotalAlloc-before.TotalAlloc)/1e6, g0, peak)
			return
		default:
			if g := runtime.NumGoroutine(); g > peak {
				peak = g
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// A6: a dial on a node that was closed (the relay still holds it during a restart).
func TestAuditDialAfterClose(t *testing.T) {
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
		var op *net.OpError
		errors.As(err, &op)
		t.Logf("dial after Close: %v (op=%v)", err, op)
	case <-time.After(20 * time.Second):
		t.Fatal("dial after Close hangs")
	}
	t.Logf("IsTailnetHost after close: %v; Status state %q", a.IsTailnetHost(peer), a.Status().State)
}

// A7: no cap on connections to the push listener: each may hold 1 MB for 30 s.
func TestAuditPushMemory(t *testing.T) {
	a, b := twoNodes(t, false)
	if err := b.AcceptPushes(time.Now().Add(time.Minute), "Tablet", "ios"); err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort(b.Status().IPs[0], "47332")
	chunk := make([]byte, 1<<20-1) // one byte short of the limit: the receiver keeps waiting for EOF
	for i := range chunk {
		chunk[i] = 'x'
	}
	var conns []net.Conn
	const N = 40
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := a.srv.Dial(context.Background(), "tcp", target)
			if err != nil {
				return
			}
			c.SetWriteDeadline(time.Now().Add(20 * time.Second))
			c.Write(chunk)
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}()
	}
	wg.Wait()
	time.Sleep(time.Second)
	// Count goroutines parked in servePush.
	buf := make([]byte, 8<<20)
	buf = buf[:runtime.Stack(buf, true)]
	held := 0
	for i := 0; i+len("tailnet.(*Node).servePush(") < len(buf); i++ {
		if string(buf[i:i+len("tailnet.(*Node).servePush(")]) == "tailnet.(*Node).servePush(" {
			held++
		}
	}
	t.Logf("%d senders connected, %d servePush goroutines each holding up to 1 MB, none queued (pushes=%d)", len(conns), held, b.Status().Pushes)
	for _, c := range conns {
		c.Close()
	}
}

// A8: a peer that answers "connection refused" (it is reachable, the port is closed) counts as a dial failure of the
// node, which the apps' watchdog uses to restart the node.
func TestAuditRefusedCountsAsNodeFailure(t *testing.T) {
	a, b := twoNodes(t, true) // a (phone) has no inbound: every port is refused
	ip := a.Status().IPs[0]
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := b.Dial(ctx, ip, 22+i)
		cancel()
		t.Logf("dial %s:%d: %v", ip, 22+i, err)
	}
	st := b.Status()
	t.Logf("dialFails=%d targets=%d dialError=%q", st.DialFails, st.DialFailTargets, st.DialError)
	if st.DialFails != 3 {
		t.Fatal("not counted")
	}
}
