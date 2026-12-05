package tailnet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"resproxy/wgbridge/internal/chain"
	"resproxy/wgbridge/internal/testproxy"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

var (
	fakePublic = netip.MustParseAddr("203.0.113.10")
	fakeProxy  = netip.MustParseAddr("203.0.113.11")
	fakeDNS    = netip.MustParseAddr("1.1.1.1")
	echoAddr   string
	proxyAddr  string
	dnsAddr    string
)

func TestExitNodeTCP(t *testing.T) {
	if testing.Short() {
		t.Skip("starts two tailnet nodes")
	}
	t.Setenv("TMPDIR", os.TempDir())
	t.Setenv("TS_LOGS_DIR", t.TempDir())
	control := startControlServer(t)
	url := control.HTTPTestServer.URL
	a := startNode(t, url, "alpha", Config{NetstackSend: 256 << 10, NetstackRecv: 512 << 10})
	if !a.netstackCapped {
		t.Fatal("tsnet's netstack TCP buffers weren't capped")
	}
	// The exit node: a plain tsnet server (ours rejects flows that aren't for its own IPs).
	bs := &tsnet.Server{Dir: t.TempDir(), Hostname: "exit", ControlURL: url, Logf: logger.Discard}
	if err := bs.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bs.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	lcB, _ := bs.LocalClient()
	exitRoutes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	if _, err := lcB.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: exitRoutes}, AdvertiseRoutesSet: true}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both running", func() bool {
		a.refresh()
		st, err := lcB.StatusWithoutPeers(ctx)
		return a.Status().State == "Running" && err == nil && st.BackendState == "Running" && len(a.Status().Peers) == 1
	})
	// A tsnet node doesn't forward exit traffic by itself (real exit nodes are tailscaled): make b forward TCP.
	bs.RegisterFallbackTCPHandler(func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if !dst.Addr().Is4() || dst.Addr().IsLoopback() || cgnat.Contains(dst.Addr()) {
			return nil, false
		}
		return func(c net.Conn) {
			defer c.Close()
			to := dst.String()
			switch dst.Addr() {
			case fakePublic:
				to = echoAddr // the test's "internet" host
			case fakeProxy:
				to = proxyAddr
			case fakeDNS:
				to = dnsAddr
			}
			up, err := net.DialTimeout("tcp", to, 5*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			go io.Copy(up, c)
			io.Copy(c, up)
		}, true
	})
	stB, _ := lcB.StatusWithoutPeers(ctx)
	control.SetSubnetRoutes(stB.Self.PublicKey, exitRoutes)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hi"))
			c.Close()
		}
	}()
	echoAddr = ln.Addr().String()
	// "The internet" behind the exit node: a DNS server at 1.1.1.1 that knows proxy.test, and a proxy.
	px, err := testproxy.Start("127.0.0.1:0", "http", "u", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	proxyAddr = px.Addr()
	dnsLn, _ := net.Listen("tcp", "127.0.0.1:0")
	dnsAddr = serveTestDns(t, dnsLn, fakeProxy.As4())
	target := netip.AddrPortFrom(fakePublic, 7)

	if _, err := a.DialExit(ctx, "x", "tcp", target.String()); err == nil {
		t.Fatal("DialExit without an exit node")
	}
	if a.ExitReady(ctx) {
		t.Fatal("exit ready without an exit node")
	}
	exits, err := a.ExitNodes(ctx)
	if err != nil || len(exits) != 1 || exits[0].Name != "exit" || exits[0].Mullvad {
		t.Fatalf("exit nodes: %+v %v", exits, err)
	}
	if err := a.SetExitNode(exits[0].ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "exit route", func() bool { return a.ExitReady(ctx) })
	if ms, err := a.PingExit(ctx); err != nil || ms < 0 {
		t.Fatalf("ping exit: %d %v", ms, err)
	}
	a.refresh()
	if st := a.Status(); st.ExitNode != exits[0].ID || !st.ExitReady {
		t.Fatalf("status: exit %q ready %v", st.ExitNode, st.ExitReady)
	}

	noOS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		t.Errorf("OS dial to %s: chain traffic left the exit node", addr)
		return nil, errors.New("no OS")
	}
	read := func(c net.Conn) string {
		defer c.Close()
		buf := make([]byte, 2)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.ReadFull(c, buf)
		return string(buf)
	}
	// [EXIT]: by IP, and by name through the exit node's DNS (1.1.1.1).
	ch, err := chain.Build(chain.Spec{Hops: []chain.Hop{{Kind: chain.KindExit, ExitNode: exits[0].ID}}}, chain.Env{OS: noOS, Exit: a})
	if err != nil {
		t.Fatal(err)
	}
	dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
	c, err := ch.Dial(dctx, target.String())
	dcancel()
	if err != nil {
		t.Fatalf("TCP via exit node: %v", err)
	}
	if got := read(c); got != "hi" {
		t.Fatalf("read via exit: %q", got)
	}
	// [EXIT, PROXY] with the proxy given by name: resolved through the exit node, then CONNECT to the echo server.
	ch2, err := chain.Build(chain.Spec{Hops: []chain.Hop{{Kind: chain.KindExit, ExitNode: exits[0].ID},
		{Kind: chain.KindProxy, Proxy: &chain.Endpoint{Host: "proxy.test", Port: 8080, Protocol: "HTTP", Username: "u", Password: "p1"}}}},
		chain.Env{OS: noOS, Exit: a})
	if err != nil {
		t.Fatal(err)
	}
	dctx, dcancel = context.WithTimeout(ctx, 10*time.Second)
	c, err = ch2.Dial(dctx, echoAddr)
	dcancel()
	if err != nil {
		t.Fatalf("proxy via exit node: %v", err)
	}
	if got := read(c); got != "hi" {
		t.Fatalf("read via exit + proxy: %q", got)
	}
	if len(px.Used()) == 0 {
		t.Fatal("the proxy saw no login")
	}

	// UDP: NetstackDialUDP is the same path, but a tsnet node can't stand in for an exit node's UDP forwarding (its
	// UDP listeners only take flows to addresses it listens on), so that part is checked on a device.

	// Exit node gone: dials through the chain fail (never an OS socket).
	bs.Close()
	fctx, fcancel := context.WithTimeout(ctx, 4*time.Second)
	defer fcancel()
	if c, err := ch.Dial(fctx, target.String()); err == nil {
		c.Close()
		t.Fatal("dial succeeded with the exit node down")
	}
	// Another exit node set: this chain refuses (its traffic must not leave through someone else's node).
	if err := a.SetExitNode("other"); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Dial(ctx, target.String()); err == nil || !strings.Contains(err.Error(), "another exit node") {
		t.Fatalf("dial with another exit node set: %v", err)
	}
	// No exit node set: refused at once.
	if err := a.SetExitNode(""); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Dial(ctx, target.String()); err == nil {
		t.Fatal("dial succeeded without an exit node")
	}
}

func serveTestDns(t *testing.T, ln net.Listener, ip [4]byte) string {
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
				if m.Unpack(q) != nil || len(m.Questions) == 0 {
					return
				}
				m.Header.Response = true
				if m.Questions[0].Name.String() != "proxy.test." {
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
