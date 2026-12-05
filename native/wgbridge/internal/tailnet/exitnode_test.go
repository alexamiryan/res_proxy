package tailnet

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

var (
	fakePublic = netip.MustParseAddr("203.0.113.10")
	echoAddr   string
)

func TestExitNodeTCP(t *testing.T) {
	if testing.Short() {
		t.Skip("starts two tailnet nodes")
	}
	t.Setenv("TMPDIR", os.TempDir())
	t.Setenv("TS_LOGS_DIR", t.TempDir())
	control := startControlServer(t)
	url := control.HTTPTestServer.URL
	a := startNode(t, url, "alpha", Config{})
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
			if dst.Addr() == fakePublic {
				to = echoAddr // the test's "internet" host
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
	target := netip.AddrPortFrom(fakePublic, 7)
	d := a.srv.Sys().Dialer.Get()

	// No exit node: not via the tailnet.
	if _, via, _ := d.UserDialPlan(ctx, "tcp", target.String()); via {
		t.Fatal("via tailnet without an exit node")
	}
	lcA, _ := a.srv.LocalClient()
	if _, err := lcA.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeID: stB.Self.ID}, ExitNodeIDSet: true}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "exit routes in alpha's netmap", func() bool {
		st, err := lcA.Status(ctx)
		if err != nil {
			return false
		}
		for _, p := range st.Peer {
			if p.PrimaryRoutes != nil {
				for _, r := range p.PrimaryRoutes.All() {
					if r.Bits() == 0 {
						return true
					}
				}
			}
		}
		return false
	})
	waitFor(t, "exit route", func() bool {
		_, via, _ := d.UserDialPlan(ctx, "tcp", target.String())
		return via
	})
	dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
	c, err := d.NetstackDialTCP(dctx, target)
	dcancel()
	if err != nil {
		t.Fatalf("TCP via exit node: %v", err)
	}
	buf := make([]byte, 2)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(buf)
	c.Close()
	if err != nil || string(buf) != "hi" {
		t.Fatalf("read via exit: %q %v", buf, err)
	}

	// UDP: NetstackDialUDP is the same path, but a tsnet node can't stand in for an exit node's UDP forwarding (its
	// UDP listeners only take flows to addresses it listens on), so that part is checked on a device.

	// Exit node gone: dials through netstack fail (never an OS socket).
	bs.Close()
	fctx, fcancel := context.WithTimeout(ctx, 4*time.Second)
	defer fcancel()
	if c, err := d.NetstackDialTCP(fctx, target); err == nil {
		c.Close()
		t.Fatal("dial succeeded with the exit node down")
	}
	t.Logf("exit node down: dial fails")
}
