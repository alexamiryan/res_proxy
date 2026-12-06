package tailnet

import (
	"context"
	crand "crypto/rand"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/tailcfg"
)

// Like the phone's tailnet: several exit nodes (one also a subnet router), RouteAll on, the node restarted from its
// saved state with the exit node set at once; then switched to another.
func TestExitNodeManyCandidatesAfterRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a tailnet node")
	}
	t.Setenv("TMPDIR", os.TempDir())
	t.Setenv("TS_LOGS_DIR", t.TempDir())
	control := startControlServer(t)
	key := make([]byte, 32)
	crand.Read(key)
	cfg := Config{Dir: filepath.Join(t.TempDir(), "alpha"), Hostname: "alpha", ControlURL: control.HTTPTestServer.URL,
		StateKey: key, AcceptRoutes: true}
	a, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "alpha running", func() bool { a.refresh(); return a.Status().State == "Running" })
	lc, _ := a.srv.LocalClient()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	self, _ := lc.StatusWithoutPeers(ctx)
	for range 5 {
		control.AddFakeNode()
	}
	var ids []string
	i := 0
	for _, n := range control.AllNodes() {
		if n.Key == self.Self.PublicKey {
			continue
		}
		n.HomeDERP = 1
		n.User = self.Self.UserID
		n.Hostinfo = (&tailcfg.Hostinfo{Hostname: "exit" + string(rune('a'+i))}).View()
		control.UpdateNode(n)
		routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		if i == 2 {
			routes = append(routes, netip.MustParsePrefix("192.168.1.0/24"))
		}
		control.SetSubnetRoutes(n.Key, routes)
		ids = append(ids, string(n.StableID))
		i++
	}
	waitFor(t, "five exit nodes", func() bool {
		nodes, err := a.ExitNodes(ctx)
		return err == nil && len(nodes) == 5
	})
	a.Close()

	cfg.ExitNode = ids[2]
	a, err = Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	ready := func(id string) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !a.ExitReady(ctx) {
			if time.Now().After(deadline) {
				lc, _ := a.srv.LocalClient()
				p, _ := lc.GetPrefs(ctx)
				t.Fatalf("exit node %s not ready; prefs say %q, state %s", id, p.ExitNodeID, a.Status().State)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	ready(ids[2])
	if err := a.SetExitNode(ids[4]); err != nil {
		t.Fatal(err)
	}
	ready(ids[4])
}
