package tailnet

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// The exit node arrives after the pref was set, as a delta (a real control server streams peers after the first
// network map). ExitReady must be false until then (with the dialer's own route table an unknown exit node blackholes
// 0.0.0.0/0 into the tailnet and looked ready) and true once the exit node is there.
func TestExitNodeArrivesAsDelta(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a tailnet node")
	}
	t.Setenv("TMPDIR", os.TempDir())
	t.Setenv("TS_LOGS_DIR", t.TempDir())
	control := startControlServer(t)
	a := startNode(t, control.HTTPTestServer.URL, "alpha", Config{})
	waitFor(t, "alpha running", func() bool { a.refresh(); return a.Status().State == "Running" })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const id = "FAKEEXIT1"
	if err := a.SetExitNode(id); err != nil {
		t.Fatal(err)
	}
	if a.ExitReady(ctx) {
		t.Fatal("exit route up before the exit node exists")
	}
	lc, _ := a.srv.LocalClient()
	self, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParsePrefix("100.64.9.9/32")
	exit := &tailcfg.Node{
		ID: 999, StableID: id, Name: "exit.fake.", Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public(),
		HomeDERP: 1, Hostinfo: (&tailcfg.Hostinfo{Hostname: "exit"}).View(), Addresses: []netip.Prefix{ip}, MachineAuthorized: true, User: self.Self.UserID,
		AllowedIPs: []netip.Prefix{ip, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	}
	if !control.AddRawMapResponse(self.Self.PublicKey, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{exit}}) {
		t.Fatal("couldn't send the delta")
	}
	waitFor(t, "alpha sees the exit node", func() bool { a.refresh(); return len(a.Status().Peers) == 1 })
	deadline := time.Now().Add(15 * time.Second)
	for !a.ExitReady(ctx) {
		if time.Now().After(deadline) {
			t.Fatal("exit route not up 15 s after the exit node appeared")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if s := a.Status(); s.ExitNode != id || !s.ExitReady {
		t.Fatalf("status: exit %q ready %v", s.ExitNode, s.ExitReady)
	}
}
