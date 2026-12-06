package tailnet

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"tailscale.com/types/dnstype"
)

// The tailnet's DNS settings reach TailnetDNSConfig and the status; DialTailnet takes only tailnet addresses.
func TestTailnetDnsConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a tailnet node")
	}
	t.Setenv("TMPDIR", os.TempDir())
	t.Setenv("TS_LOGS_DIR", t.TempDir())
	control := startControlServer(t)
	control.DNSConfig.Resolvers = []*dnstype.Resolver{{Addr: "9.9.9.9"}, {Addr: "https://dns.example/q"}}
	control.DNSConfig.Routes = map[string][]*dnstype.Resolver{"corp.example.": {{Addr: "100.100.5.5"}}, "empty.example.": nil}
	a := startNode(t, control.HTTPTestServer.URL, "alpha", Config{})
	waitFor(t, "running with DNS", func() bool {
		a.refresh()
		g, _ := a.TailnetDNSConfig()
		return a.Status().State == "Running" && len(g) == 2
	})
	g, r := a.TailnetDNSConfig()
	if !slices.Equal(g, []string{"9.9.9.9", "https://dns.example/q"}) || len(r) != 1 || !slices.Equal(r["corp.example."], []string{"100.100.5.5"}) {
		t.Fatalf("global %v routes %v", g, r)
	}
	s := a.Status()
	if !slices.Equal(s.DNSServers, g) || !slices.Equal(s.DNSDomains, []string{"corp.example"}) {
		t.Fatalf("status %v %v", s.DNSServers, s.DNSDomains)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, ok, _ := a.DialTailnet(ctx, "9.9.9.9:53"); ok {
		t.Fatal("a public address went to the tailnet")
	}
	if c, ok, _ := a.DialTailnet(ctx, "100.100.5.5:53"); !ok {
		t.Fatal("a tailnet address wasn't taken")
	} else if c != nil {
		c.Close()
	}
}
