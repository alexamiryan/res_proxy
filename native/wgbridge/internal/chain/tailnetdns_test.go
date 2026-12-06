package chain

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type fakeTailnetDNS struct {
	global []string
	routes map[string][]string
	// tailnet: what a 100.x server address really is (a local test server).
	tailnet string
	mu      sync.Mutex
	dialled []string
}

func (f *fakeTailnetDNS) TailnetDNSConfig() ([]string, map[string][]string) {
	return f.global, f.routes
}

func (f *fakeTailnetDNS) DialTailnet(ctx context.Context, addr string) (net.Conn, bool, error) {
	if !strings.HasPrefix(addr, "100.") {
		return nil, false, nil
	}
	f.mu.Lock()
	f.dialled = append(f.dialled, addr)
	f.mu.Unlock()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", f.tailnet)
	return c, true, err
}

func TestTailnetDns(t *testing.T) {
	addr := echo(t)
	_, port, _ := net.SplitHostPort(addr)
	var global, split atomic.Int32
	ts := &fakeTailnetDNS{
		global:  []string{dnsServer(t, [4]byte{127, 0, 0, 1}, &global)},
		routes:  map[string][]string{"corp.test.": {"100.100.5.5"}, "other.test": {}},
		tailnet: dnsServer(t, [4]byte{127, 0, 0, 1}, &split),
	}
	var mu sync.Mutex
	var dialled []string
	osDial := func(ctx context.Context, network, a string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, a)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}
	c, err := Build(Spec{DNS: []string{"tailnet"}}, Env{OS: osDial, Tailnet: ts})
	if err != nil {
		t.Fatal(err)
	}
	// Global nameserver, asked through the chain.
	conn, err := c.Dial(context.Background(), "service.test:"+port)
	readHi(t, conn, err)
	if global.Load() != 1 || split.Load() != 0 {
		t.Fatalf("global %d split %d", global.Load(), split.Load())
	}
	// Split DNS: the domain's own server, a tailnet address, asked through the tailnet (never the chain).
	conn, err = c.Dial(context.Background(), "host.corp.test:"+port)
	readHi(t, conn, err)
	if split.Load() != 1 || len(ts.dialled) != 1 || ts.dialled[0] != "100.100.5.5:53" {
		t.Fatalf("split %d, tailnet dials %v", split.Load(), ts.dialled)
	}
	for _, a := range dialled {
		if strings.HasPrefix(a, "100.") || strings.Contains(a, ".test") {
			t.Fatalf("chain dialled %v", dialled)
		}
	}
	// A domain without servers (MagicDNS records only) uses the global ones.
	conn, err = c.Dial(context.Background(), "x.other.test:"+port)
	readHi(t, conn, err)
	if global.Load() != 2 {
		t.Fatalf("global %d", global.Load())
	}

	// No nameservers in the tailnet: the chain's other servers, else the last hop resolves (as AUTO).
	var rest atomic.Int32
	ts.global, ts.routes = nil, nil
	c, _ = Build(Spec{DNS: []string{"tailnet", dnsServer(t, [4]byte{127, 0, 0, 1}, &rest)}}, Env{OS: osDial, Tailnet: ts})
	conn, err = c.Dial(context.Background(), "service.test:"+port)
	readHi(t, conn, err)
	if rest.Load() != 1 {
		t.Fatalf("rest %d", rest.Load())
	}
	c, _ = Build(Spec{DNS: []string{"tailnet"}}, Env{OS: osDial})
	conn, err = c.Dial(context.Background(), "localhost:"+port)
	readHi(t, conn, err)
}
