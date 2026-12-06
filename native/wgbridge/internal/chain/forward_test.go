package chain

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func rawQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	q, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestDnsForwarder(t *testing.T) {
	var global, split atomic.Int32
	ts := &fakeTailnetDNS{
		global:  []string{dnsServer(t, [4]byte{9, 9, 9, 9}, &global)},
		routes:  map[string][]string{"corp.test.": {"100.100.5.5"}},
		tailnet: dnsServer(t, [4]byte{10, 1, 2, 3}, &split),
	}
	f := NewDNSForwarder(ts, nil, false)
	ask := func(id uint16, name string) dnsmessage.Message {
		resp, err := f.Exchange(context.Background(), rawQuery(t, id, name))
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(resp); err != nil {
			t.Fatal(err)
		}
		if m.ID != id || len(m.Answers) != 1 {
			t.Fatalf("%s: id %d, %d answers", name, m.ID, len(m.Answers))
		}
		return m
	}
	// Global nameserver, the answer passed on as it is with the query's ID.
	if a := ask(4242, "example.com.").Answers[0].Body.(*dnsmessage.AResource).A; a != [4]byte{9, 9, 9, 9} || global.Load() != 1 {
		t.Fatalf("global: %v (%d queries)", a, global.Load())
	}
	// Split DNS: the domain's server, through the tailnet.
	if a := ask(7, "nas.corp.test.").Answers[0].Body.(*dnsmessage.AResource).A; a != [4]byte{10, 1, 2, 3} || len(ts.dialled) != 1 {
		t.Fatalf("split: %v via %v", a, ts.dialled)
	}
	// No nameserver for the name: the caller decides.
	none := NewDNSForwarder(&fakeTailnetDNS{}, nil, true)
	if _, err := none.Exchange(context.Background(), rawQuery(t, 1, "example.com.")); !errors.Is(err, ErrNoDNSServer) {
		t.Fatalf("want ErrNoDNSServer, got %v", err)
	}
}

// PublicDNS (light Direct's DNS when the tailnet's can't answer): 1.1.1.1 / 8.8.8.8, outside every tunnel.
func TestPublicDNS(t *testing.T) {
	var n atomic.Int32
	local := dnsServer(t, [4]byte{1, 2, 3, 4}, &n)
	var asked []string
	p := NewPublicDNS(func(ctx context.Context, network, addr string) (net.Conn, error) {
		asked = append(asked, addr)
		var d net.Dialer
		return d.DialContext(ctx, network, local)
	})
	resp, err := p.Exchange(context.Background(), rawQuery(t, 99, "example.com."))
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil || m.ID != 99 || len(m.Answers) != 1 {
		t.Fatalf("answer %+v, %v", m, err)
	}
	if len(asked) != 1 || asked[0] != "1.1.1.1:53" {
		t.Fatalf("asked %v", asked)
	}
}
