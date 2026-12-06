package chain

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// A server whose A queries fail (dropped) but AAAA ones answer: the lookup must not settle for the IPv6 address alone
// (it was cached and dialled on a network without IPv6), but go on to the next server.
func TestFailedAQueryDoesntLeaveOnlyAAAA(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
				if m.Unpack(q) != nil || m.Questions[0].Type == dnsmessage.TypeA {
					return // the A query fails
				}
				m.Header.Response = true
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}},
				}}
				out, _ := m.Pack()
				binary.BigEndian.PutUint16(l[:], uint16(len(out)))
				c.Write(append(l[:], out...))
			}()
		}
	}()
	dial := func(ctx context.Context, target string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", target)
	}
	r, err := newResolver([]string{ln.Addr().String()}, dial, dial)
	if err != nil {
		t.Fatal(err)
	}
	if addrs, err := r.lookup(context.Background(), "host.test"); err == nil {
		t.Fatalf("got %v, want an error", addrs)
	}
	var n atomic.Int32
	r, _ = newResolver([]string{ln.Addr().String(), dnsServer(t, [4]byte{127, 0, 0, 9}, &n)}, dial, dial)
	addrs, err := r.lookup(context.Background(), "host.test")
	if err != nil || len(addrs) != 1 || addrs[0].String() != "127.0.0.9" {
		t.Fatalf("got %v %v", addrs, err)
	}
}
