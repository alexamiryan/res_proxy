package tailnet

import (
	"context"
	"errors"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"resproxy/wgbridge/internal/chain"
)

type fakeTsDNS struct{ global []string }

func (f fakeTsDNS) TailnetDNSConfig() ([]string, map[string][]string) { return f.global, nil }
func (fakeTsDNS) DialTailnet(context.Context, string) (net.Conn, bool, error) {
	return nil, false, nil
}

// Light Direct never loses DNS: AnswerDNS tells the caller when the tailnet can't answer, instead of a SERVFAIL.
func TestAnswerDNSFailures(t *testing.T) {
	q, _ := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 5, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	// No netmap yet / no nameservers: the caller's other resolver answers.
	if _, err := AnswerDNS(context.Background(), nil, chain.NewDNSForwarder(fakeTsDNS{}, nil, false), q); !errors.Is(err, chain.ErrNoDNSServer) {
		t.Fatalf("no servers: %v", err)
	}
	// The tailnet's nameserver doesn't answer (nothing listens there).
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	if _, err := AnswerDNS(context.Background(), nil, chain.NewDNSForwarder(fakeTsDNS{global: []string{dead}}, nil, false), q); !errors.Is(err, ErrDNSFailed) {
		t.Fatalf("dead server: %v", err)
	}
}
