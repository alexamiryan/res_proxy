package tailnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"resproxy/wgbridge/internal/chain"
)

// ErrDNSFailed: the tailnet's nameservers didn't answer (the caller asks another resolver: Direct never loses DNS).
var ErrDNSFailed = errors.New("the tailnet's DNS servers didn't answer")

// AnswerDNS answers one raw DNS query of the light Direct tunnel with DNS "tailnet": tailnet names from the node (as
// Tailscale's 100.100.100.100 would), everything else through fwd (the tailnet's nameservers). chain.ErrNoDNSServer
// when the tailnet has no nameserver for the name (also while the node has no netmap yet), ErrDNSFailed (wrapped) when
// they didn't answer within 4 s. n may be nil (not running).
func AnswerDNS(ctx context.Context, n *Node, fwd *chain.DNSForwarder, q []byte) ([]byte, error) {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
		return nil, errors.New("not a DNS query")
	}
	qs := m.Questions[0]
	if n != nil {
		if ips, ok := n.Lookup(qs.Name.String()); ok {
			return tailnetAnswer(m, ips)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	resp, err := fwd.Exchange(ctx, q)
	if errors.Is(err, chain.ErrNoDNSServer) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDNSFailed, err)
	}
	return resp, nil
}

// ServFail is the SERVFAIL answer to q (nil if q isn't a DNS message).
func ServFail(q []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(q) != nil {
		return nil
	}
	b, _ := reply(m, dnsmessage.RCodeServerFailure, nil)
	return b
}

func tailnetAnswer(m dnsmessage.Message, ips []netip.Addr) ([]byte, error) {
	qs := m.Questions[0]
	if len(ips) == 0 {
		return reply(m, dnsmessage.RCodeNameError, nil)
	}
	var out []dnsmessage.Resource
	for _, ip := range ips {
		h := dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: 600}
		switch {
		case qs.Type == dnsmessage.TypeA && ip.Is4():
			h.Type = dnsmessage.TypeA
			out = append(out, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: ip.As4()}})
		case qs.Type == dnsmessage.TypeAAAA && ip.Is6() && !ip.Is4In6():
			h.Type = dnsmessage.TypeAAAA
			out = append(out, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: ip.As16()}})
		}
	}
	return reply(m, dnsmessage.RCodeSuccess, out)
}

func reply(m dnsmessage.Message, rc dnsmessage.RCode, answers []dnsmessage.Resource) ([]byte, error) {
	m.Header.Response = true
	m.Header.RecursionAvailable = true
	m.Header.RCode = rc
	m.Answers = answers
	m.Authorities, m.Additionals = nil, nil
	return m.Pack()
}
