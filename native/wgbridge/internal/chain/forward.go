package chain

// The light Direct tunnel with DNS "tailnet" (shared/FORMAT.md → Chains): apps' DNS queries arrive as raw messages
// (iOS: UDP through hev to the relay; Android: the VPN's DNS server) and are passed on as they are to the tailnet's
// nameservers (split DNS, else global), directly: nothing else of the light tunnel goes through a chain either.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ErrNoDNSServer: the tailnet has no nameserver for this name (the caller answers it some other way).
var ErrNoDNSServer = errors.New("the tailnet has no DNS server for this name")

// DNSForwarder answers raw DNS queries with the tailnet's DNS settings.
type DNSForwarder struct{ t *tailnetResolver }

// NewDNSForwarder: os dials outside every tunnel (nil = a plain dialer). Servers on tailnet addresses or accepted
// subnet routes are reached through the tailnet. A DoH / DoT server's own name is resolved by the system, else by
// 1.1.1.1 / 8.8.8.8 over TCP; with bootFirst the other way round (iOS: the system's resolver is the forwarder itself
// there, a lookup would come back to it).
func NewDNSForwarder(ts TailnetDNS, os DialFunc, bootFirst bool) *DNSForwarder {
	if os == nil {
		os = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	dialIP := func(ctx context.Context, target string) (net.Conn, error) { return os(ctx, "tcp", target) }
	dialAuto := bootstrapDialer(os, bootFirst)
	t, _ := newTailnetResolver(ts, nil, dialIP, dialAuto)
	return &DNSForwarder{t: t}
}

// bootstrapDialer dials host:port outside every tunnel with os, resolving host with the system and, when that fails,
// with 1.1.1.1 / 8.8.8.8 over TCP (bootFirst: the other way round). For DNS servers' own names (DoH / DoT) where
// nothing else resolves them: right after a network switch the iOS extension's system lookups failed ("no such host").
func bootstrapDialer(os DialFunc, bootFirst bool) func(ctx context.Context, target string) (net.Conn, error) {
	dialIP := func(ctx context.Context, target string) (net.Conn, error) { return os(ctx, "tcp", target) }
	boot, _ := newResolver([]string{"1.1.1.1", "8.8.8.8"}, dialIP, dialIP)
	return func(ctx context.Context, target string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return dialIP(ctx, target)
		}
		system := func() ([]netip.Addr, error) {
			lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupNetIP(lctx, "ip", host)
		}
		first, second := system, func() ([]netip.Addr, error) { return boot.lookup(ctx, host) }
		if bootFirst {
			first, second = second, first
		}
		addrs, err := first()
		if err != nil || len(addrs) == 0 {
			if addrs, err = second(); err != nil {
				return nil, err
			}
		}
		var last error
		for _, a := range addrs {
			c, err := dialIP(ctx, net.JoinHostPort(a.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
}

// PublicDNS asks 1.1.1.1 / 8.8.8.8 over TCP outside every tunnel: the light Direct tunnel's DNS when the tailnet's
// can't answer (no netmap yet, the node stopped or restarting, its nameservers unreachable), so Direct never loses DNS.
type PublicDNS struct{ r *resolver }

// NewPublicDNS: os dials outside every tunnel (nil = a plain dialer).
func NewPublicDNS(os DialFunc) *PublicDNS {
	if os == nil {
		os = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	dialIP := func(ctx context.Context, target string) (net.Conn, error) { return os(ctx, "tcp", target) }
	r, _ := newResolver([]string{"1.1.1.1", "8.8.8.8"}, dialIP, dialIP)
	return &PublicDNS{r: r}
}

// DirectDialer dials host:port outside every tunnel, resolving host with 1.1.1.1 / 8.8.8.8 first, then the system
// (bootstrapDialer with bootFirst).
func DirectDialer() func(ctx context.Context, target string) (net.Conn, error) {
	return bootstrapDialer((&net.Dialer{Timeout: 10 * time.Second}).DialContext, true)
}

// Exchange passes query q on and returns the answer (with q's ID).
func (p *PublicDNS) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	var ps dnsmessage.Parser
	h, err := ps.Start(q)
	if err != nil {
		return nil, err
	}
	return p.r.exchange(ctx, q, h.ID)
}

// CloseIdle drops the DoH / DoT servers' idle connections (a network switch: they went with the old network).
func (f *DNSForwarder) CloseIdle() {
	f.t.mu.Lock()
	defer f.t.mu.Unlock()
	for _, r := range f.t.res {
		r.doh.CloseIdleConnections()
	}
}

// Exchange passes query q on and returns the answer (with q's ID).
func (f *DNSForwarder) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil, err
	}
	qs, err := p.Question()
	if err != nil {
		return nil, err
	}
	r := f.t.resolverFor(qs.Name.String())
	if r == nil {
		return nil, ErrNoDNSServer
	}
	return r.exchange(ctx, q, h.ID)
}

// exchange sends the raw query to each server in turn; the first answer wins.
func (r *resolver) exchange(ctx context.Context, q []byte, id uint16) ([]byte, error) {
	var last error
	for _, server := range r.servers {
		qq := append([]byte(nil), q...)
		var resp []byte
		var err error
		switch {
		case strings.HasPrefix(server, "https://"):
			resp, err = r.doHQuery(ctx, server, qq)
		case strings.HasPrefix(server, "tls://"):
			resp, err = r.dotQuery(ctx, strings.TrimPrefix(server, "tls://"), qq)
		default:
			resp, err = r.tcpQuery(ctx, server, qq)
		}
		if err == nil && len(resp) >= 12 {
			resp[0], resp[1] = byte(id>>8), byte(id)
			return resp, nil
		}
		if err == nil {
			err = errors.New("short DNS answer")
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}
