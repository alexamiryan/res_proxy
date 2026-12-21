package chain

// DNS "tailnet" (shared/FORMAT.md → Chains, dns): the tailnet's own DNS settings, as Tailscale's "Use Tailscale DNS"
// would use them: a name under a split-DNS domain goes to that domain's nameservers, anything else to the tailnet's
// global nameservers; with none set, to the chain's other servers, or else the chain resolves as with AUTO. Servers
// on tailnet addresses or accepted subnet routes are asked through the tailnet, every other one through the chain:
// names are never resolved outside it. MagicDNS names never get here (the tailnet router takes them first).

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// DNSTailnet is the entry of Spec.DNS that stands for the tailnet's DNS settings.
const DNSTailnet = "tailnet"

// TailnetDNS is the tailnet node, for DNS "tailnet".
type TailnetDNS interface {
	// TailnetDNSConfig: the global nameservers and the split-DNS routes (domain → nameservers), as server addresses.
	TailnetDNSConfig() (global []string, routes map[string][]string)
	// DialTailnet dials addr (ip:port) through the tailnet when the tailnet routes its IP (a tailnet address or an
	// accepted subnet route, never an exit node's 0.0.0.0/0); ok = it does.
	DialTailnet(ctx context.Context, addr string) (c net.Conn, ok bool, err error)
}

// errAuto: no server for this name; the chain's last hop resolves it (as with AUTO).
var errAuto = errors.New("no DNS server for this name")

type nameResolver interface {
	lookup(ctx context.Context, host string) ([]netip.Addr, error)
}

type tailnetResolver struct {
	ts       TailnetDNS // nil without a tailnet: only rest
	rest     []string
	dialIP   func(ctx context.Context, target string) (net.Conn, error)
	dialAuto func(ctx context.Context, target string) (net.Conn, error)

	mu  sync.Mutex
	res map[string]*resolver // by server list (keeps their answer caches)
}

func newTailnetResolver(ts TailnetDNS, rest []string, dialIP, dialAuto func(ctx context.Context, target string) (net.Conn, error)) (*tailnetResolver, error) {
	t := &tailnetResolver{ts: ts, rest: rest, res: map[string]*resolver{}}
	via := func(chainDial func(ctx context.Context, target string) (net.Conn, error)) func(ctx context.Context, target string) (net.Conn, error) {
		return func(ctx context.Context, target string) (net.Conn, error) {
			if t.ts != nil {
				if c, ok, err := t.ts.DialTailnet(ctx, target); ok {
					return c, err
				}
			}
			return chainDial(ctx, target)
		}
	}
	t.dialIP, t.dialAuto = via(dialIP), via(dialAuto)
	if len(rest) > 0 {
		if _, err := newResolver(rest, dialIP, dialAuto); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// serversFor picks the servers for host: the longest matching split-DNS domain's, else the global ones, else rest.
func (t *tailnetResolver) serversFor(host string) []string {
	if t.ts != nil {
		global, routes := t.ts.TailnetDNSConfig()
		best, bestLen := []string(nil), -1
		for d, rs := range routes {
			d = strings.TrimSuffix(strings.ToLower(d), ".")
			if len(rs) == 0 || len(d) <= bestLen || !(host == d || strings.HasSuffix(host, "."+d)) {
				continue
			}
			best, bestLen = rs, len(d)
		}
		if best != nil {
			return best
		}
		if len(global) > 0 {
			return global
		}
	}
	return t.rest
}

func (t *tailnetResolver) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	r := t.resolverFor(host)
	if r == nil {
		return nil, errAuto
	}
	return r.lookup(ctx, strings.TrimSuffix(strings.ToLower(host), "."))
}

// resolverFor: the resolver for host's servers (cached per server list), nil when there are none.
func (t *tailnetResolver) resolverFor(host string) *resolver {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	servers := t.serversFor(host)
	if len(servers) == 0 {
		return nil
	}
	key := strings.Join(servers, " ")
	t.mu.Lock()
	r := t.res[key]
	if r == nil {
		// Only the addresses the resolver understands (the tailnet's may hold others, e.g. http://).
		var ok []string
		for _, s := range servers {
			if _, err := newResolver([]string{s}, t.dialIP, t.dialAuto); err == nil {
				ok = append(ok, s)
			}
		}
		if len(ok) > 0 {
			r, _ = newResolver(ok, t.dialIP, t.dialAuto)
			if len(t.res) > 16 {
				t.res = map[string]*resolver{}
			}
			t.res[key] = r
		}
	}
	t.mu.Unlock()
	return r
}

// closeIdle drops the idle DoH connections of every server list's resolver (the chain's proxy session changed).
func (t *tailnetResolver) closeIdle() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.res {
		r.closeIdle()
	}
}
