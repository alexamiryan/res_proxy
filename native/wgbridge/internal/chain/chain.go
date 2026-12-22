package chain

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// A chain is the path apps' internet traffic takes (shared/FORMAT.md → Chains): up to three hops, each kind once,
// a proxy only last. Build turns a Spec into one dialer. It never falls back to a shorter chain: a hop that can't be
// set up is an error, and a hop that goes away later makes dials fail (invariant 6).

const (
	KindExit  = "EXIT"
	KindVPN   = "VPN"
	KindProxy = "PROXY"
)

// Hop is one hop of a Spec.
type Hop struct {
	Kind string `json:"kind"`
	// VPN: a wg-quick config.
	WG string `json:"wg,omitempty"`
	// EXIT: the exit node's StableNodeID; dials fail unless the tailnet node uses exactly this one.
	ExitNode string `json:"exitNode,omitempty"`
	// PROXY: the concrete endpoint (targeting / session already applied by the caller).
	Proxy *Endpoint `json:"proxy,omitempty"`
}

// Spec describes a chain. No hops = direct.
type Spec struct {
	Hops []Hop `json:"hops"`
	// DNS: custom servers (IPs, ip:port, https:// DoH URLs, tls:// DoT; "tailnet" = the tailnet's DNS settings), asked
	// through the chain. Empty = automatic.
	DNS []string `json:"dns,omitempty"`
}

// ExitDialer reaches the internet through a tailnet exit node (implemented by the tailnet node). It must fail, never
// fall back to the OS, when the exit node isn't reachable or isn't `node` (the node's exit-node setting changed).
type ExitDialer interface {
	DialExit(ctx context.Context, node, network, addr string) (net.Conn, error)
}

// Env is what Build may use besides the Spec.
type Env struct {
	// OS dials outside every tunnel (the first hop's own connections). Nil = a plain net.Dialer.
	OS DialFunc
	// Exit: the tailnet's exit-node dialer, nil while the tailnet isn't running.
	Exit ExitDialer
	// OnRtt gets the proxy handshake time of each connection.
	OnRtt func(time.Duration)
	// Tailnet: the tailnet's DNS settings, for DNS "tailnet". Nil = Exit's, if it has them (the tailnet node).
	Tailnet TailnetDNS
	// SharedWG: use this running WireGuard tunnel for the VPN hop instead of starting another device with the same
	// key (another chain's, with the identical VPN). Close leaves it running.
	SharedWG *WG
}

// Chain is a built Spec.
type Chain struct {
	kinds []string
	base  DialFunc // the layer under the proxy (or the last layer)
	wg    *WG

	mu    sync.Mutex
	proxy *Endpoint

	// res resolves names before dialling; nil = the last layer resolves them itself (proxy, VPN, OS).
	res nameResolver
	// exitRes: with an exit node last nothing past it resolves names, so even a DoH / DoT server's own name goes to
	// 1.1.1.1 through the exit node.
	exitRes *resolver
	onRtt   func(time.Duration)
}

// Build sets up the chain's tunnels (only WireGuard needs setting up; the proxy is dialled per connection).
func Build(spec Spec, env Env) (*Chain, error) {
	osDial := env.OS
	if osDial == nil {
		osDial = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	c := &Chain{base: osDial, onRtt: env.OnRtt}
	seen := map[string]bool{}
	fail := func(err error) (*Chain, error) {
		c.Close()
		return nil, err
	}
	for i, h := range spec.Hops {
		if seen[h.Kind] {
			return fail(fmt.Errorf("chain has two %s hops", h.Kind))
		}
		seen[h.Kind] = true
		if seen[KindProxy] && h.Kind != KindProxy {
			return fail(errors.New("nothing can come after the proxy"))
		}
		switch h.Kind {
		case KindExit:
			if i > 0 {
				return fail(WithCode("unsupported", errors.New("an exit node after a VPN isn't supported yet")))
			}
			if env.Exit == nil {
				return fail(WithCode("exit", errors.New("the tailnet isn't running, so its exit node can't be used")))
			}
			// Past the exit node nothing resolves names for us (the OS resolver would answer from here): names,
			// the proxy's hostname included, go to 1.1.1.1 through the exit node.
			if h.ExitNode == "" {
				return fail(errors.New("exit node hop without a node"))
			}
			node, exit := h.ExitNode, env.Exit
			ex := func(ctx context.Context, network, addr string) (net.Conn, error) {
				return exit.DialExit(ctx, node, network, addr)
			}
			raw := func(ctx context.Context, target string) (net.Conn, error) { return ex(ctx, "tcp", target) }
			c.exitRes, _ = newResolver([]string{"1.1.1.1", "1.0.0.1"}, raw, raw)
			c.base = c.exitDial(ex)
		case KindVPN:
			if i > 0 {
				return fail(WithCode("unsupported", errors.New("a VPN after an exit node isn't supported yet")))
			}
			wg := env.SharedWG
			if wg == nil {
				var err error
				if wg, err = StartWireGuard(h.WG); err != nil {
					return fail(WithCode("vpn", fmt.Errorf("VPN: %w", err)))
				}
				c.wg = wg
			}
			// The proxy's hostname (and, with the VPN last, every name) is resolved by the VPN's DNS, inside it.
			c.base = wg.Dial
		case KindProxy:
			if h.Proxy == nil || h.Proxy.Host == "" || h.Proxy.Port == 0 {
				return fail(errors.New("proxy host or port is empty"))
			}
			ep := *h.Proxy
			c.proxy = &ep
		default:
			return fail(fmt.Errorf("unknown hop %q", h.Kind))
		}
		c.kinds = append(c.kinds, h.Kind)
	}
	// With the VPN last its netstack resolves names with the profile's DNS (1.1.1.1 when it names none), inside
	// the tunnel; with the proxy last the proxy resolves them.
	if len(spec.DNS) > 0 {
		// No hops: the DNS servers' own names (DoH / DoT) are resolved by the system, else by 1.1.1.1 / 8.8.8.8.
		dialAuto := c.dialAuto
		if len(spec.Hops) == 0 {
			dialAuto = bootstrapDialer(c.base, false)
		}
		var rest []string
		tailnet := false
		for _, s := range spec.DNS {
			if strings.EqualFold(strings.TrimSpace(s), DNSTailnet) {
				tailnet = true
			} else {
				rest = append(rest, s)
			}
		}
		if tailnet {
			ts := env.Tailnet
			if ts == nil {
				ts, _ = env.Exit.(TailnetDNS)
			}
			r, err := newTailnetResolver(ts, rest, c.dialIP, dialAuto)
			if err != nil {
				return fail(err)
			}
			c.res = r
		} else {
			r, err := newResolver(spec.DNS, c.dialIP, dialAuto)
			if err != nil {
				return fail(err)
			}
			c.res = r
		}
	}
	return c, nil
}

// Kinds are the hops in order.
func (c *Chain) Kinds() []string { return append([]string(nil), c.kinds...) }

// Last is the exit hop's kind ("" = direct).
func (c *Chain) Last() string {
	if len(c.kinds) == 0 {
		return ""
	}
	return c.kinds[len(c.kinds)-1]
}

// WG is the chain's WireGuard tunnel, nil without a VPN hop.
func (c *Chain) WG() *WG { return c.wg }

// Proxy is the proxy endpoint, if the chain ends in one.
func (c *Chain) Proxy() (Endpoint, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.proxy == nil {
		return Endpoint{}, false
	}
	return *c.proxy, true
}

// SetProxy swaps the proxy endpoint (a new session or static proxy); the tunnels below stay.
func (c *Chain) SetProxy(ep Endpoint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.proxy == nil {
		return errors.New("this chain has no proxy")
	}
	c.proxy = &ep
	// DoH / DoT connections opened through the old session would keep its exit IP (and hang if it died).
	if r, ok := c.res.(interface{ closeIdle() }); ok {
		r.closeIdle()
	}
	return nil
}

// Close stops the chain's tunnels. Dials afterwards fail.
func (c *Chain) Close() {
	if c.wg != nil {
		c.wg.Stop()
	}
}

// Dial connects to target (host:port) through the whole chain. When the chain doesn't end in a proxy, the target's own
// answers (refused, reset, unreachable, no such name) come back as a RefusedError like a proxy's refusal: a closed port
// is the site's problem, not a broken hop to repair.
func (c *Chain) Dial(ctx context.Context, target string) (net.Conn, error) {
	if host, _, err := net.SplitHostPort(target); err != nil || !ValidTargetHost(host) {
		return nil, &RefusedError{Msg: "not a valid host name"}
	}
	conn, err := c.dial(ctx, target)
	if err != nil && c.Last() != KindProxy {
		err = asTarget(target, err)
	}
	return conn, err
}

func (c *Chain) dial(ctx context.Context, target string) (net.Conn, error) {
	if c.res != nil {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		if _, perr := netip.ParseAddr(host); perr != nil {
			addrs, err := c.res.lookup(ctx, host)
			if errors.Is(err, errAuto) {
				return c.dialAuto(ctx, target)
			}
			if err != nil {
				return nil, lookupError(host, err)
			}
			if tr, ok := c.res.(*tailnetResolver); ok && tr.isSplit(host) {
				if conn, ok, err := tr.dialSplit(ctx, host, addrs, port); ok {
					return conn, err
				}
			}
			var last error
			for _, a := range addrs {
				conn, err := c.dialIP(ctx, net.JoinHostPort(a.String(), port))
				if err == nil {
					return conn, nil
				}
				last = err
				if ctx.Err() != nil {
					break
				}
			}
			return nil, last
		}
	}
	return c.dialAuto(ctx, target)
}

// dialAuto dials target letting the last layer resolve a name (proxy, VPN DNS, OS).
func (c *Chain) dialAuto(ctx context.Context, target string) (net.Conn, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	c.mu.Lock()
	p := c.proxy
	c.mu.Unlock()
	if p != nil {
		return DialUpstream(ctx, c.base, *p, target, c.onRtt)
	}
	return c.base(ctx, "tcp", target)
}

// exitDial: the exit node's dialer with names resolved through it first.
func (c *Chain) exitDial(ex DialFunc) DialFunc {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		if _, perr := netip.ParseAddr(host); perr == nil {
			return ex(ctx, network, target)
		}
		addrs, err := c.exitRes.lookup(ctx, host)
		if err != nil {
			return nil, lookupError(host, err)
		}
		var last error
		for _, a := range addrs {
			conn, err := ex(ctx, network, net.JoinHostPort(a.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
			if ctx.Err() != nil {
				break
			}
		}
		return nil, last
	}
}

// dialIP dials an address target (the resolver's own queries go through here too).
func (c *Chain) dialIP(ctx context.Context, target string) (net.Conn, error) {
	return c.dialAuto(ctx, target)
}

// Probe times one HTTP request through the chain (Probe for a proxy, generalised).
func (c *Chain) Probe() (int, error) {
	return probeWith(func(ctx context.Context, target string) (net.Conn, error) { return c.Dial(ctx, target) })
}

func probeWith(dial func(ctx context.Context, target string) (net.Conn, error)) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	const host = "connectivitycheck.gstatic.com"
	c, err := dial(ctx, host+":80")
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(c, "GET /generate_204 HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, maxHeaderBytes)), nil)
	if err != nil {
		return 0, fmt.Errorf("no response through the chain: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 && resp.StatusCode != 200 {
		return 0, fmt.Errorf("unexpected response through the chain: %s", resp.Status)
	}
	return int(time.Since(start).Milliseconds()), nil
}
