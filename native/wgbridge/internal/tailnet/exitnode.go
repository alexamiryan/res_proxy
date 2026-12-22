package tailnet

// Exit nodes (shared/FORMAT.md → Chains, EXIT hops): the node's one exit-node pref, the list of devices that can be
// one, and DialExit, the chain engine's dialer through it. DialExit only ever dials through the node's netstack and
// only while the exit route is in place: when the exit node goes away, dials fail; they never fall back to the OS.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/wgengine/netstack"
)

// ExitNode is a device that can be this node's exit node.
type ExitNode struct {
	ID       string `json:"id"` // StableNodeID
	Name     string `json:"name"`
	DNSName  string `json:"dnsName"`
	Online   bool   `json:"online"`
	OS       string `json:"os"`
	Selected bool   `json:"selected"`
	// Location-based exit nodes (Mullvad's, from the tailnet's Mullvad add-on) carry a place and a priority.
	Mullvad     bool   `json:"mullvad"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city"`
	CityCode    string `json:"cityCode"`
	Priority    int    `json:"priority"`
}

// ExitNodes lists the devices offered (and approved) as exit nodes, own devices first, then by place / name.
func (n *Node) ExitNodes(ctx context.Context) ([]ExitNode, error) {
	lc, err := n.srv.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	out := []ExitNode{}
	for _, p := range st.Peer {
		if !p.ExitNodeOption {
			continue
		}
		e := ExitNode{ID: string(p.ID), Name: p.HostName, DNSName: strings.TrimSuffix(p.DNSName, "."), Online: p.Online,
			OS: p.OS, Selected: p.ExitNode}
		if l := p.Location; l != nil {
			e.Mullvad = true
			e.Country, e.CountryCode, e.City, e.CityCode, e.Priority = l.Country, l.CountryCode, l.City, l.CityCode, l.Priority
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b ExitNode) int {
		if a.Mullvad != b.Mullvad {
			if a.Mullvad {
				return 1
			}
			return -1
		}
		if c := strings.Compare(a.Country+a.City, b.Country+b.City); c != 0 {
			return c
		}
		if a.Priority != b.Priority {
			return b.Priority - a.Priority
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

// SetExitNode sets the exit-node pref ("" = none). Only this node's own pref: nothing in the tailnet changes. Compared
// with tailscale's own prefs, not a cache, so calling it again re-applies a pref that got lost.
func (n *Node) SetExitNode(id string) error {
	lc, err := n.srv.LocalClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
	defer cancel()
	if p, err := lc.GetPrefs(ctx); err == nil && string(p.ExitNodeID) == id {
		n.mu.Lock()
		n.exitID, n.exitSet = id, true
		n.mu.Unlock()
		return nil
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeID: tailcfg.StableNodeID(id)}, ExitNodeIDSet: true}); err != nil {
		return fmt.Errorf("setting the exit node: %w", err)
	}
	n.mu.Lock()
	n.exitID, n.exitSet = id, true
	n.mu.Unlock()
	return nil
}

// ExitNodeID is the exit node this node uses ("" = none).
func (n *Node) ExitNodeID() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.exitID
}

// exitProbe is any public address: with an exit node in place tsnet routes it into the tailnet.
var exitProbe = netip.MustParseAddrPort("1.1.1.1:443")

// ExitReady reports whether traffic to the internet would go through the exit node now.
func (n *Node) ExitReady(ctx context.Context) bool {
	return n.ExitNodeID() != "" && n.exitRouted(exitProbe.Addr())
}

// exitRouted: tsnet hands ip to a peer through its netstack, i.e. the exit node's /0 is in its peer route table. Not
// UserDialPlan: where the dialer keeps its own route table (desktop builds; iOS and Android only with a control knob)
// an exit node that is selected but not known yet blackholes 0.0.0.0/0 into the tailnet and looks ready.
//
// tsnet would also hand ip to a peer whose subnet route covers it (an approved public route such as 0.0.0.0/1 or
// 1.1.1.1/32), which says nothing about the exit node: ip must also be routed by the exit node itself
// (exitPeerRoutes).
func (n *Node) exitRouted(ip netip.Addr) bool {
	if !n.exitPeerRoutes(ip) {
		return false
	}
	sys := n.srv.Sys()
	if sys == nil {
		return false
	}
	d, ok := sys.Dialer.GetOK()
	return ok && d != nil && d.UseNetstackForIP != nil && d.UseNetstackForIP(ip)
}

// peerRoute is one peer's AllowedIPs as of the last refresh.
type peerRoute struct {
	id      string // StableNodeID
	allowed []netip.Prefix
}

// exitPeerRoutes: by the last known netmap, traffic to ip goes to the exit node in use: the exit node has a default
// route for ip's family and no other peer has a more specific route covering ip (tailscale picks the longest prefix).
// Other peers' subnet routes count unless RouteAll is known to be off.
func (n *Node) exitPeerRoutes(ip netip.Addr) bool {
	ip = ip.Unmap()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.exitID == "" {
		return false
	}
	exitHas := false
	for _, pr := range n.peerRoutes {
		for _, p := range pr.allowed {
			if !p.Contains(ip) {
				continue
			}
			switch {
			case pr.id == n.exitID:
				if p.Bits() == 0 {
					exitHas = true
				}
			case p.Bits() == 0:
				// Another exit node's default route: not used while ours is set.
			case n.routeAllOff && !InTailnetRange(p.Addr()):
				// Subnet routes aren't used.
			default:
				return false
			}
		}
	}
	return exitHas
}

var errNoExit = errors.New("no exit node is set")

// ExitDebug says in one line what the node sees of its exit node (diagnostics log; nothing secret in it).
func (n *Node) ExitDebug(ctx context.Context) string {
	lc, err := n.srv.LocalClient()
	if err != nil {
		return "no local client: " + err.Error()
	}
	var b strings.Builder
	id := n.ExitNodeID()
	fmt.Fprintf(&b, "ours %q; ", id)
	if p, err := lc.GetPrefs(ctx); err != nil {
		fmt.Fprintf(&b, "prefs: %v; ", err)
	} else {
		fmt.Fprintf(&b, "pref %q routeAll %v wantRunning %v; ", p.ExitNodeID, p.RouteAll, p.WantRunning)
		if id == "" {
			id = string(p.ExitNodeID)
		}
	}
	if st, err := lc.Status(ctx); err != nil {
		fmt.Fprintf(&b, "status: %v; ", err)
	} else {
		fmt.Fprintf(&b, "%s, %d peers; ", st.BackendState, len(st.Peer))
		if e := st.ExitNodeStatus; e != nil {
			fmt.Fprintf(&b, "exitStatus %s online %v; ", e.ID, e.Online)
		} else {
			b.WriteString("no exitStatus; ")
		}
		found := false
		for _, p := range st.Peer {
			if string(p.ID) != id {
				continue
			}
			found = true
			var allowed []netip.Prefix
			if p.AllowedIPs != nil {
				allowed = p.AllowedIPs.AsSlice()
			}
			fmt.Fprintf(&b, "peer %s online %v option %v selected %v allowed %v; ", p.HostName, p.Online, p.ExitNodeOption,
				p.ExitNode, allowed)
		}
		if !found {
			b.WriteString("peer not in the netmap; ")
		}
		if len(st.Health) > 0 {
			fmt.Fprintf(&b, "health %q; ", st.Health)
		}
	}
	if sys := n.srv.Sys(); sys != nil {
		if d, ok := sys.Dialer.GetOK(); ok && d != nil {
			_, via, err := d.UserDialPlan(ctx, "tcp", exitProbe.String())
			fmt.Fprintf(&b, "plan via %v err %v; ", via, err)
		}
	}
	fmt.Fprintf(&b, "routed %v", n.exitRouted(exitProbe.Addr()))
	return b.String()
}

// DialExit connects to addr (ip:port; names are resolved by the caller, through the exit node) over the internet
// through the exit node. TCP only.
func (n *Node) DialExit(ctx context.Context, node, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, errors.New("exit node: TCP only")
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("exit node: %q is not an IP address and port", addr)
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	switch id := n.ExitNodeID(); {
	case id == "":
		return nil, errNoExit
	case id != node:
		// The pref moved to another exit node (another chain): this chain's traffic must not go there.
		return nil, errors.New("the tailnet uses another exit node now")
	}
	sys := n.srv.Sys()
	if sys == nil {
		return nil, errors.New("tailnet is not running")
	}
	d, ok := sys.Dialer.GetOK()
	if !ok || d == nil || d.NetstackDialTCP == nil {
		return nil, errors.New("tailnet is not running")
	}
	if !n.exitRouted(ap.Addr()) {
		// Without the exit route tsnet would use an OS socket: refuse instead.
		return nil, errors.New("the exit node isn't connected")
	}
	c, err := d.NetstackDialTCP(ctx, ap)
	n.exitDialDone(ctx, ap.Addr(), err)
	return c, err
}

// exitDialDone counts a dial through the exit node, like dialDone one to a device: a node that hangs behind an exit-node chain
// must show up in the dial watchdog too.
func (n *Node) exitDialDone(ctx context.Context, target netip.Addr, err error) {
	switch {
	case err != nil && ctx.Err() == context.Canceled:
		// The app gave up first: says nothing about the node.
	case err != nil && refusedByPeer(err):
		err = nil
		fallthrough
	default:
		if err != nil {
			// The apps log this text: not the site someone visits.
			err = errors.New("through the exit node: " + strings.ReplaceAll(err.Error(), target.String(), "‹site›"))
		}
		n.dialMu.Lock()
		n.exDials.done(target, err)
		n.dialMu.Unlock()
	}
}

// limitNetstack caps the per-connection TCP buffers of tsnet's netstack (exit-node traffic all rides it). False if
// tsnet's netstack isn't reachable.
func (n *Node) limitNetstack(send, recv int) bool {
	if send == 0 && recv == 0 {
		return true
	}
	sys := n.srv.Sys()
	if sys == nil {
		return false
	}
	impl, ok := sys.Netstack.GetOK()
	if !ok {
		return false
	}
	ns, ok := impl.(*netstack.Impl)
	if !ok || ns == nil {
		return false
	}
	good := true
	if send > 0 {
		o := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: min(64<<10, send), Max: send}
		good = ns.SetTransportProtocolOption(tcp.ProtocolNumber, &o) == nil && good
	}
	if recv > 0 {
		o := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: min(128<<10, recv), Max: recv}
		good = ns.SetTransportProtocolOption(tcp.ProtocolNumber, &o) == nil && good
	}
	return good
}

// PingExit measures the round trip to the exit node (ms): disco for Tailscale devices, ICMP for WireGuard-only ones
// (Mullvad's), which don't speak disco.
func (n *Node) PingExit(ctx context.Context) (int, error) {
	id := n.ExitNodeID()
	if id == "" {
		return 0, errNoExit
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		return 0, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return 0, err
	}
	var ip netip.Addr
	mullvad := false
	for _, p := range st.Peer {
		if string(p.ID) == id && len(p.TailscaleIPs) > 0 {
			ip, mullvad = pickIP(p.TailscaleIPs), p.Location != nil
		}
	}
	if !ip.IsValid() {
		return 0, errors.New("the exit node isn't in the tailnet")
	}
	kind := tailcfg.PingDisco
	if mullvad {
		kind = tailcfg.PingICMP
	}
	r, err := lc.Ping(ctx, ip, kind)
	if err != nil {
		return 0, err
	}
	if r.Err != "" {
		return 0, errors.New(r.Err)
	}
	return int(r.LatencySeconds*1000 + 0.5), nil
}
