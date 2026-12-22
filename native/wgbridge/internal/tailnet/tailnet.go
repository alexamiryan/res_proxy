// Package tailnet runs ResProxy's own Tailscale node (tsnet: userspace, gVisor netstack, no TUN), so the phone joins
// the user's tailnet without the Tailscale app (Android allows one VpnService, and ResProxy owns it).
//
//   - Outbound: a SOCKS5 front on 127.0.0.1 (random password) that only dials tailnet peers. The Kotlin relay sends
//     tailnet targets there. Anything else is refused, never dialed directly: tsnet's own dialer would send
//     non-tailnet addresses out of the app process, past the residential proxy.
//   - Inbound: TCP to this node's tailnet IPs is handed to a local listener (see [Config.LocalAddr] and
//     [Config.LoopbackPorts]).
//
// Log uploads to Tailscale are off. The node state (node key) is kept AES-GCM encrypted with a key the app keeps in
// the Android Keystore.
package tailnet

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"resproxy/wgbridge/internal/control"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/logtail"
	"tailscale.com/net/socks5"
	"tailscale.com/tsnet"
)

// Config for [Start].
type Config struct {
	// Dir holds tsnet's state and caches (per install).
	Dir string
	// Hostname is the node name shown in the tailnet.
	Hostname string
	// AuthKey logs in without a browser; empty = interactive login (AuthURL in the status).
	AuthKey string
	// ControlURL is the coordination server; empty = Tailscale's. Set for Headscale.
	ControlURL string
	// StateKey encrypts the node state (32 bytes). Nil = tsnet's plain state file (tests only).
	StateKey []byte
	// LocalAddr is where inbound connections go for any port (e.g. the VPN interface's own address, which only
	// listeners bound to all interfaces accept). Empty = only LoopbackPorts are reachable.
	LocalAddr string
	// LoopbackPorts are forwarded to 127.0.0.1 (services bound to loopback only), on explicit opt-in.
	LoopbackPorts []int
	// Logf receives tsnet's backend log (verbose). Nil = discard.
	Logf func(format string, args ...any)
	// AcceptRoutes uses subnet routes other devices advertise (e.g. a home LAN behind a subnet router). Set on every
	// start, both ways (tsnet's default differs per OS).
	AcceptRoutes bool
	// NoSocks skips the outbound SOCKS5 front: the caller is in the same process and uses [Node.Dial] (iOS).
	NoSocks bool
	// ExitNode is the exit node's StableNodeID to use from the start ("" = none; cleared, the pref is kept in the state).
	ExitNode string
	// NetstackSend / NetstackRecv cap the per-connection TCP buffers of tsnet's netstack (0 = tailscale's defaults,
	// up to 4 MB per connection on iOS). Exit-node traffic all goes through it.
	NetstackSend, NetstackRecv int
	// ShareInbox takes chains from the user's other devices on [SharePort] ([Node.TakeShares]; Android).
	ShareInbox bool
	// ephemeral registers an ephemeral node (tests).
	ephemeral bool
}

// Peer is a tailnet device.
type Peer struct {
	HostName string   `json:"hostname"`
	DNSName  string   `json:"dnsName"`
	IPs      []string `json:"ips"`
	Online   bool     `json:"online"`
	OS       string   `json:"os"`
	// Routes are the subnets this device routes for us (only with AcceptRoutes; exit-node routes left out).
	Routes []string `json:"routes"`
	// Mullvad: an exit node from the tailnet's Mullvad add-on (it has a location), listed apart from own devices.
	Mullvad bool `json:"mullvad,omitempty"`
}

// Status of the node. State is ipn.State's name: NoState, NeedsLogin, NeedsMachineAuth, Stopped, Starting, Running.
type Status struct {
	State          string   `json:"state"`
	AuthURL        string   `json:"authUrl"`
	IPs            []string `json:"ips"`
	DNSName        string   `json:"dnsName"`
	MagicDNSSuffix string   `json:"magicDnsSuffix"`
	KeyExpiry      int64    `json:"keyExpiry"` // unix ms, 0 = never / unknown
	Peers          []Peer   `json:"peers"`
	// Routes are all accepted subnet routes (Config.AcceptRoutes), sorted: the apps' tunnel routes them in.
	Routes        []string `json:"routes"`
	SocksPort     int      `json:"socksPort"`
	Error         string   `json:"error"`
	InboundConns  int64    `json:"inboundConns"`
	OutboundConns int64    `json:"outboundConns"`
	// Dials to known devices that failed since the last one that worked (a device offline, or the node's paths
	// went stale after network switches: the app restarts a node whose dials keep failing), with the last error
	// and when the first of them failed (unix ms, 0 = none).
	DialFails int64 `json:"dialFails"`
	// DialFailTargets: how many different addresses those failures were to (one offline device = 1).
	DialFailTargets int    `json:"dialFailTargets"`
	DialError       string `json:"dialError"`
	DialFailingAt   int64  `json:"dialFailingAt"`
	// ExitNode: the exit node in use ("" = none); ExitReady: internet traffic would go through it now.
	ExitNode  string `json:"exitNode"`
	ExitReady bool   `json:"exitReady"`
	// DNSServers / DNSDomains: the tailnet's global nameservers and split-DNS domains (for chain DNS "tailnet").
	DNSServers []string `json:"dnsServers"`
	DNSDomains []string `json:"dnsDomains"`
	// Inbox is how many chains other devices sent that [Node.TakeShares] hasn't returned yet.
	Inbox int `json:"inbox"`
	// Pushes: configs other devices pushed that [Node.TakePushes] hasn't returned yet; AcceptingPushes: the push
	// listener is open ([Node.AcceptPushes]).
	Pushes          int  `json:"pushes"`
	AcceptingPushes bool `json:"acceptingPushes"`
}

// Node is a running tailnet node.
type Node struct {
	cfg       Config
	srv       *tsnet.Server
	socks     net.Listener
	socksPass string
	ctx       context.Context
	cancel    context.CancelFunc
	wake      chan struct{} // watchBus → poll
	started   time.Time
	// controlWanted: the app has the RPC on (SetControlEnabled), whether or not its listener started. Atomic:
	// inboundHandler runs under tsnet's lock.
	controlWanted atomic.Bool
	controlMu     sync.Mutex
	control       *control.Bridge
	// The location catalog the app published last; a listener that starts later gets it too (ControlLocations).
	controlLocations string
	controlListener  net.Listener
	controlServer    *http.Server

	mu     sync.Mutex
	status Status
	names  map[string]netip.Addr   // lowercase MagicDNS name / short name → IP
	dns    map[string][]netip.Addr // the same names (and our own) → all their IPs, for DNS answers
	addrs  map[netip.Addr]bool     // tailnet IPs of peers and self
	routes []netip.Prefix          // accepted subnet routes of peers
	// peerRoutes: every peer's AllowedIPs (exit routes included), to tell which peer tsnet sends an address to.
	peerRoutes []peerRoute
	// The tailnet's DNS settings (admin console → DNS): global nameservers, split-DNS domain → nameservers.
	dnsGlobal []string
	dnsRoutes map[string][]string
	// acceptRoutes: AcceptRoutes was asked for and the pref is set; routeAllOff: RouteAll is known to be off (other
	// peers' subnet routes aren't used).
	acceptRoutes, routeAllOff bool
	// exitID: the exit-node pref as last set (exitSet: set by this process).
	exitID  string
	exitSet bool
	// netstackCapped: Config.NetstackSend / Recv were applied to tsnet's netstack.
	netstackCapped bool
	self           []netip.Addr
	updated        time.Time

	inbound, outbound counter
	shares            inbox
	pushes            pushInbox

	// refreshMu / demandAt: refreshes asked for by dials (one at a time, at most one a second).
	refreshMu sync.Mutex
	demandAt  time.Time
	refreshes atomic.Int64 // refreshes made (tests)

	// Dials to devices and dials through the exit node are separate runs: a working exit node says nothing about a
	// device whose path is stuck, and the other way round.
	dialMu            sync.Mutex
	devDials, exDials dialRun
}

// dialRun: the dials that failed since the last one that worked.
type dialRun struct {
	fails     int64
	targets   map[netip.Addr]bool
	err       string
	failingAt int64
}

func (d *dialRun) done(target netip.Addr, err error) {
	if err == nil {
		*d = dialRun{}
		return
	}
	if d.fails == 0 {
		d.failingAt = time.Now().UnixMilli()
		d.targets = map[netip.Addr]bool{}
	}
	d.targets[target] = true
	d.fails++
	d.err = err.Error()
}

// dialDone records a dial to a known device: a success clears the failure run.
func (n *Node) dialDone(target netip.Addr, err error) {
	n.dialMu.Lock()
	defer n.dialMu.Unlock()
	n.devDials.done(target, err)
}

// worstDials is the run the status reports: the one failing to more addresses.
func (n *Node) worstDials() (fails int64, err string, since int64, targets int) {
	n.dialMu.Lock()
	defer n.dialMu.Unlock()
	d := &n.devDials
	if a, b := len(d.targets), len(n.exDials.targets); b > a || (b == a && n.exDials.fails > d.fails) {
		d = &n.exDials
	}
	return d.fails, d.err, d.failingAt, len(d.targets)
}

type counter struct {
	mu sync.Mutex
	n  int64
}

func (c *counter) add() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *counter) get() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

var noLogsOnce sync.Once

// Start creates and starts the node; it doesn't wait for login.
func Start(cfg Config) (*Node, error) {
	noLogsOnce.Do(func() {
		// Never upload logs to log.tailscale.com.
		envknob.SetNoLogsNoSupport()
		logtail.Disable()
	})
	if cfg.Dir == "" {
		return nil, errors.New("no state directory")
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "resproxy"
	}
	// An Android app has no HOME, TMPDIR or /var/lib: without these, tailscale's log setup finds no writable place and
	// panics ("no safe place found to store log state"). Nothing is uploaded; these are local buffers.
	logsDir := filepath.Join(cfg.Dir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		return nil, err
	}
	os.Setenv("TS_LOGS_DIR", logsDir)
	if os.Getenv("TMPDIR") == "" {
		tmp := filepath.Join(cfg.Dir, "tmp")
		if os.MkdirAll(tmp, 0o700) == nil {
			os.Setenv("TMPDIR", tmp)
		}
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// The login URL ("go to: https://…", "authURL=…") stays out of the logs: logcat and the diagnostics tail.
	logf = redactAuthURL(logf)
	srv := &tsnet.Server{
		Dir:        cfg.Dir,
		Hostname:   cfg.Hostname,
		AuthKey:    cfg.AuthKey,
		ControlURL: cfg.ControlURL,
		Ephemeral:  cfg.ephemeral,
		Logf:       logf,
		UserLogf:   logf,
	}
	if cfg.StateKey != nil {
		st, err := newEncryptedStore(cfg.Dir, cfg.StateKey)
		if err != nil {
			return nil, err
		}
		srv.Store = st
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &Node{cfg: cfg, srv: srv, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), started: time.Now(), names: map[string]netip.Addr{}, addrs: map[netip.Addr]bool{}}
	srv.RegisterFallbackTCPHandler(n.inboundHandler)
	if err := srv.Start(); err != nil {
		cancel()
		srv.Close()
		return nil, err
	}
	routeAllSet := n.setRouteAll(cfg.AcceptRoutes)
	n.mu.Lock()
	n.acceptRoutes = routeAllSet && cfg.AcceptRoutes
	n.routeAllOff = routeAllSet && !cfg.AcceptRoutes
	n.mu.Unlock()
	n.netstackCapped = n.limitNetstack(cfg.NetstackSend, cfg.NetstackRecv)
	if !n.netstackCapped {
		logf("resproxy: couldn't cap the netstack's TCP buffers")
	}
	// Always set, both ways: the pref survives in the node state.
	if err := n.SetExitNode(cfg.ExitNode); err != nil {
		logf("resproxy: %v", err)
	}
	if cfg.ShareInbox {
		if err := n.listenShares(); err != nil {
			logf("resproxy: chain inbox: %v", err)
		}
	}
	if cfg.NoSocks {
		go n.poll()
		return n, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		n.Close()
		return nil, err
	}
	var pw [16]byte
	if _, err := crand.Read(pw[:]); err != nil {
		ln.Close()
		n.Close()
		return nil, err
	}
	n.socks, n.socksPass = ln, hex.EncodeToString(pw[:])
	s5 := &socks5.Server{Username: SocksUser, Password: n.socksPass, Dialer: n.dialFront, Logf: func(string, ...any) {}}
	go s5.Serve(ln)
	// RPC stays off until explicitly enabled by the app.
	go n.poll()
	return n, nil
}

// SocksUser is the SOCKS5 username of the outbound front.
const SocksUser = "tailnet"

// Socks returns the outbound SOCKS5 front's port and password (0 with [Config.NoSocks]).
func (n *Node) Socks() (int, string) {
	if n.socks == nil {
		return 0, ""
	}
	return n.socks.Addr().(*net.TCPAddr).Port, n.socksPass
}

// Dial connects to a tailnet device (peer or this node) by tailnet IP, MagicDNS name or short name; anything else is
// refused. Used in-process instead of the SOCKS5 front.
func (n *Node) Dial(ctx context.Context, host string, port int) (net.Conn, error) {
	return n.dialPeer(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// Close stops the node (it stays registered in the tailnet).
func (n *Node) Close() {
	n.closePushes()
	n.cancel()
	n.SetControlEnabled(false)
	if n.socks != nil {
		n.socks.Close()
	}
	n.srv.Close()
}

// Logout removes the node from the tailnet and stops it.
func (n *Node) Logout() error {
	lc, err := n.srv.LocalClient()
	if err == nil {
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		err = lc.Logout(ctx)
		cancel()
	}
	n.Close()
	return err
}

// NetworkChanged makes tsnet re-check interfaces and paths now (Android's network callback; the poller is slow).
func (n *Node) NetworkChanged() {
	if nm := n.srv.Sys().NetMon.Get(); nm != nil {
		nm.InjectEvent()
	}
}

// poll keeps Status and the peer tables current. It refreshes when tailscale says something it shows changed (state,
// this node, peers added / changed / removed: watchBus) and otherwise every 15 s, every 2 s until there is a netmap.
// A restarted node is "Running" at once from its saved state, before control has sent any peer: with only the 15 s
// timer, subnet routes, tailnet DNS and exit nodes came up 5–15 s after every connect.
func (n *Node) poll() {
	go n.watchBus()
	for {
		n.refresh()
		d := 15 * time.Second
		if st := n.Status(); st.State != "Running" || (!n.hasNetmap() && time.Since(n.started) < 30*time.Second) {
			d = 2 * time.Second
		}
		select {
		case <-n.ctx.Done():
			return
		case <-n.wake:
			// Several notifications come in a burst (state, self, peers): take them in one refresh.
			select {
			case <-n.ctx.Done():
				return
			case <-time.After(250 * time.Millisecond):
			}
			select {
			case <-n.wake:
			default:
			}
		case <-time.After(d):
		}
	}
}

// hasNetmap: control has sent this node its peers. Not the self node's name or the DNS config: a restarted node has
// those from its saved state before any peer arrives.
func (n *Node) hasNetmap() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.status.Peers) > 0
}

// watchBus wakes poll when tailscale reports a change it shows. Per-field peer patches (online, last seen, endpoints)
// are only asked for so that they don't arrive promoted to whole nodes; they don't wake it (hundreds of Mullvad
// peers would keep it refreshing). Routes and new peers arrive as whole nodes.
func (n *Node) watchBus() {
	for n.ctx.Err() == nil {
		lc, err := n.srv.LocalClient()
		if err != nil {
			return
		}
		w, err := lc.WatchIPNBus(n.ctx, ipn.NotifyPeerPatches)
		if err != nil {
			if n.ctx.Err() != nil {
				return
			}
			time.Sleep(2 * time.Second)
			continue
		}
		for {
			nt, err := w.Next()
			if err != nil {
				time.Sleep(time.Second)
				break
			}
			if nt.State != nil || nt.SelfChange != nil || len(nt.PeersChanged) > 0 || len(nt.PeersRemoved) > 0 || nt.LoginFinished != nil {
				select {
				case n.wake <- struct{}{}:
				default:
				}
			}
		}
		w.Close()
	}
}

func (n *Node) refresh() {
	n.refreshes.Add(1)
	lc, err := n.srv.LocalClient()
	if err != nil {
		n.setError(err)
		return
	}
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	st, err := lc.Status(ctx)
	cancel()
	if err != nil {
		if n.ctx.Err() == nil {
			n.setError(err)
		}
		return
	}
	n.apply(st)
	ctx, cancel = context.WithTimeout(n.ctx, 5*time.Second)
	dc, err := lc.DNSConfig(ctx)
	cancel()
	if err == nil && dc != nil {
		global := []string{}
		for _, r := range dc.Resolvers {
			if r != nil && r.Addr != "" {
				global = append(global, r.Addr)
			}
		}
		routes := map[string][]string{}
		for d, rs := range dc.Routes {
			var addrs []string
			for _, r := range rs {
				if r != nil && r.Addr != "" {
					addrs = append(addrs, r.Addr)
				}
			}
			if len(addrs) > 0 {
				routes[d] = addrs
			}
		}
		n.mu.Lock()
		n.dnsGlobal, n.dnsRoutes = global, routes
		n.status.DNSServers = global
		n.status.DNSDomains = make([]string, 0, len(routes))
		for d := range routes {
			n.status.DNSDomains = append(n.status.DNSDomains, strings.TrimSuffix(d, "."))
		}
		slices.Sort(n.status.DNSDomains)
		n.mu.Unlock()
	}
}

// TailnetDNSConfig is the tailnet's DNS settings (chain DNS "tailnet"): global nameservers and split-DNS routes.
func (n *Node) TailnetDNSConfig() (global []string, routes map[string][]string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.dnsGlobal, n.dnsRoutes
}

// DialTailnet dials addr (ip:port) through the tailnet if its IP is a tailnet address or in an accepted subnet route
// (never because of an exit node); ok false = it isn't, the caller dials it its own way.
func (n *Node) DialTailnet(ctx context.Context, addr string) (net.Conn, bool, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !n.IsTailnetHost(ap.Addr().String()) {
		return nil, false, nil
	}
	c, err := n.Dial(ctx, ap.Addr().String(), int(ap.Port()))
	return c, true, err
}

// setRouteAll sets the RouteAll pref (whether subnet routes are used). False if that failed.
func (n *Node) setRouteAll(on bool) bool {
	lc, err := n.srv.LocalClient()
	if err == nil {
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: on}, RouteAllSet: true})
		cancel()
	}
	if err != nil && n.cfg.Logf != nil {
		n.cfg.Logf("resproxy: setting RouteAll=%v: %v", on, err)
	}
	return err == nil
}

// subnetRoute filters a peer's primary route: only private unicast networks (RFC 1918, IPv6 ULA), nothing that
// overlaps Tailscale's own ranges or the apps' tunnel and fake-IP ranges (198.18.0.0/15). Exit-node defaults, public
// prefixes (an approved 8.8.8.8/32 or 0.0.0.0/1 would take IP connections around the gate and the proxy), loopback,
// link-local and multicast are refused.
func subnetRoute(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	a := p.Addr()
	if p.Bits() == 0 || !a.IsGlobalUnicast() || a.Is4In6() {
		return false
	}
	for _, r := range []netip.Prefix{cgnat, ula, tunNet} {
		if r.Overlaps(p) {
			return false
		}
	}
	if acceptPublicRoutes {
		return true
	}
	for _, r := range privateNets {
		if r.Bits() <= p.Bits() && r.Contains(a) {
			return true
		}
	}
	return false
}

// acceptPublicRoutes: use subnet routes outside the private ranges. Off: a public route is a tailnet admin's choice
// that would let the tailnet carry internet traffic past the chain.
var acceptPublicRoutes = false

var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

func (n *Node) setError(err error) {
	n.mu.Lock()
	n.status.Error = err.Error()
	n.mu.Unlock()
}

func (n *Node) apply(st *ipnstate.Status) {
	out := Status{State: st.BackendState, AuthURL: st.AuthURL}
	names := map[string]netip.Addr{}
	dns := map[string][]netip.Addr{}
	addrs := map[netip.Addr]bool{}
	var self []netip.Addr
	for _, a := range st.TailscaleIPs {
		out.IPs = append(out.IPs, a.String())
		self = append(self, a)
		addrs[a] = true
	}
	if st.CurrentTailnet != nil {
		out.MagicDNSSuffix = st.CurrentTailnet.MagicDNSSuffix
	}
	if st.Self != nil {
		out.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
		if st.Self.KeyExpiry != nil {
			out.KeyExpiry = st.Self.KeyExpiry.UnixMilli()
		}
		addNames(dns, out.DNSName, self, true)
	}
	n.mu.Lock()
	accept := n.acceptRoutes
	n.mu.Unlock()
	suffix := strings.TrimSuffix(strings.ToLower(out.MagicDNSSuffix), ".")
	// Short names only for devices under this tailnet's own MagicDNS suffix (not ones shared in from other tailnets:
	// an own "nas" must not lose its name to someone else's), in a fixed order.
	short := func(full string, sharee bool) bool {
		if sharee {
			return false
		}
		return suffix == "" || strings.HasSuffix(full, "."+suffix)
	}
	peers := make([]*ipnstate.PeerStatus, 0, len(st.Peer))
	for _, p := range st.Peer {
		peers = append(peers, p)
	}
	slices.SortFunc(peers, func(a, b *ipnstate.PeerStatus) int {
		if c := strings.Compare(strings.ToLower(a.DNSName), strings.ToLower(b.DNSName)); c != 0 {
			return c
		}
		return strings.Compare(string(a.ID), string(b.ID))
	})
	var routes []netip.Prefix
	var peerRoutes []peerRoute
	for _, p := range peers {
		peer := Peer{HostName: p.HostName, DNSName: strings.TrimSuffix(p.DNSName, "."), Online: p.Online, OS: p.OS,
			Mullvad: p.Location != nil}
		if accept && p.PrimaryRoutes != nil {
			for _, r := range p.PrimaryRoutes.All() {
				if subnetRoute(r) {
					routes = append(routes, r.Masked())
					peer.Routes = append(peer.Routes, r.Masked().String())
				}
			}
		}
		if p.AllowedIPs != nil && p.AllowedIPs.Len() > 0 {
			peerRoutes = append(peerRoutes, peerRoute{id: string(p.ID), allowed: p.AllowedIPs.AsSlice()})
		}
		for _, a := range p.TailscaleIPs {
			peer.IPs = append(peer.IPs, a.String())
			addrs[a] = true
		}
		out.Peers = append(out.Peers, peer)
		if len(p.TailscaleIPs) == 0 || peer.DNSName == "" {
			continue
		}
		full := strings.ToLower(peer.DNSName)
		allowShort := short(full, p.ShareeNode)
		addNames(dns, peer.DNSName, p.TailscaleIPs, allowShort)
		ip := pickIP(p.TailscaleIPs)
		names[full] = ip
		if s, _, ok := strings.Cut(full, "."); ok && allowShort {
			if _, taken := names[s]; !taken {
				names[s] = ip
			}
		}
	}
	slices.SortFunc(out.Peers, func(a, b Peer) int { return strings.Compare(a.DNSName, b.DNSName) })
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	routes = slices.Compact(routes)
	for _, r := range routes {
		out.Routes = append(out.Routes, r.String())
	}
	n.mu.Lock()
	out.SocksPort = 0
	if n.socks != nil {
		out.SocksPort = n.socks.Addr().(*net.TCPAddr).Port
	}
	out.DNSServers, out.DNSDomains = n.status.DNSServers, n.status.DNSDomains // refresh() fills them in after this
	n.status, n.names, n.dns, n.addrs, n.self, n.routes, n.updated = out, names, dns, addrs, self, routes, time.Now()
	n.peerRoutes = peerRoutes
	n.mu.Unlock()
}

// addNames maps a device's full MagicDNS name and, with allowShort, its short name (unless another device has it) to
// its IPs.
func addNames(dns map[string][]netip.Addr, dnsName string, ips []netip.Addr, allowShort bool) {
	full := strings.ToLower(dnsName)
	if full == "" || len(ips) == 0 {
		return
	}
	dns[full] = ips
	if short, _, ok := strings.Cut(full, "."); ok && allowShort {
		if _, taken := dns[short]; !taken {
			dns[short] = ips
		}
	}
}

// pickIP prefers IPv4: the relay and most apps on the phone speak IPv4 to the tunnel.
func pickIP(ips []netip.Addr) netip.Addr {
	for _, a := range ips {
		if a.Is4() {
			return a
		}
	}
	return ips[0]
}

// Status returns the last known status.
func (n *Node) Status() Status {
	s := n.status0()
	// Live, not from the last refresh: waiting for an exit node polls this (it was ready only at the next 15 s refresh).
	s.ExitNode = n.ExitNodeID()
	s.ExitReady = s.ExitNode != "" && n.exitRouted(exitProbe.Addr())
	return s
}

func (n *Node) status0() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.status
	// Empty lists as [], not null: the app's JSON decoder wants lists.
	s.Peers = append([]Peer{}, s.Peers...)
	s.IPs = append([]string{}, s.IPs...)
	s.Routes = append([]string{}, s.Routes...)
	s.DNSServers = append([]string{}, s.DNSServers...)
	s.DNSDomains = append([]string{}, s.DNSDomains...)
	for i := range s.Peers {
		s.Peers[i].IPs = append([]string{}, s.Peers[i].IPs...)
		s.Peers[i].Routes = append([]string{}, s.Peers[i].Routes...)
	}
	s.InboundConns = n.inbound.get()
	s.OutboundConns = n.outbound.get()
	s.Inbox = n.shares.count()
	s.Pushes = n.pushCount()
	s.AcceptingPushes = n.pushAccepting()
	s.DialFails, s.DialError, s.DialFailingAt, s.DialFailTargets = n.worstDials()
	return s
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	ula   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	// tunNet holds the apps' tunnel addresses and hev's fake-IP DNS (Android 198.18.0.0/24 + 198.19/16, iOS the same).
	tunNet = netip.MustParsePrefix("198.18.0.0/15")
)

// routedLocked reports whether ip is inside an accepted subnet route. n.mu held.
func (n *Node) routedLocked(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, r := range n.routes {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// InTailnetRange reports whether ip is in Tailscale's address ranges (CGNAT 100.64/10 or its IPv6 ULA).
func InTailnetRange(ip netip.Addr) bool {
	ip = ip.Unmap()
	return cgnat.Contains(ip) || ula.Contains(ip)
}

// IsTailnetHost reports whether host (an IP literal or a name) belongs to the tailnet: Tailscale's address ranges,
// names under the tailnet's MagicDNS suffix, and bare names of peers.
func (n *Node) IsTailnetHost(host string) bool {
	h := normHost(host)
	n.mu.Lock()
	defer n.mu.Unlock()
	if ip, err := netip.ParseAddr(h); err == nil {
		return InTailnetRange(ip) || n.routedLocked(ip)
	}
	if _, ok := n.names[h]; ok {
		return true
	}
	suf := strings.ToLower(n.status.MagicDNSSuffix)
	return suf != "" && strings.HasSuffix(h, "."+suf)
}

// Names is the MagicDNS suffix and the devices' short names (for refusing them while the node is down).
func (n *Node) Names() (suffix string, short []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for name := range n.names {
		if !strings.Contains(name, ".") {
			short = append(short, name)
		}
	}
	slices.Sort(short)
	return n.status.MagicDNSSuffix, short
}

// Lookup answers DNS for the tailnet-only VPN: ok=false for names that aren't the tailnet's (the app asks the network's
// resolver). A name under the MagicDNS suffix that no device has is ok with no addresses (NXDOMAIN).
func (n *Node) Lookup(name string) (ips []netip.Addr, ok bool) {
	h := normHost(name)
	n.mu.Lock()
	defer n.mu.Unlock()
	if ips, ok := n.dns[h]; ok {
		return ips, true
	}
	suf := strings.ToLower(n.status.MagicDNSSuffix)
	return nil, suf != "" && (h == suf || strings.HasSuffix(h, "."+suf))
}

// resolve maps a tailnet target to a peer's (or our own) IP; ok=false for anything that isn't a known tailnet host.
func (n *Node) resolve(host string) (netip.Addr, bool) {
	h := normHost(host)
	n.mu.Lock()
	defer n.mu.Unlock()
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return ip, n.addrs[ip] || n.routedLocked(ip)
	}
	ip, ok := n.names[h]
	return ip, ok
}

// redactAuthURL wraps a logger so login URLs never reach it (tsnet's "go to: https://login…", controlclient's
// "authURL=…"): whoever has the URL can attach this device to their own account.
func redactAuthURL(logf func(string, ...any)) func(string, ...any) {
	return func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		if strings.Contains(line, "://") && (strings.Contains(line, "go to:") || strings.Contains(strings.ToLower(line), "authurl") ||
			strings.Contains(line, "visit")) {
			line = urlPattern.ReplaceAllString(line, "<login URL>")
		}
		logf("%s", line)
	}
}

var urlPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

// dialPeer is the SOCKS5 front's dialer: tailnet peers only.
// dialFront is dialPeer for the SOCKS5 front: tailscale's server gives a dial 5 s, too short for a device first reached
// over DERP or behind a subnet router; dialPeer has its own limit.
func (n *Node) dialFront(ctx context.Context, network, addr string) (net.Conn, error) {
	return n.dialPeer(context.WithoutCancel(ctx), network, addr)
}

func (n *Node) dialPeer(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, errors.New("tailnet: TCP only")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	ip, ok := n.resolve(host)
	if !ok {
		// A peer added since the last poll: refresh before refusing (shared by concurrent dials, at most once a
		// second, and not for an address while the netmap is fresh: any app can make these dials).
		if n.staleFor(host) {
			n.refreshOnDemand()
		}
		if ip, ok = n.resolve(host); !ok {
			return nil, fmt.Errorf("tailnet: %s is not a device in the tailnet", host)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	target := netip.AddrPortFrom(ip, uint16(port))
	c, err := n.netstackDial(ctx, target)
	if errors.Is(err, errNotRouted) {
		n.dialDone(ip, err)
		return nil, err
	}
	if err == nil {
		n.outbound.add()
	} else if ctx.Err() == context.Canceled && errors.Is(err, context.Canceled) {
		// The app gave up first: says nothing about the node.
		return nil, err
	} else if refusedByPeer(err) {
		// The device answered (its port is closed): the node's paths work.
		n.dialDone(ip, nil)
		return nil, err
	}
	n.dialDone(ip, err)
	return c, err
}

// staleFor: a refresh could still make host known. Not for an address when the peer table is a few seconds old.
func (n *Node) staleFor(host string) bool {
	if _, err := netip.ParseAddr(normHost(host)); err != nil {
		return true
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.status.Peers) == 0 || time.Since(n.updated) > 3*time.Second
}

// refreshOnDemand refreshes for a dial: one at a time, at most once a second (dials waiting meanwhile share it).
func (n *Node) refreshOnDemand() {
	n.refreshMu.Lock()
	defer n.refreshMu.Unlock()
	if time.Since(n.demandAt) < time.Second {
		return
	}
	n.refresh()
	n.demandAt = time.Now()
}

var errNotRouted = errors.New("tailnet: no device routes this address right now")

// netstackDial dials target through tsnet's netstack only, and only when tsnet sends the address to a peer. Never
// srv.Dial: for an address no peer routes (a device removed since the last refresh, a route withdrawn) it falls back
// to a plain OS socket, out of the app past the proxy and its gate.
func (n *Node) netstackDial(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	sys := n.srv.Sys()
	if sys == nil {
		return nil, errors.New("tailnet is not running")
	}
	d, ok := sys.Dialer.GetOK()
	if !ok || d == nil || d.NetstackDialTCP == nil || d.UseNetstackForIP == nil {
		return nil, errors.New("tailnet is not running")
	}
	if !d.UseNetstackForIP(target.Addr()) {
		return nil, fmt.Errorf("%w (%s)", errNotRouted, target.Addr())
	}
	return d.NetstackDialTCP(ctx, target)
}

// refusedByPeer: the far end answered the dial (refused or reset it), so the path to it works.
func refusedByPeer(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		switch op.Err.Error() {
		case "connection was refused", "connection reset by peer":
			return true
		}
	}
	return false
}

// inboundHandler accepts TCP to this node's tailnet IPs and hands it to a local listener.
func (n *Node) inboundHandler(src, dst netip.AddrPort) (func(net.Conn), bool) {
	n.mu.Lock()
	mine := slices.Contains(n.self, dst.Addr())
	n.mu.Unlock()
	if !mine {
		// Before the first poll our IPs aren't known yet; ask tsnet.
		v4, v6 := n.srv.TailscaleIPs()
		mine = dst.Addr() == v4 || dst.Addr() == v6
	}
	if !mine {
		return nil, true // reject
	}
	// While the RPC is on, its port is reserved even if the listener couldn't start; off, 8443 forwards as any port.
	if dst.Port() == control.Port && n.controlWanted.Load() {
		return nil, true
	}
	target := n.localTarget(int(dst.Port()))
	if target == "" {
		return nil, true
	}
	// tsnet calls this with its own lock held: dial in the handler, not here. A local address that isn't up (the TUN
	// between reconnects) would otherwise stall every tailnet flow for the dial timeout. A closed port is then
	// accept-then-close instead of a reset.
	n.inbound.add()
	return func(c net.Conn) {
		local, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			c.Close()
			return
		}
		pipe(c, local)
	}, true
}

// localTarget is where an inbound connection to port goes, or "" to refuse it.
func (n *Node) localTarget(port int) string {
	if slices.Contains(n.cfg.LoopbackPorts, port) {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	if n.cfg.LocalAddr != "" {
		return net.JoinHostPort(n.cfg.LocalAddr, strconv.Itoa(port))
	}
	return ""
}

func pipe(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); closeWrite(a); done <- struct{}{} }()
	go func() { io.Copy(b, a); closeWrite(b); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// ControlLocations publishes the active provider's location catalog to the RPC listener, now or when it starts.
func (n *Node) ControlLocations(catalog string) {
	if len(catalog) > control.MaxLocationsBytes {
		return
	}
	n.controlMu.Lock()
	defer n.controlMu.Unlock()
	n.controlLocations = catalog
	if n.control != nil {
		n.control.SetLocations(catalog)
	}
}

// ControlExchange is called only by the in-process Android controller.
func (n *Node) ControlExchange(snapshot, id, result string) string {
	n.controlMu.Lock()
	defer n.controlMu.Unlock()
	if n.control == nil {
		return ""
	}
	n.control.Update(snapshot, id, result)
	return n.control.Next()
}
