//go:build ios

package main

// The iOS tunnel's tailnet node (tsnet via internal/tailnet), the counterpart of Android's tailnet.go JNI surface.
// Only the iOS build links tailscale; the Chrome helper stays small. Commands (ResProxyCall):
//
//	tailnetStart {dir, hostname, authKey, controlUrl, stateKey}  start (or restart) the node
//	tailnetStop {keepRoute}  stop it; keepRoute: the tailnet stays on, so tailnet addresses keep failing fast
//	tailnetLogout            remove this device from the tailnet and stop
//	tailnetStatus            {running, state, authUrl, ips, dnsName, magicDnsSuffix, keyExpiry, peers, error, …}
//	tailnetLookup {name}     DNS for the tailnet-only tunnel: {match, ips}
//	tailnetIsHost {host}     {match}
//	tailnetNetworkChanged    {iface, inject}: the path monitor's interface; inject = re-check paths now (a switch)
//	tailnetLog               the node's last log lines (diagnostics)
//	tailnetExitNodes         {nodes: [ExitNode]} devices that can be the exit node (own devices, Mullvad's)
//	tailnetPingExit          {ms} round trip to the exit node
//	tailnetExitDebug         {text} one line on what the node sees of its exit node (diagnostics)
//	tailnetSetExit {node}      use that exit node ("" = none): this node's own pref, nothing in the tailnet changes
//	tailnetAcceptPushes {until, name, platform}  open (until unix ms) or close (0) the config-push window
//	tailnetTakePushes / tailnetPushTargets / tailnetSendPush {peer, data}  config push (shared/FORMAT.md)
//	tailnetSendShare {peer, text}  send a resproxy://chain link to one of the user's devices (Android takes them)
//	tailnetNames {suffix, names}  the saved MagicDNS suffix and device names, refused while the node is down (tailnet.go)
//
// No inbound: iOS apps rarely listen and are suspended in the background, so peers' connections to this device are
// refused (the node still answers ping).

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"resproxy/wgbridge/internal/chain"
	"resproxy/wgbridge/internal/tailnet"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
)

// tsLife serialises start / stop / logout; tsMu only guards the pointer, so the relay's per-connection lookups never
// wait for a node starting or logging out.
var (
	tsLife sync.Mutex
	tsMu   sync.Mutex
	tsNode *tailnet.Node
)

// dnsForwarder: the tailnet's nameservers for the light tunnel's DNS (keeps DoH connections between queries).
var dnsForwarder = chain.NewDNSForwarder(nodeExit{}, nil, true)

// publicDNS answers what the tailnet's DNS can't (light Direct must never lose DNS). Not the system's resolver: in the
// light tunnel that is this relay itself.
var publicDNS = chain.NewPublicDNS(nil)

func currentNode() *tailnet.Node {
	tsMu.Lock()
	defer tsMu.Unlock()
	return tsNode
}

func takeNode() *tailnet.Node {
	tsMu.Lock()
	defer tsMu.Unlock()
	n := tsNode
	tsNode = nil
	return n
}

// nodeExit is the chain engine's exit-node dialer: always the node running now (settings restarts and the dial
// watchdog replace it), failing while there is none.
type nodeExit struct{}

func (nodeExit) DialExit(ctx context.Context, node, network, addr string) (net.Conn, error) {
	n := currentNode()
	if n == nil {
		return nil, errors.New("tailnet is not running")
	}
	return n.DialExit(ctx, node, network, addr)
}

// TailnetDNSConfig / DialTailnet: the tailnet's DNS settings for chain DNS "tailnet" (chain.TailnetDNS).
func (nodeExit) TailnetDNSConfig() ([]string, map[string][]string) {
	if n := currentNode(); n != nil {
		return n.TailnetDNSConfig()
	}
	return nil, nil
}

func (nodeExit) DialTailnet(ctx context.Context, addr string) (net.Conn, bool, error) {
	if n := currentNode(); n != nil {
		return n.DialTailnet(ctx, addr)
	}
	return nil, false, nil
}

type nodeRouter struct{ n *tailnet.Node }

func (r nodeRouter) matches(host string) bool { return r.n.IsTailnetHost(host) }

func (r nodeRouter) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	c, err := r.n.Dial(ctx, host, port)
	if err != nil {
		return nil, &refusedError{Msg: err.Error()}
	}
	return c, nil
}

// tsLog keeps the node's last lines for Settings → Diagnostics (tsnet is chatty; nothing leaves the device).
var tsLog = &ringLog{max: 300}

type ringLog struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func (r *ringLog) logf(format string, args ...any) {
	line := time.Now().UTC().Format("15:04:05.000 ") + strings.TrimRight(fmt.Sprintf(format, args...), "\n")
	if len(line) > 400 {
		line = line[:400]
	}
	r.mu.Lock()
	r.lines = append(r.lines, line)
	if len(r.lines) > r.max {
		r.lines = append([]string(nil), r.lines[len(r.lines)-r.max/2:]...)
	}
	r.mu.Unlock()
}

func (r *ringLog) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}

func init() {
	// The extension's own sockets never go through its tunnel. Binding them to the "default route" interface could
	// pick the tunnel's own utun (it is the default route while the proxy runs) and loop tailnet traffic into it.
	netns.SetDisableBindConnToInterface(tsLog.logf, true)

	extraCmds["tailnetStart"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Dir          string `json:"dir"`
			Hostname     string `json:"hostname"`
			AuthKey      string `json:"authKey"`
			ControlURL   string `json:"controlUrl"`
			StateKey     string `json:"stateKey"`
			AcceptRoutes bool   `json:"acceptRoutes"`
			ExitNode     string `json:"exitNode"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err
		}
		key, err := hex.DecodeString(a.StateKey)
		if err != nil || len(key) != 32 {
			return nil, errors.New("invalid state key")
		}
		tsLife.Lock()
		defer tsLife.Unlock()
		if old := takeNode(); old != nil {
			st.tsNames.set(old.Names())
			old.Close()
		}
		// Until the new node runs, tailnet addresses and names fail fast instead of reaching the proxy.
		st.setTailnet(st.tailnetDown())
		n, err := tailnet.Start(tailnet.Config{
			Dir: a.Dir, Hostname: a.Hostname, AuthKey: a.AuthKey, ControlURL: a.ControlURL, StateKey: key,
			AcceptRoutes: a.AcceptRoutes, NoSocks: true, Logf: tsLog.logf, ExitNode: a.ExitNode,
			// Exit-node traffic rides tsnet's netstack: the same caps as the WireGuard chain's (memory limit).
			NetstackSend: chain.NetstackLimits.Send, NetstackRecv: chain.NetstackLimits.Recv,
		})
		if err != nil {
			return nil, err
		}
		tsMu.Lock()
		tsNode = n
		tsMu.Unlock()
		st.setTailnet(nodeRouter{n})
		return nil, nil
	}
	extraCmds["tailnetStop"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			KeepRoute bool `json:"keepRoute"`
		}
		json.Unmarshal(req.Raw, &a)
		tsLife.Lock()
		defer tsLife.Unlock()
		n := takeNode()
		if n != nil {
			st.tsNames.set(n.Names())
		}
		if a.KeepRoute {
			st.setTailnet(st.tailnetDown())
		} else {
			st.setTailnet(nil)
		}
		st.ts.closeAll()
		if n != nil {
			n.Close()
		}
		return nil, nil
	}
	extraCmds["tailnetLogout"] = func(st *state, req request) (map[string]any, error) {
		tsLife.Lock()
		defer tsLife.Unlock()
		st.setTailnet(nil)
		st.ts.closeAll()
		n := takeNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		return nil, n.Logout()
	}
	extraCmds["tailnetStatus"] = func(st *state, req request) (map[string]any, error) {
		n := currentNode()
		if n == nil {
			return map[string]any{"running": false}, nil
		}
		st.tsNames.set(n.Names())
		b, _ := json.Marshal(n.Status())
		out := map[string]any{}
		json.Unmarshal(b, &out)
		out["running"] = true
		out["up"] = st.ts.up.Load()
		out["down"] = st.ts.down.Load()
		return out, nil
	}
	extraCmds["tailnetLookup"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Name string `json:"name"`
		}
		json.Unmarshal(req.Raw, &a)
		n := currentNode()
		if n == nil {
			return map[string]any{"match": false}, nil
		}
		ips, ok := n.Lookup(a.Name)
		out := []string{}
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return map[string]any{"match": ok, "ips": out}, nil
	}
	extraCmds["tailnetIsHost"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Host string `json:"host"`
		}
		json.Unmarshal(req.Raw, &a)
		return map[string]any{"match": st.tailnetRoute(a.Host) != nil}, nil
	}
	// localDns {on}: the light Direct tunnel with DNS "tailnet": answer apps' DNS (localdns.go) from the node and the
	// tailnet's nameservers, asked directly.
	extraCmds["localDns"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			On bool `json:"on"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err
		}
		if !a.On {
			st.setDNS(nil)
			return nil, nil
		}
		st.dnsN.Store(0)
		st.dnsFail.Store(0)
		st.dnsPublic.Store(0)
		st.dnsErr.Store(nil)
		st.setDNS(func(q []byte) []byte {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			st.dnsN.Add(1)
			resp, err := tailnet.AnswerDNS(ctx, currentNode(), dnsForwarder, q)
			if err != nil {
				// No tailnet DNS yet (node starting, no netmap) or its servers failed: ask 1.1.1.1 / 8.8.8.8.
				if !errors.Is(err, chain.ErrNoDNSServer) {
					e := err.Error()
					st.dnsErr.Store(&e)
				}
				st.dnsPublic.Add(1)
				if r, perr := publicDNS.Exchange(ctx, q); perr == nil {
					return r
				} else if errors.Is(err, chain.ErrNoDNSServer) {
					e := "1.1.1.1 / 8.8.8.8: " + perr.Error()
					st.dnsErr.Store(&e)
				}
				st.dnsFail.Add(1)
				return tailnet.ServFail(q)
			}
			return resp
		})
		return nil, nil
	}
	extraCmds["tailnetNetworkChanged"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Iface  string `json:"iface"`
			Inject bool   `json:"inject"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err
		}
		// Inside a packet tunnel the routing table's default route is our own utun, and the extension's delegate
		// interface stays the one it started on: tailscale never sees Wi-Fi ↔ cellular switches as major changes, so
		// magicsock kept its old socket and endpoints for minutes (dials to subnet routes timed out after a switch
		// until the node restarted). Tailscale's own app tells netmon the path monitor's interface the same way.
		if a.Iface != "" {
			netmon.UpdateLastKnownDefaultRouteInterface(a.Iface)
		}
		if n := currentNode(); n != nil && a.Inject {
			n.NetworkChanged()
		}
		if a.Inject {
			// The light tunnel's DoH connections went with the old network: queries would wait on them.
			dnsForwarder.CloseIdle()
		}
		return nil, nil
	}
	extraCmds["tailnetExitNodes"] = func(st *state, req request) (map[string]any, error) {
		n := currentNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		nodes, err := n.ExitNodes(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"nodes": nodes}, nil
	}
	extraCmds["tailnetSetExit"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			ID string `json:"node"` // not "id": that is the request's own (it arrived as 0 and cleared the exit node)
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err
		}
		n := currentNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		return nil, n.SetExitNode(a.ID)
	}
	extraCmds["tailnetSendShare"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Peer string `json:"peer"`
			Text string `json:"text"`
		}
		json.Unmarshal(req.Raw, &a)
		n := currentNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		return nil, n.SendShare(context.Background(), a.Peer, a.Text)
	}
	// Config push (shared/FORMAT.md → Config push). The payload holds secrets: never log it.
	extraCmds["tailnetAcceptPushes"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Until    int64  `json:"until"`
			Name     string `json:"name"`
			Platform string `json:"platform"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err
		}
		n := currentNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		var until time.Time
		if a.Until > 0 {
			until = time.UnixMilli(a.Until)
		}
		return nil, n.AcceptPushes(until, a.Name, a.Platform)
	}
	extraCmds["tailnetTakePushes"] = func(st *state, req request) (map[string]any, error) {
		n := currentNode()
		if n == nil {
			return map[string]any{"pushes": []tailnet.Push{}}, nil
		}
		return map[string]any{"pushes": n.TakePushes()}, nil
	}
	extraCmds["tailnetPushTargets"] = func(st *state, req request) (map[string]any, error) {
		n := currentNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		t := n.FindPushTargets(ctx)
		if t == nil {
			t = []tailnet.PushTarget{}
		}
		return map[string]any{"targets": t}, nil
	}
	extraCmds["tailnetSendPush"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Peer string `json:"peer"`
			Data string `json:"data"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err
		}
		n := currentNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		return nil, n.SendPush(context.Background(), a.Peer, a.Data)
	}
	extraCmds["tailnetPingExit"] = func(st *state, req request) (map[string]any, error) {
		n := currentNode()
		if n == nil {
			return nil, errors.New("tailnet is not running")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ms, err := n.PingExit(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ms": ms}, nil
	}
	extraCmds["tailnetExitDebug"] = func(st *state, req request) (map[string]any, error) {
		n := currentNode()
		if n == nil {
			return map[string]any{"text": "tailnet is not running"}, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return map[string]any{"text": n.ExitDebug(ctx)}, nil
	}
	extraCmds["tailnetLog"] = func(st *state, req request) (map[string]any, error) {
		return map[string]any{"text": tsLog.text()}, nil
	}
}
