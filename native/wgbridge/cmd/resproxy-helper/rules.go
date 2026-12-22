package main

// Site rules (shared/FORMAT.md → Rules), iOS relay: apps' connections whose target matches a rule go DIRECT (this
// device's own connection), are refused (BLOCK) or go through another saved chain. Decided after tailnet targets
// and before the default chain's gate:
//
//   - A rule chain has its own chain, gate (closed until the tunnel checked its exit IP) and connections. Its traffic
//     never falls back to the default chain: while the chain isn't built, or its gate is closed, it is refused.
//   - DIRECT and rule-chain traffic are counted apart (rulesUp / rulesDown): not proxy usage, not the default chain's
//     health, and the default chain's rotations and gate don't drop it.
//   - Domains match the name apps asked for (subdomains included); IPs / CIDRs only targets given as IP addresses.
//
// Commands: rules {rules: [{match, target}]}, ruleChain {chain, hops, dns, shareVpn}, ruleChainStop {chain},
// ruleGate {chain, open}, fetch {chain} (through a rule chain, ungated: the tunnel's checks).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resproxy/wgbridge/internal/chain"
)

const (
	ruleDirect = "DIRECT"
	ruleBlock  = "BLOCK"
	// ruleDefault: the default chain (a rule naming the active chain); stops the search like any match.
	ruleDefault = "DEFAULT"
)

type compiledRule struct {
	domains  []string
	prefixes []netip.Prefix
	target   string // DIRECT, BLOCK or a chain id
}

// result: what matchRule returns for this rule ("" for the default chain).
func (r compiledRule) result() string {
	if r.target == ruleDefault {
		return ""
	}
	return r.target
}

type ruleChain struct {
	id   string
	ch   *chain.Chain
	gate *gate
	// conns: apps' connections through this chain and their upstreams (dropped when its gate closes or it is rebuilt).
	conns sync.Map
}

func (rc *ruleChain) closeConns() {
	rc.conns.Range(func(k, _ any) bool {
		k.(net.Conn).Close()
		rc.conns.Delete(k)
		return true
	})
}

// ruleState lives in state (rules field).
type ruleState struct {
	mu     sync.Mutex
	rules  []compiledRule
	chains map[string]*ruleChain
	// skipped: entries (and target-less rules) of the last rules command that couldn't be used ("rulesSkipped").
	skipped int
	// Bytes of DIRECT and rule-chain traffic (in hev's totals, but not the default chain's usage).
	up, down atomic.Int64
	direct   sync.Map // DIRECT connections → their host (kept apart, never dropped by the default chain)
}

// compileRules turns the app's rules into the matcher's. Entries it can't use (see normalizeMatch) and rules without a
// target are skipped and counted, never the whole table: one bad entry used to switch every rule off.
func compileRules(in []struct {
	Match  []string `json:"match"`
	Target string   `json:"target"`
}) (out []compiledRule, skipped int) {
	for _, r := range in {
		if r.Target == "" {
			skipped++
			continue
		}
		cr := compiledRule{target: r.Target}
		for _, raw := range r.Match {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			m, ok := normalizeMatch(raw)
			if !ok {
				skipped++
				continue
			}
			if strings.Contains(m, "/") {
				p, _ := netip.ParsePrefix(m)
				cr.prefixes = append(cr.prefixes, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p.Addr())).Masked())
			} else if a, err := netip.ParseAddr(m); err == nil {
				cr.prefixes = append(cr.prefixes, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			} else {
				cr.domains = append(cr.domains, m)
			}
		}
		out = append(out, cr)
	}
	return out, skipped
}

// unmapBits: an IPv4-mapped IPv6 prefix (::ffff:10.0.0.0/104) counts 96 bits fewer once unmapped.
func unmapBits(a netip.Addr) int {
	if a.Is4In6() {
		return 96
	}
	return 0
}

// normalizeMatch is shared/FORMAT.md → Rules (vector rules.json → normalize): a typed entry → the stored one, ok=false
// = drop it. The apps normalise in the editor and the plan; the relay does it again so it never trusts them.
func normalizeMatch(in string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(in))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	// [v6] or [v6]:port
	if strings.HasPrefix(s, "[") {
		if j := strings.Index(s, "]"); j > 0 {
			if a, err := netip.ParseAddr(s[1:j]); err == nil && a.Is6() {
				return a.String(), true
			}
		}
		return "", false
	}
	// ip/prefix: a CIDR when the prefix length is valid, dropped when it isn't.
	if i := strings.Index(s, "/"); i >= 0 {
		head, tail := s[:i], s[i+1:]
		if a, err := netip.ParseAddr(head); err == nil && tail != "" && strings.Trim(tail, "0123456789") == "" {
			p, err := netip.ParsePrefix(head + "/" + tail)
			if err != nil {
				return "", false
			}
			return netip.PrefixFrom(a, p.Bits()).String(), true
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is6() {
		return a.String(), true // a bare IPv6 address: its colons aren't a port
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && strings.Count(s, ":") == 1 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), true
	}
	if !validRuleName(s) {
		return "", false
	}
	return s, true
}

// validRuleName: ASCII labels (a-z 0-9 - _), 1–63 characters, not starting or ending with "-", and not all digits
// (999.1.1.1 isn't an address and isn't a name).
func validRuleName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	numeric := true
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c == '-', c == '_':
				numeric = false
			default:
				return false
			}
		}
	}
	return !numeric
}

// matchRule returns the first matching rule's target, or "" (no rule, or a DEFAULT rule: the default chain).
func (s *state) matchRule(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	ip, ipErr := netip.ParseAddr(h)
	s.rules.mu.Lock()
	defer s.rules.mu.Unlock()
	for _, r := range s.rules.rules {
		if ipErr == nil {
			for _, p := range r.prefixes {
				if p.Contains(ip.Unmap()) {
					return r.result()
				}
			}
			continue
		}
		for _, d := range r.domains {
			if h == d || strings.HasSuffix(h, "."+d) {
				return r.result()
			}
		}
	}
	return ""
}

func (s *state) ruleChainFor(id string) *ruleChain {
	s.rules.mu.Lock()
	defer s.rules.mu.Unlock()
	return s.rules.chains[id]
}

// serveRule relays one app connection the way its rule says. The SOCKS request is read; nothing was answered yet.
func (s *state) serveRule(c net.Conn, br *bufio.Reader, target, host string, port int) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	switch target {
	case ruleBlock:
		socksReply(c, 2) // not allowed by ruleset
		return
	case ruleDirect:
		s.rules.direct.Store(c, host)
		defer s.rules.direct.Delete(c)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		up, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		cancel()
		if err != nil {
			socksReply(c, 5)
			return
		}
		defer up.Close()
		s.rules.direct.Store(up, host)
		defer s.rules.direct.Delete(up)
		if s.matchRule(host) != ruleDirect {
			socksReply(c, 2) // the rule went away while we were dialling
			return
		}
		s.relayRule(c, br, up)
		return
	}
	rc := s.ruleChainFor(target)
	if rc == nil {
		// The chain isn't built (yet, or it can't be): refuse, never the default chain.
		socksReply(c, 2)
		return
	}
	rc.conns.Store(c, host)
	defer rc.conns.Delete(c)
	if !rc.gate.wait(gateHold) {
		socksReply(c, 2)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := rc.ch.Dial(ctx, addr)
	cancel()
	if err != nil {
		var refused *refusedError
		if errors.As(err, &refused) {
			socksReply(c, 5)
		} else {
			socksReply(c, 1)
		}
		return
	}
	rc.conns.Store(up, host)
	defer func() { rc.conns.Delete(up); up.Close() }()
	if !rc.gate.isOpen() || s.ruleChainFor(target) != rc || s.matchRule(host) != target {
		socksReply(c, 2)
		return
	}
	s.relayRule(c, br, up)
}

func (s *state) relayRule(c net.Conn, br *bufio.Reader, up net.Conn) {
	c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeCounted(c, br, up, &s.rules.up, &s.rules.down)
}

// startRuleChain (re)builds rule chain id; its gate starts closed. shareVpn: use the default chain's WireGuard tunnel
// (same VPN; a second device with the same key on the same server would keep taking the session from the first).
func (s *state) startRuleChain(id string, spec chain.Spec, shareVpn bool) error {
	if id == "" || id == ruleDirect || id == ruleBlock || id == ruleDefault {
		return errors.New("bad chain id")
	}
	// Under the lifecycle lock: a shared VPN must be the default chain's running one, not one being replaced.
	s.life.Lock()
	defer s.life.Unlock()
	s.stopRuleChain(id)
	s.mu.Lock()
	env := chain.Env{Exit: s.exit}
	if shareVpn {
		if s.ch == nil || s.ch.WG() == nil {
			s.mu.Unlock()
			return errors.New("the default chain's VPN isn't running")
		}
		env.SharedWG = s.ch.WG()
	}
	s.mu.Unlock()
	ch, err := chain.Build(spec, env)
	if err != nil {
		return err
	}
	rc := &ruleChain{id: id, ch: ch, gate: newGate(false)}
	s.rules.mu.Lock()
	if s.rules.chains == nil {
		s.rules.chains = map[string]*ruleChain{}
	}
	s.rules.chains[id] = rc
	s.rules.mu.Unlock()
	return nil
}

func (s *state) stopRuleChain(id string) {
	s.rules.mu.Lock()
	rc := s.rules.chains[id]
	delete(s.rules.chains, id)
	s.rules.mu.Unlock()
	if rc != nil {
		rc.gate.set(false)
		rc.closeConns()
		rc.ch.Close()
	}
}

func (s *state) stopRules() {
	s.rules.mu.Lock()
	ids := make([]string, 0, len(s.rules.chains))
	for id := range s.rules.chains {
		ids = append(ids, id)
	}
	s.rules.rules = nil
	s.rules.skipped = 0
	s.rules.mu.Unlock()
	for _, id := range ids {
		s.stopRuleChain(id)
	}
	s.rules.direct.Range(func(k, _ any) bool {
		k.(net.Conn).Close()
		s.rules.direct.Delete(k)
		return true
	})
}

// dropRerouted closes rule connections whose site the rules now send another way: a site taken off DIRECT kept using
// the real IP for as long as its connection stayed open.
func (s *state) dropRerouted() {
	drop := func(conns *sync.Map, target string) {
		conns.Range(func(k, host any) bool {
			if s.matchRule(host.(string)) != target {
				k.(net.Conn).Close()
				conns.Delete(k)
			}
			return true
		})
	}
	drop(&s.rules.direct, ruleDirect)
	s.rules.mu.Lock()
	chains := make([]*ruleChain, 0, len(s.rules.chains))
	for _, rc := range s.rules.chains {
		chains = append(chains, rc)
	}
	s.rules.mu.Unlock()
	for _, rc := range chains {
		drop(&rc.conns, rc.id)
	}
}

func (s *state) ruleClient(id string) (*ruleChain, error) {
	rc := s.ruleChainFor(id)
	if rc == nil {
		return nil, fmt.Errorf("chain %s is not running", id)
	}
	return rc, nil
}

func (s *state) ruleCommand(req request) (map[string]any, error, bool) {
	switch req.Cmd {
	case "rules":
		var a struct {
			Rules []struct {
				Match  []string `json:"match"`
				Target string   `json:"target"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err, true
		}
		rs, skipped := compileRules(a.Rules)
		s.rules.mu.Lock()
		s.rules.rules = rs
		s.rules.skipped = skipped
		s.rules.mu.Unlock()
		s.dropRerouted()
		return map[string]any{"skipped": skipped}, nil, true
	case "ruleChain":
		var a struct {
			ID       string `json:"chain"` // not "id": that is the request's own
			ShareVPN bool   `json:"shareVpn"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err, true
		}
		spec, err := chain.ParseSpec(req.Raw)
		if err != nil {
			return nil, err, true
		}
		return nil, s.startRuleChain(a.ID, spec, a.ShareVPN), true
	case "ruleChainStop":
		var a struct {
			ID string `json:"chain"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err, true
		}
		if a.ID == "" {
			s.stopRules()
		} else {
			s.stopRuleChain(a.ID)
		}
		return nil, nil, true
	case "ruleGate":
		var a struct {
			ID   string `json:"chain"`
			Open bool   `json:"open"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err, true
		}
		rc, err := s.ruleClient(a.ID)
		if err != nil {
			return nil, err, true
		}
		rc.gate.set(a.Open)
		if !a.Open {
			rc.closeConns()
		}
		return nil, nil, true
	}
	return nil, nil, false
}
