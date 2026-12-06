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
	// Bytes of DIRECT and rule-chain traffic (in hev's totals, but not the default chain's usage).
	up, down atomic.Int64
	direct   sync.Map // DIRECT connections (kept apart, never dropped by the default chain)
}

func compileRules(in []struct {
	Match  []string `json:"match"`
	Target string   `json:"target"`
}) ([]compiledRule, error) {
	var out []compiledRule
	for _, r := range in {
		if r.Target == "" {
			return nil, errors.New("rule without a target")
		}
		cr := compiledRule{target: r.Target}
		for _, m := range r.Match {
			m = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(m)), ".")
			m = strings.TrimPrefix(m, "*.")
			switch {
			case m == "":
				continue
			case strings.Contains(m, "/"):
				p, err := netip.ParsePrefix(m)
				if err != nil {
					return nil, fmt.Errorf("rule: %q is not a CIDR", m)
				}
				cr.prefixes = append(cr.prefixes, p.Masked())
			default:
				if a, err := netip.ParseAddr(strings.Trim(m, "[]")); err == nil {
					cr.prefixes = append(cr.prefixes, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
				} else {
					cr.domains = append(cr.domains, m)
				}
			}
		}
		out = append(out, cr)
	}
	return out, nil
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
		s.rules.direct.Store(c, struct{}{})
		defer s.rules.direct.Delete(c)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		up, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		cancel()
		if err != nil {
			socksReply(c, 5)
			return
		}
		defer up.Close()
		s.rules.direct.Store(up, struct{}{})
		defer s.rules.direct.Delete(up)
		s.relayRule(c, br, up)
		return
	}
	rc := s.ruleChainFor(target)
	if rc == nil {
		// The chain isn't built (yet, or it can't be): refuse, never the default chain.
		socksReply(c, 2)
		return
	}
	rc.conns.Store(c, struct{}{})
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
	rc.conns.Store(up, struct{}{})
	defer func() { rc.conns.Delete(up); up.Close() }()
	if !rc.gate.isOpen() || s.ruleChainFor(target) != rc {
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
		rs, err := compileRules(a.Rules)
		if err != nil {
			return nil, err, true
		}
		s.rules.mu.Lock()
		s.rules.rules = rs
		s.rules.mu.Unlock()
		return nil, nil, true
	case "ruleChain":
		var a struct {
			ID       string `json:"chain"` // not "id": that is the request's own
			ShareVPN bool   `json:"shareVpn"`
			chain.Spec
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err, true
		}
		return nil, s.startRuleChain(a.ID, a.Spec, a.ShareVPN), true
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
