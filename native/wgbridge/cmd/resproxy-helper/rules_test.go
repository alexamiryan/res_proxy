package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"resproxy/wgbridge/internal/chain"
	"resproxy/wgbridge/internal/testproxy"
)

func TestRules(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	defer target.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	byIP := "127.0.0.1:" + port   // no rule matches: the default chain
	byName := "localhost:" + port // rule "localhost"

	proxyEp := func(p *testproxy.Proxy, user string) *chain.Endpoint {
		h, ps, _ := net.SplitHostPort(p.Addr())
		n, _ := strconv.Atoi(ps)
		return &chain.Endpoint{Host: h, Port: n, Protocol: "SOCKS5", Username: user, Password: "pass"}
	}
	mainPx, _ := testproxy.Start("127.0.0.1:0", "socks5", "main", "pass")
	defer mainPx.Close()
	rulePx, _ := testproxy.Start("127.0.0.1:0", "socks5", "rule", "pass")
	defer rulePx.Close()

	s := newState()
	s.gate = newGate(false) // the default chain's gate stays closed throughout
	defer s.stopAll()
	if _, err := s.startChain(chain.Spec{Hops: []chain.Hop{{Kind: chain.KindProxy, Proxy: proxyEp(mainPx, "main")}}}, "tok"); err != nil {
		t.Fatal(err)
	}
	sp, err := s.startSocks("hev", "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	setRules := func(target string) {
		t.Helper()
		raw := `{"cmd":"rules","rules":[{"match":["LocalHost."],"target":"` + target + `"}]}`
		if _, err, _ := s.ruleCommand(request{Cmd: "rules", Raw: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
	}

	// BLOCK: refused at once (reply 2), nothing reaches a proxy.
	setRules(ruleBlock)
	if code, _ := socksGet(t, sp, "hev", "secret", byName); code != 2 {
		t.Fatalf("BLOCK: code %d", code)
	}
	// DIRECT: works although the default gate is closed, and isn't the default chain's traffic.
	setRules(ruleDirect)
	if code, body := socksGet(t, sp, "hev", "secret", byName); code != 0 || body != "hello" {
		t.Fatalf("DIRECT: code %d body %q", code, body)
	}
	if len(mainPx.Used()) != 0 || s.rules.down.Load() == 0 || s.down.Load() != 0 {
		t.Fatalf("DIRECT counted wrong: main logins %v, rules down %d, default down %d", mainPx.Used(), s.rules.down.Load(), s.down.Load())
	}

	// A chain target that isn't built: refused, never the default chain.
	setRules("travel")
	if code, _ := socksGet(t, sp, "hev", "secret", byName); code != 2 {
		t.Fatalf("missing rule chain: code %d", code)
	}
	// Built, its gate closed (the tunnel hasn't checked its IP): refused after the hold.
	if err := s.startRuleChain("travel", chain.Spec{Hops: []chain.Hop{{Kind: chain.KindProxy, Proxy: proxyEp(rulePx, "rule")}}}, false); err != nil {
		t.Fatal(err)
	}
	if code, _ := socksGet(t, sp, "hev", "secret", byName); code != 2 {
		t.Fatalf("closed rule gate: code %d", code)
	}
	// Its own checks go through it, ungated.
	if code, body, err := fetchWith(chainClient(s.ruleChainFor("travel").ch), fetchArgs{URL: "http://" + byName + "/"}); err != nil || code != 200 || body != "hello" {
		t.Fatalf("rule chain fetch: %d %q %v", code, body, err)
	}
	// Gate open: through the rule chain's proxy, while the default gate stays closed.
	s.ruleCommand(request{Cmd: "ruleGate", Raw: []byte(`{"chain":"travel","open":true}`)})
	if code, body := socksGet(t, sp, "hev", "secret", byName); code != 0 || body != "hello" {
		t.Fatalf("rule chain: code %d body %q", code, body)
	}
	if len(rulePx.Used()) == 0 || len(mainPx.Used()) != 0 {
		t.Fatalf("logins: rule %v main %v", rulePx.Used(), mainPx.Used())
	}
	if rc := s.status()["ruleChains"].(map[string]any); rc["travel"].(map[string]any)["gateOpen"] != true {
		t.Fatalf("status %v", rc)
	}
	// Unmatched targets still wait for the default gate.
	if code, _ := socksGet(t, sp, "hev", "secret", byIP); code != 2 {
		t.Fatalf("default chain with its gate closed: code %d", code)
	}
	// Rule chain stopped: refused again, the default proxy never sees it.
	s.ruleCommand(request{Cmd: "ruleChainStop", Raw: []byte(`{"chain":"travel"}`)})
	if code, _ := socksGet(t, sp, "hev", "secret", byName); code != 2 {
		t.Fatalf("stopped rule chain: code %d", code)
	}
	if len(mainPx.Used()) != 0 {
		t.Fatalf("default proxy got rule traffic: %v", mainPx.Used())
	}
	// IP rules match IP targets only.
	raw := `{"rules":[{"match":["127.0.0.0/8"],"target":"BLOCK"}]}`
	s.ruleCommand(request{Cmd: "rules", Raw: []byte(raw)})
	if s.matchRule("127.0.0.1") != ruleBlock || s.matchRule("localhost") != "" || s.matchRule("sub.localhost") != "" {
		t.Fatal("CIDR matching")
	}
	s.ruleCommand(request{Cmd: "rules", Raw: []byte(`{"rules":[{"match":["example.com"],"target":"DIRECT"}]}`)})
	s.ruleCommand(request{Cmd: "rules", Raw: []byte(`{"rules":[{"match":["a.example.com"],"target":"DEFAULT"},{"match":["example.com"],"target":"BLOCK"}]}`)})
	if s.matchRule("x.a.example.com") != "" || s.matchRule("b.example.com") != ruleBlock {
		t.Fatal("DEFAULT must stop the search")
	}
	s.ruleCommand(request{Cmd: "rules", Raw: []byte(`{"rules":[{"match":["example.com"],"target":"DIRECT"}]}`)})
	if s.matchRule("a.b.example.com") != ruleDirect || s.matchRule("notexample.com") != "" || s.matchRule("Example.COM.") != ruleDirect {
		t.Fatal("domain matching")
	}
}

// shared/test-vectors/rules.json: the matcher agrees with Android's (DEFAULT and no rule are both "" here).
func TestRulesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../shared/test-vectors/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Name string `json:"name"`
			Plan struct {
				Rules []struct {
					Match  []string `json:"match"`
					Target string   `json:"target"`
				} `json:"rules"`
			} `json:"plan"`
			Match map[string]*string `json:"match"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		rs, _ := compileRules(c.Plan.Rules)
		s := &state{}
		s.rules.rules = rs
		for host, want := range c.Match {
			w := ""
			if want != nil && *want != ruleDefault {
				w = *want
			}
			if got := s.matchRule(host); got != w {
				t.Errorf("%s: %s → %q, want %q", c.Name, host, got, w)
			}
		}
	}
}

// shared/test-vectors/rules.json → normalize: the relay normalises entries the same way the apps do (B4).
func TestRulesNormalizeVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../shared/test-vectors/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Normalize []struct {
			In  string  `json:"in"`
			Out *string `json:"out"`
		} `json:"normalize"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Normalize) == 0 {
		t.Fatal("no normalize cases")
	}
	for _, c := range v.Normalize {
		got, ok := normalizeMatch(c.In)
		switch {
		case c.Out == nil && ok:
			t.Errorf("%q → %q, want dropped", c.In, got)
		case c.Out != nil && (!ok || got != *c.Out):
			t.Errorf("%q → %q (%v), want %q", c.In, got, ok, *c.Out)
		}
	}
}

// One entry the relay can't parse (a URL with a path typed as a site) no longer switches every rule off: the bad
// entry is skipped, counted in the status, and the rest of the table applies (B4).
func TestBadMatchEntryIsSkippedNotTheWholeTable(t *testing.T) {
	s := newState()
	raw := `{"cmd":"rules","rules":[{"match":["tracker.example"],"target":"BLOCK"},{"match":["bank.example"],"target":"chainB"},{"match":["example.com/login","10.1.0.0/33","exa mple.com"],"target":"DIRECT"},{"match":["x.example"],"target":""}]}`
	var req request
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	req.Raw = []byte(raw)
	out, err, handled := s.ruleCommand(req)
	if !handled || err != nil {
		t.Fatalf("table rejected: %v", err)
	}
	if got := s.matchRule("tracker.example"); got != ruleBlock {
		t.Fatalf("BLOCK rule: %q", got)
	}
	if got := s.matchRule("bank.example"); got != "chainB" {
		t.Fatalf("chain rule: %q", got)
	}
	if got := s.matchRule("www.example.com"); got != ruleDirect {
		t.Fatalf("example.com/login → example.com: %q", got)
	}
	if got := s.matchRule("x.example"); got != "" {
		t.Fatalf("target-less rule applied: %q", got)
	}
	if out["skipped"] != 3 || s.status()["rulesSkipped"] != 3 {
		t.Fatalf("skipped: reply %v, status %v", out["skipped"], s.status()["rulesSkipped"])
	}
}
