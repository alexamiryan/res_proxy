package main

import (
	"encoding/json"
	"testing"
)

// Audit repro: one entry the Go side can't parse (a URL with a path typed as a site) makes the bridge reject the
// whole new table, and RuleRunner.apply only logs that: the previous table (or none) stays in force.
func TestAuditOneBadMatchRejectsWholeRuleTable(t *testing.T) {
	s := newState()
	raw := `{"cmd":"rules","rules":[{"match":["tracker.example"],"target":"BLOCK"},{"match":["bank.example"],"target":"chainB"},{"match":["example.com/login"],"target":"DIRECT"}]}`
	var req request
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	req.Raw = []byte(raw)
	_, err, handled := s.ruleCommand(req)
	if !handled || err == nil {
		t.Fatalf("expected the table to be rejected, got err=%v", err)
	}
	t.Logf("bridge: %v", err)
	if got := s.matchRule("tracker.example"); got != "" {
		t.Fatalf("BLOCK rule active: %q", got)
	}
	if got := s.matchRule("bank.example"); got != "" {
		t.Fatalf("chain rule active: %q", got)
	}
	t.Log("no rule is in force: tracker.example isn't blocked and bank.example goes through the active chain")
}
