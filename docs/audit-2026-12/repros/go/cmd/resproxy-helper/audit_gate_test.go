package main

import (
	"testing"

	"resproxy/wgbridge/internal/chain"
)

// Audit repro: the iOS tunnel's teardown sends "stop" and then "chain" for the next connect, and never "gate
// {open:false}" (TunnelController.teardown only clears its own gateOpen flag). The bridge's gate survives both.
func TestAuditGateStaysOpenAcrossStopAndNewChain(t *testing.T) {
	s := newState()
	s.gate = newGate(false) // as bridge_ios.go's init
	if _, err := s.startChain(chain.Spec{}, "t1"); err != nil {
		t.Fatal(err)
	}
	s.setGate(true) // the first connection's IP passed the check
	s.stopAll()     // teardown(keepTun: true): Bridge.call("stop")
	if !s.gate.isOpen() {
		t.Fatal("gate closed by stop (finding would be wrong)")
	}
	if _, err := s.startChain(chain.Spec{}, "t2"); err != nil { // the reconnect's "chain"
		t.Fatal(err)
	}
	if !s.gate.isOpen() {
		t.Fatal("gate closed by the new chain (finding would be wrong)")
	}
	t.Log("gate is open for the new chain before any check of its exit IP")
}
