package tailnet

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

// Dials through the exit node feed the dial watchdog: a hanging node shows, a refusing site or an app that gave up
// doesn't.
func TestExitDialsCountForTheWatchdog(t *testing.T) {
	n := &Node{}
	a, b := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")
	bg := context.Background()
	timedOut := errors.New("connect: operation timed out")
	want := func(what string, fails int64, targets int) {
		t.Helper()
		if f, _, _, ts := n.worstDials(); f != fails || ts != targets {
			t.Fatalf("%s: %d fails to %d targets, want %d to %d", what, f, ts, fails, targets)
		}
	}
	n.exitDialDone(bg, a, timedOut)
	n.exitDialDone(bg, b, errors.New("dial tcp 8.8.8.8:443: i/o timeout"))
	if _, msg, _, _ := n.worstDials(); strings.Contains(msg, "8.8.8.8") {
		t.Fatalf("the status names a site: %q", msg)
	}
	want("two sites", 2, 2)
	gone, cancel := context.WithCancel(bg)
	cancel()
	n.exitDialDone(gone, a, context.Canceled)
	want("a cancelled dial", 2, 2)
	n.exitDialDone(bg, a, syscall.ECONNREFUSED)
	want("a refusing site is a working path", 0, 0)

	// A working exit node doesn't hide devices that can't be reached, nor the other way round.
	d1, d2 := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")
	n.dialDone(d1, timedOut)
	n.dialDone(d2, timedOut)
	n.exitDialDone(bg, a, nil)
	want("devices failing behind a working exit node", 2, 2)
	n.dialDone(d1, nil)
	want("a device answered", 0, 0)
}
