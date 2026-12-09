package tailnet

import (
	"context"
	"testing"
	"time"
)

func TestPushWindow(t *testing.T) {
	probeOffline = true
	t.Cleanup(func() { probeOffline = false })
	a, b := twoNodes(t, false)
	ctx := context.Background()
	payload := `{"v":1,"parts":["REPUTATION"],"backup":{}}`

	// Window closed: nothing to find, sending fails.
	if got := a.FindPushTargets(ctx); len(got) != 0 {
		t.Fatalf("targets with the window closed: %+v", got)
	}
	// Probing devices that aren't accepting isn't a dial failure of the node (the watchdog would restart it).
	if f := a.Status().DialFails; f != 0 {
		t.Fatalf("probes counted as %d dial failures", f)
	}
	if err := a.SendPush(ctx, "tablet", payload); err == nil {
		t.Fatal("pushed with the window closed")
	}

	if err := b.AcceptPushes(time.Now().Add(time.Minute), "Tablet", "android"); err != nil {
		t.Fatal(err)
	}
	if !b.Status().AcceptingPushes {
		t.Fatal("not accepting")
	}
	got := a.FindPushTargets(ctx)
	if len(got) != 1 || got[0].Name != "Tablet" || got[0].Platform != "android" || got[0].Device != "tablet" {
		t.Fatalf("targets %+v", got)
	}
	if b.Status().Pushes != 0 {
		t.Fatal("a probe was queued")
	}
	if err := a.SendPush(ctx, got[0].Addr, payload); err != nil {
		t.Fatal(err)
	}
	if err := a.SendPush(ctx, "tablet", "not json"); err == nil {
		t.Fatal("took something that isn't a config")
	}
	if n := b.Status().Pushes; n != 1 {
		t.Fatalf("pushes %d, want 1", n)
	}
	p := b.TakePushes()
	// Different users in this tailnet: named, but not "own".
	if len(p) != 1 || p[0].Data != payload || p[0].From != "phone" || p[0].Own {
		t.Fatalf("pushes %+v", p)
	}
	if len(b.TakePushes()) != 0 {
		t.Fatal("not forgotten")
	}

	// The window ends by itself.
	if err := b.AcceptPushes(time.Now().Add(300*time.Millisecond), "Tablet", "android"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "window closed", func() bool { return !b.Status().AcceptingPushes })
	if err := a.SendPush(ctx, "tablet", payload); err == nil {
		t.Fatal("pushed after the window ended")
	}
}

func TestPushOwnDevice(t *testing.T) {
	a, b := twoNodes(t, true)
	if err := b.AcceptPushes(time.Now().Add(time.Minute), "Tablet", "ios"); err != nil {
		t.Fatal(err)
	}
	if err := a.SendPush(context.Background(), "tablet", `{"v":1}`); err != nil {
		t.Fatal(err)
	}
	if p := b.TakePushes(); len(p) != 1 || !p[0].Own {
		t.Fatalf("pushes %+v", p)
	}
	b.AcceptPushes(time.Time{}, "", "")
	if b.Status().AcceptingPushes {
		t.Fatal("still accepting after closing")
	}
}
