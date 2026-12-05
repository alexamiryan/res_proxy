package tailnet

import (
	"bufio"
	"context"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
)

// twoNodes starts a sender and a receiver (with the chain inbox and inbound to 127.0.0.1) that see each other.
func twoNodes(t *testing.T, sameUser bool) (sender, receiver *Node) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts two tailnet nodes")
	}
	t.Setenv("TMPDIR", os.TempDir())
	t.Setenv("TS_LOGS_DIR", t.TempDir())
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap: derpMap, DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: "tail-scale.ts.net",
		Logf: logger.Discard, AllNodesSameUser: sameUser,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	url := control.HTTPTestServer.URL
	sender = startNode(t, url, "phone", Config{})
	receiver = startNode(t, url, "tablet", Config{ShareInbox: true, LocalAddr: "127.0.0.1"})
	waitFor(t, "both nodes running and seeing each other", func() bool {
		sender.refresh()
		receiver.refresh()
		a, b := sender.Status(), receiver.Status()
		return a.State == "Running" && b.State == "Running" && len(a.Peers) == 1 && len(b.Peers) == 1
	})
	return sender, receiver
}

const testLink = "resproxy://chain?d=eyJ2IjoxfQ"

func TestShareOwnDevice(t *testing.T) {
	a, b := twoNodes(t, true)
	ctx := context.Background()
	if err := a.SendShare(ctx, "tablet", testLink); err != nil {
		t.Fatal(err)
	}
	a.SendShare(ctx, "tablet", testLink) // the same again: kept once
	b.refresh()
	if n := b.Status().Inbox; n != 1 {
		t.Fatalf("inbox %d, want 1", n)
	}
	got := b.TakeShares()
	if len(got) != 1 || got[0].Text != testLink || got[0].From != "phone" {
		t.Fatalf("shares %+v", got)
	}
	if len(b.TakeShares()) != 0 || b.Status().Inbox != 0 {
		t.Fatal("shares not forgotten after TakeShares")
	}

	if err := a.SendShare(ctx, "tablet", "hello"); err == nil {
		t.Fatal("sent something that isn't a chain")
	}
	big := testLink + strings.Repeat("A", shareMaxSize)
	c, err := a.Dial(ctx, "tablet", SharePort)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	c.Write([]byte(big))
	closeWrite(c)
	line, _ := bufio.NewReader(c).ReadString('\n')
	c.Close()
	if strings.TrimSpace(line) != "error: too large" {
		t.Fatalf("oversize answered %q", line)
	}
	if len(b.TakeShares()) != 0 {
		t.Fatal("oversize payload queued")
	}

	// Other ports still reach the device through the inbound handler.
	port := echoServer(t)
	c, err = a.Dial(ctx, "tablet", port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hi\n"))
	line, _ = bufio.NewReader(c).ReadString('\n')
	if line != "echo hi\n" {
		t.Fatalf("inbound on :%s answered %q", strconv.Itoa(port), line)
	}
}

func TestShareOtherUserRefused(t *testing.T) {
	a, b := twoNodes(t, false)
	err := a.SendShare(context.Background(), "tablet", testLink)
	if err == nil || !strings.Contains(err.Error(), "own devices") {
		t.Fatalf("other user's device: %v", err)
	}
	if len(b.TakeShares()) != 0 {
		t.Fatal("queued a chain from another user")
	}
}
