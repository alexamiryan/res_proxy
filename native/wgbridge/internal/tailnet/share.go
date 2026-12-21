package tailnet

// Sending a chain to another of the user's devices over the tailnet (shared/FORMAT.md → Chain links): the sender
// connects to SharePort on the receiver's tailnet IP and writes a resproxy://chain link, the receiver answers one line
// ("ok" or "error: …"). The receiver only queues it; the app shows the usual import preview and the user saves or
// discards it. Only devices of this node's own user may send (tagged and shared-in devices can't), told by tsnet's
// WhoIs, never by anything in the payload. The payload can hold a WireGuard private key: never log it.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// SharePort is where a node with [Config.ShareInbox] takes chains from the user's other devices.
const SharePort = 47331

const (
	sharePrefix  = "resproxy://chain?d="
	shareMaxSize = 64 << 10
	shareMaxKept = 5
)

// Share is a chain another device sent, waiting for the user.
type Share struct {
	// From is the sending device's name (from the tailnet, not the payload).
	From string `json:"from"`
	// Text is the resproxy://chain link.
	Text string `json:"text"`
	// At is when it arrived (unix ms).
	At int64 `json:"at"`
}

type inbox struct {
	mu    sync.Mutex
	items []Share
}

func (b *inbox) add(s Share) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, x := range b.items {
		if x.Text == s.Text {
			b.items[i] = s
			return
		}
	}
	b.items = append(b.items, s)
	if len(b.items) > shareMaxKept {
		b.items = b.items[len(b.items)-shareMaxKept:]
	}
}

func (b *inbox) take() []Share {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append([]Share{}, b.items...)
	b.items = nil
	return out
}

func (b *inbox) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.items)
}

// TakeShares returns the chains received since the last call (oldest first) and forgets them.
func (n *Node) TakeShares() []Share { return n.shares.take() }

func (n *Node) listenShares() error {
	ln, err := n.srv.Listen("tcp", fmt.Sprintf(":%d", SharePort))
	if err != nil {
		return err
	}
	go func() {
		<-n.ctx.Done()
		ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go n.serveShare(c)
		}
	}()
	return nil
}

func (n *Node) serveShare(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	reply := func(s string) { io.WriteString(c, s+"\n") }
	from, err := n.ownDevice(c.RemoteAddr().String())
	if err != nil {
		reply("error: " + err.Error())
		return
	}
	data, err := io.ReadAll(io.LimitReader(c, shareMaxSize+1))
	if err != nil {
		reply("error: couldn't read it")
		return
	}
	if len(data) > shareMaxSize {
		reply("error: too large")
		return
	}
	text := strings.TrimSpace(string(data))
	if !strings.HasPrefix(strings.ToLower(text), sharePrefix) || strings.ContainsAny(text, " \n\r\t") {
		reply("error: not a ResProxy chain")
		return
	}
	n.shares.add(Share{From: from, Text: text, At: time.Now().UnixMilli()})
	reply("ok")
}

// fromSelf: addr is one of this node's own tailnet addresses. A connection from there was made on this device (any
// app can reach the node through the relay); WhoIs would call it an own device.
func (n *Node) fromSelf(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	n.mu.Lock()
	mine := slices.Contains(n.self, ip)
	n.mu.Unlock()
	if !mine && n.srv != nil {
		v4, v6 := n.srv.TailscaleIPs()
		mine = ip == v4 || ip == v6
	}
	return mine
}

// ownDevice returns the name of the device at addr if it belongs to this node's own user (not tagged, not shared in,
// not this node itself).
func (n *Node) ownDevice(addr string) (string, error) {
	if n.fromSelf(addr) {
		return "", errors.New("this device can't send to itself")
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		return "", errors.New("not ready")
	}
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	who, err := lc.WhoIs(ctx, addr)
	if err != nil || who.Node == nil || who.UserProfile == nil {
		return "", errors.New("unknown device")
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil || st.Self == nil {
		return "", errors.New("not ready")
	}
	if who.Node.StableID == st.Self.ID {
		return "", errors.New("this device can't send to itself")
	}
	if who.Node.IsTagged() || who.Node.Sharer != 0 || who.UserProfile.ID != st.Self.UserID {
		return "", errors.New("only your own devices can send chains here")
	}
	name := who.Node.ComputedName
	if name == "" {
		name = strings.SplitN(who.Node.Name, ".", 2)[0]
	}
	return name, nil
}

// SendShare sends a resproxy://chain link to a device (tailnet IP or name) that runs ResProxy with the inbox on.
func (n *Node) SendShare(ctx context.Context, peer, text string) error {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(strings.ToLower(text), sharePrefix) || len(text) > shareMaxSize {
		return errors.New("not a ResProxy chain")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c, err := n.Dial(ctx, peer, SharePort)
	if err != nil {
		return fmt.Errorf("couldn't reach %s: is ResProxy running there with the tailnet on? (%v)", peer, err)
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	if _, err := io.WriteString(c, text); err != nil {
		return err
	}
	closeWrite(c)
	line, err := bufio.NewReader(io.LimitReader(c, 512)).ReadString('\n')
	line = strings.TrimSpace(line)
	switch {
	case line == "ok":
		return nil
	case strings.HasPrefix(line, "error: "):
		return errors.New(strings.TrimPrefix(line, "error: "))
	case err != nil:
		return fmt.Errorf("%s didn't answer (%v)", peer, err)
	default:
		return fmt.Errorf("%s answered something unexpected", peer)
	}
}
