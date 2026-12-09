package tailnet

// Config push over the tailnet (shared/FORMAT.md → Config push): while the app's accept window is open the node
// listens on PushPort, greets every connection with a hello line (that is how senders discover receivers) and queues
// the payload a sender writes. The app shows a preview; nothing is applied without the user. Any tailnet device may
// push; whether it is this user's own untagged device comes from WhoIs, never from the payload. The payload holds
// passwords and keys: never log it.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// PushPort is where a node takes config pushes while [Node.AcceptPushes] is open.
const PushPort = 47332

// probeOffline: tests (the test control server doesn't mark peers online).
var probeOffline = false

const (
	pushMaxSize = 1 << 20
	pushMaxKept = 3
)

// PushHello is what a receiver tells every connection (and a probing sender lists).
type PushHello struct {
	T        string `json:"t"`
	V        int    `json:"v"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
}

// Push is a config another device sent, waiting for the user.
type Push struct {
	// From is the sender's tailnet device name; Own: it is this node user's own untagged device.
	From string `json:"from"`
	Own  bool   `json:"own"`
	// Data is the payload JSON.
	Data string `json:"data"`
	At   int64  `json:"at"`
}

// PushTarget is a device whose accept window is open.
type PushTarget struct {
	// Addr is its tailnet IP, Device its tailnet name; Name and Platform are from its hello.
	Addr     string `json:"addr"`
	Device   string `json:"device"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	OS       string `json:"os"`
}

type pushInbox struct {
	mu    sync.Mutex
	ln    net.Listener
	until time.Time
	hello PushHello
	items []Push
	timer *time.Timer
}

// AcceptPushes opens the push listener until the given time (zero or past = close it) and greets with name and
// platform. Called again on every node start while the app's window is open.
func (n *Node) AcceptPushes(until time.Time, name, platform string) error {
	b := &n.pushes
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hello = PushHello{T: "hello", V: 1, Name: name, Platform: platform}
	b.until = until
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	if until.IsZero() || !time.Now().Before(until) {
		if b.ln != nil {
			b.ln.Close()
			b.ln = nil
		}
		return nil
	}
	if b.ln == nil {
		ln, err := n.srv.Listen("tcp", fmt.Sprintf(":%d", PushPort))
		if err != nil {
			return err
		}
		b.ln = ln
		go n.servePushes(ln)
	}
	b.timer = time.AfterFunc(time.Until(until), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.ln != nil && !time.Now().Before(b.until) {
			b.ln.Close()
			b.ln = nil
		}
	})
	return nil
}

func (n *Node) pushAccepting() bool {
	n.pushes.mu.Lock()
	defer n.pushes.mu.Unlock()
	return n.pushes.ln != nil
}

func (n *Node) closePushes() {
	n.pushes.mu.Lock()
	defer n.pushes.mu.Unlock()
	if n.pushes.timer != nil {
		n.pushes.timer.Stop()
	}
	if n.pushes.ln != nil {
		n.pushes.ln.Close()
		n.pushes.ln = nil
	}
}

// TakePushes returns the pushes received since the last call (oldest first) and forgets them.
func (n *Node) TakePushes() []Push {
	n.pushes.mu.Lock()
	defer n.pushes.mu.Unlock()
	out := append([]Push{}, n.pushes.items...)
	n.pushes.items = nil
	return out
}

func (n *Node) pushCount() int {
	n.pushes.mu.Lock()
	defer n.pushes.mu.Unlock()
	return len(n.pushes.items)
}

func (n *Node) servePushes(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go n.servePush(c)
	}
}

func (n *Node) servePush(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	n.pushes.mu.Lock()
	hello := n.pushes.hello
	n.pushes.mu.Unlock()
	h, _ := json.Marshal(hello)
	if _, err := c.Write(append(h, '\n')); err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(c, pushMaxSize+1))
	reply := func(s string) { io.WriteString(c, s+"\n") }
	switch {
	case err != nil:
		reply("error: couldn't read it")
		return
	case len(data) == 0:
		return // a probe
	case len(data) > pushMaxSize:
		reply("error: too large")
		return
	}
	text := strings.TrimSpace(string(data))
	var probe struct {
		V int `json:"v"`
	}
	if json.Unmarshal([]byte(text), &probe) != nil || probe.V < 1 {
		reply("error: not a ResProxy config")
		return
	}
	from, own := n.whoPushes(c.RemoteAddr().String())
	b := &n.pushes
	b.mu.Lock()
	b.items = append(b.items, Push{From: from, Own: own, Data: text, At: time.Now().UnixMilli()})
	if len(b.items) > pushMaxKept {
		b.items = b.items[len(b.items)-pushMaxKept:]
	}
	b.mu.Unlock()
	reply("ok")
}

// whoPushes names the device at addr and says whether it is this node user's own untagged device.
func (n *Node) whoPushes(addr string) (string, bool) {
	if name, err := n.ownDevice(addr); err == nil {
		return name, true
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		return addr, false
	}
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	who, err := lc.WhoIs(ctx, addr)
	if err != nil || who.Node == nil {
		host, _, _ := net.SplitHostPort(addr)
		return host, false
	}
	name := who.Node.ComputedName
	if name == "" {
		name = strings.SplitN(who.Node.Name, ".", 2)[0]
	}
	return name, false
}

// FindPushTargets probes the online devices of the tailnet (not Mullvad nodes) for an open accept window.
func (n *Node) FindPushTargets(ctx context.Context) []PushTarget {
	st := n.Status()
	type cand struct{ ip, device, os string }
	var cands []cand
	for _, p := range st.Peers {
		if (!p.Online && !probeOffline) || p.Mullvad || len(p.IPs) == 0 {
			continue
		}
		ip := p.IPs[0]
		for _, a := range p.IPs {
			if !strings.Contains(a, ":") {
				ip = a
				break
			}
		}
		cands = append(cands, cand{ip, p.HostName, p.OS})
	}
	var (
		mu  sync.Mutex
		out []PushTarget
		wg  sync.WaitGroup
		sem = make(chan struct{}, 8)
	)
	for _, cd := range cands {
		wg.Add(1)
		go func(cd cand) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			h, err := n.probePush(ctx, cd.ip)
			if err != nil {
				return
			}
			mu.Lock()
			out = append(out, PushTarget{Addr: cd.ip, Device: cd.device, Name: h.Name, Platform: h.Platform, OS: cd.os})
			mu.Unlock()
		}(cd)
	}
	wg.Wait()
	return out
}

func (n *Node) probePush(ctx context.Context, ip string) (PushHello, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Not through Dial: most devices aren't accepting, and those refused dials must not count as the node's dial
	// failures (the apps restart a node whose dials keep failing). Peers' tailnet IPs only.
	addr, err := netip.ParseAddr(ip)
	if err != nil || !InTailnetRange(addr) {
		return PushHello{}, errors.New("not a tailnet address")
	}
	c, err := n.srv.Dial(ctx, "tcp", netip.AddrPortFrom(addr, PushPort).String())
	if err != nil {
		return PushHello{}, err
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	return readHello(bufio.NewReader(c))
}

func readHello(r *bufio.Reader) (PushHello, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return PushHello{}, err
	}
	var h PushHello
	if json.Unmarshal([]byte(line), &h) != nil || h.T != "hello" {
		return PushHello{}, errors.New("not a ResProxy device")
	}
	return h, nil
}

// SendPush sends a config payload to a device (tailnet IP or name) whose accept window is open.
func (n *Node) SendPush(ctx context.Context, peer, data string) error {
	if len(data) > pushMaxSize {
		return errors.New("too large")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := n.Dial(ctx, peer, PushPort)
	if err != nil {
		return fmt.Errorf("couldn't reach %s: is \"Accept configs\" on there? (%v)", peer, err)
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	r := bufio.NewReader(io.LimitReader(c, 4096))
	if _, err := readHello(r); err != nil {
		return fmt.Errorf("%s isn't accepting configs", peer)
	}
	if _, err := io.WriteString(c, data); err != nil {
		return err
	}
	closeWrite(c)
	line, err := r.ReadString('\n')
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
