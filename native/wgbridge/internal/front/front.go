// Package front is the Android app's way into the chain engine: a SOCKS5 server on 127.0.0.1 (username / password)
// that dials every CONNECT through the current chain. The app's relay (LocalSocksServer) keeps the gate, tailnet
// routing, LAN handling and health; this only turns "connect to host:port" into chain.Dial.
//
// Reply codes tell the relay whose failure it was:
//   - 1–8: the last hop answered but couldn't reach the target (chain.RefusedError): a target failure, not a broken
//     chain (the relay doesn't count it against the chain's health; two in a row on the probe = dead exit node);
//   - ReplyAuth (0x81): the proxy refused the login;
//   - ReplyHop (0x80): a hop failed (proxy unreachable, VPN down, exit node gone, no chain): the chain is broken.
//
// The text of the last hop failure is kept for the app (LastError), SOCKS5 replies have no room for it. The port
// stays across chain rebuilds; while no chain is set every CONNECT gets ReplyHop (never a direct connection).
//
// Site rules' chains (shared/FORMAT.md → Rules) are named dialers next to the default one: the username
// "<user>/<id>" dials through chain id (ReplyHop while it isn't set, never the default chain). Their failures don't
// count as the default chain's (LastError), and the app keeps their gates.
package front

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"resproxy/wgbridge/internal/chain"
)

const (
	ReplyHop  = 0x80
	ReplyAuth = 0x81
)

// Dialer is what the front dials through (a *chain.Chain).
type Dialer interface {
	Dial(ctx context.Context, target string) (net.Conn, error)
}

type Front struct {
	ln         net.Listener
	user, pass string

	mu      sync.Mutex
	dialers map[string]Dialer                // "" = the default chain, else a rule chain's id
	conns   map[string]map[net.Conn]net.Conn // per dialer name: app connection → its upstream
	lastErr string
	lastAt  time.Time
	code    string
}

// Start listens on 127.0.0.1 (a random port). Empty credentials are refused: any app on the device can reach the port.
func Start(user, pass string) (*Front, error) {
	if user == "" || pass == "" {
		return nil, errors.New("the front needs a username and a password")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &Front{ln: ln, user: user, pass: pass, dialers: map[string]Dialer{}, conns: map[string]map[net.Conn]net.Conn{}}
	go f.serve()
	return f, nil
}

func (f *Front) Port() int { return f.ln.Addr().(*net.TCPAddr).Port }

// Matches: the front was started with these credentials (reused across app restarts of the engine).
func (f *Front) Matches(user, pass string) bool { return f.user == user && f.pass == pass }

// SetDialer swaps the chain (nil = refuse everything). Open connections of the old one are closed.
func (f *Front) SetDialer(d Dialer) { f.SetNamed("", d) }

// SetNamed sets rule chain name's dialer (nil = none: its connections get ReplyHop); its open connections are closed.
func (f *Front) SetNamed(name string, d Dialer) {
	f.mu.Lock()
	if d == nil {
		delete(f.dialers, name)
	} else {
		f.dialers[name] = d
	}
	conns := f.conns[name]
	delete(f.conns, name)
	f.mu.Unlock()
	for c, up := range conns {
		c.Close()
		up.Close()
	}
}

// Named lists the rule chains set now.
func (f *Front) Named() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n := range f.dialers {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// LastError is the last hop failure's text and code ("auth", "vpn", "exit", …; "" = none) and when it happened.
func (f *Front) LastError() (string, string, time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastErr, f.code, f.lastAt
}

func (f *Front) Close() {
	f.ln.Close()
	f.mu.Lock()
	names := make([]string, 0, len(f.dialers))
	for n := range f.dialers {
		names = append(names, n)
	}
	f.mu.Unlock()
	for _, n := range names {
		f.SetNamed(n, nil)
	}
	f.SetDialer(nil)
}

func (f *Front) serve() { chain.AcceptLoop(f.ln, f.handle) }

func (f *Front) track(name string, c, up net.Conn, d Dialer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dialers[name] != d {
		return false // the chain changed meanwhile
	}
	if f.conns[name] == nil {
		f.conns[name] = map[net.Conn]net.Conn{}
	}
	f.conns[name][c] = up
	return true
}

func (f *Front) untrack(name string, c net.Conn) {
	f.mu.Lock()
	delete(f.conns[name], c)
	f.mu.Unlock()
}

// failNamed: a rule chain's failure, kept out of the default chain's LastError.
func failNamed(err error) byte {
	var re *chain.RefusedError
	if errors.As(err, &re) {
		return 4
	}
	if chain.ErrorCode(err) == "auth" {
		return ReplyAuth
	}
	return ReplyHop
}

// fail records a dial's failure. host is the site an app asked for: it is kept out of the text, which the app logs and
// shows, possibly for another connection's failure.
func (f *Front) fail(host string, err error) byte {
	var re *chain.RefusedError
	if errors.As(err, &re) {
		return 4
	}
	code := chain.ErrorCode(err)
	f.mu.Lock()
	f.lastErr, f.code, f.lastAt = redact(err.Error(), host), code, time.Now()
	f.mu.Unlock()
	if code == "auth" {
		return ReplyAuth
	}
	return ReplyHop
}

func redact(msg, host string) string {
	if len(host) < 2 {
		return msg
	}
	return strings.ReplaceAll(msg, host, "‹site›")
}

func reply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func (f *Front) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	name, host, port, ok := f.handshake(c, br)
	if !ok {
		return
	}
	f.mu.Lock()
	d := f.dialers[name]
	f.mu.Unlock()
	if d == nil {
		if name == "" {
			f.mu.Lock()
			f.lastErr, f.code, f.lastAt = "the chain isn't running", "", time.Now()
			f.mu.Unlock()
		}
		reply(c, ReplyHop)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := d.Dial(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
	cancel()
	if err != nil {
		if name == "" {
			reply(c, f.fail(host, err))
		} else {
			reply(c, failNamed(err))
		}
		return
	}
	defer up.Close()
	if !f.track(name, c, up, d) {
		reply(c, ReplyHop)
		return
	}
	defer f.untrack(name, c)

	if reply(c, 0) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, br); closeWrite(up); done <- struct{}{} }()
	go func() { io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	// One side finished: give the other a moment to drain, then don't keep a half-open pair around (a server that
	// ignores our FIN would otherwise hold the upstream and both goroutines for as long as it likes).
	dl := time.Now().Add(drainTimeout)
	c.SetDeadline(dl)
	up.SetDeadline(dl)
	<-done
}

// drainTimeout: how long the second direction may go on after the first ended.
var drainTimeout = 30 * time.Second

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// handshake reads greeting, login and a CONNECT request. False if the client was turned away (answered already).
func (f *Front) handshake(c net.Conn, br *bufio.Reader) (string, string, int, bool) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 {
		return "", "", 0, false
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", "", 0, false
	}
	hasAuth := false
	for _, m := range methods {
		hasAuth = hasAuth || m == 2
	}
	if !hasAuth {
		c.Write([]byte{5, 0xff})
		return "", "", 0, false
	}
	c.Write([]byte{5, 2})
	ver := make([]byte, 2)
	if _, err := io.ReadFull(br, ver); err != nil || ver[0] != 1 {
		return "", "", 0, false
	}
	u := make([]byte, ver[1])
	if _, err := io.ReadFull(br, u); err != nil {
		return "", "", 0, false
	}
	pl, err := br.ReadByte()
	if err != nil {
		return "", "", 0, false
	}
	p := make([]byte, pl)
	if _, err := io.ReadFull(br, p); err != nil {
		return "", "", 0, false
	}
	name := ""
	if i := bytes.IndexByte(u, '/'); i >= 0 {
		name, u = string(u[i+1:]), u[:i]
	}
	okUser := subtle.ConstantTimeCompare(u, []byte(f.user)) == 1
	okPass := subtle.ConstantTimeCompare(p, []byte(f.pass)) == 1
	if !okUser || !okPass {
		c.Write([]byte{1, 1})
		return "", "", 0, false
	}
	c.Write([]byte{1, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		return "", "", 0, false
	}
	if req[1] != 1 {
		reply(c, 7) // CONNECT only (UDP goes to a directly reached proxy, or nowhere)
		return "", "", 0, false
	}
	var host string
	switch req[3] {
	case 1, 4:
		n := 4
		if req[3] == 4 {
			n = 16
		}
		a := make([]byte, n)
		if _, err := io.ReadFull(br, a); err != nil {
			return "", "", 0, false
		}
		host = net.IP(a).String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return "", "", 0, false
		}
		h := make([]byte, l)
		if _, err := io.ReadFull(br, h); err != nil {
			return "", "", 0, false
		}
		host = string(h)
		if !chain.ValidTargetHost(host) {
			reply(c, 4) // control characters would end up in an HTTP proxy's CONNECT line
			return "", "", 0, false
		}
	default:
		reply(c, 8)
		return "", "", 0, false
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return "", "", 0, false
	}
	return name, host, int(pb[0])<<8 | int(pb[1]), true
}
