package chain

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// resolver asks the chain's DNS servers through the chain itself: plain servers over TCP (port 53 unless given),
// https:// URLs as DoH (RFC 8484 POST), tls://host[:port] as DNS over TLS (RFC 7858, port 853). Answers are cached for
// their TTL (30 s … 5 min).
type resolver struct {
	servers  []string // "ip:port", a DoH URL or "tls://host:port"
	dialIP   func(ctx context.Context, target string) (net.Conn, error)
	dialAuto func(ctx context.Context, target string) (net.Conn, error)
	newDoH   func() *http.Client

	now func() time.Time // tests; nil = time.Now

	mu     sync.Mutex
	doh    *http.Client
	cache  map[string]cached
	flight map[string]*flight
	sem    chan struct{}
}

func (r *resolver) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

type cached struct {
	addrs []netip.Addr
	until time.Time
}

func newResolver(servers []string, dialIP, dialAuto func(ctx context.Context, target string) (net.Conn, error)) (*resolver, error) {
	r := &resolver{dialIP: dialIP, dialAuto: dialAuto, cache: map[string]cached{}, flight: map[string]*flight{},
		sem: make(chan struct{}, maxLookups)}
	for _, s := range servers {
		s = strings.TrimSpace(s)
		switch {
		case s == "":
			continue
		case strings.HasPrefix(s, "https://"):
			r.servers = append(r.servers, s)
		case strings.HasPrefix(s, "tls://"):
			hp := strings.TrimSuffix(strings.TrimPrefix(s, "tls://"), "/")
			host, port, err := net.SplitHostPort(hp)
			if err != nil {
				host, port = strings.Trim(hp, "[]"), "853"
			}
			if host == "" || strings.ContainsAny(host, "/?#@ ") {
				return nil, fmt.Errorf("DNS server %q: expected tls://host or tls://host:port", s)
			}
			r.servers = append(r.servers, "tls://"+net.JoinHostPort(host, port))
		default:
			if ap, err := netip.ParseAddrPort(s); err == nil {
				r.servers = append(r.servers, ap.String())
			} else if a, err := netip.ParseAddr(s); err == nil {
				r.servers = append(r.servers, netip.AddrPortFrom(a, 53).String())
			} else {
				return nil, fmt.Errorf("DNS server %q is not an IP address, an https:// URL or a tls:// address", s)
			}
		}
	}
	if len(r.servers) == 0 {
		return nil, errors.New("no DNS servers")
	}
	r.newDoH = func() *http.Client {
		return &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
					// The Transport's context has no deadline: a dial nobody waits for any more must free its slot.
					ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					return dialAuto(ctx, addr)
				},
				TLSClientConfig:     &tls.Config{RootCAs: dotRoots},
				TLSHandshakeTimeout: 10 * time.Second,
				MaxIdleConns:        2,
				IdleConnTimeout:     60 * time.Second,
				// With its own DialContext a Transport stays on HTTP/1.1 unless asked: every query in flight then had a
				// TLS connection of its own (hundreds in a burst of apps' DNS after a network switch: the iOS extension
				// was killed at its memory limit). HTTP/2 puts them all on one; pings find a connection that died with
				// the network instead of every query waiting out its deadline on it; and never more than a few
				// connections.
				ForceAttemptHTTP2: true,
				MaxConnsPerHost:   4,
				HTTP2:             &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: 5 * time.Second},
			},
		}
	}
	r.doh = r.newDoH()
	return r, nil
}

func (r *resolver) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	r.mu.Lock()
	if c, ok := r.cache[host]; ok && r.clock().Before(c.until) {
		r.mu.Unlock()
		return c.addrs, nil
	}
	// One lookup per name at a time: apps open many connections to a name at once, and every one of them used to send
	// its own queries on connections of their own through the chain (the burst that killed the iOS extension).
	f := r.flight[host]
	if f == nil {
		// The lookup runs on a context of its own, not the first caller's: when that caller gave up (an app closing
		// one of its connections), everyone else waiting for the name got its "context canceled". It ends when it
		// has an answer, after lookupTimeout, or when nobody waits for it any more.
		fctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
		f = &flight{done: make(chan struct{}), cancel: cancel}
		if r.flight == nil {
			r.flight = map[string]*flight{}
		}
		r.flight[host] = f
		go func() {
			f.addrs, f.err = r.lookupNow(fctx, host)
			cancel()
			r.mu.Lock()
			if r.flight[host] == f {
				delete(r.flight, host)
			}
			r.mu.Unlock()
			close(f.done)
		}()
	}
	f.waiters++
	r.mu.Unlock()
	select {
	case <-f.done:
		return f.addrs, f.err
	case <-ctx.Done():
		r.mu.Lock()
		f.waiters--
		if f.waiters == 0 {
			// Nobody is left: stop it, and let the next caller start a fresh one instead of joining a cancelled one.
			if r.flight[host] == f {
				delete(r.flight, host)
			}
			f.cancel()
		}
		r.mu.Unlock()
		return nil, ctx.Err()
	}
}

// flight is a lookup in progress; others asking for the same name wait for it.
type flight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int // guarded by resolver.mu
	addrs   []netip.Addr
	err     error
}

// lookupTimeout bounds a shared lookup whatever its callers' deadlines are (every query has its own, shorter one).
const lookupTimeout = 30 * time.Second

// Cached answers live for their TTL, at most maxTTL; never shorter than minTTL, so a burst of connections to a name
// with a zero or tiny TTL doesn't send a query each through the chain (each is a connection through every hop). The
// floor used to be 30 s: a service that moved to another address kept failing on the old one for that long.
const (
	minTTL = 5
	maxTTL = 300
)

// maxLookups bounds the different names looked up at once per resolver (each holds a connection through the chain).
const maxLookups = 8

func (r *resolver) lookupNow(ctx context.Context, host string) ([]netip.Addr, error) {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var last error
	answered := false // a server answered "no such name" or "no records": the name's problem, whatever others did
	for _, s := range r.servers {
		var addrs []netip.Addr
		var ttl uint32
		var serr error
		for _, t := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			a, tt, err := r.query(ctx, s, host, t)
			if err != nil {
				// A failed A query (a timeout right after a network switch) must not leave only the AAAA answer:
				// that was cached and dialled on networks without IPv6 ("no route to host").
				serr = err
				break
			}
			if len(addrs) == 0 || tt < ttl {
				ttl = tt
			}
			addrs = append(addrs, a...)
			if len(addrs) > 0 {
				break // IPv4 is enough; AAAA only for IPv6-only names
			}
		}
		if len(addrs) > 0 {
			ttl = max(minTTL, min(ttl, maxTTL))
			r.mu.Lock()
			if len(r.cache) > 2000 {
				r.cache = map[string]cached{}
			}
			r.cache[host] = cached{addrs, r.clock().Add(time.Duration(ttl) * time.Second)}
			r.mu.Unlock()
			return addrs, nil
		}
		if serr == nil || errors.Is(serr, errNoSuchHost) {
			return nil, errNoSuchHost
		}
		if errors.Is(serr, errAnswered) {
			answered = true
		}
		last = serr
		if ctx.Err() != nil {
			break
		}
	}
	if answered && !errors.Is(last, errAnswered) {
		// An earlier server answered (an error code) and a later one couldn't be reached: still the name's problem.
		return nil, fmt.Errorf("%w (another server: %v)", errAnswered, last)
	}
	return nil, last
}

// closeIdle drops the DoH servers' connections (the chain's proxy session changed). A new client, not only the idle
// ones: an HTTP/2 connection with a query in flight isn't idle, and every later query joined it on the old session.
func (r *resolver) closeIdle() {
	r.mu.Lock()
	old := r.doh
	r.doh = r.newDoH()
	r.mu.Unlock()
	old.CloseIdleConnections()
}

var errNoSuchHost = fmt.Errorf("%w: no such host", errAnswered)

// errAnswered marks lookups the DNS server answered (no such name, an error code, an HTTP error): the name's
// problem. Anything else means the server couldn't be reached through the chain: a hop is broken.
var errAnswered = errors.New("the DNS server answered")

// lookupError is what a dial reports when host couldn't be resolved: a target failure (RefusedError) when the DNS
// server answered, else a hop failure (the chain is broken), so the app repairs instead of blaming the site.
func lookupError(host string, err error) error {
	var re *RefusedError
	if errors.Is(err, errAnswered) || errors.As(err, &re) {
		return &RefusedError{Msg: fmt.Sprintf("can't resolve %s: %v", host, err)}
	}
	return &hopError{fmt.Errorf("can't resolve %s, the DNS server isn't reachable through the chain: %w", host, err)}
}

// hopError: a failure of the chain itself, even if the error inside looks like a target's answer (a DNS server that
// refused the connection).
type hopError struct{ err error }

func (e *hopError) Error() string { return e.err.Error() }
func (e *hopError) Unwrap() error { return e.err }

func (r *resolver) query(ctx context.Context, server, host string, t dnsmessage.Type) ([]netip.Addr, uint32, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, err
	}
	id := uint16(rand.Uint32())
	q, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: t, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		return nil, 0, err
	}
	var resp []byte
	switch {
	case strings.HasPrefix(server, "https://"):
		resp, err = r.doHQuery(ctx, server, q)
	case strings.HasPrefix(server, "tls://"):
		resp, err = r.dotQuery(ctx, strings.TrimPrefix(server, "tls://"), q)
	default:
		resp, err = r.tcpQuery(ctx, server, q)
	}
	if err != nil {
		return nil, 0, err
	}
	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil {
		return nil, 0, err
	}
	if m.ID != id && !strings.HasPrefix(server, "https://") {
		return nil, 0, errors.New("DNS answer for another query")
	}
	if m.RCode == dnsmessage.RCodeNameError {
		return nil, 0, errNoSuchHost
	}
	if m.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, fmt.Errorf("%w %v", errAnswered, m.RCode)
	}
	var out []netip.Addr
	ttl := uint32(300)
	for _, a := range m.Answers {
		switch b := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(b.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(b.AAAA))
		case *dnsmessage.CNAMEResource:
			// The alias decides how long the answer holds too: a short alias in front of a long address record.
		default:
			continue
		}
		ttl = min(ttl, a.Header.TTL)
	}
	return out, ttl, nil
}

func (r *resolver) tcpQuery(ctx context.Context, server string, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := r.dialIP(ctx, server)
	if err != nil {
		return nil, err
	}
	return exchange(ctx, c, q)
}

// dotQuery: DNS over TLS to host:port, the name resolved like a DoH server's (by the chain's last hop), the
// certificate checked for host.
func (r *resolver) dotQuery(ctx context.Context, hostport string, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := r.dialAuto(ctx, hostport)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(hostport)
	c := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: dotRoots, MinVersion: tls.VersionTLS12})
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("DNS over TLS to %s: %w", host, err)
	}
	return exchange(ctx, c, q)
}

// dotRoots: nil = the system's roots (tests swap in their own).
var dotRoots *x509.CertPool

// exchange sends one length-prefixed query on c (TCP or TLS) and reads the answer; closes c.
func exchange(ctx context.Context, c net.Conn, q []byte) ([]byte, error) {
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	copy(msg[2:], q)
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, resp)
	return resp, err
}

func (r *resolver) doHQuery(ctx context.Context, url string, q []byte) ([]byte, error) {
	// RFC 8484 recommends ID 0 for cacheability.
	q[0], q[1] = 0, 0
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	r.mu.Lock()
	doh := r.doh
	r.mu.Unlock()
	resp, err := doh.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%w %s (DoH)", errAnswered, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}
