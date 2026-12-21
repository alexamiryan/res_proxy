package chain

// Reliability review R7 / R8 (docs/reliability-review-9881a9d.md): shared lookups and answer lifetimes.

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// answerServer answers A queries over TCP with what answers returns; it reports each query on asked (if set) and
// waits for release (if set) before answering.
func answerServer(t *testing.T, n *atomic.Int32, asked chan<- struct{}, release <-chan struct{},
	answers func(q dnsmessage.Question) []dnsmessage.Resource) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				var m dnsmessage.Message
				if m.Unpack(q) != nil {
					return
				}
				n.Add(1)
				if asked != nil {
					asked <- struct{}{}
				}
				if release != nil {
					<-release
				}
				m.Header.Response = true
				m.Answers = answers(m.Questions[0])
				out, _ := m.Pack()
				binary.BigEndian.PutUint16(l[:], uint16(len(out)))
				c.Write(append(l[:], out...))
			}()
		}
	}()
	return ln.Addr().String()
}

func aRecord(q dnsmessage.Question, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func (r *resolver) waiting(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.flight[host]; f != nil {
		return f.waiters
	}
	return 0
}

func (r *resolver) flights() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flight)
}

// The caller that started a shared lookup gives up: the others waiting for the same name still get the answer.
func TestLookupWaitersCancelIndependently(t *testing.T) {
	var n atomic.Int32
	asked := make(chan struct{}, 8)
	release := make(chan struct{})
	dns := answerServer(t, &n, asked, release, func(q dnsmessage.Question) []dnsmessage.Resource {
		return []dnsmessage.Resource{aRecord(q, 60)}
	})
	r, err := newResolver([]string{dns}, osDialT, osDialT)
	if err != nil {
		t.Fatal(err)
	}
	actx, cancelA := context.WithCancel(context.Background())
	aErr := make(chan error, 1)
	go func() { _, err := r.lookup(actx, "example.test"); aErr <- err }()
	<-asked // A's query is at the server
	type res struct {
		addrs int
		err   error
	}
	bRes := make(chan res, 1)
	bctx, cancelB := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelB()
	go func() { a, err := r.lookup(bctx, "example.test"); bRes <- res{len(a), err} }()
	waitFor(t, "B to join the lookup", func() bool { return r.waiting("example.test") == 2 })
	cancelA()
	if err := <-aErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("A: %v, want context canceled", err)
	}
	close(release)
	if b := <-bRes; b.err != nil || b.addrs != 1 {
		t.Fatalf("B got %d addresses, error %v: the leader's cancellation reached it", b.addrs, b.err)
	}
	if n.Load() != 1 {
		t.Fatalf("%d queries, want 1 (B joined A's lookup)", n.Load())
	}
	waitFor(t, "the flight to be removed", func() bool { return r.flights() == 0 })
}

// Everyone gives up: the lookup stops, nothing is left behind, and the next caller gets a fresh one.
func TestLookupStopsWhenNobodyWaits(t *testing.T) {
	var n atomic.Int32
	asked := make(chan struct{}, 8)
	release := make(chan struct{})
	dns := answerServer(t, &n, asked, release, func(q dnsmessage.Question) []dnsmessage.Resource {
		return []dnsmessage.Resource{aRecord(q, 60)}
	})
	r, err := newResolver([]string{dns}, osDialT, osDialT)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, err := r.lookup(ctx, "example.test"); errs <- err }()
	}
	<-asked
	waitFor(t, "both to wait", func() bool { return r.waiting("example.test") == 2 })
	cancel()
	for i := 0; i < 2; i++ {
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter: %v, want context canceled", err)
		}
	}
	if r.flights() != 0 {
		t.Fatalf("%d flights left after every waiter gave up", r.flights())
	}
	close(release) // later queries are answered at once
	addrs, err := r.lookup(context.Background(), "example.test")
	if err != nil || len(addrs) != 1 {
		t.Fatalf("a new caller after the abandoned lookup: %v %v", addrs, err)
	}
}

// Answers are cached for their TTL: at least minTTL (zero and tiny TTLs), at most maxTTL, and an alias's TTL counts.
func TestAnswerLifetimes(t *testing.T) {
	cname := func(q dnsmessage.Question, ttl uint32) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.example.test.")},
		}
	}
	cases := []struct {
		name      string
		answers   func(q dnsmessage.Question) []dnsmessage.Resource
		cachedFor time.Duration
	}{
		{"ttl 0", func(q dnsmessage.Question) []dnsmessage.Resource { return []dnsmessage.Resource{aRecord(q, 0)} }, minTTL * time.Second},
		{"ttl 5", func(q dnsmessage.Question) []dnsmessage.Resource { return []dnsmessage.Resource{aRecord(q, 5)} }, 5 * time.Second},
		{"ttl 20", func(q dnsmessage.Question) []dnsmessage.Resource { return []dnsmessage.Resource{aRecord(q, 20)} }, 20 * time.Second},
		{"ttl 600", func(q dnsmessage.Question) []dnsmessage.Resource { return []dnsmessage.Resource{aRecord(q, 600)} }, maxTTL * time.Second},
		{"short alias, long address", func(q dnsmessage.Question) []dnsmessage.Resource {
			return []dnsmessage.Resource{cname(q, 10), aRecord(q, 600)}
		}, 10 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			dns := answerServer(t, &n, nil, nil, tc.answers)
			r, err := newResolver([]string{dns}, osDialT, osDialT)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(1_800_000_000, 0)
			r.now = func() time.Time { return now }
			look := func() {
				t.Helper()
				if a, err := r.lookup(context.Background(), "svc.example.test"); err != nil || len(a) != 1 {
					t.Fatalf("lookup: %v %v", a, err)
				}
			}
			look()
			now = now.Add(tc.cachedFor - time.Second)
			look()
			if n.Load() != 1 {
				t.Fatalf("asked again %v after the answer: %d queries, want 1", tc.cachedFor-time.Second, n.Load())
			}
			now = now.Add(2 * time.Second)
			look()
			if n.Load() != 2 {
				t.Fatalf("still cached %v after the answer: %d queries, want 2", tc.cachedFor+time.Second, n.Load())
			}
		})
	}
}
