package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// dnsAssoc opens a UDP association as hev does and returns its control connection, the reply code and the relay's port.
func dnsAssoc(t *testing.T, port int) (net.Conn, byte, int) {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(20 * time.Second))
	c.Write([]byte{5, 1, 2, 1, 3, 'h', 'e', 'v', 2, 'p', 'w', 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var rep [14]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatal(err)
	}
	return c, rep[5], int(binary.BigEndian.Uint16(rep[12:]))
}

func dnsAsk(t *testing.T, port int, q string) *net.UDPConn {
	t.Helper()
	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	u.Write(append([]byte{0, 0, 0, 1, 100, 100, 100, 100, 0, 53}, q...))
	return u
}

// iOS asks each name from a new port, one association each. They held 64 KB buffers for hev's minute: a few hundred
// lookups got the iOS extension killed at its memory limit.
func TestDNSAssociationsAreSmallAndShort(t *testing.T) {
	s := newState()
	sp, err := s.startSocks("hev", "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stopAll()
	s.setDNS(func(q []byte) []byte { return q })
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc + m.StackInuse)
	}
	const n = 150
	before := heap()
	var first net.Conn
	for i := 0; i < n; i++ {
		c, code, port := dnsAssoc(t, sp)
		if code != 0 {
			t.Fatalf("association %d: code %d", i, code)
		}
		if first == nil {
			first = c
		}
		u := dnsAsk(t, port, fmt.Sprintf("query-%d", i))
		u.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := u.Read(make([]byte, 128)); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	if per := (heap() - before) / n; per > 24<<10 {
		t.Errorf("%d KB held per association", per>>10)
	}
	// The relay ends an idle one itself: hev sees its control connection close.
	first.SetReadDeadline(time.Now().Add(dnsIdle + 2*time.Second))
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle association: %v, want EOF", err)
	}
	for end := time.Now().Add(dnsIdle + 2*time.Second); s.dnsAssocs.Load() > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d associations still open", s.dnsAssocs.Load())
		}
	}
}

// A slow answer (the tailnet's DNS, then 1.1.1.1) still arrives: only an association with nothing to answer is idle.
func TestDNSAssociationWaitsForASlowAnswer(t *testing.T) {
	s := newState()
	sp, err := s.startSocks("hev", "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stopAll()
	s.setDNS(func(q []byte) []byte { time.Sleep(dnsIdle + dnsIdle/2); return []byte("late") })
	_, _, port := dnsAssoc(t, sp)
	u := dnsAsk(t, port, "slow-query-1")
	u.SetDeadline(time.Now().Add(3 * dnsIdle))
	b := make([]byte, 128)
	n, err := u.Read(b)
	if err != nil || !strings.HasSuffix(string(b[:n]), "late") {
		t.Fatalf("%q %v", b[:n], err)
	}
}

func TestDNSAssociationsAreLimited(t *testing.T) {
	s := newState()
	sp, err := s.startSocks("hev", "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stopAll()
	s.setDNS(func(q []byte) []byte { return q })
	s.dnsAssocs.Store(maxDNSAssocs)
	if _, code, _ := dnsAssoc(t, sp); code == 0 {
		t.Fatal("one more than the limit was accepted")
	}
	s.dnsAssocs.Store(0)
	if _, code, _ := dnsAssoc(t, sp); code != 0 {
		t.Fatalf("code %d with room again", code)
	}
}

func TestGoroutineTop(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	for i := 0; i < 50; i++ {
		go parkedForTest(stop)
	}
	time.Sleep(50 * time.Millisecond)
	if top := goroutineTop(3); !strings.Contains(top, "50 ") || !strings.Contains(top, "parkedForTest") {
		t.Fatal(top)
	}
}

func parkedForTest(c chan struct{}) { <-c }
