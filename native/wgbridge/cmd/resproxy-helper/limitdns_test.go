package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The same question asked again while it is in flight (another ID) waits for the first answer instead of asking
// again; distinct questions beyond the limit get SERVFAIL at once.
func TestLimitDNS(t *testing.T) {
	var asked atomic.Int32
	release := make(chan struct{})
	h := limitDNS(func(q []byte) []byte {
		asked.Add(1)
		<-release
		a := append([]byte(nil), q...)
		a[2] |= 0x80
		return a
	}, 2)

	var wg sync.WaitGroup
	answers := make([][]byte, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			answers[i] = h(dnsQuery(t, uint16(100+i), "a.example."))
		}(i)
	}
	for asked.Load() < 1 {
		time.Sleep(time.Millisecond)
	}
	b := make(chan []byte, 1)
	go func() { b <- h(dnsQuery(t, 7, "b.example.")) }()
	for asked.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	// Two distinct questions in flight: a third is refused at once.
	var m dnsmessage.Message
	if err := m.Unpack(h(dnsQuery(t, 9, "c.example."))); err != nil || m.Header.RCode != dnsmessage.RCodeServerFailure || m.Header.ID != 9 {
		t.Fatalf("over the limit: %v %+v", err, m.Header)
	}
	time.Sleep(20 * time.Millisecond) // the duplicates are waiting
	close(release)
	wg.Wait()
	<-b
	if n := asked.Load(); n != 2 {
		t.Fatalf("asked %d times, want 2", n)
	}
	for i, a := range answers {
		if a == nil || a[0] != 0 || a[1] != byte(100+i) || a[2]&0x80 == 0 {
			t.Fatalf("answer %d: % x", i, a)
		}
	}
}
