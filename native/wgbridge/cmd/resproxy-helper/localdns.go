package main

// The iOS light Direct tunnel with DNS "tailnet" (shared/FORMAT.md → Chains): the tunnel's DNS server is
// localDNSAddr (inside 100.64/10, so routed into it). hev relays apps' UDP to it with SOCKS5 UDP ASSOCIATE, and the
// relay answers port-53 datagrams with the handler; every other UDP datagram is dropped (apps fall back to TCP). DNS
// over TCP to the same address is answered too (long answers).

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const localDNSAddr = "100.100.100.100"

// dnsHandler answers one raw query (nil = no answer).
type dnsHandler func(q []byte) []byte

// setDNS turns the local DNS server on (h) or off (nil).
func (s *state) setDNS(h dnsHandler) {
	if h == nil {
		s.dns.Store(nil)
		return
	}
	h = limitDNS(h, maxDNSInFlight)
	s.dns.Store(&h)
}

// maxDNSInFlight: distinct queries answered at once. Each may wait seconds (the tailnet's DNS, then 1.1.1.1); apps
// keep sending while they wait, and after a network switch that piled up hundreds and the iOS extension was killed
// at its memory limit.
const maxDNSInFlight = 32

// limitDNS answers a query that is already being asked (the same question, another ID: apps and iOS resend while
// they wait) with the first one's answer instead of asking again, and refuses (SERVFAIL) new questions beyond max in
// flight at once.
func limitDNS(h dnsHandler, max int) dnsHandler {
	type call struct {
		done chan struct{}
		ans  []byte
	}
	var mu sync.Mutex
	inflight := map[string]*call{}
	return func(q []byte) []byte {
		if len(q) < 12 {
			return h(q) // no DNS header: nothing to match on
		}
		key := string(q[2:]) // everything but the ID
		mu.Lock()
		if c, ok := inflight[key]; ok {
			mu.Unlock()
			<-c.done
			return withID(c.ans, q)
		}
		if len(inflight) >= max {
			mu.Unlock()
			return servFail(q)
		}
		c := &call{done: make(chan struct{})}
		inflight[key] = c
		mu.Unlock()
		c.ans = h(q)
		mu.Lock()
		delete(inflight, key)
		mu.Unlock()
		close(c.done)
		return c.ans
	}
}

// servFail: the SERVFAIL answer to q (nil if q isn't a DNS message). Like tailnet.ServFail, which this file can't
// use: it is in the Chrome helper too, which doesn't link tailscale.
func servFail(q []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(q) != nil {
		return nil
	}
	m.Header.Response, m.Header.RecursionAvailable, m.Header.RCode = true, true, dnsmessage.RCodeServerFailure
	m.Answers, m.Authorities, m.Additionals = nil, nil, nil
	b, _ := m.Pack()
	return b
}

// withID: answer a with q's ID (a copy; nil stays nil).
func withID(a, q []byte) []byte {
	if len(a) < 2 {
		return a
	}
	out := append([]byte(nil), a...)
	out[0], out[1] = q[0], q[1]
	return out
}

func (s *state) serveDNSUDP(c net.Conn, br *bufio.Reader, h dnsHandler) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		socksReply(c, 1)
		return
	}
	defer pc.Close()
	a := pc.LocalAddr().(*net.UDPAddr)
	rep := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(rep[8:], uint16(a.Port))
	if _, err := c.Write(rep); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	// The association lasts as long as its TCP connection.
	go func() { io.Copy(io.Discard, br); pc.Close() }()
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if u, ok := from.(*net.UDPAddr); !ok || !u.IP.IsLoopback() {
			continue
		}
		hdrLen, port, ok := socksUDPHeader(buf[:n])
		if !ok || port != 53 {
			continue
		}
		hdr := append([]byte(nil), buf[:hdrLen]...)
		q := append([]byte(nil), buf[hdrLen:n]...)
		go func() {
			if ans := h(q); ans != nil {
				pc.WriteTo(append(hdr, ans...), from)
			}
		}()
	}
}

// socksUDPHeader: the length of a SOCKS5 UDP datagram's header and its destination port (fragments refused).
func socksUDPHeader(d []byte) (int, uint16, bool) {
	if len(d) < 4 || d[2] != 0 {
		return 0, 0, false
	}
	var l int
	switch d[3] {
	case 1:
		l = 4 + 4
	case 4:
		l = 4 + 16
	case 3:
		if len(d) < 5 {
			return 0, 0, false
		}
		l = 5 + int(d[4])
	default:
		return 0, 0, false
	}
	if len(d) < l+2 {
		return 0, 0, false
	}
	return l + 2, binary.BigEndian.Uint16(d[l:]), true
}

func (s *state) serveDNSTCP(c net.Conn, br *bufio.Reader, h dnsHandler) {
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	for {
		c.SetDeadline(time.Now().Add(30 * time.Second))
		var l [2]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(br, q); err != nil {
			return
		}
		ans := h(q)
		if ans == nil {
			return
		}
		binary.BigEndian.PutUint16(l[:], uint16(len(ans)))
		if _, err := c.Write(append(l[:], ans...)); err != nil {
			return
		}
	}
}
