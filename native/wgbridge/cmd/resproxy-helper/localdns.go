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
	"time"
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
	s.dns.Store(&h)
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
