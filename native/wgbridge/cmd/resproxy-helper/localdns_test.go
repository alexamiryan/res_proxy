package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// The light tunnel's DNS: hev's UDP ASSOCIATE gets port-53 datagrams answered (other ports dropped), and DNS over
// TCP to 100.100.100.100 is answered too. Without a handler UDP ASSOCIATE stays refused.
func TestLocalDns(t *testing.T) {
	s := newState()
	sp, err := s.startSocks("hev", "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stopAll()
	hello := func(cmd byte, ip [4]byte, port uint16) (net.Conn, *bufio.Reader, [10]byte) {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sp))
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		c.Write([]byte{5, 1, 2})
		var m [2]byte
		io.ReadFull(br, m[:])
		c.Write([]byte{1, 3, 'h', 'e', 'v', 2, 'p', 'w'})
		io.ReadFull(br, m[:])
		c.Write(binary.BigEndian.AppendUint16(append([]byte{5, cmd, 0, 1}, ip[:]...), port))
		var rep [10]byte
		io.ReadFull(br, rep[:])
		return c, br, rep
	}
	c, _, rep := hello(3, [4]byte{}, 0)
	c.Close()
	if rep[1] != 7 {
		t.Fatalf("UDP ASSOCIATE without DNS: code %d, want 7", rep[1])
	}
	s.setDNS(func(q []byte) []byte { return append([]byte("ans:"), q...) })
	c, _, rep = hello(3, [4]byte{}, 0)
	defer c.Close()
	if rep[1] != 0 {
		t.Fatalf("UDP ASSOCIATE: code %d", rep[1])
	}
	relay := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:]))}
	u, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	dgram := func(port uint16, payload string) []byte {
		return append(binary.BigEndian.AppendUint16([]byte{0, 0, 0, 1, 100, 100, 100, 100}, port), payload...)
	}
	u.Write(dgram(443, "quic"))
	u.Write(dgram(53, "q1"))
	u.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := u.Read(buf)
	if err != nil || string(buf[:n]) != string(dgram(53, "ans:q1")) {
		t.Fatalf("UDP answer %q %v", buf[:n], err)
	}
	// TCP.
	tc, br, rep := hello(1, [4]byte{100, 100, 100, 100}, 53)
	defer tc.Close()
	if rep[1] != 0 {
		t.Fatalf("TCP DNS: code %d", rep[1])
	}
	tc.Write([]byte{0, 2, 'q', '2'})
	var l [2]byte
	io.ReadFull(br, l[:])
	ans := make([]byte, binary.BigEndian.Uint16(l[:]))
	io.ReadFull(br, ans)
	if string(ans) != "ans:q2" {
		t.Fatalf("TCP answer %q", ans)
	}
}
