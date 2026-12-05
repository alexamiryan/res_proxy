package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeTailnet sends the names / IPs in devices to local test servers (instead of tsnet).
type fakeTailnet struct{ devices map[string]string } // host → 127.0.0.1:port

func (f fakeTailnet) matches(host string) bool {
	_, ok := f.devices[strings.ToLower(host)]
	return ok || inTailnetRange(host)
}

func (f fakeTailnet) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	addr, ok := f.devices[strings.ToLower(host)]
	if !ok {
		return nil, &refusedError{Msg: host + " is not a device in the tailnet"}
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

// socksOpen does the SOCKS5 handshake + CONNECT (by name) and returns the open connection and the reply code.
func socksOpen(t *testing.T, port int, user, pass, host string, p uint16) (net.Conn, *bufio.Reader, byte) {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	c.Write([]byte{5, 1, 2})
	var m [2]byte
	io.ReadFull(br, m[:])
	c.Write(append(append(append([]byte{1, byte(len(user))}, user...), byte(len(pass))), pass...))
	var a [2]byte
	io.ReadFull(br, a[:])
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = binary.BigEndian.AppendUint16(req, p)
	c.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(br, rep[:]); err != nil {
		t.Fatalf("reply: %v", err)
	}
	return c, br, rep[1]
}

func TestInTailnetRange(t *testing.T) {
	for host, want := range map[string]bool{
		"100.64.0.1": true, "100.127.255.254": true, "100.100.100.100": true, "fd7a:115c:a1e0::1": true,
		"[fd7a:115c:a1e0:ab12::3]": true, "::ffff:100.101.1.2": true,
		"100.128.0.1": false, "100.63.255.255": false, "fd7a:115c:a1e1::1": false, "198.19.0.1": false, "nas": false,
	} {
		if got := inTailnetRange(host); got != want {
			t.Errorf("inTailnetRange(%q) = %v, want %v", host, got, want)
		}
	}
}

// Tailnet targets skip the gate and need no upstream (tailnet-only tunnel, proxy down); their connections survive
// the gate closing and new sessions, and are counted apart from the proxy's.
func TestTailnetRoutingAroundGateAndUpstream(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "peer") }))
	defer peer.Close()
	peerAddr := strings.TrimPrefix(peer.URL, "http://")
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	s := newState()
	s.gate = newGate(false) // as on iOS: closed until the exit IP passed
	defer s.stopAll()
	sp, err := s.startSocks("hev", "pw", true) // no upstream at all
	if err != nil {
		t.Fatal(err)
	}
	s.setTailnet(fakeTailnet{devices: map[string]string{
		"nas": peerAddr, "nas.tail1234.ts.net": peerAddr, "100.101.1.2": peerAddr, "ssh-box": echo.Addr().String(),
	}})

	start := time.Now()
	for _, h := range []string{"nas", "NAS.tail1234.ts.net", "100.101.1.2"} {
		if code, body := socksGet(t, sp, "hev", "pw", h+":80"); code != 0 || body != "peer" {
			t.Fatalf("%s: code %d body %q", h, code, body)
		}
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("tailnet connections waited for the gate (%v)", time.Since(start))
	}
	// A tailnet IP that isn't a device: host unreachable, at once.
	if code := socksConnectIP(t, sp, "hev", "pw", [4]byte{100, 64, 9, 9}, 22); code != 4 {
		t.Fatalf("unknown tailnet IP: code %d, want 4", code)
	}

	// A long-lived session (SSH) survives the gate closing and a new upstream session.
	c, br, code := socksOpen(t, sp, "hev", "pw", "ssh-box", 22)
	if code != 0 {
		t.Fatalf("ssh-box: code %d", code)
	}
	defer c.Close()
	s.setGate(false)
	s.closeConns()
	s.setUpstream(endpoint{Host: "127.0.0.1", Port: 9})
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tailnet session dropped: %q %v", buf, err)
	}

	st := s.status()
	if st["tailnetDown"].(int64) == 0 || st["tailnetUp"].(int64) == 0 {
		t.Fatalf("tailnet bytes not counted: %v", st)
	}
	if st["down"].(int64) != 0 || st["up"].(int64) != 0 || st["socksAccepted"].(int64) != 0 || st["connFails"].(int64) != 0 {
		t.Fatalf("tailnet counted as proxy traffic / health: %v", st)
	}

	// Proxy targets still go the usual way: gate closed, no upstream → held, then refused (not via the tailnet).
	s.setGate(true)
	if code, _ := socksGet(t, sp, "hev", "pw", "example.com:80"); code != 1 {
		t.Fatalf("proxy target without upstream: code %d, want 1", code)
	}
	if st := s.status(); st["socksAccepted"].(int64) != 1 {
		t.Fatalf("proxy connection not counted: %v", st)
	}

	// Tailnet on but its node down: tailnet addresses fail fast; names aren't claimed (no MagicDNS table).
	s.setTailnet(tailnetDown{})
	if code := socksConnectIP(t, sp, "hev", "pw", [4]byte{100, 101, 1, 2}, 80); code != 4 {
		t.Fatalf("tailnet down: code %d, want 4", code)
	}
	// Tailnet off: 100.x goes to the proxy like any address (here: none running → 1).
	s.setTailnet(nil)
	if code := socksConnectIP(t, sp, "hev", "pw", [4]byte{100, 101, 1, 2}, 80); code != 1 {
		t.Fatalf("tailnet off: code %d, want 1", code)
	}
	// stopAll drops tailnet sessions too.
	s.stopAll()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tailnet session still open after stopAll")
	}
}
