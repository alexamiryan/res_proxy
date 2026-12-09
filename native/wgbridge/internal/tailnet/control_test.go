package tailnet

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"resproxy/wgbridge/internal/control"
)

func TestReservedManagementPort(t *testing.T) {
	ip := netip.MustParseAddr("100.64.0.1")
	n := &Node{self: []netip.Addr{ip}, cfg: Config{LocalAddr: "127.0.0.1", LoopbackPorts: []int{8443}}}
	// RPC off (the default): 8443 is an ordinary port.
	if handler, _ := n.inboundHandler(netip.MustParseAddrPort("100.64.0.2:1234"), netip.AddrPortFrom(ip, 8443)); handler == nil {
		t.Fatal("8443 not forwarded while the RPC is off")
	}
	n.controlWanted.Store(true)
	handler, handled := n.inboundHandler(netip.MustParseAddrPort("100.64.0.2:1234"), netip.AddrPortFrom(ip, 8443))
	if !handled || handler != nil {
		t.Fatal("management port fell back to local forwarding")
	}
}
func TestControlOverTailnet(t *testing.T) {
	if testing.Short() {
		t.Skip("starts tailnet nodes")
	}
	t.Setenv("TS_LOGS_DIR", t.TempDir())
	t.Setenv("TMPDIR", os.TempDir())
	url := startControl(t)
	dir := t.TempDir()
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	policy, _ := json.Marshal(control.Policy{Clients: []control.Client{{SHA256: hex.EncodeToString(sum[:]), Role: "control"}}})
	if err = os.WriteFile(filepath.Join(dir, "control-clients.json"), policy, 0600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	server, err := Start(Config{Dir: dir, Hostname: "managed", ControlURL: url, StateKey: key, ephemeral: true})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	peer := startNode(t, url, "controller", Config{ephemeral: true})
	waitFor(t, "nodes running", func() bool { return server.Status().State == "Running" && peer.Status().State == "Running" })
	if server.control != nil || server.controlServer != nil {
		t.Fatal("paired node started RPC without app consent")
	}
	var previous *control.Bridge
	for cycle := 0; cycle < 2; cycle++ {
		if err := server.SetControlEnabled(true); err != nil {
			t.Fatal(err)
		}
		if server.control == nil || server.control == previous {
			t.Fatal("enabling must create a fresh command bridge")
		}
		previous = server.control
		if err := server.SetControlEnabled(true); err != nil || server.control != previous {
			t.Fatal("repeated enable must preserve the running listener")
		}
		server.ControlExchange(`{"phase":"TAILNET_ONLY"}`, "", "")
		public, err := os.ReadFile(filepath.Join(dir, "control-server.pem"))
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(public) {
			t.Fatal("invalid server cert")
		}
		block, _ := pem.Decode(public)
		cert, _ := x509.ParseCertificate(block.Bytes)
		if cert.Subject.CommonName != "resproxy-control" {
			t.Fatal(cert.Subject)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := peer.srv.Dial(ctx, "tcp", netip.AddrPortFrom(netip.MustParseAddr(server.Status().IPs[0]), 8443).String())
		if err != nil {
			t.Fatal(err)
		}
		secure := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "resproxy-control", Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}})
		defer secure.Close()
		if err = secure.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("GET", "https://resproxy-control/v1/status", nil)
		if err = req.Write(secure); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(secure), req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"phase":"TAILNET_ONLY"`) {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
		if err := server.SetControlEnabled(false); err != nil {
			t.Fatal(err)
		}
		if server.control != nil || server.controlServer != nil || server.controlListener != nil {
			t.Fatal("disabled RPC retained its listener or queue")
		}
		secure.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := secure.Read(make([]byte, 1)); err == nil {
			t.Fatal("disabled RPC kept an existing TLS connection open")
		} else if timeout, ok := err.(interface{ Timeout() bool }); ok && timeout.Timeout() {
			t.Fatal("disabled RPC did not close an existing TLS connection")
		}
		if server.Status().State != "Running" || server.ControlExchange(`{}`, "", "") != "" {
			t.Fatal("disabling RPC affected the node or left commands available")
		}
	}
}
