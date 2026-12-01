package tailnet

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/net/netutil"
	"resproxy/wgbridge/internal/control"
)

// startControl is opt-in via a public client-pin policy in private app storage.
// The server private key uses a separate encrypted store under the Keystore-backed node key.
func (n *Node) startControl() error {
	policy := filepath.Join(n.cfg.Dir, "control-clients.json")
	raw, err := os.ReadFile(policy)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var p control.Policy
	if json.Unmarshal(raw, &p) != nil || len(p.Clients) == 0 {
		return errors.New("invalid control policy")
	}
	store, err := newEncryptedStore(filepath.Join(n.cfg.Dir, "control"), n.cfg.StateKey)
	if err != nil {
		return err
	}
	data, _ := store.ReadState("tls")
	if len(data) == 0 {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return err
		}
		template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "resproxy-control"}, DNSNames: []string{"resproxy-control"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if err != nil {
			return err
		}
		pk, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		data = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})...)
		if err = store.WriteState("tls", data); err != nil {
			return err
		}
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil {
		return err
	}
	// Export only the public certificate for out-of-band server pinning.
	if err = os.WriteFile(filepath.Join(n.cfg.Dir, "control-server.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		return err
	}
	bridge := control.New(policy)
	ln, err := n.srv.Listen("tcp", ":8443")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: bridge, TLSConfig: bridge.TLS(cert), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	n.control = bridge
	n.controlServer = server
	go server.Serve(tls.NewListener(netutil.LimitListener(ln, 32), server.TLSConfig))
	return nil
}
