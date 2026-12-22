package control

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A client that sends its body slowly must not hold the bridge's lock: status updates and other clients wait for it.
func TestSlowBodyDoesNotBlockUpdates(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("x"), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	sum := sha256.Sum256(cert.Raw)
	p, _ := json.Marshal(Policy{Clients: []Client{{SHA256: hex.EncodeToString(sum[:]), Role: "control"}}})
	path := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(path, p, 0600); err != nil {
		t.Fatal(err)
	}
	b := New(path)
	b.Update(`{"a":1}`, "", "")
	pr, pw := io.Pipe()
	r := httptest.NewRequest("POST", "/v1/connect", pr)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "0123456789abcdef")
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	rec := httptest.NewRecorder()
	served := make(chan struct{})
	go func() { b.ServeHTTP(rec, r); close(served) }()
	pw.Write([]byte("{")) // returns once the handler reads: it is in the middle of the body now
	done := make(chan struct{})
	go func() { b.Update(`{"a":2}`, "", ""); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("Update waits for a slow client's body")
	}
	pw.Write([]byte("}"))
	pw.Close()
	<-served
	if rec.Code >= 300 {
		t.Fatalf("the command itself: %d %s", rec.Code, rec.Body)
	}
}
