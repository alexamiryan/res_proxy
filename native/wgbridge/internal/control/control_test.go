package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func certificate(t *testing.T) tls.Certificate {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"example.com"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
func policy(t *testing.T, path string, c tls.Certificate, role string) {
	t.Helper()
	sum := sha256.Sum256(c.Certificate[0])
	raw, _ := json.Marshal(Policy{Clients: []Client{{SHA256: hex.EncodeToString(sum[:]), Role: role}}})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func TestAuthorizationAndCommands(t *testing.T) {
	clientCert := certificate(t)
	parsed, _ := x509.ParseCertificate(clientCert.Certificate[0])
	path := filepath.Join(t.TempDir(), "clients.json")
	policy(t, path, clientCert, "control")
	b := New(path)
	b.Update(`{"phase":"TAILNET_ONLY"}`, "", "")
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}}
		r.Header.Set("Idempotency-Key", "request-1234567890")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/v1/status", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request("POST", "/v1/rotate", `{}`); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	request("POST", "/v1/rotate", `{}`)
	if len(b.queue) != 1 {
		t.Fatal("duplicate queued")
	}
	if w := request("POST", "/v1/connect", `{}`); w.Code != 409 {
		t.Fatal(w.Code)
	}
	op := b.Next()
	if !strings.Contains(op, "dispatching") {
		t.Fatal(op)
	}
	b.Update(`{}`, "request-1234567890", "")
	if w := request("GET", "/v1/operations/request-1234567890", ""); !strings.Contains(w.Body.String(), "dispatched") {
		t.Fatal(w.Body.String())
	}
	policy(t, path, clientCert, "read")
	if w := request("POST", "/v1/rotate", `{}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	os.Remove(path)
	if w := request("GET", "/v1/status", ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
}
func TestValidationExpiryAndRevocation(t *testing.T) {
	cert := certificate(t)
	parsed, _ := x509.ParseCertificate(cert.Certificate[0])
	path := filepath.Join(t.TempDir(), "clients.json")
	policy(t, path, cert, "control")
	b := New(path)
	b.Update(`{}`, "", "")
	for _, body := range []string{`{"password":"secret"}`, `null`, `[]`, strings.Repeat("x", 2049)} {
		r := httptest.NewRequest("POST", "/v1/connect", strings.NewReader(body))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}}
		r.Header.Set("Idempotency-Key", "request-1234567890")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code < 400 {
			t.Fatal(body, w.Code)
		}
	}
	b.operations["expired"] = &Operation{ID: "expired", CreatedAt: time.Now().Add(-time.Minute).UnixMilli(), State: "accepted"}
	b.queue = []string{"expired"}
	if b.Next() != "" || b.operations["expired"].Error != "expired" {
		t.Fatal("late execution")
	}
	sum := sha256.Sum256(parsed.Raw)
	b.operations["revoked"] = &Operation{ID: "revoked", CreatedAt: time.Now().UnixMilli(), State: "accepted", Owner: hex.EncodeToString(sum[:])}
	b.queue = []string{"revoked"}
	os.Remove(path)
	if b.Next() != "" || b.operations["revoked"].Error != "revoked" {
		t.Fatal("revoked execution")
	}
}
func TestMutualTLS(t *testing.T) {
	serverCert := certificate(t)
	clientCert := certificate(t)
	path := filepath.Join(t.TempDir(), "clients.json")
	policy(t, path, clientCert, "read")
	b := New(path)
	b.Update(`{}`, "", "")
	srv := httptest.NewUnstartedServer(b)
	srv.TLS = b.TLS(serverCert)
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(serverCert.Certificate[0])
	roots.AddCert(parsed)
	for _, tc := range []struct {
		name    string
		certs   []tls.Certificate
		allowed bool
	}{{"paired", []tls.Certificate{clientCert}, true}, {"absent", nil, false}, {"unpaired", []tls.Certificate{certificate(t)}, false}} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com", Certificates: tc.certs, MinVersion: tls.VersionTLS13}}
			defer tr.CloseIdleConnections()
			c := &http.Client{Transport: tr, Timeout: time.Second}
			resp, err := c.Get(srv.URL + "/v1/status")
			if resp != nil {
				resp.Body.Close()
			}
			if tc.allowed && (err != nil || resp.StatusCode != 200) {
				t.Fatal(err)
			}
			if !tc.allowed && err == nil {
				t.Fatal("accepted unauthorized certificate")
			}
		})
	}
}

func TestFreshnessCapacityAndRestartIdentity(t *testing.T) {
	cert := certificate(t)
	parsed, _ := x509.ParseCertificate(cert.Certificate[0])
	path := filepath.Join(t.TempDir(), "clients.json")
	policy(t, path, cert, "control")
	b := New(path)
	request := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}}
		r.Header.Set("Idempotency-Key", "request-1234567890")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		return w
	}
	if request("GET", "/v1/status").Code != 503 {
		t.Fatal("uninitialized status accepted")
	}
	b.Update(`{}`, "", "")
	before := string(b.snapshot)
	other := New(path)
	other.Update(`{}`, "", "")
	if before == string(other.snapshot) {
		t.Fatal("restart identity reused")
	}
	b.updated = time.Now().Add(-11 * time.Second)
	if request("POST", "/v1/connect").Code != 503 {
		t.Fatal("stale status accepted control")
	}
	b.Update(`{}`, "", "")
	for i := 0; i < 16; i++ {
		b.queue = append(b.queue, "pending")
	}
	if request("POST", "/v1/connect").Code != 429 {
		t.Fatal("unbounded command queue")
	}
}

func TestLocations(t *testing.T) {
	clientCert := certificate(t)
	parsed, _ := x509.ParseCertificate(clientCert.Certificate[0])
	path := filepath.Join(t.TempDir(), "clients.json")
	policy(t, path, clientCert, "read")
	b := New(path)
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}}
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		return w
	}
	if w := get("/v1/locations"); w.Code != 503 || !strings.Contains(w.Body.String(), "locations_unavailable") {
		t.Fatal(w.Code, w.Body.String())
	}
	b.SetLocations(`{"provider":"IPROYAL","source":"LIVE","fetchedAt":1796487404251,"countries":[` +
		`{"code":"ae","name":"United Arab Emirates","states":[{"code":"dubai","name":"Dubai","cities":[{"code":"dubai","name":"Dubai"}]}],"cities":[{"code":"dubai","name":"Dubai"}]},` +
		`{"code":"am","name":"Armenia","cities":[{"code":"yerevan","name":"Yerevan"}]}]}`)
	// The country list carries no states or cities; a read-only client may read it.
	w := get("/v1/locations")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var list struct {
		Provider  string
		Source    string
		FetchedAt int64
		Countries []Place
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Provider != "IPROYAL" || list.Source != "LIVE" || list.FetchedAt != 1796487404251 {
		t.Fatal(err, w.Body.String())
	}
	if len(list.Countries) != 2 || list.Countries[0].Code != "ae" || list.Countries[0].States != nil || list.Countries[0].Cities != nil {
		t.Fatal(w.Body.String())
	}
	w = get("/v1/locations/ae")
	var one struct{ Country Place }
	if err := json.Unmarshal(w.Body.Bytes(), &one); w.Code != 200 || err != nil || one.Country.Name != "United Arab Emirates" || len(one.Country.States) != 1 || one.Country.States[0].Cities[0].Code != "dubai" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := get("/v1/locations/zz"); w.Code != 404 {
		t.Fatal(w.Code)
	}
	// Bad JSON keeps the last good catalog; an empty list clears it.
	b.SetLocations("{")
	if w := get("/v1/locations"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	// A catalog over the cap is not taken: the last good one stays.
	b.SetLocations(`{"provider":"IPROYAL","countries":[{"code":"xx","name":"` + strings.Repeat("x", MaxLocationsBytes) + `"}]}`)
	if w := get("/v1/locations"); w.Code != 200 || strings.Contains(w.Body.String(), `"xx"`) {
		t.Fatal(w.Code)
	}
	b.SetLocations(`{"provider":"IPROYAL","countries":[]}`)
	if w := get("/v1/locations"); w.Code != 503 {
		t.Fatal(w.Code)
	}
}

// One rule for a pin's role on TLS, requests and dispatch: the first entry with the pin decides (audit I6).
func TestRoleOfFirstEntryDecides(t *testing.T) {
	p := Policy{Clients: []Client{{SHA256: "a", Role: "read"}, {SHA256: "a", Role: "control"}, {SHA256: "b", Role: "admin"},
		{SHA256: "b", Role: "control"}, {SHA256: "c", Role: "control"}}}
	for pin, want := range map[string]string{"a": "read", "b": "", "c": "control", "d": ""} {
		if got := p.roleOf(pin); got != want {
			t.Errorf("roleOf(%s) = %q, want %q", pin, got, want)
		}
	}
}

// One client can't fill the receipt table and lock the other clients out for ten minutes (audit I6).
func TestReceiptsAreCappedPerClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients.json")
	one, two := certificate(t), certificate(t)
	pin := func(c tls.Certificate) string { s := sha256.Sum256(c.Certificate[0]); return hex.EncodeToString(s[:]) }
	raw, _ := json.Marshal(Policy{Clients: []Client{{SHA256: pin(one), Role: "control"}, {SHA256: pin(two), Role: "control"}}})
	os.WriteFile(path, raw, 0600)
	b := New(path)
	b.Update(`{"phase":"CONNECTED"}`, "", "")
	post := func(c tls.Certificate, key string) int {
		parsed, _ := x509.ParseCertificate(c.Certificate[0])
		r := httptest.NewRequest("POST", "/v1/recheck", strings.NewReader(`{}`))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{parsed}}
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		return w.Code
	}
	busy := false
	for i := 0; i < maxOpsPerClient+5; i++ {
		if post(one, fmt.Sprintf("client-one-%012d", i)) == 429 {
			busy = true
		}
		b.Next() // drain the queue as the app does
	}
	if !busy {
		t.Fatal("one client was never told busy")
	}
	if code := post(two, "client-two-000000000001"); code != 202 {
		t.Fatalf("the other client got %d", code)
	}
}
