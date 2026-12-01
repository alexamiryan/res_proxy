// Package control implements the tailnet-only, mutually authenticated management protocol.
package control

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const Port = 8443

// Policy contains public certificate fingerprints only. Absence means disabled.
type Policy struct {
	Clients []Client `json:"clients"`
}
type Client struct {
	SHA256 string `json:"sha256"`
	Role   string `json:"role"`
}
type Operation struct {
	ClientNotAfter int64           `json:"-"`
	ID             string          `json:"id"`
	Command        string          `json:"command"`
	Body           json.RawMessage `json:"body"`
	State          string          `json:"state"`
	Error          string          `json:"error,omitempty"`
	CreatedAt      int64           `json:"createdAt"`
	Owner          string          `json:"-"`
}
type Bridge struct {
	mu         sync.Mutex
	policyPath string
	instanceID string
	snapshot   json.RawMessage
	updated    time.Time
	operations map[string]*Operation
	queue      []string
}

func New(policyPath string) *Bridge {
	return &Bridge{policyPath: policyPath, instanceID: rand.Text(), operations: map[string]*Operation{}}
}
func (b *Bridge) role(cert *x509.Certificate) (string, error) {
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", errors.New("certificate expired")
	}
	raw, err := os.ReadFile(b.policyPath)
	if err != nil {
		return "", err
	}
	var p Policy
	if err = json.Unmarshal(raw, &p); err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	pin := hex.EncodeToString(sum[:])
	for _, c := range p.Clients {
		if c.SHA256 == pin && (c.Role == "read" || c.Role == "control") {
			return c.Role, nil
		}
	}
	return "", errors.New("unpaired client")
}
func (b *Bridge) TLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 {
				return errors.New("one pinned client certificate required")
			}
			_, err := b.role(s.PeerCertificates[0])
			return err
		}}
}
func reply(w http.ResponseWriter, code int, v any) { w.WriteHeader(code); json.NewEncoder(w).Encode(v) }
func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}
func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// No browser API, including requests carrying cookies or an Origin header.
	if r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" || r.URL.RawQuery != "" {
		fail(w, 400, "unsupported_request")
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
		fail(w, 401, "unauthorized")
		return
	}
	role, err := b.role(r.TLS.PeerCertificates[0])
	if err != nil {
		fail(w, 403, "unauthorized")
		return
	}
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	owner := hex.EncodeToString(sum[:])
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	// Bounded memory and idempotency window; pending requests expire instead of executing late.
	for id, op := range b.operations {
		if now.UnixMilli()-op.CreatedAt > 600000 {
			delete(b.operations, id)
		}
	}
	if r.Method == "GET" && r.URL.Path == "/v1/status" {
		if now.Sub(b.updated) > 10*time.Second {
			fail(w, 503, "status_unavailable")
			return
		}
		reply(w, 200, b.snapshot)
		return
	}
	if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/operations/") {
		op := b.operations[strings.TrimPrefix(r.URL.Path, "/v1/operations/")]
		if op == nil || op.Owner != owner {
			fail(w, 404, "not_found")
			return
		}
		reply(w, 200, op)
		return
	}
	commands := map[string]bool{"connect": true, "disconnect": true, "rotate": true, "recheck": true, "location": true, "vpn": true}
	cmd := strings.TrimPrefix(r.URL.Path, "/v1/")
	if r.Method != "POST" || !commands[cmd] {
		fail(w, 404, "not_found")
		return
	}
	if role != "control" {
		fail(w, 403, "read_only")
		return
	}
	if now.Sub(b.updated) > 10*time.Second {
		fail(w, 503, "status_unavailable")
		return
	}
	id := r.Header.Get("Idempotency-Key")
	if len(id) < 16 || len(id) > 80 || strings.IndexFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
	}) >= 0 {
		fail(w, 400, "invalid_idempotency_key")
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		fail(w, 415, "expected_json")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if err != nil {
		fail(w, 413, "body_too_large")
		return
	}
	var body map[string]string
	if json.Unmarshal(raw, &body) != nil || body == nil {
		fail(w, 400, "invalid_body")
		return
	}
	allowed := map[string]bool{}
	if cmd == "location" {
		allowed = map[string]bool{"country": true, "state": true, "city": true}
	}
	if cmd == "vpn" {
		allowed = map[string]bool{"exit": true}
	}
	for k, v := range body {
		if !allowed[k] || len(v) > 128 || strings.ContainsAny(v, "\r\n\x00") {
			fail(w, 400, "invalid_body")
			return
		}
	}
	if cmd == "vpn" {
		if _, ok := body["exit"]; !ok {
			fail(w, 400, "missing_exit")
			return
		}
	}
	canonical, _ := json.Marshal(body)
	if op := b.operations[id]; op != nil {
		if op.Owner != owner || op.Command != cmd || string(op.Body) != string(canonical) {
			fail(w, 409, "idempotency_conflict")
			return
		}
		reply(w, 202, op)
		return
	}
	if len(b.operations) >= 256 || len(b.queue) >= 16 {
		fail(w, 429, "busy")
		return
	}
	op := &Operation{ID: id, Command: cmd, Body: canonical, State: "accepted", CreatedAt: now.UnixMilli(), Owner: owner, ClientNotAfter: r.TLS.PeerCertificates[0].NotAfter.UnixMilli()}
	b.operations[id] = op
	b.queue = append(b.queue, id)
	reply(w, 202, op)
}

// Update publishes an allowlisted Android snapshot and acknowledges dispatch, never network success.
func (b *Bridge) Update(snapshot string, id, result string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if json.Valid([]byte(snapshot)) {
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(snapshot), &fields) != nil || fields == nil {
			return
		}
		fields["instanceId"], _ = json.Marshal(b.instanceID)
		b.snapshot, _ = json.Marshal(fields)
		b.updated = time.Now()
	}
	if op := b.operations[id]; op != nil && op.State == "dispatching" {
		op.State = "dispatched"
		if result != "" {
			op.State = "failed"
			op.Error = result
		}
	}
}
func (b *Bridge) Next() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.queue) > 0 {
		id := b.queue[0]
		b.queue = b.queue[1:]
		op := b.operations[id]
		if op == nil {
			continue
		}
		if time.Now().UnixMilli()-op.CreatedAt > 30000 || (op.ClientNotAfter > 0 && time.Now().UnixMilli() > op.ClientNotAfter) {
			op.State = "failed"
			op.Error = "expired"
			continue
		}
		// Recheck pairing at execution, including removal or downgrade of a queued caller.
		raw, err := os.ReadFile(b.policyPath)
		var p Policy
		authorized := false
		if err == nil && json.Unmarshal(raw, &p) == nil {
			for _, c := range p.Clients {
				if c.SHA256 == op.Owner && c.Role == "control" {
					authorized = true
				}
			}
		}
		if !authorized {
			op.State = "failed"
			op.Error = "revoked"
			continue
		}
		op.State = "dispatching"
		out, _ := json.Marshal(struct {
			*Operation
			Client string `json:"client"`
		}{op, op.Owner})
		return string(out)
	}
	return ""
}
