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

// MaxLocationsBytes bounds the catalog the app may publish (IPRoyal's is about 900 KB): bounded memory, as for receipts.
const MaxLocationsBytes = 4 << 20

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

// Place is one entry of the provider's location catalog: a country, a state or a city, with the code the location command takes.
type Place struct {
	Code   string  `json:"code"`
	Name   string  `json:"name"`
	States []Place `json:"states,omitempty"`
	Cities []Place `json:"cities,omitempty"`
}

// Locations is the catalog of the active provider as the app last published it (SetLocations).
type Locations struct {
	Provider  string  `json:"provider"`
	Source    string  `json:"source"`
	FetchedAt int64   `json:"fetchedAt"`
	Countries []Place `json:"countries"`
}

type Bridge struct {
	mu         sync.Mutex
	policyPath string
	instanceID string
	snapshot   json.RawMessage
	updated    time.Time
	operations map[string]*Operation
	queue      []string
	locations  *Locations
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
	if r := p.roleOf(hex.EncodeToString(sum[:])); r != "" {
		return r, nil
	}
	return "", errors.New("unpaired client")
}

// roleOf is a pin's role ("" = not paired). The one rule for TLS, every request and queued dispatch: the first entry
// with the pin decides, and an entry with an unknown role pairs nothing (a later entry can't widen it).
func (p Policy) roleOf(pin string) string {
	for _, c := range p.Clients {
		if c.SHA256 == pin {
			if c.Role == "read" || c.Role == "control" {
				return c.Role
			}
			return ""
		}
	}
	return ""
}

// Receipts kept per client and in all: one client can't fill the table and lock the others out.
const (
	maxOpsPerClient = 64
	maxOps          = 1024
)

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
	// The location catalog is read under the lock but written after it: a slow client never holds up Update or the commands.
	if r.Method == "GET" && (r.URL.Path == "/v1/locations" || strings.HasPrefix(r.URL.Path, "/v1/locations/")) {
		code, body := b.locationsAnswer(r.URL.Path)
		w.WriteHeader(code)
		w.Write(body)
		return
	}
	// The body before the lock: a client that sends it slowly must not hold up everyone else (nor the node's shutdown).
	var raw []byte
	var bodyErr error
	if r.Method == "POST" {
		raw, bodyErr = io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	}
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
	if bodyErr != nil {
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
	mine := 0
	for _, op := range b.operations {
		if op.Owner == owner {
			mine++
		}
	}
	if mine >= maxOpsPerClient || len(b.operations) >= maxOps || len(b.queue) >= 16 {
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

// locationsAnswer encodes a location answer under the lock: the countries alone, or one country with its states and cities, so no
// answer carries the whole catalog.
func (b *Bridge) locationsAnswer(path string) (int, []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	encode := func(code int, v any) (int, []byte) {
		out, _ := json.Marshal(v)
		return code, append(out, '\n')
	}
	if b.locations == nil {
		return encode(503, map[string]string{"error": "locations_unavailable"})
	}
	meta := map[string]any{"provider": b.locations.Provider, "source": b.locations.Source, "fetchedAt": b.locations.FetchedAt}
	if path == "/v1/locations" {
		countries := make([]Place, 0, len(b.locations.Countries))
		for _, c := range b.locations.Countries {
			countries = append(countries, Place{Code: c.Code, Name: c.Name})
		}
		meta["countries"] = countries
		return encode(200, meta)
	}
	code := strings.TrimPrefix(path, "/v1/locations/")
	for _, c := range b.locations.Countries {
		if c.Code == code {
			meta["country"] = c
			return encode(200, meta)
		}
	}
	return encode(404, map[string]string{"error": "unknown_country"})
}

// SetLocations publishes the active provider's location catalog. Invalid JSON keeps the last good catalog; an empty country list clears it.
func (b *Bridge) SetLocations(catalog string) {
	if len(catalog) > MaxLocationsBytes {
		return
	}
	var l Locations
	if json.Unmarshal([]byte(catalog), &l) != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(l.Countries) == 0 {
		b.locations = nil
		return
	}
	b.locations = &l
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
		authorized := err == nil && json.Unmarshal(raw, &p) == nil && p.roleOf(op.Owner) == "control"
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
