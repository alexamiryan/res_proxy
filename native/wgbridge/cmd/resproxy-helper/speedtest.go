package main

// speedTest measures the chain the way apps use it (through every hop, outside the traffic gate): latency (fastest of
// three small requests), download and upload, each capped by bytes and time so a test costs at most about
// maxDown + maxUp of proxy traffic.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"resproxy/wgbridge/internal/chain"
)

type speedArgs struct {
	// Base URL of a Cloudflare-compatible speed server: GET {base}/__down?bytes=N, POST {base}/__up.
	Base    string `json:"base"`
	MaxDown int64  `json:"maxDown"` // bytes
	MaxUp   int64  `json:"maxUp"`
	Seconds int    `json:"seconds"` // per direction
	// Direct: no chain (iOS light Direct), the helper's own sockets.
	Direct bool `json:"direct"`
}

type speedResult struct {
	LatencyMs int     `json:"latencyMs"`
	DownMbps  float64 `json:"downMbps"`
	UpMbps    float64 `json:"upMbps"`
	DownBytes int64   `json:"downBytes"`
	UpBytes   int64   `json:"upBytes"`
	Error     string  `json:"error,omitempty"`
}

func runSpeedTest(dial func(ctx context.Context, addr string) (net.Conn, error), a speedArgs) speedResult {
	if a.Base == "" {
		a.Base = "https://speed.cloudflare.com"
	}
	if a.MaxDown <= 0 {
		a.MaxDown = 25 << 20
	}
	if a.MaxUp <= 0 {
		a.MaxUp = 10 << 20
	}
	if a.Seconds <= 0 {
		a.Seconds = 8
	}
	// A base that doesn't parse would give nil requests below (a panic ends the whole iOS tunnel).
	if u, err := url.Parse(a.Base); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return speedResult{Error: "bad speed test server address"}
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy:               nil,
		DialContext:         func(ctx context.Context, _, addr string) (net.Conn, error) { return dial(ctx, addr) },
		TLSHandshakeTimeout: 15 * time.Second,
		MaxIdleConns:        2,
	}}
	defer client.CloseIdleConnections()
	var res speedResult
	per := time.Duration(a.Seconds) * time.Second

	// Latency: time to the response headers of an empty download, best of three (the first also opens the
	// connection, the others reuse it).
	best := time.Duration(0)
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.Base+"/__down?bytes=0", nil)
		if err != nil {
			cancel()
			res.Error = "latency: " + err.Error()
			return res
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			res.Error = "latency: " + err.Error()
			return res
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		if d := time.Since(start); i > 0 && (best == 0 || d < best) {
			best = d
		}
	}
	res.LatencyMs = int(best.Milliseconds())

	// Download.
	ctx, cancel := context.WithTimeout(context.Background(), per+10*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", a.Base, a.MaxDown), nil)
	if err != nil {
		cancel()
		res.Error = "download: " + err.Error()
		return res
	}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		res.Error = "download: " + err.Error()
		return res
	}
	start := time.Now()
	buf := make([]byte, 32<<10)
	for time.Since(start) < per && res.DownBytes < a.MaxDown {
		n, err := resp.Body.Read(buf)
		res.DownBytes += int64(n)
		if err != nil {
			break
		}
	}
	res.DownMbps = mbps(res.DownBytes, time.Since(start))
	resp.Body.Close()
	cancel()

	// Upload: a body that ends at the byte cap or the time limit.
	ctx, cancel = context.WithTimeout(context.Background(), per+10*time.Second)
	defer cancel()
	body := &timedReader{max: a.MaxUp, until: time.Now().Add(per)}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, a.Base+"/__up", body)
	if err != nil {
		res.Error = "upload: " + err.Error()
		return res
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/octet-stream")
	start = time.Now()
	resp, err = client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		res.Error = "upload: " + err.Error()
	} else {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
	}
	res.UpBytes = body.n
	if body.sentAt.After(start) {
		elapsed = body.sentAt.Sub(start)
	}
	res.UpMbps = mbps(res.UpBytes, elapsed)
	return res
}

func mbps(n int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(n*8) / d.Seconds() / 1e6
}

type timedReader struct {
	n, max int64
	until  time.Time
	sentAt time.Time
}

var zeros = make([]byte, 32<<10)

func (r *timedReader) Read(p []byte) (int, error) {
	if r.n >= r.max || time.Now().After(r.until) {
		if r.sentAt.IsZero() {
			r.sentAt = time.Now()
		}
		return 0, io.EOF
	}
	k := min(int64(len(p)), r.max-r.n, int64(len(zeros)))
	copy(p, zeros[:k])
	r.n += k
	return int(k), nil
}

var errNoChain = errors.New("relay is not running")

func (s *state) speedTest(a speedArgs) speedResult {
	if a.Direct {
		// Names via 1.1.1.1 first: in the light tunnel the system's resolver may be our own forwarder.
		dial := chain.DirectDialer()
		return runSpeedTest(func(ctx context.Context, addr string) (net.Conn, error) { return dial(ctx, addr) }, a)
	}
	return runSpeedTest(func(ctx context.Context, addr string) (net.Conn, error) {
		ch, err := s.route()
		if err != nil {
			return nil, errNoChain
		}
		return ch.Dial(ctx, addr)
	}, a)
}
