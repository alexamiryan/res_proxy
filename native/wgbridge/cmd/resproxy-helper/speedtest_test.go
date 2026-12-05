package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
)

func TestSpeedTest(t *testing.T) {
	var gotUp int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__down":
			n, _ := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
			io.CopyN(w, zeroReader{}, n)
		case "/__up":
			gotUp, _ = io.Copy(io.Discard, r.Body)
		}
	}))
	defer srv.Close()
	dials := 0
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		dials++
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	r := runSpeedTest(dial, speedArgs{Base: srv.URL, MaxDown: 3 << 20, MaxUp: 2 << 20, Seconds: 5})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	if r.DownBytes != 3<<20 || r.UpBytes != 2<<20 || gotUp != 2<<20 {
		t.Fatalf("bytes: down %d up %d (server got %d)", r.DownBytes, r.UpBytes, gotUp)
	}
	if r.DownMbps <= 0 || r.UpMbps <= 0 || dials == 0 {
		t.Fatalf("result %+v, dials %d", r, dials)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// RP_LIVE_SPEED=1: once against Cloudflare's real endpoints (chunked upload included), directly from this machine.
func TestSpeedTestLive(t *testing.T) {
	if os.Getenv("RP_LIVE_SPEED") == "" {
		t.Skip("set RP_LIVE_SPEED=1")
	}
	r := runSpeedTest(func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}, speedArgs{MaxDown: 5 << 20, MaxUp: 2 << 20, Seconds: 5})
	t.Logf("%+v", r)
	if r.Error != "" || r.DownBytes == 0 || r.UpBytes == 0 {
		t.Fatalf("live speed test: %+v", r)
	}
}
