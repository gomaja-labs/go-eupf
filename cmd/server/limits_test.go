package server

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func serveTestHTTP(t *testing.T, handler http.Handler) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(l.Addr().String(), handler)
	done := make(chan error, 1)
	go func() { done <- s.serve(l) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := s.Stop(ctx); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return "http://" + l.Addr().String()
}

func TestHTTPRequestBounds(t *testing.T) {
	base := serveTestHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if CheckBody(w, r) {
			w.WriteHeader(204)
		}
	}))
	client := http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		body, header int
		chunked      bool
		status       int
	}{
		{65536, 100, false, 204}, {65537, 0, false, 413}, {65537, 0, true, 413}, {65536, 0, true, 204},
		{0, 16385, false, 431}, {0, 32768, false, 431}, {0, 15000, false, 204},
	} {
		body := strings.NewReader(strings.Repeat("x", tc.body))
		var reader io.Reader = body
		if tc.chunked {
			reader = io.NopCloser(body)
		}
		req, err := http.NewRequest("POST", base+"/metrics", reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Test", strings.Repeat("a", tc.header))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%+v: status %d", tc, resp.StatusCode)
		}
	}
}

func TestHTTPConnectionCap(t *testing.T) {
	entered := make(chan struct{}, 65)
	release := make(chan struct{}, 65)
	base := serveTestHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(204)
	}))
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	results := make(chan error, 65)
	defer close(release)
	for range 65 {
		go func() {
			resp, err := client.Get(base)
			if err == nil {
				_ = resp.Body.Close()
			}
			results <- err
		}()
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for i := range 64 {
		select {
		case <-entered:
		case <-timer.C:
			t.Fatalf("only %d requests entered", i)
		}
	}
	select {
	case <-entered:
		t.Fatal("connection 65 reached handler")
	case <-time.After(100 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case <-entered:
	case <-timer.C:
		t.Fatal("queued connection was not admitted")
	}
	for range 64 {
		release <- struct{}{}
	}
	for range 65 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
}

func TestMetricsWarnOnlyOutsideLoopback(t *testing.T) {
	old := log.Logger
	defer func() { log.Logger = old }()
	for _, addr := range []string{"127.0.0.1:0", ":0"} {
		var buf bytes.Buffer
		log.Logger = zerolog.New(&buf).Level(zerolog.WarnLevel)
		s := NewMetrics(addr, nil)
		result := make(chan error, 1)
		go func() { result <- s.Run() }()
		select {
		case <-s.Ready():
		case err := <-result:
			t.Fatal(err)
		case <-time.After(time.Second):
			t.Fatal("listener did not start")
		}
		if err := s.Stop(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "Unauthenticated metrics") != (addr == ":0") {
			t.Errorf("metrics bind %s warning: %s", addr, buf.String())
		}
	}
}

func TestChunkedBodyUntouchedBeforeAuthentication(t *testing.T) {
	body := strings.NewReader(strings.Repeat("x", MaxBodyBytes+1))
	r := httptest.NewRequest(http.MethodPost, "/api/v1/pfcp_associations/release", io.NopCloser(body))
	w := httptest.NewRecorder()
	boundedRequests(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })).ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || body.Len() != MaxBodyBytes+1 {
		t.Fatalf("status %d, consumed %d bytes", w.Code, MaxBodyBytes+1-body.Len())
	}
}
