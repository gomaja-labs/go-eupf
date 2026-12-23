// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/net/netutil"
)

const (
	MaxBodyBytes   = 64 << 10
	maxHeaderBytes = 16 << 10
	maxConnections = 64
)

type Server struct {
	metrics    bool
	httpServer *http.Server
	ready      chan struct{}
	readyOnce  sync.Once
}

func New(addr string, handler http.Handler) *Server {
	return &Server{
		ready: make(chan struct{}),
		httpServer: &http.Server{
			Addr:           addr,
			Handler:        boundedRequests(handler),
			MaxHeaderBytes: maxHeaderBytes,
			ReadTimeout:    10 * time.Second,
			WriteTimeout:   10 * time.Second,
			IdleTimeout:    1 * time.Second,
		},
	}
}

// NewMetrics checks the actual listener address after DNS resolution.
func NewMetrics(addr string, handler http.Handler) *Server {
	s := New(addr, handler)
	s.metrics = true
	return s
}

func (s *Server) Run() error {
	log.Info().Msgf("running on %s", s.httpServer.Addr)
	l, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return err
	}
	if s.metrics && !l.Addr().(*net.TCPAddr).IP.IsLoopback() {
		log.Warn().Stringer("address", l.Addr()).Msg("Unauthenticated metrics exposed outside loopback. Restrict access to trusted scrapers.")
	}
	s.readyOnce.Do(func() { close(s.ready) })
	return s.serve(l)
}

// Ready closes after the listener is bound, independently of its address, TLS
// or authentication. A failed Listen leaves the signal open until shutdown.
func (s *Server) Ready() <-chan struct{} { return s.ready }

func (s *Server) Stop(ctx context.Context) error {
	if err := s.httpServer.Shutdown(ctx); err != nil {
		closeErr := s.httpServer.Close()
		if errors.Is(err, context.DeadlineExceeded) {
			log.Warn().Err(err).Msg("HTTP shutdown deadline reached; remaining connections force-closed")
			return closeErr
		}
		return errors.Join(err, closeErr)
	}
	return nil
}

func (s *Server) serve(l net.Listener) error {
	l = netutil.LimitListener(l, maxConnections)
	if s.httpServer.TLSConfig != nil {
		l = tls.NewListener(l, s.httpServer.TLSConfig)
	}
	return serverResult(s.httpServer.Serve(l))
}
func serverResult(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// NewTLS prepares the certificate before a listener is opened. RFC 6750 section
// 5.3 requires bearer token confidentiality; RFC 8996 sections 4 and 5 prohibits TLS 1.0/1.1.
func NewTLS(addr string, handler http.Handler, certFile, keyFile string) (*Server, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("api_tls_cert_file/api_tls_key_file: %w", err)
	}
	s := New(addr, handler)
	s.httpServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	return s, nil
}

// net/http allows an extra read buffer when parsing HTTP/1 requests. Count
// the parsed request line and fields too (RFC 9110 §5.4, RFC 6585 §5).
func headerSize(r *http.Request) int {
	size := len(r.Method) + len(r.RequestURI) + len(r.Proto) + 4 + 2
	if r.Host != "" {
		size += len("Host: ") + len(r.Host) + 2
	}
	for name, values := range r.Header {
		for _, value := range values {
			size += len(name) + len(value) + 4
		}
	}
	return size
}

func boundedRequests(next http.Handler) http.Handler {
	if next == nil {
		next = http.DefaultServeMux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if headerSize(r) > maxHeaderBytes {
			w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// CheckBody runs after access checks. Even handlers that ignore the body must
// reject oversized content before side effects (RFC 9110 §15.5.14).
func CheckBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength > MaxBodyBytes {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return false
	}
	if r.ContentLength >= 0 || r.Body == nil || r.Body == http.NoBody {
		return true
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return true
}
