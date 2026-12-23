package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	kernel "github.com/cilium/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/core"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestSuperviseWaitsForDeferredCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cleaned := false
	run := func(ctx context.Context, _ func() time.Time) error {
		defer func() { cleaned = true }()
		<-ctx.Done()
		return nil
	}
	cancel()
	if err := supervise(ctx, run, time.Second); err != nil {
		t.Fatal(err)
	}
	if !cleaned {
		t.Fatal("returned before cleanup")
	}
}
func TestSuperviseBoundsHungShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	unblock := make(chan struct{})
	err := supervise(ctx, func(context.Context, func() time.Time) error { <-unblock; return nil }, 10*time.Millisecond)
	close(unblock)
	if err == nil || !strings.Contains(err.Error(), "shutdown deadline") {
		t.Fatalf("error=%v", err)
	}
}
func TestSupervisePreservesStartupFailure(t *testing.T) {
	failure := errors.New("startup failed")
	if err := supervise(context.Background(), func(context.Context, func() time.Time) error { return failure }, time.Second); !errors.Is(err, failure) {
		t.Fatal(err)
	}
}
func TestSDFListenerInitializationReturnsFailure(t *testing.T) {
	m, err := kernel.NewMap(&kernel.MapSpec{Type: kernel.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := newStartupSdfListener(m)
	if err == nil || listener != nil {
		t.Fatalf("listener=%v error=%v", listener, err)
	}
}

func TestAssociationReleaseWaitUsesLockedSnapshots(t *testing.T) {
	resources, err := service.NewResourceManager("", 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := core.NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", nil, resources, nil, nil, core.DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			request := message.NewAssociationSetupRequest(1, ie.NewNodeIDFQDN("synthetic.example"), ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0)))
			wire := make([]byte, request.MarshalLen())
			if err := request.MarshalTo(wire); err != nil {
				t.Error(err)
				return
			}
			conn.Handle(wire, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 8805})
			conn.DeleteAllAssociations()
		}
	}()
	if err := waitForAllAssocReleases(ctx, conn); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	cancel()
	<-done
}

func TestManagementReleaseDoesNotBlockSupervisor(t *testing.T) {
	for _, fatal := range []bool{false, true} {
		t.Run(map[bool]string{true: "fatal", false: "signal"}[fatal], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			resets := make(releaseRequests)
			failures := make(chan error, 1)
			events := serviceEvents{resets: resets, n4: failures}
			started := make(chan struct{}, 2)
			unblock := make(chan struct{})
			defer close(unblock)
			release := func(ctx context.Context) error {
				started <- struct{}{}
				select {
				case <-unblock:
				case <-ctx.Done():
				}
				return ctx.Err()
			}
			result := make(chan error, 1)
			go func() {
				pending, err := events.wait(ctx, release)
				if pending != nil {
					<-pending
				}
				result <- err
			}()
			timeout := time.After(time.Second)
			select {
			case resets <- make(chan bool, 1):
			case <-timeout:
				t.Fatal("supervisor unavailable")
			}
			select {
			case <-started:
			case <-timeout:
				t.Fatal("release did not start")
			}
			select {
			case resets <- make(chan bool, 1):
			case <-timeout:
				t.Fatal("release blocked supervisor")
			}
			var want error
			if fatal {
				want = errors.New("PFCP failure")
				failures <- want
			} else {
				cancel()
			}
			select {
			case err := <-result:
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
				if len(started) != 0 {
					t.Fatal("overlapping management releases")
				}
			case <-timeout:
				t.Fatal("supervisor blocked by release")
			}
		})
	}
}

func TestHTTPShutdownSharesProcessDeadline(t *testing.T) {
	active := make(chan struct{})
	unblock := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { close(active); <-unblock }))
	defer srv.Close()
	resume := sync.OnceFunc(func() { close(unblock) })
	defer resume()
	go func() {
		resp, err := srv.Client().Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-active:
	case <-time.After(time.Second):
		t.Fatal("request did not start")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	metrics := make(chan struct{})
	err := supervise(ctx, func(ctx context.Context, deadline func() time.Time) error {
		first := deadline()
		shutdown, stop := context.WithDeadline(context.WithoutCancel(ctx), first)
		defer stop()
		// Spend part of the process budget before asking both listeners to drain.
		time.Sleep(40 * time.Millisecond)
		if !first.Equal(deadline()) {
			return errors.New("shutdown budget restarted")
		}
		return stopHTTP(shutdown, srv.Config.Shutdown, func(ctx context.Context) error {
			d, _ := ctx.Deadline()
			if !d.Equal(first) || ctx.Err() != nil {
				return errors.New("metrics did not share the live deadline")
			}
			close(metrics)
			resume()
			return nil
		})
	}, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("parallel shutdown failed: %v", err)
	}
	select {
	case <-metrics:
	default:
		t.Fatal("second server waited for first to stop")
	}
}

func TestManagementReleaseCoalescesFollowUp(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resets := make(releaseRequests)
	first := make(chan struct{})
	unblock := make(chan struct{})
	second := make(chan struct{})
	events := serviceEvents{resets: resets}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runs := 0
		pending, _ := events.wait(ctx, func(ctx context.Context) error {
			runs++
			switch runs {
			case 1:
				close(first)
				select {
				case <-unblock:
				case <-ctx.Done():
				}
			case 2:
				close(second)
			default:
				t.Error("extra release")
			}
			return ctx.Err()
		})
		if pending != nil {
			<-pending
		}
	}()
	if !resets.submit(ctx) {
		t.Fatal("first release not accepted")
	}
	<-first
	for i := range 2 {
		if !resets.submit(ctx) {
			t.Fatalf("follow-up %d not accepted", i+1)
		}
	}
	close(unblock)
	select {
	case <-second:
	case <-time.After(time.Second):
		t.Error("accepted release was discarded")
	}
	cancel()
	<-done
	if resets.submit(t.Context()) {
		t.Fatal("accepted after supervisor exit")
	}
}
