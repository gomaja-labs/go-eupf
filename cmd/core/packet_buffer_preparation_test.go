//go:build linux

package core

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type canceledBufferSender struct{ bufferSenderFunc }

func (canceledBufferSender) initialize(ctx context.Context) error { return ctx.Err() }

func TestPacketBufferPreparationShutdown(t *testing.T) {
	ready := &PacketBuffering{prepareDone: make(chan struct{}), prepareStop: make(chan struct{})}
	close(ready.prepareDone)
	ready.CancelPreparation()
	failures := 0
	for range 200 {
		if err := ready.checkPreparation(); err != nil {
			failures++
		}
	}
	if failures != 0 {
		t.Errorf("shutdown revoked initialized output in %d of 200 checks", failures)
	}

	starting := &PacketBuffering{prepareDone: make(chan struct{}), prepareStop: make(chan struct{})}
	starting.CancelPreparation()
	err := starting.checkPreparation()
	var failure *requestIEError
	if !errors.As(err, &failure) || failure.cause != ie.CauseSystemFailure || failure.offending != ie.ApplyAction {
		t.Fatalf("canceled initialization: got %v, want system failure (77) for Apply Action", err)
	}
}

func TestPacketBufferPreparationCancellationIsDebug(t *testing.T) {
	var output bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&output).Level(zerolog.DebugLevel)
	defer func() { log.Logger = previous }()
	buffering := &PacketBuffering{
		plane: ebpf.NewBpfObjects(), sender: canceledBufferSender{},
		prepareDone: make(chan struct{}), prepareStop: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	<-buffering.Start(ctx)
	if strings.Contains(output.String(), `"level":"error"`) || !strings.Contains(output.String(), `"level":"debug"`) {
		t.Fatalf("cancellation logged as initialization failure: %s", output.String())
	}
}
