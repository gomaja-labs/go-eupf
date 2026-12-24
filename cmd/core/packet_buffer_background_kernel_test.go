//go:build linux

package core

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestPacketBufferBackgroundPreparationAnswersHeartbeat(t *testing.T) {
	plane, buffering, conn, _, _, peer := packetBufferFixtureStartOptions(t, false, BufferingOptions{Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute})
	starter, ok := any(buffering).(interface {
		Start(context.Context) <-chan struct{}
	})
	if !ok {
		t.Fatal("buffer output has no background preparation; first BUFF loads on the PFCP loop")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := time.Now()
	done := starter.Start(ctx)
	if time.Since(started) > 250*time.Millisecond {
		t.Fatal("starting background preparation blocked")
	}
	go conn.Run()
	heartbeat := message.NewHeartbeatRequest(123, ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0)), nil)
	sent := time.Now()
	if _, err := peer.WriteToUDP(protocolWire(t, heartbeat), conn.socket().LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, ok := identityRead(t, peer).(*message.HeartbeatResponse); !ok {
		t.Fatal("heartbeat was not answered during initialization")
	}
	if delay := time.Since(sent); delay > 250*time.Millisecond {
		t.Fatalf("heartbeat waited for background verification: %s", delay)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("background preparation did not finish")
	}
	if plane.UpfBufferAdmissionFunc == nil {
		t.Fatal("background preparation never installed admission")
	}
}

func TestPacketBufferCancellationInterruptsAdmission(t *testing.T) {
	_, buffering, _, _, _, _ := packetBufferFixtureStartOptions(t, false, BufferingOptions{Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute})
	completed := make(chan error, 1)
	go func() { completed <- buffering.prepareOutput(11) }()
	buffering.CancelPreparation()
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("canceled preparation admitted BUFF")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("shutdown waited for verification")
	}
}

func TestPacketBufferPreparedAdmissionDoesNotVerify(t *testing.T) {
	_, buffering, _, _, _, _ := packetBufferFixtureStartOptions(t, false, BufferingOptions{Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Exact readiness-to-admission timing belongs to the isolated chart
	// capture. This correctness test does not assume an idle verifier host.
	select {
	case <-buffering.Start(ctx):
	case <-time.After(30 * time.Second):
		t.Fatal("background preparation did not finish before admission")
	}
	started := time.Now()
	if err := buffering.prepareOutput(11); err != nil {
		t.Fatal(err)
	}
	if delay := time.Since(started); delay > 250*time.Millisecond {
		t.Fatalf("prepared BUFF admission performed more initialization: %s", delay)
	}
}

func TestPacketBufferCancellationPreventsLateInstallation(t *testing.T) {
	for _, beforeStart := range []bool{false, true} {
		t.Run(map[bool]string{false: "during-load", true: "before-start"}[beforeStart], func(t *testing.T) {
			plane, buffering, _, _, _, _ := packetBufferFixtureStartOptions(t, false, BufferingOptions{Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute})
			before := plane.UpfIpEntrypointFunc
			if beforeStart {
				buffering.CancelPreparation()
			}
			done := buffering.Start(context.Background())
			started := time.Now()
			buffering.CancelPreparation()
			if time.Since(started) > 250*time.Millisecond {
				t.Fatal("shutdown cancellation waited for verification")
			}
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("canceled output preparation did not finish")
			}
			program, err := plane.BufferKernelIngressProgram()
			if program != nil {
				_ = program.Close()
			}
			if err == nil {
				t.Fatal("shutdown cancellation left prepared output")
			}
			if plane.UpfIpEntrypointFunc != before || plane.UpfBufferAdmissionFunc != nil {
				t.Fatal("shutdown cancellation installed live forwarding")
			}
		})
	}
}

type heldBufferSender struct {
	packetBufferSender
	entered, release chan struct{}
}

func (s heldBufferSender) initialize(ctx context.Context) error {
	close(s.entered)
	select {
	case <-s.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.packetBufferSender.(*bufferPacketSender).initialize(ctx)
}

func TestBUFFDuringStartupDoesNotBlockPFCP(t *testing.T) {
	_, buffers, c, _, s, peer := packetBufferFixtureStartOptions(t, false, BufferingOptions{Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute}, func(b *ebpf.BpfObjects) {
		b.SetBufferCapacity(64, 64)
		if err := b.ResizeAllMaps(8, 8, 8, 8); err != nil {
			t.Fatal(err)
		}
	})
	clear(s.FARs)
	gate := heldBufferSender{buffers.sender, make(chan struct{}), make(chan struct{})}
	buffers.sender = gate
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := buffers.Start(ctx)
	<-gate.entered
	request := func(seq uint32) []byte {
		return protocolWire(t, message.NewSessionModificationRequest(11, seq,
			ie.NewCreateBAR(ie.NewBARID(0)), ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(12), ie.NewBARID(0))))
	}
	addr := peer.LocalAddr().(*net.UDPAddr)
	wire := request(201)
	handled := make(chan struct{})
	go func() { c.Handle(wire, addr); close(handled) }()
	select {
	case <-handled:
	case <-time.After(time.Second):
		buffers.CancelPreparation()
		<-handled
		t.Fatal("BUFF waited for startup")
	}
	if !c.stateMu.TryLock() {
		t.Fatal("BUFF held the association lock")
	}
	c.stateMu.Unlock()
	if cause := pipelineCause(t, identityRead(t, peer)); cause != ie.CauseNoResourcesAvailable {
		t.Fatalf("startup cause %d", cause)
	}
	c.Handle(protocolWire(t, message.NewHeartbeatRequest(202, ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0)))), addr)
	if _, ok := identityRead(t, peer).(*message.HeartbeatResponse); !ok {
		t.Fatal("heartbeat stalled")
	}
	close(gate.release)
	<-ready
	c.Handle(request(203), addr)
	if cause := pipelineCause(t, identityRead(t, peer)); cause != ie.CauseRequestAccepted {
		t.Fatalf("ready cause %d: %v", cause, buffers.prepareError)
	}
}
