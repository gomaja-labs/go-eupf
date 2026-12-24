//go:build linux

package main

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/core"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/server"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

type startupPlane struct {
	*ebpf.BpfObjects
	entered chan struct{}
}

func (p *startupPlane) BeginRuleTransaction(id uint64) (ebpf.RuleTransaction, error) {
	tx, err := p.BpfObjects.BeginRuleTransaction(id)
	if err == nil {
		close(p.entered)
	}
	return tx, err
}

func TestBufferStartupRejectsEarlyBUFFBeforeBindFailure(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	api := server.New(busy.Addr().String(), nil)
	plane := &startupPlane{ebpf.NewBpfObjects(), make(chan struct{})}
	plane.SetPdrMapSize(8)
	plane.SetFarMapSize(8)
	plane.SetQerMapSize(8)
	plane.SetUrrMapSize(8)
	plane.SetBufferCapacity(64, 64)
	if err := plane.Load(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plane.Close() }()
	buffers, err := core.NewPacketBuffering(plane.BpfObjects, core.BufferingOptions{
		Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = buffers.Close() }()
	resources, err := service.NewResourceManager("", 16)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := core.NewPfcpConnection("127.0.0.1:0", "127.0.0.1", "127.0.0.1", "127.0.0.1", plane, resources, nil, nil, core.DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer buffers.CancelPreparation()
	if err := conn.SetPacketBuffering(buffers); err != nil {
		t.Fatal(err)
	}
	cp := releaseProbePeer(t, "127.0.0.228")
	node := ie.NewNodeIDFQDN("startup.example")
	releaseProbeSend(t, conn, cp, message.NewAssociationSetupRequest(1, node, ie.NewRecoveryTimeStamp(time.Now())))
	if releaseProbeSetupCause(t, cp) != ie.CauseRequestAccepted {
		t.Fatal("setup failed")
	}
	req := message.NewSessionEstablishmentRequest(0, 2, node, ie.NewFSEID(77, cp.LocalAddr().(*net.UDPAddr).IP, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore),
			ie.NewUEIPAddress(6, "198.51.100.3", "", 0, 0)), ie.NewFARID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(12), ie.NewBARID(0)), ie.NewCreateBAR(ie.NewBARID(0)))
	wire := make([]byte, req.MarshalLen())
	if err := req.MarshalTo(wire); err != nil {
		t.Fatal(err)
	}
	handled := make(chan struct{})
	go func() {
		defer close(handled)
		conn.Handle(wire, cp.LocalAddr().(*net.UDPAddr))
	}()
	select {
	case <-plane.entered:
		t.Fatal("unprepared BUFF entered the rule transaction")
	case <-handled:
	case <-time.After(time.Second):
		t.Fatal("BUFF waited for readiness")
	}
	if err := cp.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, _, err := cp.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	response, err := message.ParseSessionEstablishmentResponse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if cause, err := response.Cause.Cause(); err != nil || cause != ie.CauseNoResourcesAvailable {
		t.Fatalf("early BUFF cause %d: %v", cause, err)
	}
	// Collecting failure channels still needs the PFCP state lock.
	ctx := t.Context()
	httpErrors := make(chan error, 1)
	go func() { httpErrors <- runAPI(ctx, api, buffers) }()
	done := make(chan error, 1)
	go func() {
		events := serviceEvents{n4: conn.Failures(), http: httpErrors}
		_, err := events.wait(ctx, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("lost API bind error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("API bind failure deadlocked behind BUFF admission")
	}
	if conn.GetSessionCount() != 0 {
		t.Fatal("BUFF session published after failed startup")
	}
}
