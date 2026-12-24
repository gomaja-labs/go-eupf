// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"encoding/binary"
	"net"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestAssociationResponseWaitsForTunnelOutput(t *testing.T) {
	pipelineQuiet(t)
	for _, trigger := range []string{"release", "setup", "release after deletion", "idle"} {
		t.Run(trigger, func(t *testing.T) {
			options := BufferingOptions{Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute}
			plane, buffering, conn, assoc, session, cp := packetBufferFixtureStartOptions(t, false, options)
			packetBufferRoute(t, plane)
			if out, err := exec.Command("ip", "link", "set", "buffer-output", "mtu", "1280").CombinedOutput(); err != nil {
				t.Fatalf("set tunnel MTU: %v %s", err, out)
			}
			dst := net.IP{198, 51, 100, 2}
			session.FARs[1] = SFarInfo{FarInfo: ebpf.FarInfo{
				Action: 2, OuterHeaderCreation: 1, Teid: 200, RemoteIP: binary.LittleEndian.Uint32(net.IP{198, 18, 1, 2}),
			}}
			publishBufferSession(t, conn, assoc, session, dst)

			// Enable the real XDP producer but hold the reader until the
			// request has reached the fence. No worker scheduling race.
			reader, err := ringbuf.NewReader(plane.TunnelEvents)
			if err != nil {
				t.Fatal(err)
			}
			sender := buffering.sender.(*bufferPacketSender)
			sender.events, sender.stopped = reader, make(chan struct{})
			start := sync.OnceFunc(func() { go sender.serveTunnels() })
			t.Cleanup(start)
			if err := plane.TunnelWorkerEnabled.Set(uint32(1)); err != nil {
				t.Fatal(err)
			}
			if trigger == "idle" {
				start()
			} else {
				for i := range 3 {
					before := reader.AvailableBytes()
					frame := bufferKernelPacketFor(t, uint16(i), dst, make([]byte, 1300+i))
					if _, _, err := plane.UpfIpEntrypointFunc.Test(frame); err != nil || reader.AvailableBytes() <= before {
						t.Fatalf("XDP did not queue tunnel packet %d: %v", i, err)
					}
				}
			}

			peer := cp.LocalAddr().(*net.UDPAddr)
			if trigger == "release after deletion" {
				conn.Handle(protocolWire(t, message.NewSessionDeletionRequest(session.LocalSEID, 2)), peer)
				reply, ok := pipelineRead(t, cp, time.Second).(*message.SessionDeletionResponse)
				if !ok || pipelineCause(t, reply) != ie.CauseRequestAccepted || len(assoc.Sessions) != 0 {
					t.Fatalf("last session deletion failed: %v", reply)
				}
			}
			node := ie.NewNodeIDFQDN(assoc.ID)
			var req message.Message = message.NewAssociationReleaseRequest(3, node)
			var done <-chan struct{}
			prior := make(chan struct{})
			if trigger == "setup" {
				// Keep the replay entry pending until we can join the response
				// worker before the fixture restores its trace settings.
				assoc.fence = prior
				req = message.NewAssociationSetupRequest(3, node, ie.NewRecoveryTimeStamp(time.Unix(1700000010, 0)))
			}
			deadline := time.Now().Add(500 * time.Millisecond)
			conn.Handle(protocolWire(t, req), peer)
			if trigger == "setup" {
				done = pendingDone(t, conn)
				close(prior)
			} else {
				conn.stateMu.RLock()
				if assoc.pendingRelease != nil {
					done = assoc.pendingRelease.done
				}
				conn.stateMu.RUnlock()
			}
			if done != nil {
				t.Cleanup(func() {
					start()
					waitUsage(t, done)
				})
			}
			if trigger != "idle" {
				if reply := pipelineRead(t, cp, 100*time.Millisecond); reply != nil {
					t.Fatalf("premature %T with %d queued tunnel bytes", reply, reader.AvailableBytes())
				}
				start()
				deadline = time.Now().Add(time.Second)
			}
			reply := pipelineRead(t, cp, time.Until(deadline))
			if reply == nil || reply.MessageType() != req.MessageType()+1 || reply.Sequence() != req.Sequence() || pipelineCause(t, reply) != ie.CauseRequestAccepted {
				t.Fatalf("missing or incorrect response: %v", reply)
			}
			if queued := reader.AvailableBytes(); queued != 0 {
				t.Fatalf("%d tunnel bytes still queued after %T", queued, reply)
			}
		})
	}
}
