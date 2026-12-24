// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

type fencePlane struct {
	MapOperationsMock
	calls   [][]uint64
	grace   chan error
	deleted int
}

func (p *fencePlane) FencePDRs(ids []uint64) (<-chan error, error) {
	p.calls = append(p.calls, slices.Clone(ids))
	return p.grace, nil
}

func (p *fencePlane) BeginRuleTransaction(id uint64) (ebpf.RuleTransaction, error) {
	p.deleted++
	return p.MapOperationsMock.BeginRuleTransaction(id)
}

func fenceFixture(t *testing.T, n int) (*PfcpConnection, *net.UDPConn, *NodeAssociation, *fencePlane) {
	t.Helper()
	pipelineQuiet(t)
	conn := newProtocolConnection(t)
	cp := identityPeer(t, "127.0.0.1", 0)
	p := &fencePlane{grace: make(chan error, 1)}
	conn.mapOperations = p
	pipelineSetup(t, conn, cp, ie.NewNodeIDFQDN("fence.example"), 1)
	assoc := conn.associationByID("fence.example")
	for id := uint64(1); id <= uint64(n); id++ {
		assoc.Sessions[id] = NewSession(id, id, "", "", false)
	}
	t.Cleanup(func() {
		select {
		case p.grace <- nil:
		default:
		}
	})
	return conn, cp, assoc, p
}

func TestAssociationForwardingFence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		setup, fail bool
	}{
		{"release", false, false}, {"setup", true, false}, {"release failure", false, true}, {"setup failure", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, cp, old, p := fenceFixture(t, 65)
			node := ie.NewNodeIDFQDN(old.ID)
			var req message.Message = message.NewAssociationReleaseRequest(2, node)
			if tc.setup {
				req = message.NewAssociationSetupRequest(2, node, ie.NewRecoveryTimeStamp(time.Unix(1700000010, 0)))
			}
			wire := protocolWire(t, req)
			send := func() { conn.Handle(wire, cp.LocalAddr().(*net.UDPAddr)) }
			send()
			send()
			if msg := pipelineRead(t, cp, 10*time.Millisecond); msg != nil {
				t.Fatalf("premature response %T", msg)
			}
			if len(p.calls) != 1 || len(p.calls[0]) != 65 {
				t.Fatalf("expected a single fence for 65 sessions, got %v", p.calls)
			}
			for id := range old.Sessions {
				if !slices.Contains(p.calls[0], id) {
					t.Fatalf("missing fence for %d", id)
				}
			}
			service := func() {
				conn.stateMu.Lock()
				defer conn.stateMu.Unlock()
				conn.serviceReleasesLocked(time.Now())
			}
			service()
			if !old.cleaning || p.deleted != 0 || len(old.Sessions) != 65 {
				t.Fatal("admission or reclamation crossed the pending barrier")
			}
			pending := func() <-chan struct{} {
				t.Helper()
				if tc.setup {
					return pendingDone(t, conn)
				}
				conn.stateMu.RLock()
				defer conn.stateMu.RUnlock()
				if old.pendingRelease == nil {
					t.Fatal("missing Release reservation")
				}
				return old.pendingRelease.done
			}
			done := pending()
			if tc.fail {
				failure := errors.New("terminal RCU failure")
				p.grace <- failure
				select {
				case err := <-conn.Failures():
					if !errors.Is(err, failure) || !errors.Is(conn.FatalError(), failure) {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("supervisor not notified")
				}
				waitUsage(t, done)
				send()
				if pending() != done {
					t.Fatal("terminal error replaced pending outcome")
				}
				service()
				if got := pipelineRead(t, cp, 20*time.Millisecond); got != nil || p.deleted != 0 || len(p.calls) != 1 || len(old.Sessions) != 65 {
					t.Fatalf("terminal reply=%T deletions=%d fences=%d", got, p.deleted, len(p.calls))
				}
				return
			}
			p.grace <- nil
			waitUsage(t, done)
			for range 2 {
				reply := pipelineRead(t, cp, time.Second)
				if reply == nil || reply.MessageType() != req.MessageType()+1 || reply.Sequence() != 2 || pipelineCause(t, reply) != ie.CauseRequestAccepted {
					t.Fatalf("wrong response %v", reply)
				}
				if len(p.calls) != 1 {
					t.Fatal("duplicate executed the procedure twice")
				}
				if p.deleted == 0 {
					service()
					if p.deleted != 64 || len(old.Sessions) != 1 {
						t.Fatalf("first batch reclaimed %d", p.deleted)
					}
					send()
				}
			}
			service()
			if p.deleted != 65 {
				t.Fatalf("reclaimed %d sessions", p.deleted)
			}
		})
	}
}

func TestRetainedSetupAndEntityRestartFence(t *testing.T) {
	conn, cp, assoc, p := fenceFixture(t, 2)
	peer := cp.LocalAddr().(*net.UDPAddr)
	assoc.sessionEntities[1] = peer.IP.String()
	assoc.sessionEntities[2] = "127.0.0.3"
	conn.Handle(protocolWire(t, message.NewAssociationSetupRequest(2, ie.NewNodeIDFQDN(assoc.ID), ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0)), ie.NewPFCPSessionRetentionInformation())), peer)
	reply, ok := pipelineRead(t, cp, time.Second).(*message.AssociationSetupResponse)
	if !ok || !reply.PFCPASRspFlags.HasPSREI() || len(p.calls) != 0 {
		t.Fatal("retained Setup interrupted forwarding")
	}
	current := conn.associationByID(assoc.ID)
	for i := range 2 {
		conn.Handle(protocolWire(t, message.NewHeartbeatRequest(uint32(3+i), ie.NewRecoveryTimeStamp(time.Unix(int64(1700000000+i), 0)))), peer)
		if pipelineRead(t, cp, time.Second) == nil {
			t.Fatal("missing heartbeat response")
		}
	}
	if len(p.calls) != 1 || !slices.Equal(p.calls[0], []uint64{1}) || current.Sessions[2] == nil || current.Sessions[1] != nil {
		t.Fatalf("entity restart fenced %v", p.calls)
	}
	conn.stateMu.Lock()
	conn.serviceReleasesLocked(time.Now())
	conn.stateMu.Unlock()
	if p.deleted != 0 {
		t.Fatal("restart reclaimed before grace")
	}
	p.grace <- nil
	deadline := time.Now().Add(time.Second)
	for {
		conn.stateMu.Lock()
		conn.serviceReleasesLocked(time.Now())
		conn.stateMu.Unlock()
		if p.deleted == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("restart did not release after grace")
		}
		time.Sleep(time.Millisecond)
	}
}
