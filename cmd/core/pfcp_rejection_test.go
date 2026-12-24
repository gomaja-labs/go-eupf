// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

// TS 29.244 V20.2.0 §§7.2.2.4.2, 7.2.3.2 and Tables 7.4.4.2-1,
// 7.4.4.4-1, 7.4.4.6-1, 7.5.3.1-1, 7.5.5.1-1 and 7.5.7.1-1.
// Decode the complete IE sequence so duplicates and unexpected fields
// (including a Setup Recovery Time Stamp) cannot hide in OtherIEs.
func checkRejection(t *testing.T, wire []byte, typ uint8, seq uint32, seid uint64, cause uint8, details ...*ie.IE) {
	t.Helper()
	h, err := message.ParseHeader(wire)
	if err != nil {
		t.Fatal(err)
	}
	session := typ >= message.MsgTypeSessionEstablishmentResponse
	if h.Type != typ || h.Sequence() != seq || h.HasSEID() != session || h.SEID != seid {
		t.Fatalf("header type=%d seq=%d S=%t SEID=%d, want %d %d %t %d", h.Type, h.Sequence(), h.HasSEID(), h.SEID, typ, seq, session, seid)
	}
	fields, err := ie.ParseMultiIEs(h.Payload)
	if err != nil {
		t.Fatal(err)
	}
	want := map[ie.IEType][]byte{ie.Cause: {cause}}
	if !session || typ == message.MsgTypeSessionEstablishmentResponse {
		want[ie.NodeID] = []byte{0, 127, 0, 0, 1} // local IPv4 UPF, distinct from the CP
	}
	for _, field := range details {
		want[field.Type] = field.Payload
	}
	for _, field := range fields {
		payload, ok := want[field.Type]
		if !ok {
			t.Errorf("unexpected or repeated IE %s (%x)", field.Type, field.Payload)
		} else if !bytes.Equal(field.Payload, payload) {
			t.Errorf("IE %s = %x, want %x", field.Type, field.Payload, payload)
		}
		delete(want, field.Type)
	}
	if len(want) != 0 {
		t.Errorf("missing IEs %v", want)
	}
}

func exchangeRejection(t *testing.T, conn *PfcpConnection, peer *net.UDPConn, request message.Message, seid uint64, cause uint8, details ...*ie.IE) {
	t.Helper()
	conn.Handle(protocolWire(t, request), peer.LocalAddr().(*net.UDPAddr))
	checkRejection(t, readTransaction(t, peer), request.MessageType()+1, request.Sequence(), seid, cause, details...)
}

func TestRejectionEstablishment(t *testing.T) {
	pipelineQuiet(t)
	const node = "cp.example"
	for _, tc := range []struct {
		name    string
		prepare func(*PfcpConnection, *message.SessionEstablishmentRequest)
		seid    uint64
		cause   uint8
		details []*ie.IE
	}{
		{"profile-node", func(c *PfcpConnection, r *message.SessionEstablishmentRequest) {
			c.profile, c.nodeId = HuaweiProfile{}, "up.example"
			r.CreatePDR = nil
		}, 1002, 66, []*ie.IE{ie.New(ie.NodeID, []byte("\x02up.example")), ie.NewOffendingIE(ie.CreatePDR)}},
		{"missing-node", func(_ *PfcpConnection, r *message.SessionEstablishmentRequest) { r.NodeID = nil }, 1002, 66, []*ie.IE{ie.NewOffendingIE(ie.NodeID)}},
		{"missing-fseid", func(_ *PfcpConnection, r *message.SessionEstablishmentRequest) { r.CPFSEID = nil }, 0, 66, []*ie.IE{ie.NewOffendingIE(ie.FSEID)}},
		{"bad-fseid", func(_ *PfcpConnection, r *message.SessionEstablishmentRequest) {
			r.CPFSEID = ie.New(ie.FSEID, make([]byte, 9))
		}, 0, 69, []*ie.IE{ie.NewOffendingIE(ie.FSEID)}},
		{"releasing", func(c *PfcpConnection, _ *message.SessionEstablishmentRequest) {
			c.associationByID(node).enhancedRelease = enhancedDraining
		}, 1002, 75, nil},
		{"no-local-seid", func(c *PfcpConnection, _ *message.SessionEstablishmentRequest) { c.ResourceManager = nil }, 1002, 75, nil},
		{"missing-reference", func(_ *PfcpConnection, r *message.SessionEstablishmentRequest) {
			r.CreatePDR = sessionLimitRequest(node, 2, 999).CreatePDR
		}, 1002, 73, []*ie.IE{ie.NewFailedRuleID(ie.RuleIDTypePDR, 1)}},
		{"unsupported-rule", func(_ *PfcpConnection, r *message.SessionEstablishmentRequest) {
			r.CreateQER = []*ie.IE{ie.NewCreateQER(ie.NewQERID(19), ie.NewGateStatus(0, 0), ie.NewAveragingWindow(2))}
		}, 1002, 76, []*ie.IE{ie.NewOffendingIE(ie.AveragingWindow), ie.NewFailedRuleID(ie.RuleIDTypeQER, 19)}},
		{"plan-capacity", func(c *PfcpConnection, _ *message.SessionEstablishmentRequest) { c.mapOperations = &preflightMaps{} }, 1002, 75, []*ie.IE{ie.NewFailedRuleID(ie.RuleIDTypePDR, 5)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := sessionLimitConnection(t, 1, nil, nil)
			peer := identityPeer(t, "127.0.0.25", 0)
			identitySetup(t, conn, peer, node)
			r := sessionLimitRequest(node, 2, 1)
			tc.prepare(conn, r)
			exchangeRejection(t, conn, peer, r, tc.seid, tc.cause, tc.details...)
		})
	}
}

func TestRejectionSessionCapacity(t *testing.T) {
	conn := sessionLimitConnection(t, 1, nil, nil)
	peer := identityPeer(t, "127.0.0.25", 0)
	identitySetup(t, conn, peer, "cp.example")
	pipelineEstablish(t, conn, peer, "cp.example", 33, "127.0.0.25", 1, 2)
	exchangeRejection(t, conn, peer, sessionLimitRequest("cp.example", 3, 1), 1003, 75)
}

func TestRejectionFraming(t *testing.T) {
	// TS 29.244 V20.2.0 §§7.6.3 and 7.6.7. An undecodable Establishment
	// has no usable CP F-SEID, even if the header names an existing session.
	for _, req := range []message.Message{
		message.NewAssociationSetupRequest(2), message.NewAssociationUpdateRequest(2), message.NewAssociationReleaseRequest(2),
		message.NewSessionEstablishmentRequest(11, 2), message.NewSessionModificationRequest(11, 2), message.NewSessionDeletionRequest(11, 2),
	} {
		t.Run(req.MessageTypeName(), func(t *testing.T) {
			conn := newProtocolConnection(t)
			peer := identityPeer(t, "127.0.0.25", 0)
			identitySetup(t, conn, peer, "cp.example")
			conn.associationByID("cp.example").Sessions[11] = NewSession(11, 22, "", "", false)
			seid := uint64(0)
			if req.MessageType() == message.MsgTypeSessionModificationRequest || req.MessageType() == message.MsgTypeSessionDeletionRequest {
				seid = 22
			}
			wire := protocolWire(t, req)
			binary.BigEndian.PutUint16(wire[2:], uint16(len(wire)-3))
			conn.Handle(wire, peer.LocalAddr().(*net.UDPAddr))
			checkRejection(t, readTransaction(t, peer), req.MessageType()+1, 2, seid, 68)
			wire = append(wire, 0, byte(ie.NodeID), 0, 3, 0)
			binary.BigEndian.PutUint16(wire[2:], uint16(len(wire)-4))
			conn.Handle(wire, peer.LocalAddr().(*net.UDPAddr))
			checkRejection(t, readTransaction(t, peer), req.MessageType()+1, 2, seid, 68, ie.NewOffendingIE(ie.NodeID))
		})
	}
}

func TestRejectionModificationGuards(t *testing.T) {
	for _, mode := range []string{"generation", "revision", "end-marker"} {
		t.Run(mode, func(t *testing.T) {
			conn := newProtocolConnection(t)
			peer := identityPeer(t, "127.0.0.25", 0)
			identitySetup(t, conn, peer, "cp.example")
			s := NewSession(11, 22, "", "", false)
			conn.associationByID("cp.example").Sessions[11] = s
			field := ie.NewPFCPSMReqFlags(1)
			cause := ie.CauseSystemFailure
			switch mode {
			case "generation":
				s.downlink = &downlinkNotifications{generation: math.MaxUint64}
			case "revision":
				s.bufferControlRevision = math.MaxUint64
			case "end-marker":
				s.NewFar(9, 1, ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 200, RemoteIP: 0x1e00007f})
				field = ie.NewUpdateFAR(ie.NewFARID(9), ie.NewUpdateForwardingParameters(
					ie.NewOuterHeaderCreation(0x100, 201, "127.0.0.30", "", 0, 0, 0), ie.NewPFCPSMReqFlags(2)))
				conn.endMarkers = newEndMarkerSender()
				batch, err := conn.endMarkers.reserve(make([]endMarker, maxPendingEndMarkers))
				if err != nil {
					t.Fatal(err)
				}
				defer batch.release()
				cause = ie.CauseNoResourcesAvailable
			}
			exchangeRejection(t, conn, peer, message.NewSessionModificationRequest(11, 2, field), 22, cause)
		})
	}
}

func TestRejectionAssociation(t *testing.T) {
	pipelineQuiet(t)
	node := ie.NewNodeIDFQDN("cp.example")
	stamp := ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0))
	for _, tc := range []struct {
		name      string
		request   message.Message
		prepare   func(*PfcpConnection)
		cause     uint8
		offending ie.IEType
	}{
		{"missing-timestamp", message.NewAssociationSetupRequest(2, node), nil, 66, ie.RecoveryTimeStamp},
		{"shutdown", message.NewAssociationSetupRequest(2, node, stamp), func(c *PfcpConnection) { c.ResourceManager.BeginShutdown() }, 75, 0},
		{"releasing", message.NewAssociationSetupRequest(2, node, stamp), func(c *PfcpConnection) { c.releasing = true }, 75, 0},
		{"terminal", message.NewAssociationSetupRequest(2, node, stamp), func(c *PfcpConnection) { c.terminalError = syscall.EIO }, 75, 0},
		{"old-releasing", message.NewAssociationSetupRequest(2, node, stamp), func(c *PfcpConnection) { c.associationByID("cp.example").releaseRequestSent = true }, 75, 0},
		{"capacity", message.NewAssociationSetupRequest(2, ie.NewNodeIDFQDN("other.example"), stamp), func(c *PfcpConnection) { c.maxAssociations = 1 }, 75, 0},
		{"future-stamp", message.NewAssociationSetupRequest(2, node, ie.NewRecoveryTimeStamp(time.Now().Add(2*time.Hour))), nil, 64, 0},
		{"update-missing-node", message.NewAssociationUpdateRequest(2), nil, 66, ie.NodeID},
		{"update-unknown", message.NewAssociationUpdateRequest(2, ie.NewNodeIDFQDN("other.example")), nil, 72, 0},
		{"update-unsupported", message.NewAssociationUpdateRequest(2, node, ie.NewPFCPAUReqFlags(1)), nil, 76, ie.PFCPAUReqFlags},
		{"release-missing-node", message.NewAssociationReleaseRequest(2), nil, 66, ie.NodeID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newProtocolConnection(t)
			peer := identityPeer(t, "127.0.0.25", 0)
			identitySetup(t, conn, peer, "cp.example")
			if tc.prepare != nil {
				tc.prepare(conn)
			}
			var details []*ie.IE
			if tc.offending != 0 {
				details = append(details, ie.NewOffendingIE(tc.offending))
			}
			exchangeRejection(t, conn, peer, tc.request, 0, tc.cause, details...)
		})
	}
}

// The dispatcher normally intercepts validation and association failures.
// Direct procedure calls must produce the same rejection on the wire.
func TestRejectionDirectAndDispatched(t *testing.T) {
	node := ie.NewNodeIDFQDN("cp.example")
	cp := ie.NewFSEID(22, net.IPv4(127, 0, 0, 25), nil)
	for _, tc := range []struct {
		name      string
		request   message.Message
		seid      uint64
		cause     uint8
		offending ie.IEType
	}{
		{"establishment", sessionLimitRequest("cp.example", 2, 1), 1002, 72, 0},
		{"modification", message.NewSessionModificationRequest(11, 2), 0, 72, 0},
		{"deletion", message.NewSessionDeletionRequest(11, 2), 0, 72, 0},
		{"bad-establishment", message.NewSessionEstablishmentRequest(0, 2, node, cp), 22, 66, ie.CreatePDR},
		{"bad-modification", message.NewSessionModificationRequest(11, 2, ie.NewUpdateFAR()), 0, 67, ie.FARID},
		{"bad-setup", message.NewAssociationSetupRequest(2, node), 0, 66, ie.RecoveryTimeStamp},
		{"bad-update", message.NewAssociationUpdateRequest(2), 0, 66, ie.NodeID},
		{"bad-release", message.NewAssociationReleaseRequest(2), 0, 66, ie.NodeID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newProtocolConnection(t)
			peer := identityPeer(t, "127.0.0.25", 0)
			var details []*ie.IE
			if tc.offending != 0 {
				details = append(details, ie.NewOffendingIE(tc.offending))
			}
			exchangeRejection(t, conn, peer, tc.request, tc.seid, tc.cause, details...)
			typ := tc.request.MessageType()
			reply, _, err := conn.pfcpHandlerMap[typ](conn, tc.request, testContext(conn, "127.0.0.25"))
			if reply == nil {
				t.Fatalf("no direct reply: %v", err)
			}
			checkRejection(t, protocolWire(t, reply), typ+1, 2, tc.seid, tc.cause, details...)
		})
	}
}

func TestRejectionSessionLookup(t *testing.T) {
	conn := newProtocolConnection(t)
	peer := identityPeer(t, "127.0.0.25", 0)
	identitySetup(t, conn, peer, "cp.example")
	assoc := conn.associationByID("cp.example")
	assoc.Sessions[11] = NewSession(11, 22, "", "", false)
	exchangeRejection(t, conn, peer, message.NewSessionModificationRequest(99, 2), 0, 65)
	exchangeRejection(t, conn, peer, message.NewSessionDeletionRequest(99, 3), 0, 65)
	exchangeRejection(t, conn, peer, message.NewSessionModificationRequest(11, 4, ie.New(ie.FSEID, nil)), 22, 69, ie.NewOffendingIE(ie.FSEID))
	// The attempted CP change cannot redirect a rejected modification.
	exchangeRejection(t, conn, peer, message.NewSessionModificationRequest(11, 5,
		ie.NewFSEID(33, net.IPv4(127, 0, 0, 26), nil), ie.NewRemoveFAR(ie.NewFARID(7))), 22, 73, ie.NewFailedRuleID(ie.RuleIDTypeFAR, 7))
}

// Fail a rule operation after the journal opens, then optionally fail its
// rollback. The latter supersedes the rule error and its Failed Rule ID.
type rejectionPlane struct {
	sessionFailurePlane
	ruleError error
}

func (p *rejectionPlane) BeginRuleTransaction(uint64) (ebpf.RuleTransaction, error) {
	return &sessionFailureTransaction{ForwardingPlaneController: p, plane: &p.sessionFailurePlane}, nil
}
func (p *rejectionPlane) GetNextFAR() (uint32, error) { return 0, p.ruleError }
func (p *rejectionPlane) DeleteFar(uint32) error      { return p.ruleError }

func TestRejectionTransactions(t *testing.T) {
	pipelineQuiet(t)
	for _, req := range []message.Message{
		sessionLimitRequest("cp.example", 2, 1),
		message.NewSessionModificationRequest(11, 2, ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(1))),
		message.NewSessionDeletionRequest(11, 2),
	} {
		for _, phase := range []string{"capacity", "io", "space", "rollback", "commit"} {
			t.Run(req.MessageTypeName()+"/"+phase, func(t *testing.T) {
				plane := &rejectionPlane{ruleError: ebpf.ErrRuleCapacity}
				conn := sessionLimitConnection(t, 2, nil, plane)
				// Stop injecting errors before Close retires the surviving session.
				t.Cleanup(func() { conn.mapOperations = &MapOperationsMock{} })
				peer := identityPeer(t, "127.0.0.25", 0)
				identitySetup(t, conn, peer, "cp.example")
				remote := uint64(22)
				if req.MessageType() == message.MsgTypeSessionEstablishmentRequest {
					remote = 1002
				} else {
					s := NewSession(11, remote, "", "", false)
					if req.MessageType() == message.MsgTypeSessionDeletionRequest {
						s.NewFar(1, 1, ebpf.FarInfo{Action: 1})
					}
					conn.associationByID("cp.example").Sessions[11] = s
				}
				switch phase {
				case "io":
					plane.ruleError = syscall.EIO
					exchangeRejection(t, conn, peer, req, remote, 77, ie.NewFailedRuleID(ie.RuleIDTypeFAR, 1))
				case "space":
					plane.ruleError = syscall.ENOSPC
					fallthrough
				case "capacity":
					exchangeRejection(t, conn, peer, req, remote, 75, ie.NewFailedRuleID(ie.RuleIDTypeFAR, 1))
				case "rollback":
					plane.rollbackError = syscall.EIO
					exchangeRejection(t, conn, peer, req, remote, 77)
				case "commit":
					conn.mapOperations = &sessionFailurePlane{commitError: syscall.EIO}
					exchangeRejection(t, conn, peer, req, remote, 77)
				}
			})
		}
	}
}

func TestTerminalGraceFailureKeepsCommittedOutcome(t *testing.T) {
	for _, req := range []message.Message{
		message.NewSessionModificationRequest(11, 2, ie.NewRemoveURR(ie.NewURRID(9))),
		message.NewSessionDeletionRequest(11, 2),
	} {
		t.Run(req.MessageTypeName(), func(t *testing.T) {
			conn := newProtocolConnection(t)
			plane := &delayedUsagePlane{}
			conn.mapOperations = plane
			peer := identityPeer(t, "127.0.0.1", 0)
			identitySetup(t, conn, peer, "cp.example")
			s := NewSession(11, 22, "", "", false)
			s.NewUrr(9, 1, ebpf.UrrInfo{})
			conn.indexSession(conn.associationByID("cp.example"), s, 1)
			wire, addr := protocolWire(t, req), peer.LocalAddr().(*net.UDPAddr)
			failures := conn.Failures()
			conn.Handle(wire, addr)
			done := pendingDone(t, conn)
			plane.transaction.ready <- syscall.EIO
			waitUsage(t, done)
			conn.Handle(wire, addr)
			if reply := pipelineRead(t, peer, 30*time.Millisecond); reply != nil || pendingDone(t, conn) != done {
				t.Fatal("terminal failure sent a response or replaced the pending replay")
			}
			current := conn.associationByID("cp.example").Sessions[11]
			if req.MessageType() == message.MsgTypeSessionDeletionRequest {
				if current != nil {
					t.Fatal("committed deletion rolled back")
				}
			} else if current == nil || len(current.URRs) != 0 {
				t.Fatal("committed modification rolled back")
			}
			select {
			case err := <-failures:
				if !errors.Is(err, syscall.EIO) || !errors.Is(conn.FatalError(), err) {
					t.Fatal("missing terminal error")
				}
			default:
				t.Fatal("no shutdown signal")
			}
		})
	}
}

func TestRejectionDispatch(t *testing.T) {
	node := ie.NewNodeIDFQDN("cp.example")
	for _, req := range []message.Message{
		message.NewAssociationSetupRequest(2, node, ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0))),
		message.NewAssociationUpdateRequest(2, node), message.NewAssociationReleaseRequest(2, node),
		sessionLimitRequest("cp.example", 2, 1), message.NewSessionModificationRequest(11, 2, ie.NewFSEID(33, net.IPv4(127, 0, 0, 25), nil)), message.NewSessionDeletionRequest(11, 2),
	} {
		t.Run(req.MessageTypeName(), func(t *testing.T) {
			conn := newProtocolConnection(t)
			peer := identityPeer(t, "127.0.0.25", 0)
			identitySetup(t, conn, peer, "cp.example")
			conn.associationByID("cp.example").Sessions[11] = NewSession(11, 22, "", "", false)
			// A refused source cannot learn a stored CP SEID. Establishment
			// already supplied its own F-SEID.
			conn.peerBindings = map[string][]netip.Prefix{"cp.example": {netip.MustParsePrefix("192.0.2.0/24")}}
			seid := uint64(0)
			if req.MessageType() == message.MsgTypeSessionEstablishmentRequest {
				seid = 1002
			}
			exchangeRejection(t, conn, peer, req, seid, 64)
			conn.peerBindings = nil

			// Exercise the dispatcher's encoding fallback separately from SendMessage.
			if req.SEID() != 0 {
				seid = 22
			}
			conn.pfcpHandlerMap = PfcpHandlerMap{req.MessageType(): func(c *PfcpConnection, m message.Message, ctx RequestContext) (message.Message, bool, error) {
				return c.errorResponse(m.MessageType()+1, ctx.responseSEID(m), m.Sequence(), ie.CauseRequestRejected, ie.NewNodeIDFQDN("")), false, nil
			}}
			exchangeRejection(t, conn, peer, req, seid, 77)
		})
	}
}
