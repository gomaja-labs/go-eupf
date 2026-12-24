// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

// RequestContext provides read-only peer identity to a PFCP handler.
// The socket and source belong to the datagram. The remaining fields
// belong to one frame and are resolved under stateMu before replay admission.
// A session binding can move on retention. This association snapshot cannot.
type RequestContext struct {
	validated        *validatedRequest
	bufferReady      <-chan struct{}
	bufferStarting   bool
	peer             netip.AddrPort
	socket           *net.UDPConn
	raw              syscall.RawConn
	socketGeneration uint64
	nodeID           string
	association      *NodeAssociation
	entity           string
	replayKey        requestKey
	replayEntry      *responseIndex
}

// Peer returns the source address and port of the incoming datagram.
func (ctx RequestContext) Peer() netip.AddrPort { return ctx.peer }

// NodeID returns the canonical peer identity when known.
func (ctx RequestContext) NodeID() string { return ctx.nodeID }

func (conn *PfcpConnection) receiveContext() RequestContext {
	conn.socketMu.RLock()
	defer conn.socketMu.RUnlock()
	ctx := RequestContext{socket: conn.udpConn, socketGeneration: conn.socketGeneration}
	if conn.packetBuffers != nil {
		ctx.bufferReady = conn.packetBuffers.prepareDone
	}
	if ctx.socket != nil {
		ctx.raw, _ = ctx.socket.SyscallConn()
	}
	return ctx
}

func (ctx RequestContext) currentSocket(conn *PfcpConnection) bool {
	// Socket publication also holds stateMu.
	return ctx.socket == conn.udpConn && ctx.socketGeneration == conn.socketGeneration && !conn.isClosed()
}

func messageNodeID(msg message.Message) *ie.IE {
	switch m := msg.(type) {
	case *message.AssociationSetupRequest:
		return m.NodeID
	case *message.AssociationSetupResponse:
		return m.NodeID
	case *message.AssociationReleaseResponse:
		return m.NodeID
	case *message.AssociationUpdateResponse:
		return m.NodeID
	case *message.AssociationReleaseRequest:
		return m.NodeID
	case *message.AssociationUpdateRequest:
		return m.NodeID
	case *message.SessionEstablishmentRequest:
		return m.NodeID
	case *message.SessionModificationRequest:
		return m.NodeID
	}
	return nil
}

// Direct procedure callers may not have passed through datagram dispatch.
func (ctx *RequestContext) validateRequest(conn *PfcpConnection, msg message.Message) *requestIEError {
	if ctx.validated == nil {
		ctx.validated, _ = normalizeRequest(msg, conn.referencePoint, conn.profile)
	}
	return ctx.validated.failure
}

func (ctx RequestContext) responseSEID(msg message.Message) uint64 {
	if msg.MessageType() == message.MsgTypeSessionEstablishmentRequest {
		return ctx.validated.cpSEID()
	}
	if ctx.association != nil {
		if session := ctx.association.Sessions[msg.SEID()]; session != nil {
			return session.RemoteSEID
		}
	}
	return 0
}

func (ctx *RequestContext) bind(conn *PfcpConnection, msg message.Message, bound *NodeAssociation) {
	if msg.IsRequest() && ctx.validated == nil {
		ctx.validated, _ = normalizeRequest(msg, conn.referencePoint, conn.profile)
	}
	source := ctx.peer.Addr().String()
	if ctx.validated != nil && messageNodeID(msg) != nil {
		ctx.nodeID = ctx.validated.nodeID
	} else if node, err := messageNodeID(msg).NodeID(); err == nil {
		ctx.nodeID = nodeIDText(node)
	}
	switch msg.(type) {
	case *message.SessionEstablishmentRequest, *message.AssociationSetupRequest, *message.AssociationUpdateRequest, *message.AssociationReleaseRequest:
		ctx.association = activeAssociation(conn.associationByID(ctx.nodeID))
	default:
		ctx.association = conn.associationForMessage(msg, source)
	}
	if ctx.association == nil && bound != nil && activeAssociation(conn.associationByID(bound.ID)) == bound {
		ctx.association = bound
	}
	if messageNodeID(msg) == nil && ctx.association != nil {
		ctx.nodeID = ctx.association.ID
	}
	ctx.entity = source
	if _, ok := msg.(*message.SessionEstablishmentRequest); ok {
		if ctx.validated != nil && ctx.validated.cp != nil {
			cp := ctx.validated.cp
			ctx.entity = entityAddresses(cp.IPv4Address, cp.IPv6Address, source)
		}
	} else if _, ok := msg.(*message.HeartbeatRequest); ok {
		if ctx.validated.heartbeatSource != "" {
			ctx.entity = ctx.validated.heartbeatSource
		}
	} else if ctx.association != nil {
		if entity := ctx.association.sessionEntities[msg.SEID()]; entity != "" {
			ctx.entity = entity
		}
	}
}

// TS 29.244 V20.2.0 §§5.8.1 and 8.2.38. The source policy is local.
// An explicit list also binds requests that identify a session only by SEID.
func (conn *PfcpConnection) allowsNode(id string, source netip.Addr) bool {
	// A zone identifies the local interface and is absent from the Node ID.
	source = source.Unmap().WithZone("")
	if len(conn.peerBindings) != 0 {
		for _, prefix := range conn.peerBindings[id] {
			if prefix.Contains(source) {
				return true
			}
		}
		return false
	}
	ip, err := netip.ParseAddr(id)
	return err != nil || ip.Unmap() == source
}

func (ctx RequestContext) validatePeer(conn *PfcpConnection, msg message.Message) error {
	source := ctx.peer.Addr()
	if messageNodeID(msg) != nil && ctx.nodeID == "" {
		return errors.New("invalid or ambiguous PFCP Node ID")
	}
	switch m := msg.(type) {
	case *message.SessionModificationRequest:
		if m.NodeID != nil {
			if ctx.association != nil && ctx.association.ID != ctx.nodeID {
				return errors.New("PFCP modification Node ID differs from session owner")
			}
		}
	case *message.SessionDeletionRequest, *message.AssociationSetupRequest, *message.AssociationSetupResponse, *message.AssociationReleaseRequest, *message.AssociationUpdateRequest, *message.SessionEstablishmentRequest:
	default:
		return nil
	}
	if ctx.nodeID != "" && !conn.allowsNode(ctx.nodeID, source) {
		return errors.New("PFCP source is not permitted for Node ID")
	}
	if len(conn.peerBindings) == 0 && ctx.association != nil && ctx.association.setupSource != "" && ctx.association.setupSource != source.String() {
		if _, err := netip.ParseAddr(ctx.nodeID); err != nil {
			log.Warn().Str("node_id", ctx.nodeID).Str("previous_source", ctx.association.setupSource).Str("source", source.String()).Msg("PFCP FQDN peer source changed")
		}
	}
	return nil
}

// TS 29.244 V20.2.0 §§5.8.1 and 6.4. Match the node that originated
// the transaction before consuming it. A shared IP cannot select a Node ID.
func (conn *PfcpConnection) permitsResponse(req *pendingRequest, msg message.Message, source netip.Addr) bool {
	switch req.typ {
	case message.MsgTypeAssociationUpdateRequest, message.MsgTypeAssociationReleaseRequest, message.MsgTypeHeartbeatRequest:
	default:
		return true
	}
	assoc := req.nodeAssociation
	if assoc == nil {
		return len(conn.peerBindings) == 0
	}
	if !conn.allowsNode(assoc.ID, source) {
		return false
	}
	if node := messageNodeID(msg); node != nil {
		value, err := node.NodeID()
		// TS 29.244 V20.2.0 §7.6.1. A malformed reply still ends the
		// matched transaction. validateIncomingResponse reports the error.
		return err != nil || nodeIDText(value) == assoc.ID
	}
	return true
}

// The one-hour skew limit is local admission policy. Setup timestamps never
// participate in restart detection (TS 23.007 V19.2.0 §19A). Release has no
// timestamp field, but an unexpected IE must not bypass the guard.
func (ctx RequestContext) futureRecovery(msg message.Message, now time.Time) bool {
	var stamp *ie.IE
	var extra []*ie.IE
	switch m := msg.(type) {
	case *message.AssociationSetupRequest:
		stamp, extra = m.RecoveryTimeStamp, m.OtherIEs
	case *message.AssociationSetupResponse:
		stamp, extra = m.RecoveryTimeStamp, m.OtherIEs
	case *message.AssociationReleaseRequest:
		extra = m.OtherIEs
	case *message.AssociationUpdateRequest:
		extra = m.OtherIEs
	case *message.SessionEstablishmentRequest:
		stamp, extra = m.RecoveryTimeStamp, m.OtherIEs
	case *message.SessionModificationRequest:
		extra = m.OtherIEs
	case *message.HeartbeatResponse:
		stamp = m.RecoveryTimeStamp
	default:
		return false
	}
	limit := now.Add(time.Hour)
	if ctx.validated != nil {
		if ctx.validated.recovery.After(limit) {
			return true
		}
	} else if value, err := stamp.RecoveryTimeStamp(); err == nil && value.After(limit) {
		return true
	}
	for _, field := range extra {
		if field != nil && field.Type == ie.RecoveryTimeStamp {
			if value, err := field.RecoveryTimeStamp(); err == nil && value.After(limit) {
				return true
			}
		}
	}
	return false
}

func nodeIDText(value ie.NodeIDValue) string {
	if value.Address.IsValid() {
		return value.Address.Unmap().String()
	}
	// The registry and source policy use textual keys. Never let a name
	// encoded with kind 2 take over the key of a kind 0 or 1 identity.
	if _, err := netip.ParseAddr(value.FQDN); err == nil {
		return ""
	}
	return strings.ToLower(value.FQDN)
}
