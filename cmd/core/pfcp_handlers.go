// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

type PfcpFunc func(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error)

type PfcpHandlerMap map[uint8]PfcpFunc

func (handlerMap PfcpHandlerMap) Handle(conn *PfcpConnection, buf []byte, addr *net.UDPAddr, ctx RequestContext) error {
	ctx.peer = netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), addr.AddrPort().Port())
	log.Debug().Msgf("Handling PFCP message from %s", addr)
	bundled := len(buf) > 0 && buf[0]>>5 == 1 && buf[0]&4 != 0

	opts := message.ParseOptions{
		IE:        ie.DecodeOptions{MaxGroupedDepth: 8, MaxIEs: 8192},
		MaxFrames: 256,
	}
	incoming, parseErr := opts.ParseDatagram(buf)
	var results []error
	if parseErr != nil {
		if errors.Is(parseErr, ie.ErrLimitExceeded) {
			// The codec returns the successfully parsed prefix. Reject the
			// whole datagram before dispatching or replying to any frame.
			PfcpDatagramParseErrors.WithLabelValues("budget").Inc()
			return parseErr
		}
		PfcpDatagramParseErrors.WithLabelValues("malformed").Inc()
		results = append(results, parseErr)
		var failures message.DatagramErrors
		_ = errors.As(parseErr, &failures)
		for _, failure := range failures {
			if bundled && !conn.bundleHeaderNegotiated(failure.Header, addr) {
				continue
			}
			if h := failure.Header; h != nil && !h.IsRequest() {
				conn.failResponse(ctx, h.Type, h.Sequence(), addr, failure.Err)
			}
			var version *message.UnsupportedVersionError
			var decode *ie.DecodeError
			var length *message.InvalidLengthError
			switch {
			case errors.As(failure.Err, &version):
				// TS 29.244 V20.2.0 clauses 7.6.2 and 7.4.4.7.
				if err := conn.sendErrorResponse(ctx, message.NewVersionNotSupportedResponse(version.Header.Sequence())); err != nil {
					results = append(results, err)
				}
			case failure.Header != nil && errors.As(failure.Err, &length) && failure.Header.IsRequest():
				// TS 29.244 V20.2.0 clause 7.6.3. Heartbeat has no Cause
				// IE and is discarded, consistent with 7.6.6/7.6.7 exemptions.
				if failure.Header.Type == message.MsgTypeHeartbeatRequest {
					continue
				}
				conn.stateMu.RLock()
				seid := uint64(0)
				if assoc := conn.sessionAssociation(failure.Header.SEID); assoc != nil {
					seid = assoc.Sessions[failure.Header.SEID].RemoteSEID
				}
				response := conn.errorResponse(failure.Header.Type+1, seid, failure.Header.Sequence(), ie.CauseInvalidLength, nil)
				conn.stateMu.RUnlock()
				if response != nil {
					if err := conn.sendErrorResponse(ctx, response); err != nil {
						results = append(results, err)
					}
				}
			case failure.Header != nil && failure.Header.IsRequest() && errors.As(failure.Err, &decode) && failure.Header.Type != message.MsgTypeHeartbeatRequest:
				// TS 29.244 V20.2.0 clause 7.6.7: malformed IE framing requires Cause 68.
				var offending *ie.IE
				if !decode.TypeUnknown {
					offending = ie.NewOffendingIE(decode.Type)
				}
				conn.stateMu.RLock()
				response := conn.errorResponse(failure.Header.Type+1, conn.peerSessionSEID(failure.Header.SEID, conn.sessionOwnerID(failure.Header.SEID)), failure.Header.Sequence(), ie.CauseInvalidLength, offending)
				conn.stateMu.RUnlock()
				if response != nil {
					if err := conn.sendErrorResponse(ctx, response); err != nil {
						results = append(results, err)
					}
				}
			}
		}
	}
	// Capture association identity before any sibling can delete its last
	// session. A single peer entity's bundle retains that admission context.
	contexts := make([]*NodeAssociation, len(incoming))
	if bundled {
		var unique *NodeAssociation
		conflict := false
		for i, msg := range incoming {
			contexts[i] = conn.bundleAssociation(msg, addr)
			if contexts[i] != nil {
				if unique != nil && unique != contexts[i] {
					conflict = true
				}
				unique = contexts[i]
			}
		}
		if !conflict && unique != nil {
			for i, msg := range incoming {
				if contexts[i] == nil && (msg.MessageType() == message.MsgTypeSessionModificationRequest || msg.MessageType() == message.MsgTypeSessionDeletionRequest) {
					contexts[i] = unique
				}
			}
		}
	}
	for i, incomingMsg := range incoming {
		if bundled && !conn.supportsBundle(contexts[i]) {
			continue
		}
		if err := handlerMap.handleMessage(conn, incomingMsg, buf, addr, ctx, contexts[i]); err != nil {
			results = append(results, err)
		}
		conn.serviceInactivityRequest(incomingMsg)
	}
	return errors.Join(results...)
}

func (handlerMap PfcpHandlerMap) handleMessage(conn *PfcpConnection, incomingMsg message.Message, buf []byte, addr *net.UDPAddr, ctx RequestContext, bound *NodeAssociation) error {
	handler, ok := handlerMap[incomingMsg.MessageType()]
	var digest [32]byte
	if ok && incomingMsg.IsRequest() {
		var err error
		digest, err = requestDigest(incomingMsg, buf)
		if err != nil {
			return err
		}
	}
	ctx.replayKey = requestKey{peer: ctx.peer.String(), sequence: incomingMsg.Sequence(), typ: incomingMsg.MessageType(), digest: digest}
	key := ctx.replayKey
	startTime := time.Now()
	conn.stateMu.Lock()
	if !ctx.currentSocket(conn) {
		conn.stateMu.Unlock()
		return net.ErrClosed
	}
	// Match and complete under one state lock so a concurrent local release
	// cannot miss the report. TS 29.244 V20.2.0 clauses 6.4 and 7.6.5.
	var completed *pendingRequest
	if !incomingMsg.IsRequest() {
		completed = conn.takeResponse(incomingMsg.MessageType(), incomingMsg.Sequence(), addr, incomingMsg)
		if completed == nil {
			conn.stateMu.Unlock()
			return nil
		}
	}
	if !ok {
		conn.completeRequestLocked(completed, requestResult{outcome: requestInvalid, err: errors.New("PFCP response has no procedure handler")})
		conn.stateMu.Unlock()
		return nil
	} // Clause 7.6.4: discard unknown types before creating labels.
	PfcpMessageRx.WithLabelValues(incomingMsg.MessageTypeName()).Inc()
	if conn.isClosed() {
		conn.completeRequestLocked(completed, requestResult{outcome: requestCanceled, err: net.ErrClosed})
		conn.stateMu.Unlock()
		return net.ErrClosed
	}
	if completed != nil {
		current := conn.GetAssociation(completed.associationID())
		if expected := completed.boundAssociation(); (expected != nil || completed.typ == message.MsgTypeHeartbeatRequest) && current != expected {
			conn.completeRequestLocked(completed, requestResult{outcome: requestCanceled, err: errors.New("PFCP association replaced")})
			conn.stateMu.Unlock()
			return nil
		}
		// The requesting procedure receives its terminal result below.
	}
	var outgoing message.Message
	var trace bool
	var handlerErr error
	if !incomingMsg.IsRequest() {
		handlerErr = validateIncomingResponse(incomingMsg)
		// An accepted Report Response identifies the UP session originally
		// addressed by this procedure (TS 29.244 V20.2.0 clause 7.2.2.4.1).
		if handlerErr == nil && incomingMsg.MessageType() == message.MsgTypeSessionReportResponse && completed.localSEID != 0 && incomingMsg.SEID() != completed.localSEID {
			handlerErr = errors.New("PFCP Session Report Response has a different local SEID")
		}
		if handlerErr == nil {
			if report, ok := incomingMsg.(*message.SessionReportResponse); ok {
				handlerErr = conn.validateBufferReportResponseLocked(completed, report)
			}
		}

	}

	if incomingMsg.IsRequest() {
		if failure := validateIncomingRequest(incomingMsg); failure != nil {
			handlerErr = failure
			outgoing = conn.errorResponse(incomingMsg.MessageType()+1, conn.responseSEID(incomingMsg, addr.IP.String()), incomingMsg.Sequence(), failure.cause, ie.NewOffendingIE(failure.offending))
		}
	}

	ctx.bind(conn, incomingMsg, bound)
	if completed != nil && completed.nodeAssociation != nil && completed.typ != message.MsgTypeAssociationSetupRequest {
		ctx.association = completed.nodeAssociation
		ctx.nodeID = ctx.association.ID
	}
	assoc := ctx.association
	if handlerErr == nil {
		handlerErr = ctx.validatePeer(conn, incomingMsg)
		if handlerErr == nil && futureRecovery(incomingMsg, startTime) {
			handlerErr = errors.New("PFCP Recovery Time Stamp exceeds clock skew limit")
		}
		if handlerErr != nil && incomingMsg.IsRequest() {
			outgoing = conn.errorResponse(incomingMsg.MessageType()+1, conn.peerSEID(incomingMsg, ""), incomingMsg.Sequence(), ie.CauseRequestRejected, nil)
		}
	}
	// Stateless Heartbeat and Release always bypass capacity (6.2.2.2,
	// 6.2.8.3 NOTE). Replays are checked before session lookup: Deletion may
	// already have removed its context. No new unassociated outcome is cached.
	cacheable := incomingMsg.IsRequest() && incomingMsg.MessageType() != message.MsgTypeHeartbeatRequest && incomingMsg.MessageType() != message.MsgTypeAssociationReleaseRequest && handlerErr == nil
	owner := ""
	if assoc != nil {
		owner = assoc.ID
	}
	if _, ok := incomingMsg.(*message.AssociationSetupRequest); ok {
		owner = ctx.nodeID
	}
	if cacheable {
		entry, found, err := conn.cachedReply(key, digest, owner)
		ctx.replayEntry = entry
		if found {
			if err != nil || entry.wire == nil {
				conn.stateMu.Unlock()
				return err
			}
			wire := entry.wire
			conn.stateMu.Unlock()
			return conn.sendResponse(ctx, wire, incomingMsg.MessageType()+1, false)
		}
	}
	if handlerErr == nil && incomingMsg.IsRequest() {
		switch incomingMsg.MessageType() {
		case message.MsgTypeSessionEstablishmentRequest, message.MsgTypeSessionModificationRequest, message.MsgTypeSessionDeletionRequest:
			if assoc == nil {
				handlerErr = errNoEstablishedAssociation
				outgoing = conn.errorResponse(incomingMsg.MessageType()+1, conn.responseSEID(incomingMsg, addr.IP.String()), incomingMsg.Sequence(), ie.CauseNoEstablishedPFCPAssociation, nil)
			}
		}
	}
	if handlerErr == nil {
		outgoing, trace, handlerErr = handler(conn, incomingMsg, ctx)
		if handlerErr == nil {
			conn.rememberSessionEntity(incomingMsg, outgoing, addr.IP.String())
		}
	}

	if mod, ok := outgoing.(*message.SessionModificationResponse); ok && assoc != nil {
		if cause, err := mod.Cause.Cause(); err == nil && cause == ie.CauseRequestAccepted {
			ctx.entity = assoc.sessionEntities[incomingMsg.SEID()]
		}
	}
	waiting, deferred := outgoing.(*usageResponse)
	if deferred && incomingMsg.MessageType() == message.MsgTypeSessionModificationRequest {
		ctx.entity = assoc.sessionEntities[incomingMsg.SEID()]
	}
	var wire []byte
	if outgoing != nil && !deferred {
		wire = make([]byte, outgoing.MarshalLen())
		if err := outgoing.MarshalTo(wire); err != nil {
			handlerErr = errors.Join(handlerErr, err)
			if ctx.replayEntry != nil {
				ctx.replayEntry.delivery.recordLoss("response encoding failed")
			}
			fallback := conn.errorResponse(outgoing.MessageType(), outgoing.SEID(), outgoing.Sequence(), ie.CauseSystemFailure, nil)
			wire = nil
			if fallback != nil {
				wire = make([]byte, fallback.MarshalLen())
				if err := fallback.MarshalTo(wire); err != nil {
					wire = nil
					handlerErr = errors.Join(handlerErr, err)
				}
			}
		}
	}
	if cacheable {
		current := assoc
		if incomingMsg.MessageType() == message.MsgTypeAssociationSetupRequest {
			current = conn.associationForMessage(incomingMsg, addr.IP.String())
		}
		if current != nil && activeAssociation(conn.associationByID(current.ID)) == current {
			if deferred {
				ctx.replayEntry = conn.deferReply(ctx, waiting)
			} else {
				conn.cacheReply(key, digest, wire, ctx.entity, current.ID)
			}
		} else {
			conn.discardReply(key, digest)
			ctx.replayEntry = nil
		}
	}

	if completed != nil && completed.typ == message.MsgTypeAssociationSetupRequest && handlerErr == nil {
		if current := conn.associationForMessage(incomingMsg, addr.IP.String()); current != nil {
			current.UPFeatures = append([]byte(nil), completed.upFeatures...)
			if conn.connectorNodes == nil {
				conn.connectorNodes = make(map[string]string)
			}
			conn.connectorNodes[completed.peer.IP.String()] = current.ID
		}
	}

	if completed != nil {
		conn.completeRequestLocked(completed, responseResult(incomingMsg, handlerErr))
	}
	conn.stateMu.Unlock()
	if completed != nil || incomingMsg.MessageType() == message.MsgTypeAssociationSetupRequest {
		conn.flushBufferReportUpdates()
		conn.flushReportRetries()
	}
	if trace && IsMessageTraceable(incomingMsg.MessageType()) {
		conn.traceMessageAtLocal(buf, addr, ctx.socket.LocalAddr().(*net.UDPAddr).AddrPort(), true)
	}
	UpfMessageRxLatency.WithLabelValues(incomingMsg.MessageTypeName()).Observe(time.Since(startTime).Seconds())
	if deferred {
		go conn.completeUsageResponse(waiting, ctx, trace, startTime)
		return handlerErr
	}
	if wire != nil {
		handlerErr = errors.Join(handlerErr, conn.sendResponse(ctx, wire, outgoing.MessageType(), trace))
	}
	return handlerErr
}

// A normal standalone datagram already has canonical framing. Hash its received
// bytes without allocating another IE tree encoding. Bundles and ignored header
// bits still use the codec to obtain canonical standalone framing (TS 29.244
// V20.2.0 clauses 6.4, 6.5 and 7.2.2.1 through 7.2.2.4.1).
func requestDigest(msg message.Message, wire []byte) ([32]byte, error) {
	if canonicalStandaloneHeader(wire) {
		return sha256.Sum256(wire), nil
	}
	encoded := make([]byte, msg.MarshalLen())
	if err := msg.MarshalTo(encoded); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

func canonicalStandaloneHeader(wire []byte) bool {
	if len(wire) < 8 || wire[0]>>5 != 1 || wire[0]&0x1c != 0 || int(binary.BigEndian.Uint16(wire[2:4]))+4 != len(wire) {
		return false
	}
	if wire[0]&1 == 0 {
		return wire[0]&2 == 0 && wire[7] == 0
	}
	if len(wire) < 16 {
		return false
	}
	if wire[0]&2 != 0 {
		return wire[15]&0x0f == 0
	}
	return wire[15] == 0
}

func setBit(n uint8, pos uint) uint8 {
	n |= (1 << pos)
	return n
}

// Association procedures run under the connection state lock in dispatch.
// TS 29.244 V20.2.0 clauses 6.2.6, 6.2.7 and 6.2.8.
func HandlePfcpAssociationUpdateResponse(_ *PfcpConnection, _ message.Message, _ RequestContext) (message.Message, bool, error) {
	return nil, false, nil
}
func HandlePfcpAssociationReleaseRequest(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	request := msg.(*message.AssociationReleaseRequest)
	// Clause 6.2.8.3: the UP function always accepts Release, including a retry
	// after the association has already gone. The response identifies this UPF.
	if failure := validateIncomingRequest(request); failure != nil {
		return conn.errorResponse(message.MsgTypeAssociationReleaseResponse, 0, request.Sequence(), failure.cause, ie.NewOffendingIE(failure.offending)), true, failure
	}
	for peer, assoc := range conn.NodeAssociations {
		if assoc.ID == ctx.nodeID {
			conn.deleteAssociation(peer)
		}
	}
	return message.NewAssociationReleaseResponse(request.Sequence(), conn.profile.NodeID(conn.nodeId), ie.NewCause(ie.CauseRequestAccepted)), true, nil
}
func HandlePfcpAssociationSetupRequest(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	request := msg.(*message.AssociationSetupRequest)
	// TS 29.244 V20.2.0 table 7.4.4.2-1 and clause 8.2.1: local
	// shutdown has no resources for a new association (Cause 75).
	if conn.ResourceManager.ShuttingDown() || conn.releasing || conn.terminalError != nil {
		return conn.errorResponse(message.MsgTypeAssociationSetupResponse, 0, request.Sequence(), ie.CauseNoResourcesAvailable, nil), true, errors.New("PFCP connection releasing")
	}
	if old := conn.associationByID(ctx.nodeID); old != nil && old.releasing() {
		return conn.errorResponse(message.MsgTypeAssociationSetupResponse, 0, request.Sequence(), ie.CauseNoResourcesAvailable, nil), true, errors.New("PFCP association releasing")
	}
	if failure := validateIncomingRequest(request); failure != nil {
		return conn.errorResponse(message.MsgTypeAssociationSetupResponse, 0, request.Sequence(), failure.cause, ie.NewOffendingIE(failure.offending)), true, failure
	}
	printAssociationSetupRequest(request)
	retained, err := conn.replaceAssociation(ctx.nodeID, ctx.peer.Addr(), request.PFCPSessionRetentionInformation, request.CPFunctionFeatures)
	if err != nil {
		if errors.Is(err, errTransactionCapacity) {
			return conn.errorResponse(message.MsgTypeAssociationSetupResponse, 0, request.Sequence(), ie.CauseNoResourcesAvailable, nil), true, err
		}
		failure := invalidRequestIE(ie.PFCPSessionRetentionInformation, err)
		return conn.errorResponse(message.MsgTypeAssociationSetupResponse, 0, request.Sequence(), failure.cause, ie.NewOffendingIE(failure.offending)), true, failure
	}
	ies := []*ie.IE{conn.profile.NodeID(conn.nodeId), ie.NewCause(ie.CauseRequestAccepted), ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp), ie.NewUPFunctionFeatures(conn.featuresOctets...)}
	if retained {
		ies = append(ies, ie.NewPFCPASRspFlags(1))
	}
	return message.NewAssociationSetupResponse(request.Sequence(), ies...), true, nil
}
func HandlePfcpAssociationUpdateRequest(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	request := msg.(*message.AssociationUpdateRequest)
	if failure := validateIncomingRequest(request); failure != nil {
		return conn.errorResponse(message.MsgTypeAssociationUpdateResponse, 0, request.Sequence(), failure.cause, ie.NewOffendingIE(failure.offending)), true, failure
	}
	printAssociationUpdateRequest(request)
	assoc := conn.associationByID(ctx.nodeID)
	cause := ie.CauseRequestAccepted
	var features []byte
	if activeAssociation(assoc) == nil || assoc.ID != ctx.nodeID {
		cause = ie.CauseNoEstablishedPFCPAssociation
	} else {
		features = assoc.CPFeatures
		if request.CPFunctionFeatures != nil {
			if value, err := request.CPFunctionFeatures.CPFunctionFeatures(); err == nil {
				features = append([]byte(nil), value...)
			}
		}
	}
	if cause == ie.CauseRequestAccepted && request.PFCPAUReqFlags != nil {
		flags, err := request.PFCPAUReqFlags.PFCPAUReqFlags()
		if err != nil {
			// Clause 7.6.8: this optional IE is absent when semantically invalid.
			log.Warn().Err(err).Msg("Ignore invalid optional PFCPAUReq-Flags")
			flags = 0
		}
		// TS 29.244 V20.2.0 clauses 5.18.1 and 8.2.120: ignore spare bits.
		if flags&1 != 0 {
			candidate := *assoc
			candidate.CPFeatures = features
			if !associationEPFAR(&candidate) {
				return conn.errorResponse(message.MsgTypeAssociationUpdateResponse, 0, request.Sequence(), ie.CauseServiceNotSupported, ie.NewOffendingIE(ie.PFCPAUReqFlags)), true, nil
			}
			if assoc.enhancedRelease == 0 || assoc.enhancedRelease == enhancedPreparing {
				assoc.enhancedRelease = enhancedDraining
				assoc.cleanupNext = time.Time{}
			}
		}
	}
	if cause == ie.CauseRequestAccepted {
		assoc.CPFeatures = features
	}
	return message.NewAssociationUpdateResponse(request.Sequence(), conn.profile.NodeID(conn.nodeId), ie.NewCause(cause)), true, nil
}
func newIeNodeID(nodeID string) *ie.IE {
	if address, err := netip.ParseAddr(nodeID); err == nil {
		// TS 29.244 V20.2.0 clause 8.2.38: an IPv4-mapped input
		// identifies an IPv4 node; select that family explicitly on send.
		return ie.NewNodeIDAddress(address.Unmap())
	}
	return ie.NewNodeIDFQDN(nodeID)
}
func HandlePfcpAssociationSetupResponse(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	response := msg.(*message.AssociationSetupResponse)
	if conn.ResourceManager.ShuttingDown() || conn.releasing {
		return nil, false, errors.New("association setup canceled during release")
	}
	cause, err := normalizedResponseCause(response.Cause)
	if err != nil || cause != ie.CauseRequestAccepted {
		return nil, true, err
	}
	if failure := requireIEs(requiredIE{ie.NodeID, response.NodeID}, requiredIE{ie.RecoveryTimeStamp, response.RecoveryTimeStamp}); failure != nil {
		return nil, true, failure
	}
	// CP Function Features is conditional only if optional features are supported
	// (Table 7.4.4.2-1); its absence is valid. Setup timestamps are ignored for
	// restart detection: TS 23.527 V20.0.0 clause 4.2.
	// TS 29.244 V20.2.0 clause 6.2.6.3: a Setup Response does not
	// invoke the CP-initiated replacement procedure of clause 6.2.6.2.2.
	if existing := conn.associationByID(ctx.nodeID); existing != nil {
		if features, e := response.CPFunctionFeatures.CPFunctionFeatures(); e == nil {
			existing.CPFeatures = append([]byte(nil), features...)
		}
		return nil, true, nil
	}
	_, err = conn.replaceAssociation(ctx.nodeID, ctx.peer.Addr(), nil, response.CPFunctionFeatures)
	return nil, true, err
}

// TS 29.244 V20.2.0 Table 8.2.1-1, notes 1 and 2. Preserve the
// received IE for diagnostics while interpreting unrecognized codes.
func normalizedResponseCause(field *ie.IE) (uint8, error) {
	code, err := field.Cause()
	if err != nil {
		return 0, err
	}
	return ie.NormalizeCause(code)
}

// TS 29.244 V20.2.0 clauses 7.6.1 and 7.6.6: malformed matched
// responses end retransmission and report an error to the application.
func validateIncomingResponse(msg message.Message) error {
	var node, cause, stamp *ie.IE
	switch response := msg.(type) {
	case *message.HeartbeatResponse:
		return requireIEsError(requiredIE{ie.RecoveryTimeStamp, response.RecoveryTimeStamp})
	case *message.AssociationSetupResponse:
		node, cause, stamp = response.NodeID, response.Cause, response.RecoveryTimeStamp
	case *message.AssociationUpdateResponse:
		node, cause = response.NodeID, response.Cause
	case *message.AssociationReleaseResponse:
		node, cause = response.NodeID, response.Cause
	case *message.SessionReportResponse:
		cause = response.Cause
	default:
		return nil
	}
	if err := requireIEsError(requiredIE{ie.Cause, cause}); err != nil {
		return err
	}
	value, err := normalizedResponseCause(cause)
	if err != nil {
		return err
	}
	if value != ie.CauseRequestAccepted {
		return fmt.Errorf("PFCP %s rejected: cause %d", msg.MessageTypeName(), cause.Payload[0])
	}
	if msg.MessageType() != message.MsgTypeSessionReportResponse {
		if err := requireIEsError(requiredIE{ie.NodeID, node}); err != nil {
			return err
		}
	}
	if msg.MessageType() == message.MsgTypeAssociationSetupResponse {
		return requireIEsError(requiredIE{ie.RecoveryTimeStamp, stamp})
	}
	return nil
}
func requireIEsError(fields ...requiredIE) error {
	if failure := requireIEs(fields...); failure != nil {
		return failure
	}
	return nil
}

func HandlePfcpVersionNotSupportedResponse(_ *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	return nil, true, fmt.Errorf("PFCP peer %s rejected the protocol version (highest supported %d)", ctx.peer, msg.Version())
}

// Negotiation belongs to this association's own Setup/Update exchange, including
// UP-initiated Sxa/Sxb. Parse budgets apply before bundle admission.
// TS 29.244 V20.2.0 clause 6.5.
func (conn *PfcpConnection) supportsBundle(assoc *NodeAssociation) bool {
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	if assoc == nil || activeAssociation(conn.associationByID(assoc.ID)) != assoc {
		return false
	}
	return (&ie.IE{Type: ie.CPFunctionFeatures, Payload: assoc.CPFeatures}).HasBUNDL() && (&ie.IE{Type: ie.UPFunctionFeatures, Payload: assoc.UPFeatures}).HasBUNDL()
}
func (conn *PfcpConnection) bundleAssociation(msg message.Message, peer *net.UDPAddr) *NodeAssociation {
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	if assoc := conn.associationForMessage(msg, peer.IP.String()); assoc != nil {
		return assoc
	}
	conn.transport.mu.Lock()
	defer conn.transport.mu.Unlock()
	if !msg.IsRequest() {
		if req := conn.transport.pending[msg.Sequence()]; req != nil && req.peer.String() == peer.String() && msg.MessageType() == req.typ+1 {
			return activeAssociation(conn.associationByID(req.associationID()))
		}
		return nil
	}
	// Deletion retransmissions retain their association through the replay index
	// even after deleting the last session at an additional CP address (6.4/6.5).
	wire := make([]byte, msg.MarshalLen())
	if err := msg.MarshalTo(wire); err != nil {
		return nil
	}
	key := requestKey{peer: peer.String(), sequence: msg.Sequence(), typ: msg.MessageType(), digest: sha256.Sum256(wire)}
	if entry, ok := conn.transport.responses[key]; ok {
		return activeAssociation(conn.associationByID(entry.budget.host))
	}
	return nil
}
func (conn *PfcpConnection) bundleHeaderNegotiated(h *message.Header, peer *net.UDPAddr) bool {
	if h == nil || !h.HasSEID() {
		return false
	}
	return conn.supportsBundle(conn.bundleAssociation(message.NewGeneric(h.Type, h.SEID, h.Sequence()), peer))
}

func (conn *PfcpConnection) sessionOwnerID(seid uint64) string {
	if assoc := conn.sessionAssociation(seid); assoc != nil {
		return assoc.ID
	}
	return ""
}
