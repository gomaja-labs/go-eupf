// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"syscall"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"

	"slices"
	"strings"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

var errNoEstablishedAssociation = fmt.Errorf("no established association")
var errNotAllowedNetworkInstance = fmt.Errorf("not allowed network instance")

func HandlePfcpSessionEstablishmentRequest(conn *PfcpConnection, msg message.Message, ctx RequestContext) (result message.Message, tracedResult bool, handlerErr error) {
	if failure := ctx.validateRequest(conn, msg); failure != nil {
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(failure.cause)).Inc()
		return conn.errorResponse(message.MsgTypeSessionEstablishmentResponse, ctx.validated.cpSEID(), msg.Sequence(), failure.cause, ie.NewOffendingIE(failure.offending)), false, nil
	}
	v := ctx.validated
	req := v.msg.(*message.SessionEstablishmentRequest)
	remoteSEID := v.cp
	imsi, msisdn := v.imsi, v.msisdn
	isTraced := conn.NeedSessionTrace(imsi, msisdn)

	association := ctx.association
	if association == nil {
		log.Warn().Msgf("Rejecting Session Establishment Request from: %s (no association)", ctx.peer)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		return message.NewSessionEstablishmentResponse(0, req.Sequence(), conn.profile.NodeID(conn.nodeId), ie.NewCause(ie.CauseNoEstablishedPFCPAssociation)), isTraced, nil
	}
	if association.enhancedRelease != 0 {
		return message.NewSessionEstablishmentResponse(remoteSEID.SEID, req.Sequence(), conn.profile.NodeID(conn.nodeId), ie.NewCause(ie.CauseNoResourcesAvailable)), isTraced, nil
	}

	// TS 23.007 V19.2.0 clause 19A: this timestamp belongs to the
	// CP F-SEID IP address, not necessarily the datagram's source address.
	if stamp := v.recovery; !stamp.IsZero() {
		conn.pruneIdleRecoveries(association)
		defer conn.pruneIdleRecoveries(association)
		// A stale IPv6 stamp must not invalidate sessions through the IPv4
		// half of the same F-SEID, or vice versa (TS 23.007 §19A).
		for address := range strings.SplitSeq(ctx.entity, " ") {
			if stamp.Before(association.recoveryStamp(address)) {
				return nil, isTraced, nil
			}
		}
		for address := range strings.SplitSeq(ctx.entity, " ") {
			conn.applyEntityRecovery(association, address, stamp)
		}
	}

	localSEID := conn.newLocalSEID()
	if localSEID == 0 {
		return message.NewSessionEstablishmentResponse(remoteSEID.SEID, req.Sequence(), ie.NewCause(ie.CauseNoResourcesAvailable)), isTraced, nil
	}
	if err := conn.ResourceManager.AdmitSession(localSEID); err != nil {
		// Capacity takes precedence for every establishment, including RESTI.
		// TS 29.244 V20.2.0 table 8.2.1-1 (Cause 75).
		return message.NewSessionEstablishmentResponse(remoteSEID.SEID, req.Sequence(), ie.NewCause(ie.CauseNoResourcesAvailable)), isTraced, nil
	}
	session := NewSession(localSEID, remoteSEID.SEID, imsi, msisdn, isTraced)
	session.CPFSEIDIPv4, session.CPFSEIDIPv6 = slices.Clone(remoteSEID.IPv4Address), slices.Clone(remoteSEID.IPv6Address)
	if zerolog.GlobalLevel() <= zerolog.DebugLevel {
		v.printSessionEstablishmentRequest(req)
	}

	if req.SNSSAI != nil || v.hasQFI {
		session.Is5G = true
	}

	logger := sessionLogger(log.Logger, session)

	start, finish := conn.prepareSessionMutation(session, createSessionMutation, true)
	defer func() {
		if err := finish(false); err != nil {
			logger.Error().Err(err).Msg("Restore rejected session transaction")
			result = message.NewSessionEstablishmentResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure))
			handlerErr = nil
		}
	}()

	createdPDRs := make([]SPDRInfo, 0)
	pdrContext := NewPDRCreationContext(session, conn.sessionResources())
	pdrContext.N3Address, pdrContext.N9Address = conn.sessionN3Address(session), cloneIP(conn.n9Address)
	pdrContext.Restoration = v.flags&1 != 0
	operationPool := NewOperationPool()
	operationPool.Before = start
	operationPool.Publish = func() error {
		if err := conn.rebindSessionRules(session); err != nil {
			return err
		}
		if err := conn.bindAssignedAddresses(session); err != nil {
			return err
		}
		return conn.bindSessionReplies(session)
	}

	err := processEstablishmentRequestRules(conn, logger, v, operationPool, pdrContext, session, &createdPDRs)
	if err != nil {
		logger.Warn().Msgf("Rejecting Session Establishment Request: (error in applying IEs): %s", err)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
		return message.NewSessionEstablishmentResponse(remoteSEID.SEID, req.Sequence(), append([]*ie.IE{conn.profile.NodeID(conn.nodeId)}, ruleFailureIEs(err)...)...), isTraced, nil
	}

	logger.Debug().Msgf("session rules before commit: \n\tQER%+v, \n\tFAR%+v, \n\tURR%+v, \n\tPDR%+v", session.QERs, session.FARs, session.URRs, session.PDRs)

	conn.stagePacketBuffering(association, nil, session, createSessionMutation, false)
	if err := operationPool.Commit(); err != nil {
		logger.Warn().Msgf("Session Establishment Request from %s failed, rolling back", ctx.peer)
		logger.Debug().Msgf("session rules after failed commit: \n\tQER%+v, \n\tFAR%+v, \n\tURR%+v, \n\tPDR%+v", session.QERs, session.FARs, session.URRs, session.PDRs)
		return message.NewSessionEstablishmentResponse(remoteSEID.SEID, req.Sequence(), append([]*ie.IE{conn.profile.NodeID(conn.nodeId)}, ruleFailureIEs(err)...)...), isTraced, nil
	}

	logger.Debug().Msgf("session rules arter commit: \n\tQER%+v, \n\tFAR%+v, \n\tURR%+v, \n\tPDR%+v", session.QERs, session.FARs, session.URRs, session.PDRs)

	conn.reconcileSessionResources(session)
	if err := finish(true); err != nil {
		return message.NewSessionEstablishmentResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure)), isTraced, nil
	}

	conn.indexSession(association, session, 1)
	association.sessionEntities[localSEID] = entityAddresses(remoteSEID.IPv4Address, remoteSEID.IPv6Address, association.Addr)

	additionalIEs := []*ie.IE{
		conn.profile.NodeID(conn.nodeId),
		ie.NewCause(ie.CauseRequestAccepted),
		conn.localFSEID(localSEID),
	}

	defaultN3Address := conn.sessionN3Address(session)
	defaultN9Address := conn.n9Address

	pdrIEs := processCreatedPDRs(createdPDRs, cloneIP(defaultN3Address), cloneIP(defaultN9Address))
	additionalIEs = append(additionalIEs, pdrIEs...)

	// Send SessionEstablishmentResponse
	estResp := message.NewSessionEstablishmentResponse(remoteSEID.SEID, req.Sequence(), additionalIEs...)

	if extraIEs := conn.profile.SessionEstablishmentResponseAdditionalIEs(localSEID, cloneIP(conn.nodeAddrV4.Addr().AsSlice())); len(extraIEs) > 0 {
		estResp.OtherIEs = append(estResp.OtherIEs, extraIEs...)

	}

	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	logger.Debug().Msgf("Session Establishment Request from %s accepted.", ctx.peer)

	return estResp, isTraced, nil
}

func HandlePfcpSessionDeletionRequest(conn *PfcpConnection, msg message.Message, ctx RequestContext) (result message.Message, tracedResult bool, handlerErr error) {
	req := msg.(*message.SessionDeletionRequest)
	log.Debug().Msgf("Got Session Deletion Request from: %s. \n", ctx.peer)

	association := ctx.association
	if association == nil {
		log.Warn().Msgf("Rejecting Session Deletion Request from: %s (no association)", ctx.peer)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		return message.NewSessionDeletionResponse(0, req.Sequence(), ie.NewCause(ie.CauseNoEstablishedPFCPAssociation)), false, nil
	}
	if zerolog.GlobalLevel() <= zerolog.DebugLevel {
		printSessionDeleteRequest(req)
	}

	before, ok := association.Sessions[req.SEID()]
	if !ok {
		log.Warn().Msgf("Rejecting Session Deletion Request from: %s (unknown SEID)", ctx.peer)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseSessionContextNotFound)).Inc()
		return message.NewSessionDeletionResponse(0, req.Sequence(), ie.NewCause(ie.CauseSessionContextNotFound)), false, nil
	}

	session := cloneSession(before)

	logger := sessionLogger(log.Logger, session)

	traced := session.IsSessionTraced()

	start, finish := conn.prepareSessionMutation(session, deleteSessionMutation, true)
	defer func() {
		if err := finish(false); err != nil {
			logger.Error().Err(err).Msg("Restore rejected session transaction")
			result = message.NewSessionDeletionResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure))
			handlerErr = nil
		}
	}()

	operationPool := NewOperationPool()
	operationPool.Before = start
	var deletedURRs detachedUsage
	pdrContext := NewPDRCreationContext(session, conn.sessionResources())
	pdrContext.N3Address, pdrContext.N9Address = conn.sessionN3Address(session), cloneIP(conn.n9Address)

	err := processDeletionRequestRules(conn, logger, operationPool, pdrContext, session, &deletedURRs)
	if err != nil {
		logger.Warn().Msgf("Session Deletion Request from %s failed, rolling back", ctx.peer)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
		return message.NewSessionDeletionResponse(session.RemoteSEID, req.Sequence(), ruleFailureIEs(err)...), traced, nil
	}

	conn.stagePacketBuffering(association, before, session, deleteSessionMutation, false)
	if err := operationPool.Commit(); err != nil {
		logger.Warn().Msgf("Session Deletion Request from %s failed, rolling back", ctx.peer)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
		return message.NewSessionDeletionResponse(session.RemoteSEID, req.Sequence(), ruleFailureIEs(err)...), traced, nil
	}

	conn.ReleaseResources(session.LocalSEID)
	if err := finish(true); err != nil {
		return message.NewSessionDeletionResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure)), traced, nil
	}

	additionalIEs := []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted),
	}

	logger.Debug().Msgf("Deleting session: %d", req.SEID())
	binding := conn.bindSessionLocked(association, before)
	conn.forgetSession(association, req.SEID())

	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	delResp := message.NewSessionDeletionResponse(session.RemoteSEID, req.Sequence(), additionalIEs...)

	return conn.deferredUsageResponse(ctx, binding, delResp, &deletedURRs), traced, nil
}

func HandlePfcpSessionModificationRequest(conn *PfcpConnection, msg message.Message, ctx RequestContext) (result message.Message, tracedResult bool, handlerErr error) {
	if failure := ctx.validateRequest(conn, msg); failure != nil {
		return conn.errorResponse(message.MsgTypeSessionModificationResponse, ctx.responseSEID(msg), msg.Sequence(), failure.cause, ie.NewOffendingIE(failure.offending)), false, nil
	}
	v := ctx.validated
	req := v.msg.(*message.SessionModificationRequest)
	log.Debug().Msgf("Got Session Modification Request from: %s. \n", ctx.peer)

	log.Debug().Msgf("Finding association for %s", ctx.peer)
	association := ctx.association
	if association == nil {
		log.Warn().Msgf("Rejecting Session Modification Request from: %s (no association)", ctx.peer)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		return message.NewSessionModificationResponse(req.SEID(), req.Sequence(), ie.NewCause(ie.CauseNoEstablishedPFCPAssociation)), false, nil
	}

	log.Debug().Msgf("Finding session %d", req.SEID())
	session, ok := association.Sessions[req.SEID()]
	if !ok {
		log.Warn().Msgf("Rejecting Session Modification Request from: %s (unknown SEID)", ctx.peer)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseSessionContextNotFound)).Inc()
		return message.NewSessionModificationResponse(0, req.Sequence(), ie.NewCause(ie.CauseSessionContextNotFound)), false, nil
	}

	previousSession := session
	session = cloneSession(session)
	session.Is5G = session.Is5G || v.hasQFI

	logger := sessionLogger(log.Logger, session)

	traced := session.IsSessionTraced()

	if zerolog.GlobalLevel() <= zerolog.DebugLevel {
		v.printSessionModificationRequest(req)
	}

	// Only PDR instructions can change tunnel/address ownership (TS 29.244
	// V20.2.0 table 7.5.4.1-1). Other rule updates keep those reservations.
	resourceChanges := len(req.CreatePDR)+len(req.UpdatePDR)+len(req.RemovePDR) > 0
	start, finish := conn.prepareSessionMutation(session, updateSessionMutation, resourceChanges)
	defer func() {
		if err := finish(false); err != nil {
			logger.Error().Err(err).Msg("Restore rejected session transaction")
			result = message.NewSessionModificationResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure))
			handlerErr = nil
		}
	}()

	createdPDRs := make([]SPDRInfo, 0, len(req.CreatePDR))
	updatedPDRs := make([]SPDRInfo, 0, len(req.UpdatePDR))
	var removedURRs detachedUsage
	pdrContext := NewPDRCreationContext(session, conn.sessionResources())
	pdrContext.N3Address, pdrContext.N9Address = conn.sessionN3Address(session), cloneIP(conn.n9Address)
	operationPool := NewOperationPool()
	operationPool.Before = start
	operationPool.Publish = func() error {
		if err := conn.rebindSessionRules(session); err != nil {
			return err
		}
		if err := conn.bindAssignedAddresses(session); err != nil {
			return err
		}
		return conn.bindSessionReplies(session)
	}

	var farUpdates []farUpdate
	err := processModificationRequestRules(conn, logger, operationPool, pdrContext, v, &createdPDRs, &updatedPDRs, &removedURRs, session, &farUpdates)
	if err != nil {
		logger.Warn().Msgf("Rejecting Session Modification Request from: %s (failed to apply rules)", err)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
		return sessionFailureResponse(req, session.RemoteSEID, err), traced, nil
	}

	markers, err := conn.prepareEndMarkers(farUpdates, previousSession, session)
	if err != nil {
		return sessionFailureResponse(req, session.RemoteSEID, err), traced, nil
	}
	defer func() {
		if markers != nil {
			markers.release()
		}
	}()

	var notifyFARs []uint32
	for _, update := range farUpdates {
		if update.fields.ApplyAction != nil && session.FARs[update.id].FarInfo.Action&12 == 12 {
			notifyFARs = append(notifyFARs, update.id)
		}
	}
	dropBuffered := v.flags&1 != 0
	if dropBuffered && session.downlink != nil && session.downlink.generation == math.MaxUint64 {
		return message.NewSessionModificationResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure)), traced, nil
	}
	// TS 29.244 V20.2.0 clauses 5.2.4.3 and 8.2.31: discard the
	// previous queue before applying the FARs selected by this request.
	if bufferingModificationChanged(previousSession, session, dropBuffered, notifyFARs) {
		if session.bufferControlRevision == math.MaxUint64 {
			return message.NewSessionModificationResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure)), traced, nil
		}
		session.bufferControlRevision++
	}
	conn.stagePacketBuffering(association, previousSession, session, updateSessionMutation, dropBuffered, notifyFARs...)
	if err := operationPool.Commit(); err != nil {
		logger.Warn().Msgf("Rejecting Session Modification Request from: %s (failed to apply rules)", err)
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
		return sessionFailureResponse(req, session.RemoteSEID, err), traced, nil
	}

	if resourceChanges {
		conn.reconcileSessionResources(session)
	}
	if err := finish(true); err != nil {
		return message.NewSessionModificationResponse(session.RemoteSEID, req.Sequence(), ie.NewCause(ie.CauseSystemFailure)), traced, nil
	}

	if dropBuffered && session.downlink != nil {
		conn.advanceDownlinkGenerationLocked(session.downlink)
		clear(session.downlink.fars)
		clear(session.downlink.pending)
		session.downlink.pending = session.downlink.pending[:0]
	}
	conn.commitEndMarkers(markers)
	markers = nil

	// TS 29.244 V20.2.0 clause 6.3.3.3: rejected requests discard every
	// context update, including the CP F-SEID used for subsequent messages.
	if newFSEID := v.cp; newFSEID != nil {
		session.RemoteSEID = newFSEID.SEID
		session.CPFSEIDIPv4, session.CPFSEIDIPv6 = slices.Clone(newFSEID.IPv4Address), slices.Clone(newFSEID.IPv6Address)
	}
	// A modification replaces the record but keeps its SEID and ordered cursor.
	conn.indexSession(association, previousSession, -1)
	conn.indexSession(association, session, 1)
	binding := conn.sessionBindings[session.LocalSEID]
	association.sessionEntities[req.SEID()] = entityAddresses(session.CPFSEIDIPv4, session.CPFSEIDIPv6, association.Addr)

	additionalIEs := []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted),
	}

	defaultN3Address := conn.sessionN3Address(session)
	defaultN9Address := conn.n9Address

	pdrIEs := processCreatedPDRs(createdPDRs, cloneIP(defaultN3Address), cloneIP(defaultN9Address))
	additionalIEs = append(additionalIEs, pdrIEs...)
	additionalIEs = append(additionalIEs, processUpdatedPDRs(updatedPDRs, cloneIP(defaultN3Address), cloneIP(defaultN9Address))...)

	// Send SessionEstablishmentResponse
	modResp := message.NewSessionModificationResponse(session.RemoteSEID, req.Sequence(), additionalIEs...)
	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()

	return conn.deferredUsageResponse(ctx, binding, modResp, &removedURRs), traced, nil
}

// ruleFailure identifies a rule that could not be stored or applied.
// TS 29.244 V20.2.0 clauses 6.3.2.3, 6.3.3.3 and 8.2.80.
type ruleFailure struct {
	kind uint8
	id   uint32
	err  error
}

func (failure *ruleFailure) Error() string {
	return fmt.Sprintf("rule type %d ID %d: %v", failure.kind, failure.id, failure.err)
}

func (failure *ruleFailure) Unwrap() error { return failure.err }

func ruleFailureIEs(err error) []*ie.IE {
	cause := ie.CauseRuleCreationModificationFailure
	if errors.Is(err, ebpf.ErrRuleCapacity) || errors.Is(err, service.ErrResourceExhausted) {
		cause = ie.CauseNoResourcesAvailable
	}
	if errors.Is(err, ebpf.ErrUnsupportedRuleContent) {
		cause = ie.CauseServiceNotSupported
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EBADF) {
		cause = ie.CauseSystemFailure
	}
	if errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.ENOSPC) {
		cause = ie.CauseNoResourcesAvailable
	}
	var incorrect *requestIEError
	if errors.As(err, &incorrect) {
		cause = incorrect.cause
	}
	result := []*ie.IE{ie.NewCause(cause)}
	if incorrect != nil && incorrect.offending != 0 {
		result = append(result, ie.NewOffendingIE(incorrect.offending))
	}
	var failure *ruleFailure
	if errors.As(err, &failure) {
		result = append(result, ie.NewFailedRuleID(failure.kind, failure.id))
	}
	return result
}

func findEnterpriseSpecificIEindex(ieArr []*ie.IE, ieType ie.IEType, ieEnterpriseID uint16) int {
	arrIndex := slices.IndexFunc(ieArr, func(ie *ie.IE) bool {
		return ie.Type == ieType && ie.EnterpriseID == ieEnterpriseID
	})
	return arrIndex
}

func causeToString(cause uint8) string {
	switch cause {
	case ie.CauseRequestAccepted:
		return "RequestAccepted"
	case ie.CauseRequestRejected:
		return "RequestRejected"
	case ie.CauseSessionContextNotFound:
		return "SessionContextNotFound"
	case ie.CauseMandatoryIEMissing:
		return "MandatoryIEMissing"
	case ie.CauseConditionalIEMissing:
		return "ConditionalIEMissing"
	case ie.CauseInvalidLength:
		return "InvalidLength"
	case ie.CauseMandatoryIEIncorrect:
		return "MandatoryIEIncorrect"
	case ie.CauseInvalidForwardingPolicy:
		return "InvalidForwardingPolicy"
	case ie.CauseInvalidFTEIDAllocationOption:
		return "InvalidFTEIDAllocationOption"
	case ie.CauseNoEstablishedPFCPAssociation:
		return "NoEstablishedPFCPAssociation"
	case ie.CauseRuleCreationModificationFailure:
		return "RuleCreationModificationFailure"
	case ie.CausePFCPEntityInCongestion:
		return "PFCPEntityInCongestion"
	case ie.CauseNoResourcesAvailable:
		return "NoResourcesAvailable"
	case ie.CauseServiceNotSupported:
		return "ServiceNotSupported"
	case ie.CauseSystemFailure:
		return "SystemFailure"
	case ie.CauseRedirectionRequested:
		return "RedirectionRequested"
	default:
		return "UnknownCause"
	}
}

func cloneIP(ip net.IP) net.IP {
	// A nil address indicates an absent F-TEID family across modifications.
	return slices.Clone(ip)
}

func composeFarInfo(far *ie.IE, farInfo ebpf.FarInfo, profile PfcpProfile) (ebpf.FarInfo, error) {
	var action, outer, marking, destination *ie.IE
	switch far.Type {
	case ie.CreateFAR:
		f, err := far.CreateFAR()
		if err != nil {
			return farInfo, err
		}
		action = f.ApplyAction
		if f.ForwardingParameters != nil {
			forward, err := f.ForwardingParameters.ForwardingParameters()
			if err != nil {
				return farInfo, err
			}
			outer, marking, destination = forward.OuterHeaderCreation, forward.TransportLevelMarking, forward.DestinationInterface
		}
	case ie.UpdateFAR:
		f, err := far.UpdateFAR()
		if err != nil {
			return farInfo, err
		}
		action = f.ApplyAction
		if f.UpdateForwardingParameters != nil {
			forward, err := f.UpdateForwardingParameters.UpdateForwardingParameters()
			if err != nil {
				return farInfo, err
			}
			outer, marking, destination = forward.OuterHeaderCreation, forward.TransportLevelMarking, forward.DestinationInterface
		}
	default:
		return farInfo, &ie.InvalidTypeError{Type: far.Type}
	}
	return (*ruleViews)(nil).composeDecodedFarInfo(far.Type, action, outer, marking, destination, farInfo, profile)
}

func (views *ruleViews) composeDecodedFarInfo(farType ie.IEType, action, outer, marking, destination *ie.IE, farInfo ebpf.FarInfo, profile PfcpProfile) (ebpf.FarInfo, error) {
	// TS 29.244 V20.2.0 clause 5.4.4: a CP-function source uses the
	// FAR destination to identify UL versus DL. Absent update fields preserve it.
	if destination != nil {
		value, err := cachedRuleView(views, destination, (*ie.IE).DestinationInterface)
		if err != nil {
			return farInfo, err
		}
		farInfo.DestinationInterface, farInfo.DestinationInterfacePresent = value, true
	}

	if action != nil {
		flags, err := cachedRuleView(views, action, (*ie.IE).ApplyAction)
		if err != nil {
			return farInfo, err
		}
		farInfo.Action = flags[0]
	}
	// TS 29.244 V20.2.0 clauses 5.6.3 and 8.1.2: null removes a provisioned value.
	if farType == ie.UpdateFAR && isNullIE(outer) {
		farInfo.OuterHeaderCreation, farInfo.Teid, farInfo.RemoteIP = 0, 0, 0
		farInfo.RemoteIPv6, farInfo.ECNCapable = [16]byte{}, false
	} else if outer != nil {
		fields, err := cachedRuleView(views, outer, profile.ParseOuterHeaderCreation)
		if err != nil {
			return farInfo, err
		}
		// TS 29.244 V20.2.0 §8.2.56. Only single-family GTP-U/UDP
		// tunnels are supported. The Huawei IPv4 description is zero.
		if fields.CTag != 0 || fields.STag != 0 || fields.PortNumber != 0 {
			return farInfo, unsupportedRuleIE(ie.OuterHeaderCreation)
		}
		switch {
		case fields.OuterHeaderCreation == 1 && (fields.Description == 0x100 || fields.Description == 0) && fields.IPv4Address.To4() != nil && fields.IPv6Address == nil:
			farInfo.RemoteIP = binary.LittleEndian.Uint32(fields.IPv4Address.To4())
			farInfo.RemoteIPv6 = [16]byte{}
		case fields.OuterHeaderCreation == 2 && fields.Description == 0x200 && fields.IPv4Address == nil && fields.IPv6Address.To16() != nil && fields.IPv6Address.To4() == nil && config.Conf.N3IPv6Address != "":
			farInfo.RemoteIP = 0
			copy(farInfo.RemoteIPv6[:], fields.IPv6Address)
		default:
			return farInfo, unsupportedRuleIE(ie.OuterHeaderCreation)
		}
		farInfo.OuterHeaderCreation, farInfo.Teid = fields.OuterHeaderCreation, fields.Teid
		farInfo.ECNCapable = config.Conf.ECNCapable(farInfo.PeerIP())
	}
	if farType == ie.UpdateFAR && isNullIE(marking) {
		farInfo.Dscp, farInfo.DscpPresent = 0, false
	} else if marking != nil {
		value, err := cachedRuleView(views, marking, (*ie.IE).TransportLevelMarking)
		if err != nil {
			return farInfo, err
		}
		// TS 29.244 V20.2.0 §§5.4.13, 8.2.12. The second octet
		// is fixed. Never import ECN from the first octet.
		if value[1] != 0xfc {
			return farInfo, invalidRequestIE(ie.TransportLevelMarking, ie.ErrInvalidValue)
		}
		farInfo.Dscp, farInfo.DscpPresent = value[0]&0xfc, true
	}
	return farInfo, nil
}

func (views *ruleViews) updateQer(qerInfo *ebpf.QerInfo, qer *ie.IE, profile PfcpProfile) {

	var gate, mbr, rqi *ie.IE
	switch qer.Type {
	case ie.CreateQER:
		f, err := cachedRuleView(views, qer, (*ie.IE).CreateQER)
		if err != nil {
			return
		}
		gate, mbr, rqi = f.GateStatus, f.MaximumBitrate, f.ReflectiveQoS
	case ie.UpdateQER:
		f, err := cachedRuleView(views, qer, (*ie.IE).UpdateQER)
		if err != nil {
			return
		}
		gate, mbr, rqi = f.GateStatus, f.MaximumBitrate, f.ReflectiveQoS
	default:
		return
	}
	// TS 29.244 V20.2.0 clause 5.6.3: absent values preserve the old rule; null values remove them.
	if qer.Type == ie.UpdateQER && isNullIE(gate) {
		qerInfo.GateStatusDL, qerInfo.GateStatusUL = 0, 0
	}
	if qer.Type == ie.UpdateQER && isNullIE(mbr) {
		qerInfo.MaxBitrateDL, qerInfo.MaxBitrateUL = 0, 0
	}
	if status, err := cachedRuleView(views, gate, (*ie.IE).GateStatus); err == nil {
		qerInfo.GateStatusDL, qerInfo.GateStatusUL = status&3, status>>2
	}
	if rates, err := cachedRuleView(views, mbr, decodeBitrates); err == nil {
		qerInfo.MaxBitrateDL, qerInfo.MaxBitrateUL = rates.dl*1000, rates.ul*1000
	}
	switch qfi := views.qfi(qer, profile); qfi.Kind {
	case QFIStandard:
		qerInfo.Qfi, qerInfo.QFIPresent = qfi.Value, true
		qerInfo.Dscp, qerInfo.DscpPresent = config.Conf.GetDscpMarkByQci(qfi.Value)
	case QFIVendorQCI:
		qerInfo.Qfi, qerInfo.QFIPresent, qerInfo.RQI = 0, false, 0
		qerInfo.Dscp, qerInfo.DscpPresent = config.Conf.GetDscpMarkByQci(qfi.Value)
	case QFIClear:
		qerInfo.Qfi, qerInfo.QFIPresent, qerInfo.RQI = 0, false, 0
		qerInfo.Dscp, qerInfo.DscpPresent = 0, false
	}

	if rqi != nil {
		if isNullIE(rqi) {
			qerInfo.RQI = 0
		} else if value, err := cachedRuleView(views, rqi, (*ie.IE).RQI); err == nil {
			qerInfo.RQI = value
		}
	}
}

// GetTransportLevelMarking reads the forwarding parameters as the original PFCP value/mask pair.
func GetTransportLevelMarking(far *ie.IE) (uint16, error) {
	switch far.Type {
	case ie.CreateFAR:
		f, err := far.CreateFAR()
		if err != nil {
			return 0, err
		}
		forward, err := f.ForwardingParameters.ForwardingParameters()
		if err != nil {
			return 0, err
		}
		value, err := forward.TransportLevelMarking.TransportLevelMarking()
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint16(value), nil
	case ie.UpdateFAR:
		f, err := far.UpdateFAR()
		if err != nil {
			return 0, err
		}
		forward, err := f.UpdateForwardingParameters.UpdateForwardingParameters()
		if err != nil {
			return 0, err
		}
		value, err := forward.TransportLevelMarking.TransportLevelMarking()
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint16(value), nil
	default:
		return 0, &ie.InvalidTypeError{Type: far.Type}
	}
}

func (views *ruleViews) updateUrr(info *ebpf.UrrInfo, rule *ie.IE) {
	var volume, triggers *ie.IE
	switch rule.Type {
	case ie.CreateURR:
		fields, err := cachedRuleView(views, rule, (*ie.IE).CreateURR)
		if err != nil {
			return
		}
		volume, triggers = fields.VolumeThreshold, fields.ReportingTriggers
	case ie.UpdateURR:
		fields, err := cachedRuleView(views, rule, (*ie.IE).UpdateURR)
		if err != nil {
			return
		}
		volume, triggers = fields.VolumeThreshold, fields.ReportingTriggers
	}
	if triggers != nil {
		flags, _ := cachedRuleView(views, triggers, (*ie.IE).ReportingTriggers)
		info.VolumeTrigger = len(flags) > 0 && flags[0]&2 != 0
	}
	if volume != nil {
		if isNullIE(volume) {
			info.VolumeThreshold = 0
		} else if value, err := cachedRuleView(views, volume, (*ie.IE).VolumeThreshold); err == nil {
			info.VolumeThreshold = value.TotalVolume
		}
	}
}

func HandlePfcpSessionReportResponse(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	srr := msg.(*message.SessionReportResponse)
	log.Debug().Msgf("Got Session Report Response from: %s.", ctx.peer)

	if zerolog.GlobalLevel() <= zerolog.DebugLevel {
		printSessionReportResponse(srr)
	}

	return nil, true, nil
}

func processEstablishmentRequestRules(
	conn *PfcpConnection,
	logger zerolog.Logger,
	v *validatedRequest,
	operationPool *OperationPool,
	pdrContext *PDRCreationContext,
	session *Session,
	createdPDRs *[]SPDRInfo,
) error {
	req := v.msg.(*message.SessionEstablishmentRequest)
	pdrContext.views = v.views
	if err := pdrContext.views.validateSessionCapability(req); err != nil {
		return err
	}
	if err := validateSessionRuleIDs(session, &pdrContext.views, req.CreatePDR, req.CreateFAR, req.CreateQER, req.CreateURR); err != nil {
		return err
	}
	if err := validateRuleNetworkInstances(conn, &pdrContext.views, req.CreatePDR, req.CreateFAR); err != nil {
		return err
	}
	if err := stageValidatedBAR(session, req, &pdrContext.views); err != nil {
		return err
	}
	if err := conn.stageSessionActivity(session, v.timer); err != nil {
		return err
	}
	mapOperations := conn.mapOperations

	err := createFARs(req.CreateFAR, mapOperations, session, operationPool, logger, conn.profile, &pdrContext.views)
	if err != nil {
		return err
	}
	err = createQERs(req.CreateQER, mapOperations, session, operationPool, logger, conn.profile, &pdrContext.views)
	if err != nil {
		return err
	}
	err = createURRs(req.CreateURR, mapOperations, session, operationPool, logger, &pdrContext.views)
	if err != nil {
		return err
	}

	isTraced := session.IsSessionTraced()

	err = createPDRs(req.CreatePDR, session, operationPool, logger, isTraced, conn, pdrContext, createdPDRs)
	if err != nil {
		return err
	}

	return validateSessionRuleShapes(conn, session)
}

func processDeletionRequestRules(
	conn *PfcpConnection,
	logger zerolog.Logger,
	operationPool *OperationPool,
	pdrContext *PDRCreationContext,
	session *Session,
	deletedURRs *detachedUsage,
) error {
	mapOperations := conn.mapOperations

	for _, pdr := range session.PDRs {
		operationPool.AddRule(ie.RuleIDTypePDR, pdr.PdrID, Operation{
			Detach: func(pdr SPDRInfo) func() error {
				return func() error {
					return pdrContext.deletePDR(pdr, mapOperations)
				}
			}(pdr),
		})
	}

	for farID, far := range session.FARs {
		operationPool.AddRule(ie.RuleIDTypeFAR, farID, Operation{
			Detach: func() error { return mapOperations.DetachRule(1, far.GlobalId) },
			Retire: func(far SFarInfo) func() error {
				return func() error {
					return mapOperations.DeleteFar(far.GlobalId)
				}
			}(far),
		})
	}

	for qerID, qer := range session.QERs {
		operationPool.AddRule(ie.RuleIDTypeQER, qerID, Operation{
			Detach: func() error { return mapOperations.DetachRule(2, qer.GlobalId) },
			Retire: func(qer SQerInfo) func() error {
				return func() error {
					return mapOperations.DeleteQer(qer.GlobalId)
				}
			}(qer),
		})
	}

	for urrID, urr := range session.URRs {
		operationPool.AddRule(ie.RuleIDTypeURR, urrID, Operation{
			Detach: func() error { return mapOperations.DetachRule(3, urr.GlobalId) },
			Retire: func(urrID uint32, urr SUrrInfo) func() error {
				return func() error {
					collect := deletedURRs.detach(urrID, urr)
					return deferUsage(mapOperations, urr.GlobalId, func(data ebpf.UrrInfo) {

						uplink, downlink := collect(data)
						deletionReportIEs := append([]*ie.IE{
							ie.NewURRID(urrID),
							conn.profile.URSEQN(urr.ReportSeqNumber),
							ie.NewUsageReportTrigger(0, 1<<3, 0),
							// TS 29.244 V20.2.0 table 7.5.7.2-1.
							ie.NewStartTime(urr.measurementStart()),
							ie.NewEndTime(time.Now()),
							ie.NewVolumeMeasurement(0x7, uplink+downlink, uplink, downlink, 0, 0, 0),
						}, conn.profile.UsageReportDeletionVendorIEs()...)
						report := ie.NewUsageReportWithinSessionDeletionResponse(deletionReportIEs...)

						deletedURRs.reports = append(deletedURRs.reports, report)

					})
				}
			}(urrID, urr),
		})
	}

	return nil
}

func processModificationRequestRules(
	conn *PfcpConnection,
	logger zerolog.Logger,
	operationPool *OperationPool,
	pdrContext *PDRCreationContext,
	v *validatedRequest,
	createdPDRs *[]SPDRInfo,
	updatedPDRs *[]SPDRInfo,
	removedURRs *detachedUsage,
	session *Session,
	farUpdates *[]farUpdate,
) error {
	previousUsageRefs := usageReferences(session)
	req := v.msg.(*message.SessionModificationRequest)
	pdrContext.views = v.views
	if err := pdrContext.views.validateSessionCapability(req); err != nil {
		return err
	}
	if err := validateSessionRuleIDs(session, &pdrContext.views, req.CreatePDR, req.UpdatePDR, req.RemovePDR,
		req.CreateFAR, req.UpdateFAR, req.RemoveFAR, req.CreateQER, req.UpdateQER, req.RemoveQER,
		req.CreateURR, req.UpdateURR, req.RemoveURR); err != nil {
		return err
	}
	if err := validateRuleNetworkInstances(conn, &pdrContext.views, req.CreatePDR, req.UpdatePDR, req.CreateFAR, req.UpdateFAR); err != nil {
		return err
	}
	if err := stageValidatedBAR(session, req, &pdrContext.views); err != nil {
		return err
	}
	if err := conn.stageSessionActivity(session, v.timer); err != nil {
		return err
	}
	mapOperations := conn.mapOperations

	err := createFARs(req.CreateFAR, mapOperations, session, operationPool, logger, conn.profile, &pdrContext.views)
	if err != nil {
		return err
	}
	err = updateFARs(req.UpdateFAR, mapOperations, session, operationPool, logger, conn.profile, farUpdates, &pdrContext.views)
	if err != nil {
		return err
	}
	err = removeFARs(req.RemoveFAR, mapOperations, session, operationPool, logger, &pdrContext.views)
	if err != nil {
		return err
	}

	err = createQERs(req.CreateQER, mapOperations, session, operationPool, logger, conn.profile, &pdrContext.views)
	if err != nil {
		return err
	}
	err = updateQERs(req.UpdateQER, mapOperations, session, operationPool, logger, conn.profile, &pdrContext.views)
	if err != nil {
		return err
	}
	err = removeQERs(req.RemoveQER, mapOperations, session, operationPool, logger, &pdrContext.views)
	if err != nil {
		return err
	}

	err = createURRs(req.CreateURR, mapOperations, session, operationPool, logger, &pdrContext.views)
	if err != nil {
		return err
	}
	err = updateURRs(req.UpdateURR, mapOperations, session, operationPool, logger, conn.profile, &pdrContext.views)
	if err != nil {
		return err
	}
	err = removeURRs(req.RemoveURR, mapOperations, session, operationPool, logger, removedURRs, conn.profile, &pdrContext.views)
	if err != nil {
		return err
	}

	// obtain tracing flag from storage by IMSI or MSISDN
	imsi, msisdn := v.imsi, v.msisdn
	isTraced := conn.NeedSessionTrace(imsi, msisdn)

	err = createPDRs(req.CreatePDR, session, operationPool, logger, isTraced, conn, pdrContext, createdPDRs)
	if err != nil {
		return err
	}
	err = updatePDRs(req.UpdatePDR, session, operationPool, logger, isTraced, conn, pdrContext, updatedPDRs)
	if err != nil {
		return err
	}
	err = removePDRs(req.RemovePDR, session, operationPool, logger, mapOperations, pdrContext)
	if err != nil {
		return err
	}

	conn.planStoppedUsage(operationPool, session, previousUsageRefs, removedURRs)
	return validateSessionRuleShapes(conn, session)
}

func createFARs(
	FARs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	profile PfcpProfile,
	views *ruleViews,
) error {
	for _, far := range FARs {
		fields, decodeErr := cachedRuleView(views, far, (*ie.IE).CreateFAR)
		if decodeErr != nil {
			return decodeErr
		}
		farID, err := cachedRuleView(views, fields.FARID, (*ie.IE).FARID)
		if err != nil {
			return err
		}
		var forwarding *ie.ForwardingParametersFields
		var outer, marking, destination *ie.IE
		if fields.ForwardingParameters != nil {
			forwarding, err = cachedRuleView(views, fields.ForwardingParameters, (*ie.IE).ForwardingParameters)
			if err != nil {
				return &ruleFailure{ie.RuleIDTypeFAR, farID, err}
			}
			outer, marking, destination = forwarding.OuterHeaderCreation, forwarding.TransportLevelMarking, forwarding.DestinationInterface
		}
		farInfo, err := views.composeDecodedFarInfo(ie.CreateFAR, fields.ApplyAction, outer, marking, destination, ebpf.FarInfo{}, profile)
		if err != nil {
			logger.Warn().Msgf("Error extracting FAR info: %s", err.Error())
			return &ruleFailure{ie.RuleIDTypeFAR, farID, err}
		}

		logger.Info().Msgf("Saving FAR info to session: %d, %+v", farID, farInfo)

		session.NewFar(farID, 0, farInfo)
		saved := session.FARs[farID]
		if err := views.retainBARReference(fields.BARID, &saved); err != nil {
			return &ruleFailure{ie.RuleIDTypeFAR, farID, err}
		}
		session.FARs[farID] = saved
		if forwarding != nil {
			saved := session.FARs[farID]
			if err := retainFarInterfaceType(forwarding.DestinationInterfaceType, &saved); err != nil {
				return err
			}
			session.FARs[farID] = saved
		}
		operationPool.AddRule(ie.RuleIDTypeFAR, farID, Operation{
			Reserve: func() error {
				id, err := mapOperations.GetNextFAR()
				if err != nil {
					return err
				}
				next := session.FARs[farID]
				next.GlobalId = id
				session.FARs[farID] = next
				return nil
			},
			Apply: func() error { next := session.FARs[farID]; return mapOperations.UpdateFar(next.GlobalId, next.FarInfo) },
		})
	}

	return nil
}

func createQERs(
	QERs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	profile PfcpProfile,
	views *ruleViews,
) error {
	for _, qer := range QERs {
		fields, decodeErr := cachedRuleView(views, qer, (*ie.IE).CreateQER)
		if decodeErr != nil {
			return decodeErr
		}
		qerID, err := cachedRuleView(views, fields.QERID, (*ie.IE).QERID)
		if err != nil {
			return err
		}

		qerInfo := ebpf.QerInfo{}
		views.updateQer(&qerInfo, qer, profile)
		if qerInfo.RQI != 0 && !qerInfo.QFIPresent {
			return &ruleFailure{ie.RuleIDTypeQER, qerID, unsupportedRuleIE(ie.RQI)}
		}

		session.NewQer(qerID, 0, qerInfo)
		operationPool.AddRule(ie.RuleIDTypeQER, qerID, Operation{
			Reserve: func() error {
				id, err := mapOperations.GetNextQER()
				if err != nil {
					return err
				}
				qerInfo.PolicerID = id
				session.NewQer(qerID, id, qerInfo)
				return nil
			},
			Apply: func() error { return mapOperations.UpdateQer(session.GetQer(qerID).GlobalId, qerInfo) },
		})
	}

	return nil
}

func createURRs(
	URRs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	views *ruleViews,
) error {
	for _, urr := range URRs {
		fields, decodeErr := cachedRuleView(views, urr, (*ie.IE).CreateURR)
		if decodeErr != nil {
			return decodeErr
		}
		urrID, err := cachedRuleView(views, fields.URRID, (*ie.IE).URRID)
		if err != nil {
			return err
		}

		urrInfo := ebpf.UrrInfo{}

		views.updateUrr(&urrInfo, urr)
		logger.Info().Msgf("Saving URR info to session: %d, %+v", urrID, urrInfo)

		session.NewUrr(urrID, 0, urrInfo)
		operationPool.AddRule(ie.RuleIDTypeURR, urrID, Operation{
			Reserve: func() error {
				id, err := mapOperations.GetNextURR()
				if err != nil {
					return err
				}
				session.NewUrr(urrID, id, urrInfo)
				return nil
			},
			Apply: func() error { return mapOperations.UpdateUrr(session.GetUrr(urrID).GlobalId, urrInfo) },
		})
	}

	return nil
}

func createPDRs(
	PDRs []*ie.IE,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	isTraced bool,
	conn *PfcpConnection,
	pdrContext *PDRCreationContext,
	createdPDRs *[]SPDRInfo,
) error {
	mapOperations := conn.mapOperations

	for _, pdr := range PDRs {
		fields, err := cachedRuleView(&pdrContext.views, pdr, (*ie.IE).CreatePDR)
		if err != nil {
			return err
		}
		pdrID, err := cachedRuleView(&pdrContext.views, fields.PDRID, (*ie.IE).PDRID)
		if err != nil {
			return err
		}

		pdrCopy := pdr
		spdrInfo := SPDRInfo{
			PdrID:   uint32(pdrID),
			PdrInfo: ebpf.PdrInfo{TraceFlag: isTraced, NRFlag: session.Is5G},
		}

		if err := pdrContext.extractPDR(pdrCopy, &spdrInfo); err != nil {
			return &ruleFailure{ie.RuleIDTypePDR, uint32(pdrID), err}
		}

		if spdrInfo.PCCInfo != nil {
			if _, ok := conn.PCCRules[spdrInfo.PCCInfo.PCCName]; !ok {
				return &ruleFailure{ie.RuleIDTypePDR, uint32(pdrID), fmt.Errorf("predefined rule is not configured")}
			}
			return &ruleFailure{ie.RuleIDTypePDR, uint32(pdrID), unsupportedRuleIE(ie.ActivatePredefinedRules)}
		}

		session.PutPDR(spdrInfo.PdrID, spdrInfo)

		operationPool.AddRule(ie.RuleIDTypePDR, uint32(pdrID), Operation{
			Apply: func() func() error {
				return func() error {
					if err := resolvePDRSlots(&spdrInfo, session); err != nil {
						return err
					}

					logger.Debug().Msgf("pdr: %+v", spdrInfo)
					session.PutPDR(spdrInfo.PdrID, spdrInfo)
					if err := applyPDR(spdrInfo, mapOperations); err != nil {
						return &ruleFailure{ie.RuleIDTypePDR, spdrInfo.PdrID, err}
					}
					*createdPDRs = append(*createdPDRs, spdrInfo)
					return nil
				}
			}(),
		})
	}

	return nil
}

func updateFARs(
	FARs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	profile PfcpProfile,
	decoded *[]farUpdate,
	views *ruleViews,
) error {
	for _, far := range FARs {
		update, err := decodeFARUpdate(far, views)
		if err != nil {
			return err
		}
		fields, forwarding, farID := update.fields, update.forwarding, update.id
		if decoded != nil {
			*decoded = append(*decoded, update)
		}
		oldFar := session.GetFar(farID)

		var outer, marking, destination *ie.IE
		if forwarding != nil {
			outer, marking, destination = forwarding.OuterHeaderCreation, forwarding.TransportLevelMarking, forwarding.DestinationInterface
		}
		newFarInfo, err := views.composeDecodedFarInfo(ie.UpdateFAR, fields.ApplyAction, outer, marking, destination, oldFar.FarInfo, profile)
		if err != nil {
			logger.Info().Msgf("Error extracting FAR info: %s", err.Error())
			return &ruleFailure{ie.RuleIDTypeFAR, farID, err}
		}

		newFar := oldFar
		newFar.FarInfo = newFarInfo
		if err := views.retainBARReference(fields.BARID, &newFar); err != nil {
			return &ruleFailure{ie.RuleIDTypeFAR, farID, err}
		}
		if forwarding != nil {
			if err := retainFarInterfaceType(forwarding.DestinationInterfaceType, &newFar); err != nil {
				return err
			}
		}

		session.FARs[farID] = newFar
		operationPool.AddRule(ie.RuleIDTypeFAR, farID, Operation{
			Reserve: func() error {
				id, err := mapOperations.GetNextFAR()
				if err != nil {
					return err
				}
				next := session.FARs[farID]
				next.GlobalId = id
				session.FARs[farID] = next
				return nil
			},
			Apply:  func() error { next := session.FARs[farID]; return mapOperations.UpdateFar(next.GlobalId, next.FarInfo) },
			Retire: func() error { return mapOperations.DeleteFar(oldFar.GlobalId) },
		})
	}

	return nil
}

func updateQERs(
	QERs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	profile PfcpProfile,
	views *ruleViews,
) error {
	for _, qer := range QERs {
		fields, decodeErr := cachedRuleView(views, qer, (*ie.IE).UpdateQER)
		if decodeErr != nil {
			return decodeErr
		}
		qerID, err := cachedRuleView(views, fields.QERID, (*ie.IE).QERID)
		if err != nil {
			logger.Warn().Msgf("Can't get QER ID: %s", err.Error())
			return err
		}

		oldQer := session.GetQer(qerID)

		newQer := oldQer
		views.updateQer(&newQer.QerInfo, qer, profile)
		if newQer.QerInfo.RQI != 0 && !newQer.QerInfo.QFIPresent {
			return &ruleFailure{ie.RuleIDTypeQER, qerID, unsupportedRuleIE(ie.RQI)}
		}

		session.QERs[qerID] = newQer
		operationPool.AddRule(ie.RuleIDTypeQER, qerID, Operation{
			Reserve: func() error {
				id, err := mapOperations.GetNextQER()
				if err != nil {
					return err
				}
				next := session.QERs[qerID]
				next.GlobalId = id
				if next.QerInfo.PolicerID == 0 {
					next.QerInfo.PolicerID = oldQer.GlobalId
				}
				session.QERs[qerID] = next
				return nil
			},
			Apply:  func() error { next := session.QERs[qerID]; return mapOperations.UpdateQer(next.GlobalId, next.QerInfo) },
			Retire: func() error { return mapOperations.RetireQer(oldQer.GlobalId) },
		})
	}

	return nil
}
func updateURRs(
	URRs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	profile PfcpProfile,
	views *ruleViews,
) error {
	for _, urr := range URRs {
		fields, decodeErr := cachedRuleView(views, urr, (*ie.IE).UpdateURR)
		if decodeErr != nil {
			return decodeErr
		}
		urrID, err := cachedRuleView(views, fields.URRID, (*ie.IE).URRID)
		if err != nil {
			logger.Warn().Msgf("Can't get URR ID: %s", err.Error())
			return err
		}

		oldUrr := session.GetUrr(urrID)

		newUrr := oldUrr
		views.updateUrr(&newUrr.UrrInfo, urr)

		session.URRs[urrID] = newUrr
		operationPool.AddRule(ie.RuleIDTypeURR, urrID, Operation{
			Apply: func() func() error {
				return func() error {
					session.UpdateUrr(urrID, newUrr.UrrInfo)
					return mapOperations.UpdateUrr(newUrr.GlobalId, newUrr.UrrInfo)
				}
			}(),
		})
	}

	return nil
}

func updatePDRs(
	PDRs []*ie.IE,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	isTraced bool,
	conn *PfcpConnection,
	pdrContext *PDRCreationContext,
	updatedPDRs *[]SPDRInfo,
) error {
	mapOperations := conn.mapOperations

	for _, pdr := range PDRs {
		fields, decodeErr := cachedRuleView(&pdrContext.views, pdr, (*ie.IE).UpdatePDR)
		if decodeErr != nil {
			return decodeErr
		}
		pdrID, err := cachedRuleView(&pdrContext.views, fields.PDRID, (*ie.IE).PDRID)
		if err != nil {
			return err
		}

		pdrCopy := pdr
		oldInfo := session.GetPDR(pdrID)
		oldInfo.PdrInfo.TraceFlag = isTraced

		newInfo := oldInfo

		if err := pdrContext.extractPDR(pdrCopy, &newInfo); err != nil {
			return &ruleFailure{ie.RuleIDTypePDR, uint32(pdrID), err}
		}

		session.PutPDR(newInfo.PdrID, newInfo)
		operationPool.AddRule(ie.RuleIDTypePDR, uint32(pdrID), Operation{
			Detach: func() error { return pdrContext.deleteReplacedPDR(oldInfo, newInfo, mapOperations) },
			Apply: func(pdrID uint32, newInfo *SPDRInfo) func() error {
				return func() error {
					if err := resolvePDRSlots(newInfo, session); err != nil {
						return err
					}
					if newInfo.PCCInfo != nil {
						return unsupportedRuleIE(ie.ActivatePredefinedRules)
					}

					session.PutPDR(pdrID, *newInfo)
					*updatedPDRs = append(*updatedPDRs, *newInfo)
					if err := applyPDR(*newInfo, mapOperations); err != nil {
						return &ruleFailure{ie.RuleIDTypePDR, newInfo.PdrID, err}
					}

					return nil
				}
			}(uint32(pdrID), &newInfo),
		})
	}

	return nil
}

func removeFARs(
	FARs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	views *ruleViews,
) error {
	for _, far := range FARs {
		fields, decodeErr := cachedRuleView(views, far, (*ie.IE).RemoveFAR)
		if decodeErr != nil {
			return decodeErr
		}
		farID, _ := cachedRuleView(views, fields.FARID, (*ie.IE).FARID)
		logger.Info().Msgf("Removing FAR: %d", farID)
		oldFar, err := session.RemoveFar(farID)
		if err != nil {
			return err
		}

		removeSessionRuleReferences(session, "far", farID, oldFar.GlobalId)

		operationPool.AddRule(ie.RuleIDTypeFAR, farID, Operation{
			Detach: func() error { return mapOperations.DetachRule(1, oldFar.GlobalId) },
			Retire: func() error {
				return mapOperations.DeleteFar(oldFar.GlobalId)
			},
		})
	}

	return nil
}

func removeQERs(
	QERs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	views *ruleViews,
) error {
	for _, qer := range QERs {
		fields, decodeErr := cachedRuleView(views, qer, (*ie.IE).RemoveQER)
		if decodeErr != nil {
			return decodeErr
		}
		qerID, _ := cachedRuleView(views, fields.QERID, (*ie.IE).QERID)
		logger.Debug().Msgf("Removing QER: %d", qerID)
		oldQer, err := session.RemoveQer(qerID)
		if err != nil {
			return err
		}

		removeSessionRuleReferences(session, "qer", qerID, oldQer.GlobalId)

		operationPool.AddRule(ie.RuleIDTypeQER, qerID, Operation{
			Detach: func() error { return mapOperations.DetachRule(2, oldQer.GlobalId) },
			Retire: func() error {
				return mapOperations.DeleteQer(oldQer.GlobalId)
			},
		})
	}

	return nil
}

func removeURRs(
	URRs []*ie.IE,
	mapOperations ebpf.ForwardingPlaneController,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	removedURRs *detachedUsage,
	profile PfcpProfile,
	views *ruleViews,
) error {
	for _, urr := range URRs {
		fields, decodeErr := cachedRuleView(views, urr, (*ie.IE).RemoveURR)
		if decodeErr != nil {
			return decodeErr
		}
		urrID, _ := cachedRuleView(views, fields.URRID, (*ie.IE).URRID)
		logger.Debug().Msgf("Removing URR: %d", urrID)
		oldUrr, err := session.RemoveUrr(urrID)
		if err != nil {
			return err
		}

		removeSessionRuleReferences(session, "urr", urrID, oldUrr.GlobalId)

		operationPool.AddRule(ie.RuleIDTypeURR, urrID, Operation{
			Detach: func() error { return mapOperations.DetachRule(3, oldUrr.GlobalId) },
			Retire: func() error {
				collect := removedURRs.detach(urrID, oldUrr)
				return deferUsage(mapOperations, oldUrr.GlobalId, func(newReport ebpf.UrrInfo) {
					uplink, downlink := collect(newReport)
					report := ie.NewUsageReportWithinSessionModificationResponse(
						ie.NewURRID(urrID),
						profile.URSEQN(oldUrr.ReportSeqNumber),
						ie.NewUsageReportTrigger([]uint8{0, 1 << 3, 0}...),
						// TS 29.244 V20.2.0 table 7.5.5.2-1.
						ie.NewStartTime(oldUrr.measurementStart()),
						ie.NewEndTime(time.Now()),
						ie.NewVolumeMeasurement(0x7,
							uplink+downlink,
							uplink,
							downlink,
							0, 0, 0),
					)

					removedURRs.reports = append(removedURRs.reports, report)
				})
			},
		})
	}

	return nil
}

func removePDRs(
	PDRs []*ie.IE,
	session *Session,
	operationPool *OperationPool,
	logger zerolog.Logger,
	mapOperations ebpf.ForwardingPlaneController,
	pdrContext *PDRCreationContext,
) error {
	for _, pdr := range PDRs {
		fields, decodeErr := cachedRuleView(&pdrContext.views, pdr, (*ie.IE).RemovePDR)
		if decodeErr != nil {
			return decodeErr
		}
		pdrID, _ := cachedRuleView(&pdrContext.views, fields.PDRID, (*ie.IE).PDRID)
		pdrKey := uint32(pdrID)

		oldPdr, err := session.RemovePDR(pdrKey)
		if err != nil {
			logger.Warn().Msgf("Can't remove PDR: %s", err.Error())
			return err
		}

		operationPool.AddRule(ie.RuleIDTypePDR, pdrKey, Operation{
			Detach: func() error {
				return pdrContext.deletePDR(oldPdr, mapOperations)
			},
		})
	}

	return nil
}

// TS 29.244 V20.2.0 clause 8.2.37: V4/V6 identify the actual local
// PFCP endpoint family, independently of the user-plane tunnel family.
func (conn *PfcpConnection) localFSEID(seid uint64) *ie.IE {
	address := net.IP(conn.nodeAddrV4.Addr().AsSlice())
	if ip4 := address.To4(); ip4 != nil {
		return ie.NewFSEID(seid, cloneIP(ip4), nil)
	}
	return ie.NewFSEID(seid, nil, cloneIP(address.To16()))
}

func (conn *PfcpConnection) sessionN3Address(session *Session) net.IP {
	if session.Is5G {
		if address := config.Conf.GetN3AdvertisedAddress5G(); address.To4() != nil {
			return cloneIP(address)
		}
	}
	return cloneIP(conn.n3Address)
}
