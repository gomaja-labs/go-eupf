// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"container/list"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/rs/zerolog/log"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

// replaceAssociation is called under stateMu. An association is identified by
// Node ID, even when Setup arrives from a different PFCP entity/IP address.
// TS 29.244 V20.2.0 clause 6.2.6.2.2 and Table 7.4.4.1-2.
func (conn *PfcpConnection) replaceAssociation(id string, source netip.Addr, retention, features *ie.IE) (bool, error) {
	addr := source.String()
	var retainedEntities []string
	if retention != nil {
		fields, err := retention.PFCPSessionRetentionInformation()
		if err != nil {
			return false, fmt.Errorf("session retention: %w", err)
		}
		for _, entity := range fields.CPPFCPEntityIPAddress {
			fields, err := entity.CPPFCPEntityIPAddress()
			if err != nil {
				continue // Clause 7.6.8: ignore a semantically invalid optional child.
			}
			if fields.IPv4Address != nil {
				retainedEntities = append(retainedEntities, fields.IPv4Address.String())
			}
			if fields.IPv6Address != nil {
				retainedEntities = append(retainedEntities, fields.IPv6Address.String())
			}
		}
	}
	destination := addr
	// An IP Node ID carries no zone (TS 29.244 V20.2.0 §8.2.38).
	// Keep the incoming interface when the destination is the source.
	if ip, err := netip.ParseAddr(id); err == nil && ip.Unmap() != source.WithZone("") {
		destination = ip.Unmap().String()
	}
	fresh := NewNodeAssociation(id, destination)
	fresh.setupSource = addr
	fresh.UPFeatures = append([]byte(nil), conn.featuresOctets...)
	if value, err := features.CPFunctionFeatures(); err == nil {
		fresh.CPFeatures = append([]byte(nil), value...)
	}
	fresh.nextHeartbeat = time.Now().Add(conn.heartbeatInterval())
	replaces := false
	for _, old := range conn.NodeAssociations {
		if old.ID == id {
			replaces = true
		}
	}
	limit := conn.maxAssociations
	if limit == 0 {
		limit = 1024
	}
	if !replaces && uint32(len(conn.NodeAssociations)) >= limit {
		return false, errTransactionCapacity
	}
	retained := false
	for _, old := range conn.NodeAssociations {
		if old.ID != id {
			continue
		}
		conn.indexAssociation(old, -1)
		for seid := range old.Sessions {
			entity := old.sessionEntities[seid]
			if entity == "" {
				entity = old.Addr
			}
			keep := retention != nil && old.ID == id && len(retainedEntities) == 0
			for _, candidate := range retainedEntities {
				if entityContains(entity, candidate) && old.ID == id {
					keep = true
				}
			}
			if keep && !old.cleaning {
				conn.moveSessionLocked(old, fresh, seid, false)
				for address := range strings.SplitSeq(entity, " ") {
					if stamp, ok := old.recoveries[address]; ok {
						fresh.recoveries[address] = recoveryEntry{stamp: stamp.stamp}
					}
				}
				retained = true
			} else {
				conn.moveSessionLocked(old, old, seid, true)
			}
		}
		conn.retireAssociationLocked(old)
	}
	for peer, old := range conn.NodeAssociations {
		if old.ID == id {
			delete(conn.NodeAssociations, peer)
		}
	}
	conn.NodeAssociations[id] = fresh
	conn.indexAssociation(fresh, 1)
	if replaces {
		conn.forgetPeerExceptSetup(id, fresh)
	}
	// PSREI confirms that the requested retention operation succeeded, including
	// a request for an empty set of existing sessions.
	return retained || (replaces && retention != nil), nil
}

const maxIdleRecoveries = 1024

func (conn *PfcpConnection) recoveryNow() time.Time {
	if conn.recoveryClock != nil {
		return conn.recoveryClock()
	}
	return time.Now()
}

// TS 23.007 V19.2.0 §19A. Only unreferenced addresses enter the idle
// queue. Active history is bounded by association and session admission.
func (conn *PfcpConnection) trackRecovery(assoc *NodeAssociation, address string, entry recoveryEntry) {
	if entry.idle != nil {
		assoc.idleRecoveries.Remove(entry.idle)
		entry.idle = nil
	}
	if address != assoc.Addr && address != assoc.setupSource && conn.addressIndex[address][assoc] == 0 {
		entry.idleSince = conn.recoveryNow()
		entry.idle = assoc.idleRecoveries.PushBack(address)
	}
	assoc.recoveries[address] = entry
}

func (conn *PfcpConnection) pruneIdleRecoveries(assoc *NodeAssociation) {
	now := conn.recoveryNow()
	for front := assoc.idleRecoveries.Front(); front != nil; front = assoc.idleRecoveries.Front() {
		address := front.Value.(string)
		if assoc.idleRecoveries.Len() <= maxIdleRecoveries && now.Sub(assoc.recoveries[address].idleSince) < conn.replayWindow() {
			break
		}
		assoc.idleRecoveries.Remove(front)
		delete(assoc.recoveries, address)
	}
}

func (assoc *NodeAssociation) recoveryStamp(entity string) time.Time {
	return assoc.recoveries[entity].stamp
}

// TS 23.007 V19.2.0 §19A and TS 23.527 V20.0.0 §§4.2, 4.4.2.
// Only an authorized heartbeat with a non-stale timestamp confirms liveness.
// Setup timestamps never advance an entity's baseline.
func (conn *PfcpConnection) observeEntityRecovery(addr, entity string, stamp time.Time) bool {
	assoc := conn.GetAssociation(addr)
	if assoc == nil || assoc.cleaning {
		return true
	}
	conn.pruneIdleRecoveries(assoc)
	_, remembered := assoc.recoveries[entity]
	known := remembered || entity == assoc.Addr || entity == assoc.setupSource
	known = known || conn.addressIndex[entity][assoc] > 0
	if !known {
		return true
	} // Unknown entities receive replies without allocating state.
	if stamp.Before(assoc.recoveryStamp(entity)) {
		return false
	}
	conn.applyEntityRecovery(assoc, entity, stamp)
	if entity == assoc.Addr || entity == assoc.setupSource {
		assoc.failedAt = time.Time{}
	}
	conn.pruneIdleRecoveries(assoc)
	return true
}

// The caller checks all addresses for stale stamps before retiring any sessions.
func (conn *PfcpConnection) applyEntityRecovery(assoc *NodeAssociation, entity string, stamp time.Time) {
	if assoc.recoveries == nil {
		assoc.recoveries = make(map[string]recoveryEntry)
	}
	previous := assoc.recoveryStamp(entity)
	if !previous.IsZero() && stamp.After(previous) {
		retired := NewNodeAssociation(assoc.ID, assoc.Addr)
		for seid := range assoc.Sessions {
			origin := assoc.sessionEntities[seid]
			if origin == "" {
				origin = assoc.Addr
			}
			if !entityContains(origin, entity) {
				continue
			}
			conn.moveSessionLocked(assoc, retired, seid, true)
		}
		conn.retireAssociationLocked(retired)
		conn.forgetEntityTransactions(assoc.ID, entity)
	}
	conn.trackRecovery(assoc, entity, recoveryEntry{stamp: stamp, idle: assoc.recoveries[entity].idle})
}

func (conn *PfcpConnection) heartbeatInterval() time.Duration {
	if conn.heartbeatEvery <= 0 {
		return 5 * time.Second
	}
	return conn.heartbeatEvery
}
func (conn *PfcpConnection) serviceHeartbeats(now time.Time) {
	conn.stateMu.Lock()
	conn.serviceReportCleanupLocked(now)
	outgoing := conn.serviceReleasesLocked(now)
	var peers []string
	for addr, assoc := range conn.NodeAssociations {
		if assoc.releasing() {
			continue
		}
		if !assoc.failedAt.IsZero() && now.Sub(assoc.failedAt) >= conn.heartbeatGrace {
			PfcpAssociationPrunes.Inc()
			conn.deleteAssociation(addr)
			continue
		}
		if conn.heartbeatTimeout <= 0 || assoc.heartbeatInFlight || now.Before(assoc.nextHeartbeat) {
			continue
		}
		assoc.heartbeatInFlight = true
		assoc.nextHeartbeat = now.Add(conn.heartbeatInterval())
		peers = append(peers, addr)
	}
	conn.stateMu.Unlock()
	conn.flushReportRetries()
	_ = conn.sendAdmitted(outgoing)
	for _, peer := range peers {
		if err := SendHeartbeatRequest(conn, 0, peer); err != nil {
			conn.stateMu.Lock()
			if assoc := conn.GetAssociation(peer); assoc != nil {
				assoc.heartbeatInFlight = false
			}
			conn.stateMu.Unlock()
		}
	}
}
func (conn *PfcpConnection) heartbeatFailed(addr string, expected ...*NodeAssociation) {
	conn.stateMu.Lock()
	defer conn.stateMu.Unlock()
	if assoc := conn.GetAssociation(addr); assoc != nil {
		if conn.heartbeatTimeout <= 0 && len(expected) > 0 {
			return
		}
		if len(expected) > 0 && assoc != expected[0] {
			return
		}
		assoc.heartbeatInFlight = false
		if assoc.releasing() {
			return
		}
		if assoc.failedAt.IsZero() {
			assoc.failedAt = time.Now()
		}
		if conn.heartbeatGrace <= 0 {
			PfcpAssociationPrunes.Inc()
			conn.deleteAssociation(addr)
		}
	}
}
func (conn *PfcpConnection) forgetPeer(addr string) {
	conn.forgetPeerTransactions(addr, false, "", nil)
}
func (conn *PfcpConnection) forgetPeerExceptSetup(addr string, replacement *NodeAssociation) {
	conn.forgetPeerTransactions(addr, true, "", replacement)
}
func (conn *PfcpConnection) forgetPeerTransactions(id string, keepSetup bool, entity string, replacement *NodeAssociation) {
	// Cancellation also covers final reports not admitted yet because their
	// deletion transaction is still collecting the grace-period snapshot.
	for _, release := range conn.localReleases {
		if release.binding.association.ID == id && (entity == "" || entityContains(release.entity, entity)) {
			release.canceled = true
		}
	}
	state := &conn.transport
	state.mu.Lock()
	defer state.mu.Unlock()
	for seq, request := range state.pending {
		// A report may predate a CP F-SEID change. Invalidation of its
		// current lifetime also cancels delivery to the former entity.
		if request.associationID() == id && (entity == "" || entityContains(request.entity, entity) || request.retiredSession()) {
			// Retain the outstanding transaction only at the same endpoint.
			// On a move, completion queues the original report information
			// for a new procedure at the new peer (TS 29.244 §6.4).
			if replacement != nil && request.binding.current() != nil && request.binding.association == replacement && conn.reportAddressCurrent(request, request.binding.current()) {
				continue
			}
			conn.completeRequestLocked(request, requestResult{outcome: requestCanceled, err: errors.New("PFCP association context invalidated")})
			state.deletePending(seq)
		}
	}
	if budget := state.responseBudgets[id]; budget != nil {
		removed, bytes := 0, 0
		for element := budget.entries.Front(); element != nil; {
			next := element.ownerNext
			keep := keepSetup && element.key.typ == message.MsgTypeAssociationSetupRequest
			if !keep && (entity == "" || entityContains(element.entity, entity)) {
				removed++
				bytes += element.size
				state.unlinkResponse(element)
			}
			element = next
		}
		// state.mu excludes mutation of this endpoint's indexes. Return the
		// shared reservation once after unlinking the batch; until then the
		// global budget remains conservatively charged to these outcomes.
		if removed != 0 {
			state.replay.Change(state.replayOwner(id), -removed, -bytes)
		}
	}
}

// AssociationSnapshots returns independent values, including session rule maps
// and IP byte slices, so JSON encoding never walks live state after unlocking.
func (conn *PfcpConnection) AssociationSnapshots() map[string]*NodeAssociation {
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	result := make(map[string]*NodeAssociation, len(conn.NodeAssociations))
	for addr, assoc := range conn.NodeAssociations {
		copy := *assoc
		copy.CPFeatures = append([]byte(nil), assoc.CPFeatures...)
		copy.UPFeatures = append([]byte(nil), assoc.UPFeatures...)
		copy.cleanupFailures = nil
		copy.cleanupError = nil
		copy.sessionIDs = nil
		copy.sessionEntities = nil
		copy.RecoveryTimestamp = assoc.recoveryStamp(assoc.Addr)
		copy.recoveries = nil
		copy.idleRecoveries = list.List{}
		copy.Sessions = make(map[uint64]*Session, len(assoc.Sessions))
		for seid, session := range assoc.Sessions {
			copy.Sessions[seid] = snapshotSession(session)
		}
		result[addr] = &copy
	}
	return result
}
func cloneSession(session *Session) *Session {
	copy := *session
	copy.CPFSEIDIPv4 = slices.Clone(session.CPFSEIDIPv4)
	copy.CPFSEIDIPv6 = slices.Clone(session.CPFSEIDIPv6)
	copy.PDRs = maps.Clone(session.PDRs)
	copy.FARs = maps.Clone(session.FARs)
	copy.QERs = maps.Clone(session.QERs)
	copy.URRs = maps.Clone(session.URRs)
	for id, far := range copy.FARs {
		if far.BARID != nil {
			bar := *far.BARID
			far.BARID = &bar
			copy.FARs[id] = far
		}
	}
	for id, pdr := range copy.PDRs {
		pdr.PdrInfo.AssignedIPv4 = slices.Clone(pdr.PdrInfo.AssignedIPv4)
		pdr.PdrInfo.AssignedIPv6 = slices.Clone(pdr.PdrInfo.AssignedIPv6)
		pdr.PdrInfo.AssignedIPv6Mask = slices.Clone(pdr.PdrInfo.AssignedIPv6Mask)
		pdr.LocalFTEIDIPv4 = cloneIP(pdr.LocalFTEIDIPv4)
		pdr.LocalFTEIDIPv6 = cloneIP(pdr.LocalFTEIDIPv6)
		pdr.Ipv4 = append(net.IP(nil), pdr.Ipv4...)
		pdr.Ipv6 = append(net.IP(nil), pdr.Ipv6...)
		if pdr.FARID != nil {
			value := *pdr.FARID
			pdr.FARID = &value
		}
		pdr.QERIDs = slices.Clone(pdr.QERIDs)
		pdr.URRIDs = slices.Clone(pdr.URRIDs)
		pdr.PdrInfo.ReturnQerIDs = slices.Clone(pdr.PdrInfo.ReturnQerIDs)
		pdr.PdrInfo.QerIDs = slices.Clone(pdr.PdrInfo.QerIDs)
		pdr.PdrInfo.UrrIDs = slices.Clone(pdr.PdrInfo.UrrIDs)
		pdr.PdrInfo.QFIs = slices.Clone(pdr.PdrInfo.QFIs)
		pdr.PdrInfo.UEIPv4 = append(net.IP(nil), pdr.PdrInfo.UEIPv4...)
		pdr.PdrInfo.UEIPv6 = append(net.IP(nil), pdr.PdrInfo.UEIPv6...)
		pdr.PdrInfo.UEIPv6Mask = append(net.IPMask(nil), pdr.PdrInfo.UEIPv6Mask...)
		pdr.PdrInfo.SdfFilter = slices.Clone(pdr.PdrInfo.SdfFilter)
		for i, f := range pdr.PdrInfo.SdfFilter {
			pdr.PdrInfo.SdfFilter[i] = cloneSdfFilter(f)
		}
		if pdr.PCCInfo != nil {
			pcc := *pdr.PCCInfo
			pcc.SDFFilter = cloneSdfFilter(pcc.SDFFilter)
			pdr.PCCInfo = &pcc
		}
		copy.PDRs[id] = pdr
	}
	return &copy
}

type queuedMessage struct {
	msg         message.Message
	association string
	trace       bool
	localSEID   uint64
}

func (conn *PfcpConnection) sendQueued(messages []queuedMessage) {
	for _, out := range messages {
		if err := conn.sendAssociationRequest(out.msg, out.association, out.trace, out.localSEID); err != nil {
			log.Warn().Err(err).Msg("Admit session report")
		}
	}
}

func (conn *PfcpConnection) hasOutstanding(typ uint8, ip string) bool {
	conn.transport.mu.Lock()
	defer conn.transport.mu.Unlock()
	for _, req := range conn.transport.pending {
		if req.typ == typ && req.peer.IP.String() == ip {
			return true
		}
	}
	return false
}
func (conn *PfcpConnection) localNodeID() string {
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	return conn.nodeId
}
func cloneSdfFilter(filter ebpf.SdfFilter) ebpf.SdfFilter {
	filter.SrcAddress.Ip = append(net.IP(nil), filter.SrcAddress.Ip...)
	filter.SrcAddress.Mask = append(net.IPMask(nil), filter.SrcAddress.Mask...)
	filter.DstAddress.Ip = append(net.IP(nil), filter.DstAddress.Ip...)
	filter.DstAddress.Mask = append(net.IPMask(nil), filter.DstAddress.Mask...)
	return filter
}

// A session belongs to the CP PFCP entity in its CP F-SEID, not necessarily the
// source IP of a NATed datagram. TS 29.244 Table 7.4.4.1-2; TS 23.007 clause 19A.
func sessionEntity(request *message.SessionEstablishmentRequest, fallback string) string {
	fields, err := request.CPFSEID.FSEID()
	if err != nil {
		return fallback
	}
	return entityAddresses(fields.IPv4Address, fields.IPv6Address, fallback)
}

// Internal entity keys contain one or two canonical IP addresses, separated by
// a space (which cannot occur in an IP literal). The same key travels with a
// session's replay outcomes and pending requests. Never compare a heartbeat's
// single address directly with this address set. TS 29.244 V20.2.0 clause 8.2.37.
func entityAddresses(ipv4, ipv6 net.IP, fallback string) string {
	var addresses []string
	for _, ip := range []net.IP{ipv4, ipv6} {
		if len(ip) != 0 {
			addresses = append(addresses, ip.String())
		}
	}
	if len(addresses) == 0 {
		return fallback
	}
	return strings.Join(addresses, " ")
}
func entityContains(entity, address string) bool {
	for candidate := range strings.SplitSeq(entity, " ") {
		if candidate == address {
			return true
		}
	}
	return false
}
func (conn *PfcpConnection) rememberSessionEntity(request, response message.Message, peer string) {
	assoc := conn.associationForMessage(request, peer)
	if assoc == nil {
		return
	}
	if deleted, ok := request.(*message.SessionDeletionRequest); ok {
		if assoc.Sessions[deleted.SEID()] == nil {
			delete(assoc.sessionEntities, deleted.SEID())
		}
		return
	}
	req, ok := request.(*message.SessionEstablishmentRequest)
	if !ok {
		return
	}
	reply, ok := response.(*message.SessionEstablishmentResponse)
	if !ok {
		return
	}
	cause, err := reply.Cause.Cause()
	if err != nil || cause != ie.CauseRequestAccepted {
		return
	}
	fields, err := reply.UPFSEID.FSEID()
	if err == nil && assoc.Sessions[fields.SEID] != nil {
		assoc.sessionEntities[fields.SEID] = sessionEntity(req, peer)
	}
}

func (conn *PfcpConnection) forgetEntityTransactions(associationID, entity string) {
	conn.forgetPeerTransactions(associationID, false, entity, nil)
}
func (conn *PfcpConnection) incomingEntity(msg message.Message, peer string) string {
	switch request := msg.(type) {
	case *message.SessionEstablishmentRequest:
		return sessionEntity(request, peer)
	case *message.HeartbeatRequest:
		fields, err := request.SourceIPAddress.SourceIPAddress()
		if err == nil {
			if fields.IPv4Address != nil {
				return fields.IPv4Address.String()
			}
			if fields.IPv6Address != nil {
				return fields.IPv6Address.String()
			}
		}
	}
	if assoc := conn.associationForMessage(msg, peer); assoc != nil {
		if entity := assoc.sessionEntities[msg.SEID()]; entity != "" {
			return entity
		}
	}
	return peer
}

// associationForMessage resolves protocol identity before looking at the source.
// TS 29.244 V20.2.0 clause 5.8.1: F-SEID entity addresses may differ from Node ID.
// The source allow-list is enforced once, before decoding, and applies equally
// to Setup, additional CP addresses, responses and heartbeats.
func (conn *PfcpConnection) associationForMessage(msg message.Message, peer string) *NodeAssociation {
	var node *ie.IE
	switch m := msg.(type) {
	case *message.SessionEstablishmentRequest:
		node = m.NodeID
	case *message.AssociationSetupRequest:
		node = m.NodeID
	case *message.AssociationSetupResponse:
		node = m.NodeID
	case *message.AssociationUpdateRequest:
		node = m.NodeID
	case *message.AssociationReleaseRequest:
		node = m.NodeID
	default:
		if msg.SEID() != 0 {
			if assoc := conn.sessionAssociation(msg.SEID()); assoc != nil {
				return activeAssociation(assoc)
			}
			if release := conn.localReleases[msg.SEID()]; release != nil && conn.associationByID(release.binding.association.ID) == release.binding.association {
				return activeAssociation(release.binding.association)
			}

			// An invalidated CP context remains attributable until reclamation.
			// The active registry has no such session, so its handler answers
			// Cause 65, including requests from a former CP entity address.
			if b := conn.sessionBindings[msg.SEID()]; b != nil && b.retired {
				return activeAssociation(conn.associationByID(b.association.ID))
			}
		}
		return activeAssociation(conn.GetAssociation(peer))
	}
	value, err := node.NodeID()
	if err != nil {
		return nil
	}
	return activeAssociation(conn.associationByID(nodeIDText(value)))
}

func (conn *PfcpConnection) associationByID(id string) *NodeAssociation {
	if assoc := conn.NodeAssociations[id]; assoc != nil {
		return assoc
	}
	for _, assoc := range conn.NodeAssociations {
		if assoc.ID == id {
			return assoc
		}
	}
	return nil
}

func (conn *PfcpConnection) sessionAssociation(seid uint64) *NodeAssociation {
	if b := conn.sessionBindings[seid]; b != nil {
		if b.current() != nil {
			return b.association
		}
		return nil
	}
	// Directly populated associations may not have been indexed yet.
	for _, assoc := range conn.NodeAssociations {
		if assoc.Sessions[seid] != nil {
			return assoc
		}
	}
	return nil
}

// responseSEID also resolves requests from a different admitted CP address.
// TS 29.244 V20.2.0 clause 7.2.2.4.2: unknown session context uses zero.
func (conn *PfcpConnection) responseSEID(request message.Message, peer string) uint64 {
	if assoc := conn.associationForMessage(request, peer); assoc != nil {
		return conn.peerSEID(request, assoc.ID)
	}
	return conn.peerSEID(request, "")
}

func activeAssociation(assoc *NodeAssociation) *NodeAssociation {
	if assoc != nil && assoc.cleaning {
		return nil
	}
	return assoc
}

// Admission keeps the explicit Node ID/session context through reliable delivery;
// several associations can share an IP, so the destination cannot recover it.
func (conn *PfcpConnection) sendAssociationRequest(msg message.Message, id string, trace bool, localSEID uint64) error {
	conn.stateMu.Lock()
	assoc := activeAssociation(conn.GetAssociation(id))
	if assoc == nil {
		conn.stateMu.Unlock()
		return errNoEstablishedAssociation
	}
	entity := assoc.Addr
	peer := assoc.peer()
	if localSEID != 0 {
		// TS 29.244 V20.2.0 clauses 5.6.2, 5.22.2 and 4.3.2:
		// CP SEID values can collide between entities of the same SMF set.
		session := assoc.Sessions[localSEID]
		if session == nil {
			conn.stateMu.Unlock()
			return ErrSessionNotFound
		}
		report, ok := msg.(*message.SessionReportRequest)
		if !ok {
			conn.stateMu.Unlock()
			return fmt.Errorf("unsupported session originator %T", msg)
		}
		report.Header.SEID = session.RemoteSEID
		entity = assoc.sessionEntities[localSEID]
		peer = session.reportPeer(conn)
	}
	socket := conn.socket()
	wire, err := conn.prepareRequestContext(msg, peer, trace, socket, entity, assoc, localSEID)
	if err == nil {
		conn.bindReportUsageLocked(msg, assoc, localSEID)
	}
	if err == nil && msg.MessageType() == message.MsgTypeHeartbeatRequest {
		assoc.heartbeatInFlight = true
	}
	conn.stateMu.Unlock()
	if err != nil {
		return err
	}
	return conn.sendEncodedAtSocket(wire, msg.MessageType(), peer, trace, socket)
}
