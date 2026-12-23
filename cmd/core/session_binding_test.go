// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func retainSessions(t *testing.T, conn *PfcpConnection, old *NodeAssociation) *NodeAssociation {
	t.Helper()
	conn.stateMu.Lock()
	defer conn.stateMu.Unlock()
	retained, err := conn.replaceAssociation(old.ID, old.endpoint.Addr(), ie.NewPFCPSessionRetentionInformation(), nil)
	fresh := conn.associationByID(old.ID)
	if err != nil || !retained || fresh == old || len(old.Sessions) != 0 {
		t.Fatalf("retain sessions: retained=%v remaining=%d err=%v", retained, len(old.Sessions), err)
	}
	return fresh
}

func TestSessionBindingRetainedReportAndRestart(t *testing.T) {
	conn, assoc, session, peer := downlinkFixture(t, true)
	conn.requestRetries = 1
	assoc.sessionEntities[11] = session.CPFSEIDIPv4.String()
	conn.indexSession(assoc, session, 1)
	binding := conn.sessionBindings[11]
	conn.noteDownlinkPacketLocked(session, 1, ebpf.BufferRecord{SessionID: 11, Cookie: 7, Notify: true, PDRID: 1}, time.Now())
	conn.serviceDownlinkNotifications(time.Now())
	first := identityRead(t, peer).(*message.SessionReportRequest)
	req := conn.transport.pending[first.Sequence()]
	fresh := retainSessions(t, conn, assoc)
	if req == nil || req.binding != binding || binding.association != fresh || binding.retired || conn.transport.pending[first.Sequence()] != req {
		t.Fatal("retention changed the pending page lifetime")
	}
	conn.serviceTransactions(req.retryAt)
	if retry := identityRead(t, peer); retry.Sequence() != first.Sequence() || req.remaining != 0 {
		t.Fatal("retention reset reliable delivery")
	}
	entity := session.CPFSEIDIPv4.String()
	conn.stateMu.Lock()
	conn.observeEntityRecovery(fresh.ID, entity, time.Unix(100, 0))
	conn.observeEntityRecovery(fresh.ID, entity, time.Unix(101, 0))
	conn.stateMu.Unlock()
	if !binding.retired || binding.association == fresh || binding.association.Sessions[11] != session || conn.sessionBindings[11] != binding || len(conn.transport.pending) != 0 || !req.completed {
		t.Fatal("restart did not retire the page before rule cleanup")
	}
	conn.serviceHeartbeats(time.Now())
	if conn.sessionBindings[11] != nil || !binding.retired || len(conn.retiredAssociations) != 0 {
		t.Fatal("cleanup did not remove the retired binding")
	}
}

func TestSessionBindingDeferredUpdateSurvivesRetention(t *testing.T) {
	conn, assoc, session, peer := downlinkFixture(t, true)
	conn.noteDownlinkPacketLocked(session, 1, ebpf.BufferRecord{SessionID: 11, Cookie: 7, Notify: true, PDRID: 1}, time.Now())
	conn.serviceDownlinkNotifications(time.Now())
	page := identityRead(t, peer)
	req := conn.takeResponse(message.MsgTypeSessionReportResponse, page.Sequence(), peer.LocalAddr().(*net.UDPAddr), nil)
	response := message.NewSessionReportResponse(11, page.Sequence(), ie.NewCause(ie.CauseRequestAccepted), ie.NewPFCPSRRspFlags(1))
	conn.stateMu.Lock()
	err := conn.validateBufferReportResponseLocked(req, response)
	conn.completeRequestLocked(req, requestResult{outcome: requestAccepted, response: response})
	conn.stateMu.Unlock()
	if err != nil || len(conn.bufferUpdates) != 1 {
		t.Fatalf("stage drop: %v", err)
	}
	generation := session.downlink.generation
	retainSessions(t, conn, assoc)
	conn.flushBufferReportUpdates()
	if session.downlink.generation != generation+1 || len(session.downlink.fars) != 0 {
		t.Fatal("retention lost an accepted drop instruction")
	}
}

func TestSessionBindingCleanupFollowsRetention(t *testing.T) {
	conn, assoc, session, peer := downlinkFixture(t, true)
	report := message.NewSessionReportRequest(77, 0, ie.NewReportType(ie.ReportTypeUPIR))
	if err := conn.sendAssociationRequest(report, assoc.ID, false, 11); err != nil {
		t.Fatal(err)
	}
	_ = identityRead(t, peer)
	conn.Handle(protocolWire(t, message.NewSessionReportResponse(11, report.Sequence(), ie.NewCause(ie.CauseSessionContextNotFound))), peer.LocalAddr().(*net.UDPAddr))
	binding := conn.sessionBindings[11]
	fresh := retainSessions(t, conn, assoc)
	conn.stateMu.Lock()
	conn.serviceReportCleanupLocked(time.Now())
	conn.stateMu.Unlock()
	release := conn.localReleases[session.LocalSEID]
	if release == nil || release.binding != binding || !binding.retired || binding.association != fresh || conn.sessionBindings[11] != nil || fresh.Sessions[11] != nil {
		t.Fatal("deferred cleanup missed the retained lifetime")
	}
}

func TestSessionBindingRetryAndInactivityFollowRetention(t *testing.T) {
	conn, assoc, session, _, peer := inactivityFixture(t, time.Second, 0)
	seid := session.LocalSEID
	conn.stateMu.Lock()
	binding := conn.sessionBindings[seid]
	activity := session.activity
	activity.last = time.Now().Add(-time.Hour)
	forceInactivityPoll(conn)
	conn.stateMu.Unlock()
	fresh := retainSessions(t, conn, assoc)
	if conn.activityDirty[seid] != binding || activity.binding != binding || conn.activitySessions[seid] != binding {
		t.Fatal("retention lost an unsampled timer")
	}
	conn.serviceInactivity(time.Now())
	report := identityRead(t, peer).(*message.SessionReportRequest)
	if !report.ReportType.HasUPIR() {
		t.Fatal("expired timer did not report inactivity")
	}
	// The CP changes its F-SEID while the report is outstanding. Hold the
	// failed report between completion and re-origination across another Setup.
	conn.stateMu.Lock()
	request := conn.takeResponse(message.MsgTypeSessionReportResponse, report.Sequence(), peer.LocalAddr().(*net.UDPAddr), nil)
	after := cloneSession(session)
	after.RemoteSEID++
	binding.publish(after)
	conn.completeRequestLocked(request, requestResult{outcome: requestRejected})
	conn.stateMu.Unlock()
	if len(conn.reportRetries) != 1 {
		t.Fatal("failed report did not enter the retry queue")
	}
	current := retainSessions(t, conn, fresh)
	conn.flushReportRetries()
	retry := identityRead(t, peer)
	if retry.SEID() != after.RemoteSEID || retry.Sequence() == report.Sequence() || conn.transport.pending[retry.Sequence()].binding != binding || binding.association != current {
		t.Fatal("retry failed to follow the retained session revision")
	}
}

func TestSessionBindingRestartCleanupBatches(t *testing.T) {
	conn := newProtocolConnection(t)
	assoc := NewNodeAssociation("batch.example", "127.0.0.1")
	conn.NodeAssociations[assoc.ID] = assoc
	for id := uint64(1); id <= 65; id++ {
		conn.indexSession(assoc, NewSession(id, 100+id, "", "", false), 1)
	}
	stamp := time.Unix(1700000000, 0)
	conn.stateMu.Lock()
	defer conn.stateMu.Unlock()
	conn.observeEntityRecovery(assoc.ID, assoc.Addr, stamp)
	conn.observeEntityRecovery(assoc.ID, assoc.Addr, stamp.Add(time.Second))
	if len(assoc.Sessions) != 0 || len(conn.sessionBindings) != 65 || len(conn.retiredAssociations) != 1 {
		t.Fatal("restart did not detach the whole entity")
	}
	for id, binding := range conn.sessionBindings {
		if !binding.retired || binding.current() != nil || binding.association != conn.retiredAssociations[0] || binding.association.Sessions[id] != binding.session {
			t.Fatalf("session %d was live or unowned before cleanup", id)
		}
	}
	conn.serviceReleasesLocked(time.Now())
	if len(conn.sessionBindings) != 1 {
		t.Fatalf("first batch left %d bindings, want one", len(conn.sessionBindings))
	}
	conn.serviceReleasesLocked(time.Now())
	if len(conn.sessionBindings) != 0 || len(conn.retiredAssociations) != 0 {
		t.Fatal("second batch leaked retired bindings")
	}
}

func TestSessionBindingRestartDuringEnhancedRetry(t *testing.T) {
	conn := newProtocolConnection(t)
	conn.mapOperations = &releaseCleanupMaps{failures: 2}
	assoc := NewNodeAssociation("release.example", "127.0.0.92")
	assoc.enhancedRelease = enhancedDraining
	conn.NodeAssociations[assoc.ID] = assoc
	conn.stateMu.Lock()
	defer conn.stateMu.Unlock()
	for id, entity := range map[uint64]string{11: assoc.Addr, 12: "127.0.0.93"} {
		s := NewSession(id, 100+id, "", "", false)
		s.CPFSEIDIPv4 = net.ParseIP(entity)
		s.NewFar(1, uint32(id), ebpf.FarInfo{Action: 1})
		assoc.sessionEntities[id] = entity
		conn.indexSession(assoc, s, 1)
	}
	now := time.Now()
	conn.observeEntityRecovery(assoc.ID, assoc.Addr, now)
	conn.cleanupAssociationLocked(assoc, now)
	if len(assoc.cleanupFailures) != 2 {
		t.Fatal("expected a pending deletion retry for each entity")
	}
	retry := assoc.cleanupFailures[12].next
	conn.observeEntityRecovery(assoc.ID, assoc.Addr, now.Add(time.Second))
	if assoc.Sessions[11] != nil || assoc.Sessions[12] == nil || assoc.cleanupFailures[12].next != retry {
		t.Fatal("restart did not isolate the two entities")
	}
	conn.cleanupAssociationLocked(assoc, retry.Add(time.Second))
	if len(assoc.cleanupFailures) != 0 || len(assoc.Sessions) != 0 || conn.localReleases[12] == nil || conn.localReleases[11] != nil {
		t.Fatal("enhanced release retried the wrong lifetime")
	}
	conn.cleanupAssociationLocked(conn.retiredAssociations[0], retry.Add(time.Second))
	if len(conn.sessionBindings) != 0 {
		t.Fatal("retired session was not reclaimed")
	}
}
