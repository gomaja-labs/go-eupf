// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestFQDNSetupMovesEndpoint(t *testing.T) {
	conn := identityConnection(t)
	a := identityPeer(t, "127.0.0.81", 8805)
	b := identityPeer(t, "127.0.0.82", 8805)
	source := identityPeer(t, "127.0.0.82", 0)
	const node = "move.invalid"
	identitySetup(t, conn, a, node)
	var logs bytes.Buffer
	func() {
		before, level := log.Logger, zerolog.GlobalLevel()
		log.Logger = zerolog.New(&logs)
		zerolog.SetGlobalLevel(zerolog.WarnLevel)
		defer func() { log.Logger = before; zerolog.SetGlobalLevel(level) }()
		identitySetup(t, conn, source, node)
	}()
	assoc := conn.associationByID(node)
	if assoc.Addr != "127.0.0.82" || assoc.setupSource != assoc.Addr || conn.GetAssociation("127.0.0.81") != nil {
		t.Fatalf("association address=%s source=%s", assoc.Addr, assoc.setupSource)
	}
	for _, s := range []string{`"level":"warn"`, `"node_id":"move.invalid"`, `"previous_source":"127.0.0.81"`, `"source":"127.0.0.82"`} {
		if !bytes.Contains(logs.Bytes(), []byte(s)) {
			t.Fatalf("missing %s in %s", s, &logs)
		}
	}
	if err := SendHeartbeatRequest(conn, 0, node); err != nil {
		t.Fatal(err)
	}
	if m := identityRead(t, b); m.MessageType() != message.MsgTypeHeartbeatRequest {
		t.Fatalf("heartbeat: %T", m)
	}
	seid := identityEstablish(t, conn, source, node, "127.0.0.81")
	SendSessionReportUsage(conn, seid, 0, node, 1, 1, 20, 0, time.Now(), false)
	if m := identityRead(t, a); m.MessageType() != message.MsgTypeSessionReportRequest || m.SEID() != 77 {
		t.Fatalf("usage: %v", m)
	}
	SendDownlinkNotificationReport(conn, seid, 0, node, 1, false)
	if m := identityRead(t, a); m.MessageType() != message.MsgTypeSessionReportRequest {
		t.Fatalf("notification: %T", m)
	}
	if err := SendAssociationUpdate(conn, assoc, false, true); err != nil {
		t.Fatal(err)
	}
	if m := identityRead(t, b); m.MessageType() != message.MsgTypeAssociationUpdateRequest {
		t.Fatalf("release: %T", m)
	}
	if m := pipelineRead(t, a, 20*time.Millisecond); m != nil {
		t.Fatalf("request at old peer: %T", m)
	}
}

func TestPeerMismatchDoesNotReplaceAssociation(t *testing.T) {
	conn := identityConnection(t)
	a := identityPeer(t, "127.0.0.83", 0)
	b := identityPeer(t, "127.0.0.84", 0)
	const node = "127.0.0.83"
	identitySetup(t, conn, a, node)
	old := conn.associationByID(node)
	seid := identityEstablish(t, conn, a, node, node)
	est := sessionLimitRequest("unused", 6, 1)
	est.NodeID = newIeNodeID(node)
	for _, m := range []message.Message{
		message.NewAssociationSetupRequest(3, newIeNodeID(node), ie.NewRecoveryTimeStamp(time.Now())),
		message.NewAssociationUpdateRequest(4, newIeNodeID(node)),
		message.NewAssociationReleaseRequest(5, newIeNodeID(node)), est,
		message.NewSessionModificationRequest(seid, 7),
		message.NewSessionDeletionRequest(seid, 8),
	} {
		if got := pipelineCause(t, sessionLimitExchange(t, conn, b, m)); got != ie.CauseRequestRejected {
			t.Fatalf("%T returned cause %d", m, got)
		}
		if old != conn.associationByID(node) || old.Sessions[seid] == nil {
			t.Fatalf("%T changed association", m)
		}
	}
}

func TestFutureRecoveryCannotRetireSessions(t *testing.T) {
	for _, procedure := range []string{"setup", "release", "establishment", "heartbeat"} {
		t.Run(procedure, func(t *testing.T) {
			conn := identityConnection(t)
			cp := identityPeer(t, "127.0.0.25", 0)
			const node = "clock.example"
			identitySetup(t, conn, cp, node)
			assoc := conn.associationByID(node)
			req := sessionLimitRequest(node, 2, 1)
			stamp := time.Now().Truncate(time.Second)
			req.RecoveryTimeStamp = ie.NewRecoveryTimeStamp(stamp)
			f, err := sessionLimitExchange(t, conn, cp, req).(*message.SessionEstablishmentResponse).UPFSEID.FSEID()
			if err != nil {
				t.Fatal(err)
			}
			future := ie.NewRecoveryTimeStamp(stamp.Add(2 * time.Hour))
			var m message.Message
			switch procedure {
			case "setup":
				m = message.NewAssociationSetupRequest(3, newIeNodeID(node), future)
			case "release":
				m = message.NewAssociationReleaseRequest(3, newIeNodeID(node), future)
			case "establishment":
				r := sessionLimitRequest(node, 3, 1)
				r.RecoveryTimeStamp = future
				m = r
			case "heartbeat":
				m = message.NewHeartbeatRequest(3, future)
			}
			reply := sessionLimitExchange(t, conn, cp, m)
			if procedure != "heartbeat" && pipelineCause(t, reply) == ie.CauseRequestAccepted {
				t.Fatalf("accepted implausible stamp in %T", m)
			}
			if conn.associationByID(node) != assoc || assoc.Sessions[f.SEID] == nil || !assoc.recoveries["127.0.0.25"].stamp.Equal(stamp) {
				t.Fatal("future stamp changed recovery state")
			}
			for i := uint32(4); i <= 5; i++ {
				r := sessionLimitRequest(node, i, 1)
				if i == 4 {
					r.RecoveryTimeStamp = ie.NewRecoveryTimeStamp(stamp)
				}
				if got := pipelineCause(t, sessionLimitExchange(t, conn, cp, r)); got != ie.CauseRequestAccepted {
					t.Fatal(got)
				}
			}
		})
	}
}

func TestDeferredUsageFenced(t *testing.T) {
	for _, change := range []string{"socket", "generation", "association", "retention", "release", "replay", "close"} {
		t.Run(change, func(t *testing.T) {
			conn, cp, tx, _, key := pendingModification(t)
			before := counterValue(t, PfcpUndeliveredUsage)
			done := conn.transport.responses[key].pending.done
			old := conn.associationByID("async.example")
			switch change {
			case "socket":
				if err := conn.Update("127.0.0.1:0", "127.0.0.1"); err != nil {
					t.Fatal(err)
				}
			case "generation":
				conn.stateMu.Lock()
				conn.socketMu.Lock()
				conn.socketGeneration++
				conn.socketMu.Unlock()
				conn.stateMu.Unlock()
			case "association":
				// Leave the replay entry intact to test the association fence independently.
				conn.stateMu.Lock()
				conn.NodeAssociations[old.ID] = NewNodeAssociation(old.ID, old.Addr)
				conn.stateMu.Unlock()
			case "retention":
				retainSessions(t, conn, old)
			case "release":
				conn.DeleteAssociation(old.ID)
			case "replay":
				conn.discardReply(key, key.digest)
				conn.cacheReply(key, key.digest, []byte("replacement"), old.Addr, old.ID)
			case "close":
				conn.Close()
			}
			tx.finish(t)
			waitUsage(t, done)
			if m := pipelineRead(t, cp, 10*time.Millisecond); m != nil {
				t.Fatalf("stale reply: %T", m)
			}
			if n := counterValue(t, PfcpUndeliveredUsage) - before; n != 60 {
				t.Fatalf("undelivered usage %v, want 60", n)
			}
			conn.transport.mu.Lock()
			defer conn.transport.mu.Unlock()
			entry := conn.transport.responses[key]
			if change == "replay" {
				if entry == nil || string(entry.wire) != "replacement" {
					t.Fatal("overwrote replacement")
				}
			} else if entry != nil {
				t.Fatal("stale reply retained")
			}
		})
	}
}

func TestRecoveryHistoryAllowsProductionChurn(t *testing.T) {
	pipelineQuiet(t)
	conn := identityConnection(t)
	conn.responseRetention = time.Minute
	now := time.Unix(1800000000, 0)
	conn.recoveryClock = func() time.Time { return now }
	cp := identityPeer(t, "127.0.0.25", 0)
	const node = "history.example"
	identitySetup(t, conn, cp, node)
	assoc := conn.associationByID(node)
	stamp := time.Unix(1500000000, 0)
	for i := uint32(0); i < 2060; i++ {
		if i == 1030 {
			if assoc.idleRecoveries.Len() != maxIdleRecoveries || !assoc.recoveryStamp("192.0.0.1").IsZero() || assoc.recoveryStamp("192.0.0.6").IsZero() {
				t.Fatal("wrong oldest-idle eviction")
			}
			now = now.Add(time.Minute)
		}
		req := sessionLimitRequest(node, 2*i+2, 1)
		req.CPFSEID = ie.NewFSEID(uint64(i+1), net.IPv4(192, 0, byte(i>>8), byte(i)), nil)
		req.RecoveryTimeStamp = ie.NewRecoveryTimeStamp(stamp)
		reply := sessionLimitExchange(t, conn, cp, req).(*message.SessionEstablishmentResponse)
		if cause := pipelineCause(t, reply); cause != ie.CauseRequestAccepted {
			t.Fatalf("entity %d rejected with cause %d", i, cause)
		}
		if i != 0 {
			f, _ := reply.UPFSEID.FSEID()
			if cause := pipelineCause(t, sessionLimitExchange(t, conn, cp, message.NewSessionDeletionRequest(f.SEID, 2*i+3))); cause != ie.CauseRequestAccepted {
				t.Fatal(cause)
			}
		} else {
			conn.observeEntityRecovery(node, assoc.Addr, stamp)
		}
	}
	if len(assoc.recoveries) != maxIdleRecoveries+2 || !assoc.recoveries["192.0.0.0"].stamp.Equal(stamp) || !assoc.recoveries[assoc.Addr].stamp.Equal(stamp) {
		t.Fatal("lost live or association history, or exceeded bound")
	}
}

func TestConfiguredPeerBindings(t *testing.T) {
	const node = "bound.example"
	conn := policyConnection(t, config.UpfConfig{PfcpPeers: []config.PFCPPeerConfig{
		{NodeID: "Bound.Example", Addresses: []string{"127.0.0.88/31", "2001:db8:1::/48"}},
		{NodeID: "other.example", Addresses: []string{"127.0.0.90"}},
	}})
	resources, err := service.NewResourceManager("", 16)
	if err != nil {
		t.Fatal(err)
	}
	conn.ResourceManager, conn.RecoveryTimestamp = resources, resources.RecoveryTimestamp
	a := identityPeer(t, "127.0.0.88", 0)
	b := identityPeer(t, "127.0.0.89", 0)
	foreign := identityPeer(t, "127.0.0.90", 0)
	identitySetup(t, conn, a, "BOUND.example")
	assoc := conn.associationByID(node)
	seid := identityEstablish(t, conn, b, node, "127.0.0.88")
	old := assoc.Sessions[seid]
	for _, m := range []message.Message{
		message.NewAssociationSetupRequest(3, newIeNodeID(node), ie.NewRecoveryTimeStamp(time.Now())),
		message.NewAssociationSetupRequest(4, newIeNodeID("unlisted.example"), ie.NewRecoveryTimeStamp(time.Now())),
		message.NewAssociationUpdateRequest(5, newIeNodeID(node)),
		message.NewAssociationReleaseRequest(6, newIeNodeID(node)),
		sessionLimitRequest(node, 7, 1),
		message.NewSessionModificationRequest(seid, 8, ie.NewFSEID(90, net.ParseIP("127.0.0.90"), nil)),
		message.NewSessionModificationRequest(seid, 9, newIeNodeID("other.example")),
		message.NewSessionDeletionRequest(seid, 10),
	} {
		if cause := pipelineCause(t, sessionLimitExchange(t, conn, foreign, m)); cause != ie.CauseRequestRejected {
			t.Errorf("%T cause %d", m, cause)
		}
		if conn.associationByID(node) != assoc || assoc.Sessions[seid] != old {
			t.Fatalf("%T changed protected session", m)
		}
	}
	if !conn.allowsNode(node, netip.MustParseAddr("2001:db8:1::4")) || conn.allowsNode(node, netip.MustParseAddr("2001:db8:2::1")) {
		t.Fatal("IPv6 prefix not enforced")
	}
	for _, m := range []message.Message{
		message.NewAssociationUpdateRequest(11, newIeNodeID(node)),
		message.NewSessionModificationRequest(seid, 12, newIeNodeID(node)),
		message.NewAssociationReleaseRequest(13, newIeNodeID(node)),
	} {
		if cause := pipelineCause(t, sessionLimitExchange(t, conn, b, m)); cause != ie.CauseRequestAccepted {
			t.Fatalf("%T cause %d", m, cause)
		}
	}
}

func TestRecoverySkewBoundary(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, seconds := range []int{3599, 3600, 3601} {
		stamp := ie.NewRecoveryTimeStamp(now.Add(time.Duration(seconds) * time.Second))
		for _, m := range []message.Message{
			message.NewAssociationSetupRequest(1, newIeNodeID("cp.example"), stamp),
			message.NewAssociationSetupResponse(1, newIeNodeID("cp.example"), stamp),
			message.NewAssociationReleaseRequest(2, newIeNodeID("cp.example"), stamp),
			message.NewSessionEstablishmentRequest(0, 3, stamp),
			message.NewHeartbeatResponse(4, stamp),
		} {
			if (RequestContext{}).futureRecovery(m, now) != (seconds > 3600) {
				t.Fatalf("%T skew %d", m, seconds)
			}
		}
	}
}

func TestFullIdleHistoryCannotPruneHealthyEndpoint(t *testing.T) {
	conn := newProtocolConnection(t)
	cp := identityPeer(t, "127.0.0.91", 8805)
	identitySetup(t, conn, cp, "busy.example")
	assoc := conn.associationByID("busy.example")
	now := time.Now()
	conn.recoveryClock = func() time.Time { return now }
	stamp := time.Unix(1700000000, 0)
	for i := range maxIdleRecoveries {
		conn.applyEntityRecovery(assoc, fmt.Sprintf("2001:db8::%x", i), stamp)
	}
	conn.heartbeatTimeout = time.Second
	conn.heartbeatGrace = time.Minute
	conn.heartbeatFailed(assoc.ID, assoc)
	failed := assoc.failedAt
	if failed.IsZero() {
		t.Fatal("missing grace start")
	}
	if err := SendHeartbeatRequest(conn, 0, assoc.ID); err != nil {
		t.Fatal(err)
	}
	probe := identityRead(t, cp)
	conn.Handle(protocolWire(t, message.NewHeartbeatResponse(probe.Sequence(), ie.NewRecoveryTimeStamp(stamp))), cp.LocalAddr().(*net.UDPAddr))
	if !assoc.failedAt.IsZero() || !assoc.recoveryStamp(assoc.Addr).Equal(stamp) || assoc.idleRecoveries.Len() != maxIdleRecoveries {
		t.Fatal("healthy endpoint lost its baseline or grace reset")
	}
	assoc.nextHeartbeat = failed.Add(2 * conn.heartbeatGrace)
	conn.serviceHeartbeats(failed.Add(conn.heartbeatGrace))
	if conn.associationByID(assoc.ID) != assoc {
		t.Fatal("healthy peer pruned")
	}
	// A valid baseline must survive both an older stamp and an implausible
	// future stamp. Neither is evidence that the peer has recovered.
	assoc.failedAt = failed
	for _, invalid := range []time.Time{stamp.Add(-time.Second), time.Now().Add(2 * time.Hour)} {
		if err := SendHeartbeatRequest(conn, 0, assoc.ID); err != nil {
			t.Fatal(err)
		}
		probe := identityRead(t, cp)
		conn.Handle(protocolWire(t, message.NewHeartbeatResponse(probe.Sequence(), ie.NewRecoveryTimeStamp(invalid))), cp.LocalAddr().(*net.UDPAddr))
		if !assoc.failedAt.Equal(failed) || !assoc.recoveryStamp(assoc.Addr).Equal(stamp) {
			t.Fatal("invalid heartbeat reset grace or changed endpoint history")
		}
	}
	now = now.Add(time.Minute)
	conn.pruneIdleRecoveries(assoc)
	if len(assoc.recoveries) != 1 || !assoc.recoveryStamp(assoc.Addr).Equal(stamp) {
		t.Fatal("expiry removed active endpoint or retained idle history")
	}
}

func TestRetentionUsesReplacementEntityBaseline(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b int64
		dual bool
	}{
		{"newer", 100, 200, false}, {"older", 200, 100, false}, {"absent", 100, 0, false}, {"dual", 100, 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := identityConnection(t)
			a := identityPeer(t, "127.0.0.81", 0)
			b := identityPeer(t, "127.0.0.82", 0)
			const node = "move.example"
			identitySetup(t, conn, a, node)
			conn.observeEntityRecovery(node, a.LocalAddr().(*net.UDPAddr).IP.String(), time.Unix(tc.a, 0))
			req := sessionLimitRequest(node, 2, 1)
			var v6 net.IP
			if tc.dual {
				v6 = net.ParseIP("2001:db8::82")
			}
			req.CPFSEID = ie.NewFSEID(77, b.LocalAddr().(*net.UDPAddr).IP.To4(), v6)
			var want time.Time
			if tc.b != 0 {
				want = time.Unix(tc.b, 0)
				req.RecoveryTimeStamp = ie.NewRecoveryTimeStamp(want)
			}
			f, err := sessionLimitExchange(t, conn, a, req).(*message.SessionEstablishmentResponse).UPFSEID.FSEID()
			if err != nil {
				t.Fatal(err)
			}
			setup := message.NewAssociationSetupRequest(3, newIeNodeID(node), ie.NewRecoveryTimeStamp(time.Now()), ie.NewPFCPSessionRetentionInformation())
			if pipelineCause(t, sessionLimitExchange(t, conn, b, setup)) != ie.CauseRequestAccepted {
				t.Fatal("retention rejected")
			}
			fresh := conn.associationByID(node)
			if !fresh.recoveryStamp(fresh.Addr).Equal(want) || (tc.dual && !fresh.recoveryStamp(v6.String()).Equal(want)) {
				t.Fatal("wrong retained timestamp")
			}
			if want.IsZero() {
				want = time.Unix(200, 0)
			}
			sessionLimitExchange(t, conn, b, message.NewHeartbeatRequest(4, ie.NewRecoveryTimeStamp(want)))
			if fresh.Sessions[f.SEID] == nil || !fresh.recoveryStamp(fresh.Addr).Equal(want) {
				t.Fatal("normal heartbeat retired retained session")
			}
		})
	}
}

func TestOldSEIDAfterRestartReturnsCause65(t *testing.T) {
	cp := identityPeer(t, "127.0.0.92", 0)
	var old uint64
	for _, epoch := range []int64{0xf0000000, 0xf0000001} {
		conn := identityConnection(t)
		conn.RecoveryTimestamp = time.Unix(epoch, 0)
		conn.ResourceManager.RecoveryTimestamp = conn.RecoveryTimestamp
		identitySetup(t, conn, cp, "restart.example")
		id := identityEstablish(t, conn, cp, "restart.example", "127.0.0.92")
		if id>>32 != uint64(epoch) || uint32(id) != 2 || id == old {
			t.Fatalf("invalid SEID %x", id)
		}
		if old == 0 {
			old = id
			conn.Close()
			continue
		}
		for _, req := range []message.Message{message.NewSessionModificationRequest(old, 3), message.NewSessionDeletionRequest(old, 4)} {
			reply := sessionLimitExchange(t, conn, cp, req)
			if reply.SEID() != 0 || pipelineCause(t, reply) != ie.CauseSessionContextNotFound {
				t.Fatalf("stale %T reached new session", req)
			}
		}
		current := conn.AssociationSnapshots()["restart.example"].Sessions[id]
		if current == nil || current.LocalSEID != id || current.PDRs[1].PdrInfo.SessionID != id {
			t.Fatal("64-bit SEID lost from snapshot or PDR")
		}
	}
}

func TestDeferredDeletionAfterReleaseCountsAllUsage(t *testing.T) {
	conn := newProtocolConnection(t)
	plane := &delayedUsagePlane{}
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.93", 0)
	identitySetup(t, conn, cp, "usage.example")
	assoc := conn.associationByID("usage.example")
	session := NewSession(11, 77, "", "", false)
	session.CPFSEIDIPv4 = net.ParseIP(assoc.Addr)
	for _, id := range []uint32{1, 2} {
		session.NewUrr(id, id, ebpf.UrrInfo{UplinkVolume: 3})
	}
	conn.indexSession(assoc, session, 1)
	before := counterValue(t, PfcpUndeliveredUsage)
	conn.Handle(protocolWire(t, message.NewSessionDeletionRequest(11, 5)), cp.LocalAddr().(*net.UDPAddr))
	done := pendingDone(t, conn)
	conn.DeleteAssociation(assoc.ID)
	plane.transaction.finish(t)
	waitUsage(t, done)
	if m := pipelineRead(t, cp, 10*time.Millisecond); m != nil {
		t.Fatalf("stale deletion reply: %T", m)
	}
	if n := counterValue(t, PfcpUndeliveredUsage) - before; n != 114 {
		t.Fatalf("undelivered usage %v, want 114", n)
	}
}

func TestPeerNodeIDKinds(t *testing.T) {
	conn := identityConnection(t)
	cp := identityPeer(t, "127.0.0.83", 0)
	identitySetup(t, conn, cp, "127.0.0.83")
	previous := conn.associationByID("127.0.0.83")
	for i, node := range []*ie.IE{newIeNodeID("2001:db8::83"), ie.NewNodeIDFQDN("127.0.0.83")} {
		request := message.NewAssociationSetupRequest(uint32(3+i), node, ie.NewRecoveryTimeStamp(time.Now()))
		if got := pipelineCause(t, sessionLimitExchange(t, conn, cp, request)); got != ie.CauseRequestRejected || conn.associationByID("127.0.0.83") != previous {
			t.Fatalf("unexpected Setup cause %d for %v", got, node)
		}
	}
}

func TestStaleDualStackRecoveryLeavesBothFamiliesIntact(t *testing.T) {
	conn := identityConnection(t)
	cp := identityPeer(t, "127.0.0.25", 0)
	const node = "dual.example"
	identitySetup(t, conn, cp, node)
	assoc := conn.associationByID(node)
	id := identityEstablish(t, conn, cp, node, "127.0.0.25")
	old := time.Unix(1700000000, 0)
	conn.observeEntityRecovery(node, assoc.Addr, old)
	assoc.recoveries["2001:db8::25"] = recoveryEntry{stamp: old.Add(2 * time.Minute), idleSince: time.Now()}
	request := sessionLimitRequest(node, 3, 1)
	request.CPFSEID = ie.NewFSEID(78, net.ParseIP("127.0.0.25").To4(), net.ParseIP("2001:db8::25"))
	request.RecoveryTimeStamp = ie.NewRecoveryTimeStamp(old.Add(time.Minute))
	conn.Handle(protocolWire(t, request), cp.LocalAddr().(*net.UDPAddr))
	if assoc.Sessions[id] == nil || !assoc.recoveryStamp(assoc.Addr).Equal(old) {
		t.Fatal("partially applied a stale dual-stack recovery timestamp")
	}
}

func TestFQDNRetentionPreservesSessionDestination(t *testing.T) {
	conn := identityConnection(t)
	a := identityPeer(t, "127.0.0.81", 8805)
	b := identityPeer(t, "127.0.0.82", 8805)
	source := identityPeer(t, "127.0.0.82", 0)
	const node = "retain.example"
	identitySetup(t, conn, a, node)
	seid := identityEstablish(t, conn, a, node, "127.0.0.81")
	SendSessionReportUsage(conn, seid, 0, node, 1, 1, 20, 0, time.Now(), false)
	old := identityRead(t, a).(*message.SessionReportRequest)
	setup := message.NewAssociationSetupRequest(9, newIeNodeID(node), ie.NewRecoveryTimeStamp(time.Now()), ie.NewPFCPSessionRetentionInformation())
	if cause := pipelineCause(t, sessionLimitExchange(t, conn, source, setup)); cause != ie.CauseRequestAccepted {
		t.Fatal(cause)
	}
	pending := conn.transport.pending[old.Sequence()]
	if pending == nil {
		t.Fatal("moving node endpoint canceled retained session report")
	}
	pending.remaining = 1
	conn.serviceTransactions(pending.retryAt)
	current := identityRead(t, a).(*message.SessionReportRequest)
	if !bytes.Equal(protocolWire(t, old), protocolWire(t, current)) || pipelineRead(t, b, 10*time.Millisecond) != nil {
		t.Fatal("retention changed report or destination")
	}
	conn.Handle(protocolWire(t, message.NewSessionReportResponse(seid, current.Sequence(), ie.NewCause(ie.CauseRequestAccepted))), a.LocalAddr().(*net.UDPAddr))
	if len(conn.transport.pending) != 0 {
		t.Fatal("retained report did not complete")
	}
}

func TestNodeResponseUsesPendingAssociation(t *testing.T) {
	for _, kind := range []string{"heartbeat", "update", "release"} {
		t.Run(kind, func(t *testing.T) {
			const id = "127.0.0.94"
			conn := newProtocolConnection(t)
			cp := identityPeer(t, "127.0.0.95", 8805)
			addr := cp.LocalAddr().(*net.UDPAddr)
			conn.peerBindings = map[string][]netip.Prefix{id: {netip.MustParsePrefix("127.0.0.95/32")}}
			identitySetup(t, conn, cp, id)
			assoc := conn.associationByID(id)
			assoc.failedAt = time.Now()
			stamp := ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0))
			var request message.Message
			switch kind {
			case "heartbeat":
				request = message.NewHeartbeatRequest(0, stamp)
			case "update":
				request = message.NewAssociationUpdateRequest(0, newIeNodeID(conn.nodeId))
			case "release":
				request = message.NewAssociationReleaseRequest(0, newIeNodeID(conn.nodeId))
			}
			if err := conn.SendMessage(request, addr); err != nil {
				t.Fatal(err)
			}
			seq := identityRead(t, cp).Sequence()
			pending := conn.transport.pending[seq]
			response := func(node string) message.Message {
				cause := ie.NewCause(ie.CauseRequestAccepted)
				switch kind {
				case "heartbeat":
					return message.NewHeartbeatResponse(seq, stamp)
				case "update":
					return message.NewAssociationUpdateResponse(seq, newIeNodeID(node), cause)
				default:
					return message.NewAssociationReleaseResponse(seq, newIeNodeID(node), cause)
				}
			}
			if kind != "heartbeat" {
				conn.Handle(protocolWire(t, response("other.example")), addr)
				if pending.completed || conn.transport.pending[seq] != pending {
					t.Fatal("mismatched Node ID completed procedure")
				}
			}
			conn.Handle(protocolWire(t, response(id)), addr)
			if !pending.completed || pending.completedOutcome != requestAccepted || (kind == "heartbeat" && !assoc.failedAt.IsZero()) {
				t.Fatal("explicit source binding did not authorize correct peer")
			}
			if kind == "heartbeat" && (assoc.recoveryStamp(addr.IP.String()).IsZero() || !assoc.recoveryStamp(id).IsZero()) {
				t.Fatal("heartbeat changed a different entity's recovery history")
			}
			// A new node procedure uses the IP Node ID as destination. The source
			// policy still excludes that IP, even when endpoint and sequence match.
			if err := conn.sendAssociationRequest(request, id, false, 0); err != nil {
				t.Fatal(err)
			}
			seq = request.Sequence()
			assoc.failedAt = time.Now()
			conn.Handle(protocolWire(t, response(id)), assoc.peer())
			if conn.transport.pending[seq] == nil || assoc.failedAt.IsZero() {
				t.Fatal("unlisted source completed a node procedure")
			}
		})
	}
}

func TestOldGenerationCannotReplyOrFailProbe(t *testing.T) {
	conn := newProtocolConnection(t)
	cp := identityPeer(t, "127.0.0.96", 8805)
	addr := cp.LocalAddr().(*net.UDPAddr)
	identitySetup(t, conn, cp, "old.example")
	old := conn.receiveContext()
	conn.stateMu.Lock()
	conn.socketMu.Lock()
	conn.socketGeneration++
	conn.socketMu.Unlock()
	conn.stateMu.Unlock()
	if err := SendHeartbeatRequest(conn, 0, "old.example"); err != nil {
		t.Fatal(err)
	}
	seq := identityRead(t, cp).Sequence()
	stamp := ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0))
	badResponse := protocolWire(t, message.NewHeartbeatResponse(seq, stamp))
	badResponse[3]++
	setup := protocolWire(t, message.NewAssociationSetupRequest(5, newIeNodeID("old.example"), stamp))
	unsupported := bytes.Clone(setup)
	unsupported[0] = 0x40
	badLength := bytes.Clone(setup)
	badLength[3]++
	badIE := append(bytes.Clone(setup), 0, byte(ie.NodeID), 0, 8, 0)
	badIE[3] += 5
	for _, wire := range [][]byte{badResponse, unsupported, badLength, badIE, setup} {
		conn.handleDatagram(wire, addr, old)
	}
	if conn.transport.pending[seq] == nil || pipelineRead(t, cp, 10*time.Millisecond) != nil {
		t.Fatal("stale datagram completed a probe or emitted a reply")
	}
}

func TestSessionReportFamilySelection(t *testing.T) {
	s := NewSession(11, 77, "", "", false)
	s.CPFSEIDIPv4 = net.ParseIP("192.0.2.1")
	s.CPFSEIDIPv6 = net.ParseIP("2001:db8::1")
	for local, want := range map[string]string{"127.0.0.1:8805": "192.0.2.1:8805", "[::1]:8805": "[2001:db8::1]:8805"} {
		conn := &PfcpConnection{nodeAddrV4: netip.MustParseAddrPort(local)}
		if got := s.reportPeer(conn); got == nil || got.String() != want {
			t.Fatalf("listener %s got %v", local, got)
		}
	}
}

func TestSupersededSetupRetransmissionsStaySuppressed(t *testing.T) {
	conn := identityConnection(t)
	a := identityPeer(t, "127.0.0.81", 0)
	b := identityPeer(t, "127.0.0.82", 0)
	const node = "move.example"
	setup := protocolWire(t, message.NewAssociationSetupRequest(1, newIeNodeID(node), ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0))))
	addr := a.LocalAddr().(*net.UDPAddr)
	conn.Handle(setup, addr)
	if pipelineCause(t, identityRead(t, a)) != ie.CauseRequestAccepted {
		t.Fatal("initial setup rejected")
	}
	identitySetup(t, conn, b, node)
	assoc := conn.associationByID(node)
	seid := identityEstablish(t, conn, b, node, "127.0.0.82")
	session := assoc.Sessions[seid]
	for copy := 1; copy <= 3; copy++ {
		conn.Handle(setup, addr)
		if conn.associationByID(node) != assoc || assoc.Addr != "127.0.0.82" || assoc.Sessions[seid] != session || session == nil {
			t.Fatalf("retransmission %d replaced the current association or its session", copy)
		}
		if reply := pipelineRead(t, a, 10*time.Millisecond); reply != nil {
			t.Fatalf("retransmission %d replayed a superseded response", copy)
		}
	}
}

func TestUndecodableNodeIDStopsRetransmission(t *testing.T) {
	conn := identityConnection(t)
	cp := identityPeer(t, "127.0.0.94", 8805)
	const node = "cp.example"
	identitySetup(t, conn, cp, node)
	if err := SendAssociationUpdate(conn, conn.associationByID(node), false, false); err != nil {
		t.Fatal(err)
	}
	seq := identityRead(t, cp).Sequence()
	pending := conn.transport.pending[seq]
	badNode := ie.New(ie.NodeID, []byte{15, 0})
	response := message.NewAssociationUpdateResponse(seq, badNode, ie.NewCause(ie.CauseRequestAccepted))
	conn.Handle(protocolWire(t, response), cp.LocalAddr().(*net.UDPAddr))
	if conn.transport.pending[seq] != nil || !pending.completed || pending.completedOutcome != requestInvalid {
		t.Fatal("malformed response did not complete the matching request as invalid")
	}
	conn.serviceTransactions(pending.retryAt.Add(time.Second))
	if retry := pipelineRead(t, cp, 10*time.Millisecond); retry != nil {
		t.Fatalf("retried after erroneous response: %T", retry)
	}
}

func TestLinkLocalNodeIDKeepsEndpointZone(t *testing.T) {
	conn := identityConnection(t)
	source := netip.MustParseAddr("fe80::42%eth0")
	node := "fe80::42"
	setup := message.NewAssociationSetupRequest(1, newIeNodeID(node), ie.NewRecoveryTimeStamp(time.Now()))
	ctx := testContext(conn, source.String())
	ctx.bind(conn, setup, nil)
	if err := ctx.validatePeer(conn, setup); err != nil {
		t.Fatal(err)
	}
	if _, _, err := HandlePfcpAssociationSetupRequest(conn, setup, ctx); err != nil {
		t.Fatal(err)
	}
	if got := conn.associationByID(node).peer().AddrPort().Addr(); got != source {
		t.Fatalf("outgoing endpoint %v, want %v", got, source)
	}
	if conn.allowsNode("fe80::43", source) {
		t.Fatal("accepted a different link-local address")
	}
	conn.peerBindings = map[string][]netip.Prefix{node: {netip.MustParsePrefix("fe80::42/128")}}
	if err := ctx.validatePeer(conn, setup); err != nil {
		t.Fatal(err)
	}
}
