package core

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

type delayedUsagePlane struct {
	MapOperationsMock
	transaction      *delayedUsageTransaction
	holdRetirement   bool
	completeOnCommit bool
}
type delayedUsageTransaction struct {
	ebpf.ForwardingPlaneController
	callbacks        []func(ebpf.UrrInfo)
	ready            chan error
	reclaim          func() error
	holdRetirement   bool
	completeOnCommit bool
}

func (plane *delayedUsagePlane) BeginRuleTransaction(uint64) (ebpf.RuleTransaction, error) {
	tx := &delayedUsageTransaction{ForwardingPlaneController: plane, ready: make(chan error, 1), holdRetirement: plane.holdRetirement, completeOnCommit: plane.completeOnCommit}
	plane.transaction = tx
	return tx, nil
}
func (tx *delayedUsageTransaction) DeferUsage(_ uint32, callback func(ebpf.UrrInfo)) error {
	tx.callbacks = append(tx.callbacks, callback)
	return nil
}
func (tx *delayedUsageTransaction) RetireResources(reclaim func() error) { tx.reclaim = reclaim }
func (tx *delayedUsageTransaction) UsageCompletion() <-chan error {
	if len(tx.callbacks) == 0 {
		return nil
	}
	return tx.ready
}
func (tx *delayedUsageTransaction) Commit() error {
	if tx.completeOnCommit && len(tx.callbacks) > 0 {
		go func() {
			for _, callback := range tx.callbacks {
				callback(ebpf.UrrInfo{UplinkVolume: 40, DownlinkVolume: 20})
			}
			var err error
			if tx.reclaim != nil {
				err = tx.reclaim()
			}
			tx.ready <- err
		}()
	}
	if len(tx.callbacks) == 0 && tx.reclaim != nil && !tx.holdRetirement {
		return tx.reclaim()
	}
	return nil
}
func (tx *delayedUsageTransaction) Rollback() error { return nil }
func (tx *delayedUsageTransaction) finish(t *testing.T) {
	t.Helper()
	for _, callback := range tx.callbacks {
		callback(ebpf.UrrInfo{UplinkVolume: 40, DownlinkVolume: 20})
	}
	if tx.reclaim != nil {
		if err := tx.reclaim(); err != nil {
			t.Fatal(err)
		}
	}
	tx.ready <- nil
}

func TestDeletionWaitDoesNotBlockOtherRequestsOrExecuteRetransmission(t *testing.T) {
	conn := newProtocolConnection(t)
	plane := &delayedUsagePlane{}
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.31", 0)
	identitySetup(t, conn, cp, "async.example")
	assoc := conn.associationByID("async.example")
	session := NewSession(11, 77, "", "", false)
	session.NewUrr(9, 1, ebpf.UrrInfo{UplinkVolume: 3})
	session.CPFSEIDIPv4 = net.ParseIP("127.0.0.31")
	assoc.Sessions[11] = session
	request := protocolWire(t, message.NewSessionDeletionRequest(11, 2))
	conn.Handle(request, cp.LocalAddr().(*net.UDPAddr))
	tx := plane.transaction
	if assoc.Sessions[11] != nil {
		t.Fatal("session deletion was postponed until grace")
	}
	conn.Handle(request, cp.LocalAddr().(*net.UDPAddr))
	if plane.transaction != tx {
		t.Fatal("waiting deletion executed twice")
	}
	if reply := pipelineRead(t, cp, 10*time.Millisecond); reply != nil {
		t.Fatal("deletion replied before final counters were available")
	}
	conn.Handle(protocolWire(t, message.NewHeartbeatRequest(3, ie.NewRecoveryTimeStamp(time.Now()))), cp.LocalAddr().(*net.UDPAddr))
	if reply := identityRead(t, cp); reply.Sequence() != 3 {
		t.Fatal("heartbeat blocked behind deletion")
	}
	conn.Handle(protocolWire(t, message.NewSessionDeletionRequest(11, 4)), cp.LocalAddr().(*net.UDPAddr))
	if cause := pipelineCause(t, identityRead(t, cp)); cause != ie.CauseSessionContextNotFound {
		t.Fatalf("later request did not see committed deletion: cause %d", cause)
	}
	done := pendingDone(t, conn)
	tx.finish(t)
	waitUsage(t, done)
	reply := identityRead(t, cp).(*message.SessionDeletionResponse)
	if reply.Sequence() != 2 || len(reply.UsageReport) != 1 {
		t.Fatalf("final deletion response sequence %d reports %d", reply.Sequence(), len(reply.UsageReport))
	}
	fields, _ := reply.UsageReport[0].UsageReportWithinSessionDeletionResponse()
	volume, _ := fields.VolumeMeasurement.VolumeMeasurement()
	if volume.TotalVolume != 57 {
		t.Fatalf("final usage %d, want 57", volume.TotalVolume)
	}
	if extra := pipelineRead(t, cp, 10*time.Millisecond); extra != nil {
		t.Fatal("retransmission received a second unsolicited response")
	}
	conn.Handle(request, cp.LocalAddr().(*net.UDPAddr))
	if replay := identityRead(t, cp); replay.Sequence() != 2 {
		t.Fatal("completed deletion outcome was not replayed")
	}
}

func TestModificationCommitsBeforeFinalUsageWait(t *testing.T) {
	conn := newProtocolConnection(t)
	plane := &delayedUsagePlane{}
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.32", 0)
	identitySetup(t, conn, cp, "async.example")
	assoc := conn.associationByID("async.example")
	session := NewSession(11, 77, "", "", false)
	session.NewUrr(9, 1, ebpf.UrrInfo{})
	session.NewFar(1, 1, ebpf.FarInfo{Action: 1})
	session.CPFSEIDIPv4 = net.ParseIP("127.0.0.32")
	assoc.Sessions[11] = session
	conn.Handle(protocolWire(t, message.NewSessionModificationRequest(11, 2, ie.NewRemoveURR(ie.NewURRID(9)))), cp.LocalAddr().(*net.UDPAddr))
	tx := plane.transaction
	if _, exists := assoc.Sessions[11].URRs[9]; exists {
		t.Fatal("URR removal waited for grace")
	}
	conn.Handle(protocolWire(t, message.NewSessionModificationRequest(11, 3, ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(2)))), cp.LocalAddr().(*net.UDPAddr))
	if reply := identityRead(t, cp); reply.Sequence() != 3 {
		t.Fatal("later modification blocked")
	}
	done := pendingDone(t, conn)
	tx.finish(t)
	waitUsage(t, done)
	reply := identityRead(t, cp).(*message.SessionModificationResponse)
	if reply.Sequence() != 2 || len(reply.UsageReport) != 1 {
		t.Fatal("removed URR final usage omitted from Modification Response")
	}
	if assoc.Sessions[11].FARs[1].FarInfo.Action != 2 {
		t.Fatal("usage completion undid a later modification")
	}
}

func TestDeletionWithoutUsageRetainsIdentifiersUntilBackgroundGrace(t *testing.T) {
	conn := newProtocolConnection(t)
	resources, _ := service.NewResourceManager("", 1)
	conn.ResourceManager = resources
	plane := &delayedUsagePlane{holdRetirement: true}
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.37", 0)
	identitySetup(t, conn, cp, "async.example")
	assoc := conn.associationByID("async.example")
	session := NewSession(11, 77, "", "", false)
	session.CPFSEIDIPv4 = net.ParseIP("127.0.0.37")
	session.PutPDR(1, SPDRInfo{PdrID: 1, Teid: 1, PdrInfo: ebpf.PdrInfo{SessionID: 11, PdrID: 1}})
	assoc.Sessions[11] = session
	if err := resources.FTEIDM.ReserveTEID(11, 1, 1); err != nil {
		t.Fatal(err)
	}
	conn.Handle(protocolWire(t, message.NewSessionDeletionRequest(11, 2)), cp.LocalAddr().(*net.UDPAddr))
	reply := identityRead(t, cp).(*message.SessionDeletionResponse)
	if cause, _ := reply.Cause.Cause(); cause != 1 {
		t.Fatal("deletion did not respond before reclamation")
	}
	if err := resources.FTEIDM.ReserveTEID(12, 1, 1); !errors.Is(err, service.ErrResourceCollision) {
		t.Fatal("deletion freed a still-retiring TEID")
	}
	plane.transaction.finish(t)
	if err := resources.FTEIDM.ReserveTEID(12, 1, 1); err != nil {
		t.Fatal("grace did not release the TEID")
	}
}

func TestFinalUsageMayCompleteDuringResponseConstruction(t *testing.T) {
	for _, deletion := range []bool{false, true} {
		t.Run(map[bool]string{false: "modification", true: "deletion"}[deletion], func(t *testing.T) {
			conn := newProtocolConnection(t)
			conn.mapOperations = &delayedUsagePlane{completeOnCommit: true}
			cp := identityPeer(t, "127.0.0.42", 0)
			identitySetup(t, conn, cp, "async.example")
			assoc := conn.associationByID("async.example")
			for sequence := uint32(2); sequence < 18; sequence++ {
				session := NewSession(uint64(sequence), 77, "", "", false)
				session.CPFSEIDIPv4 = net.ParseIP("127.0.0.42")
				var removes []*ie.IE
				for id := uint32(1); id <= 32; id++ {
					session.NewUrr(id, id, ebpf.UrrInfo{})
					removes = append(removes, ie.NewRemoveURR(ie.NewURRID(id)))
				}
				// Receiving the previous UDP reply does not synchronize Go memory.
				conn.stateMu.Lock()
				assoc.Sessions[session.LocalSEID] = session
				conn.stateMu.Unlock()
				var request message.Message = message.NewSessionModificationRequest(session.LocalSEID, sequence, removes...)
				if deletion {
					request = message.NewSessionDeletionRequest(session.LocalSEID, sequence)
				}
				conn.Handle(protocolWire(t, request), cp.LocalAddr().(*net.UDPAddr))
				reply := identityRead(t, cp)
				var reports []*ie.IE
				switch response := reply.(type) {
				case *message.SessionModificationResponse:
					reports = response.UsageReport
				case *message.SessionDeletionResponse:
					reports = response.UsageReport
				default:
					t.Fatalf("unexpected response %T", reply)
				}
				if len(reports) != 32 {
					t.Fatalf("final reports=%d, want 32", len(reports))
				}
			}
		})
	}
}

func (*delayedUsageTransaction) CheckRuleCapacity(ebpf.RuleCounts) (uint8, error) { return 0, nil }

func pendingModification(t *testing.T) (*PfcpConnection, *net.UDPConn, *delayedUsageTransaction, []byte, requestKey) {
	t.Helper()
	return pendingModificationWith(t, nil)
}
func pendingModificationWith(t *testing.T, prepare func(*NodeAssociation, *RequestContext, *message.SessionModificationRequest)) (*PfcpConnection, *net.UDPConn, *delayedUsageTransaction, []byte, requestKey) {
	t.Helper()
	conn := newProtocolConnection(t)
	plane := &delayedUsagePlane{}
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.32", 0)
	identitySetup(t, conn, cp, "async.example")
	assoc := conn.associationByID("async.example")
	session := NewSession(11, 77, "", "", false)
	session.NewUrr(9, 1, ebpf.UrrInfo{})
	session.CPFSEIDIPv4 = net.ParseIP("127.0.0.32")
	conn.indexSession(assoc, session, 1)
	request := message.NewSessionModificationRequest(11, 2, ie.NewRemoveURR(ie.NewURRID(9)))
	ctx := conn.receiveContext()
	if prepare != nil {
		prepare(assoc, &ctx, request)
	}
	wire := protocolWire(t, request)
	digest, err := requestDigest(request, wire)
	if err != nil {
		t.Fatal(err)
	}
	conn.handleDatagram(wire, cp.LocalAddr().(*net.UDPAddr), ctx)
	if plane.transaction == nil || len(plane.transaction.callbacks) != 1 {
		t.Fatal("modification did not defer final usage")
	}
	return conn, cp, plane.transaction, wire, requestKey{peer: cp.LocalAddr().String(), sequence: 2, typ: request.MessageType(), digest: digest}
}

func TestPendingModificationRetainsReplayReservation(t *testing.T) {
	conn, cp, tx, wire, key := pendingModification(t)
	original := conn.transport.responses[key]
	assoc := conn.associationByID("async.example")
	// Expiring ordinary replies must not drop an in-flight reservation.
	conn.serviceTransactions(time.Now().Add(2 * time.Minute))
	addr := cp.LocalAddr().(*net.UDPAddr)
	conn.Handle(wire, addr)
	if extra := pipelineRead(t, cp, 20*time.Millisecond); extra != nil {
		t.Fatalf("retransmission executed before final usage: %v", extra)
	}
	if original == nil || conn.transport.responses[key] != original || original.size != responseReservation || original.wire != nil {
		t.Fatal("expiry replaced the reserved outcome")
	}
	conn.maxReplayEntries = uint32(len(conn.transport.responses))
	if _, _, err := conn.cachedReply(requestKey{peer: key.peer, sequence: 3, typ: key.typ}, key.digest, assoc.ID); !errors.Is(err, errTransactionCapacity) {
		t.Fatal("pending usage lost its capacity charge")
	}
	done := pendingDone(t, conn)
	tx.finish(t)
	waitUsage(t, done)
	response := identityRead(t, cp).(*message.SessionModificationResponse)
	if len(response.UsageReport) != 1 || pipelineCause(t, response) != ie.CauseRequestAccepted {
		t.Fatal("pending modification lost final usage")
	}
	conn.Handle(wire, addr)
	if !bytes.Equal(protocolWire(t, response), protocolWire(t, identityRead(t, cp))) {
		t.Fatal("replay changed the final usage response")
	}
}

func TestPendingModificationCannotReplaceAnotherOutcome(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(map[bool]string{false: "full", true: "same_key"}[same], func(t *testing.T) {
			conn, cp, tx, _, key := pendingModification(t)
			conn.maxReplayEntries = uint32(len(conn.transport.responses))
			done := conn.transport.responses[key].pending.done
			conn.discardReply(key, key.digest)
			next := key
			if !same {
				next.sequence++
			}
			if _, found, err := conn.cachedReply(next, next.digest, "async.example"); found || err != nil {
				t.Fatalf("could not reuse released budget: %v", err)
			}
			charge := conn.transport.bytes
			tx.finish(t)
			waitUsage(t, done)
			if reply := pipelineRead(t, cp, 10*time.Millisecond); reply != nil {
				t.Fatal("stale completion sent an unreserved response")
			}
			conn.transport.mu.Lock()
			defer conn.transport.mu.Unlock()
			if len(conn.transport.responses) != int(conn.maxReplayEntries) || conn.transport.bytes != charge || conn.transport.responses[next].wire != nil {
				t.Fatal("stale completion changed another reservation or exceeded the budget")
			}
		})
	}
}

func TestDeferredFailureDuringEndpointUpdate(t *testing.T) {
	conn, cp, tx, wire, key := pendingModification(t)
	original := conn.transport.responses[key]
	done := pendingDone(t, conn)
	failures := conn.Failures()
	fault := errors.New("terminal RCU barrier failure")
	// Wake the responder while the writer holds stateMu, immediately
	// before publishing the Node ID. Only the lock orders the two accesses.
	err := conn.updateEndpoint(conn.GetLocalAddr(), "127.0.0.2", nil, func() error {
		tx.ready <- fault
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	waitUsage(t, done)
	conn.serviceTransactions(time.Now().Add(2 * time.Minute))
	conn.Handle(wire, cp.LocalAddr().(*net.UDPAddr))
	if reply := pipelineRead(t, cp, 30*time.Millisecond); reply != nil {
		t.Error("committed modification sent a negative response or replay")
	}
	if conn.transport.responses[key] != original || original.pending == nil || original.wire != nil || original.size != responseReservation {
		t.Error("terminal failure completed or released the in-progress reservation")
	}
	if _, found := conn.associationByID("async.example").Sessions[11].URRs[9]; found {
		t.Error("grace failure undid committed URR removal")
	}
	select {
	case err := <-failures:
		if !errors.Is(err, fault) || !errors.Is(conn.FatalError(), fault) {
			t.Fatalf("supervisor got %v, terminal error %v", err, conn.FatalError())
		}
	default:
		t.Fatal("grace failure did not signal shutdown")
	}
	conn.Close()
	if !conn.isClosed() || !errors.Is(conn.FatalError(), fault) {
		t.Fatal("shutdown lost the terminal error")
	}
}

func pendingDone(t *testing.T, conn *PfcpConnection) <-chan struct{} {
	t.Helper()
	conn.transport.mu.Lock()
	defer conn.transport.mu.Unlock()
	for _, e := range conn.transport.responses {
		if e.pending != nil {
			return e.pending.done
		}
	}
	t.Fatal("no deferred worker")
	return nil
}
func waitUsage(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deferred worker stalled")
	}
}

func TestDeferredModificationFollowsCommittedLifetime(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{true: "restart", false: "deleted"}[restart], func(t *testing.T) {
			const b = "127.0.0.34"
			stamp := time.Unix(1700000000, 0)
			conn, cp, tx, wire, key := pendingModificationWith(t, func(a *NodeAssociation, _ *RequestContext, req *message.SessionModificationRequest) {
				a.recoveries[b] = recoveryEntry{stamp: stamp}
				req.CPFSEID = ie.NewFSEID(88, net.ParseIP(b), nil)
			})
			assoc := conn.associationByID("async.example")
			e := conn.transport.responses[key]
			if e.entity != b || assoc.Sessions[11].RemoteSEID != 88 {
				t.Fatal("deferred response bound to former CP")
			}
			done := e.pending.done
			if restart {
				peer := identityPeer(t, b, 0)
				sessionLimitExchange(t, conn, peer, message.NewHeartbeatRequest(9, ie.NewRecoveryTimeStamp(stamp.Add(time.Second))))
				if conn.transport.responses[key] != nil {
					t.Fatal("restart retained pending response")
				}
			} else {
				deletion := sessionLimitExchange(t, conn, cp, message.NewSessionDeletionRequest(11, 9))
				if cause := pipelineCause(t, deletion); cause != ie.CauseRequestAccepted {
					t.Fatalf("deletion rejected with cause %d", cause)
				}
			}
			if assoc.Sessions[11] != nil {
				t.Fatal("session still live")
			}
			tx.finish(t)
			waitUsage(t, done)
			if restart {
				if conn.transport.responses[key] != nil || pipelineRead(t, cp, 10*time.Millisecond) != nil {
					t.Fatal("restarted CP received deferred response")
				}
				return
			}

			accepted := readTransaction(t, cp)
			msg, err := message.Parse(accepted)
			if err != nil {
				t.Fatal(err)
			}
			reply, ok := msg.(*message.SessionModificationResponse)
			if !ok || reply.Sequence() != key.sequence || reply.SEID() != 88 ||
				pipelineCause(t, reply) != ie.CauseRequestAccepted || len(reply.UsageReport) != 1 {
				t.Fatalf("missing committed modification or final usage after deletion: %v", msg)
			}
			conn.Handle(wire, cp.LocalAddr().(*net.UDPAddr))
			if replay := readTransaction(t, cp); !bytes.Equal(accepted, replay) {
				t.Fatalf("modification replay after deletion = %x, want %x", replay, accepted)
			}
		})
	}
}

func TestReleaseInvalidatesCompletedReplyBeforeCleanup(t *testing.T) {
	conn, cp, tx, wire, key := pendingModification(t)
	assoc := conn.associationByID("async.example")
	for id := uint64(12); id <= 80; id++ {
		conn.indexSession(assoc, NewSession(id, id+100, "", "", false), 1)
	}
	done := pendingDone(t, conn)
	tx.finish(t)
	waitUsage(t, done)
	if pipelineCause(t, identityRead(t, cp)) != ie.CauseRequestAccepted || conn.transport.responses[key].wire == nil {
		t.Fatal("missing cached modification")
	}
	reply := sessionLimitExchange(t, conn, cp, message.NewAssociationReleaseRequest(3, newIeNodeID(assoc.ID)))
	if pipelineCause(t, reply) != ie.CauseRequestAccepted || !assoc.cleaning || len(assoc.Sessions) <= 64 || conn.transport.responses[key] != nil {
		t.Fatal("release did not invalidate replay at cleanup start")
	}
	conn.Handle(wire, cp.LocalAddr().(*net.UDPAddr))
	if pipelineCause(t, identityRead(t, cp)) != ie.CauseNoEstablishedPFCPAssociation {
		t.Fatal("replayed acceptance while cleaning")
	}
}

type controlledDescriptor struct {
	syscall.RawConn
	before func() error
}

func (d controlledDescriptor) Control(send func(uintptr)) error {
	if err := d.before(); err != nil {
		return err
	}
	return d.RawConn.Control(send)
}

func TestFailedUsageWriteAccountedOnce(t *testing.T) {
	for _, action := range []string{"replay", "expiry", "release", "socket", "close"} {
		t.Run(action, func(t *testing.T) {
			conn, cp, tx, wire, key := pendingModificationWith(t, func(_ *NodeAssociation, ctx *RequestContext, _ *message.SessionModificationRequest) {
				ctx.raw = controlledDescriptor{ctx.raw, func() error { return syscall.EAGAIN }}
			})
			initial := counterValue(t, PfcpUndeliveredUsage)
			done := pendingDone(t, conn)
			tx.finish(t)
			waitUsage(t, done)
			entry := conn.transport.responses[key]
			if entry == nil || len(entry.delivery.windows) != 1 || counterValue(t, PfcpUndeliveredUsage) != initial {
				t.Fatal("failed write lost delivery state")
			}
			want := float64(60)
			switch action {
			case "replay":
				conn.Handle(wire, cp.LocalAddr().(*net.UDPAddr))
				if pipelineCause(t, identityRead(t, cp)) != ie.CauseRequestAccepted || len(entry.delivery.windows) != 0 {
					t.Fatal("successful replay did not settle delivery")
				}
				want = 0
			case "expiry":
				conn.serviceTransactions(entry.expires)
			case "release":
				conn.DeleteAssociation("async.example")
			case "socket":
				if err := conn.Update("127.0.0.1:0", "127.0.0.1"); err != nil {
					t.Fatal(err)
				}
			case "close":
				conn.Close()
			}
			if action != "replay" && conn.transport.responses[key] != nil {
				t.Fatal("terminal entry still cached")
			}
			conn.Close()
			if delta := counterValue(t, PfcpUndeliveredUsage) - initial; delta != want {
				t.Fatalf("lost %g octets, want %g", delta, want)
			}
		})
	}
}

func TestStalledReplyDoesNotHoldState(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	conn, cp, tx, _, _ := pendingModificationWith(t, func(_ *NodeAssociation, ctx *RequestContext, _ *message.SessionModificationRequest) {
		ctx.raw = controlledDescriptor{ctx.raw, func() error { close(started); <-resume; return nil }}
	})
	done := pendingDone(t, conn)
	tx.finish(t)
	waitUsage(t, started)
	finished := make(chan struct{})
	heartbeat := protocolWire(t, message.NewHeartbeatRequest(90, ie.NewRecoveryTimeStamp(time.Unix(99, 0))))
	go func() {
		defer close(finished)
		conn.Handle(heartbeat, cp.LocalAddr().(*net.UDPAddr))
		if err := conn.Update("127.0.0.1:0", "127.0.0.1"); err != nil {
			t.Error(err)
		}
		conn.Close()
	}()
	select {
	case <-finished:
		close(resume)
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("stalled writer blocked heartbeat, replacement or shutdown")
	}
	waitUsage(t, done)
	if identityRead(t, cp).Sequence() != 90 || pipelineRead(t, cp, 10*time.Millisecond) != nil {
		t.Fatal("stale deferred transmission")
	}
}

func TestPartialReclamationPreservesCarriedDebt(t *testing.T) {
	conn := newProtocolConnection(t)
	plane := &delayedUsagePlane{}
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.39", 0)
	identitySetup(t, conn, cp, "debt.example")
	assoc := conn.associationByID("debt.example")
	session := NewSession(11, 77, "", "", false)
	session.CPFSEIDIPv4 = net.ParseIP(assoc.Addr)
	for id := uint32(1); id <= 2; id++ {
		session.NewUrr(id, id, ebpf.UrrInfo{UplinkVolume: 3})
		u := session.URRs[id]
		u.UnreportedUplink = 10 * uint64(id)
		u.UnreportedDownlink = uint64(id)
		session.URRs[id] = u
	}
	conn.indexSession(assoc, session, 1)
	before, missing := counterValue(t, PfcpUndeliveredUsage), counterValue(t, unavailableUsageCounters)
	conn.Handle(protocolWire(t, message.NewSessionDeletionRequest(11, 5)), cp.LocalAddr().(*net.UDPAddr))
	done := pendingDone(t, conn)
	tx := plane.transaction
	tx.callbacks[0](ebpf.UrrInfo{UplinkVolume: 40, DownlinkVolume: 20})
	tx.ready <- errors.New("second counter unavailable")
	waitUsage(t, done)
	if pipelineRead(t, cp, 30*time.Millisecond) != nil || conn.FatalError() == nil {
		t.Error("partially collected deletion must stay silent and stop the UPF")
	}
	conn.serviceTransactions(time.Now().Add(2 * time.Minute))
	if delta := counterValue(t, PfcpUndeliveredUsage) - before; delta != 33+57 || counterValue(t, unavailableUsageCounters)-missing != 1 {
		t.Fatalf("partial reclamation lost %g octets, want 90 and one unavailable counter", delta)
	}
}

// A profile-owned IE becomes unusable at publication. The committed response
// and its replay must use the previously encoded datagram.
type commitEncodingPlane struct {
	MapOperationsMock
	field *ie.IE
}
type commitEncodingTx struct {
	ebpf.RuleTransaction
	field *ie.IE
}

func (p *commitEncodingPlane) BeginRuleTransaction(id uint64) (ebpf.RuleTransaction, error) {
	tx, err := p.MapOperationsMock.BeginRuleTransaction(id)
	return &commitEncodingTx{tx, p.field}, err
}
func (tx *commitEncodingTx) Commit() error {
	if err := tx.RuleTransaction.Commit(); err != nil {
		return err
	}
	*tx.field = *ie.NewVendorSpecificIE(1, 1, nil)
	return nil
}

type commitEncodingProfile struct {
	DefaultProfile
	field *ie.IE
}

func (p commitEncodingProfile) SessionEstablishmentResponseAdditionalIEs(uint64, net.IP) []*ie.IE {
	return []*ie.IE{p.field}
}
func (p commitEncodingProfile) URSEQN(uint32) *ie.IE { return p.field }

func TestCommittedRepliesUsePreparedEncoding(t *testing.T) {
	field := ie.NewURSEQN(11)
	plane := &commitEncodingPlane{field: field}
	conn := sessionLimitConnection(t, 1, nil, plane)
	cp := identityPeer(t, "127.0.0.1", 0)
	identitySetup(t, conn, cp, "commit.example")
	conn.profile = commitEncodingProfile{field: field}
	req := sessionLimitRequest("commit.example", 2, 1)
	req.CreateURR = []*ie.IE{ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethod(false, true, false), ie.NewReportingTriggers(2, 0, 0), ie.NewVolumeThreshold(1, 1000, 0, 0))}
	reply := sessionLimitExchange(t, conn, cp, req).(*message.SessionEstablishmentResponse)
	if pipelineCause(t, reply) != 1 {
		t.Fatal("committed establishment lost its success")
	}
	fseid, _ := reply.UPFSEID.FSEID()
	assoc := conn.associationByID("commit.example")
	first := assoc.Sessions[fseid.SEID]
	if first == nil || first.URRs[1].GlobalId == 0 {
		t.Fatal("committed session absent")
	}
	*field = *ie.NewURSEQN(12)
	mod := message.NewSessionModificationRequest(fseid.SEID, 3, ie.NewRemoveURR(ie.NewURRID(1)), ie.NewFSEID(99, net.ParseIP("127.0.0.26"), nil))
	accepted := sessionLimitExchange(t, conn, cp, mod)
	now := assoc.Sessions[fseid.SEID]
	if pipelineCause(t, accepted) != 1 || accepted.SEID() != 99 || now == first || now.RemoteSEID != 99 || len(now.URRs) != 0 || conn.sessionBindings[fseid.SEID].current() != now {
		t.Fatal("published rules and session diverged")
	}
	if replay := sessionLimitExchange(t, conn, cp, mod); !bytes.Equal(protocolWire(t, accepted), protocolWire(t, replay)) {
		t.Fatal("committed response changed on replay")
	}
}
