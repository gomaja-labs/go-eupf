//go:build linux

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestSessionBindingSuspendedBuffer(t *testing.T) {
	plane, buffering, conn, assoc, session, _ := publishPacketBufferFixture(t)
	session = installPacketBufferDuration(t, conn, assoc, session)
	owner := session.buffers.owner
	conn.stateMu.RLock()
	deadline := session.downlink.extendedUntil
	conn.stateMu.RUnlock()
	if _, _, err := plane.UpfIpEntrypointFunc.Test(bufferKernelPacket(t, 100)); err != nil {
		t.Fatal(err)
	}
	waitBufferStorage(t, buffering, 1)
	fresh := retainSessions(t, conn, assoc)
	conn.serviceDownlinkNotifications(deadline.Add(-time.Millisecond))
	conn.stateMu.RLock()
	preserved := owner.binding == conn.downlinkSessions[11] && owner.binding.association == fresh &&
		owner.binding.current() == session && session.downlink.extendedUntil.Equal(deadline) && !owner.canceled
	conn.stateMu.RUnlock()
	if !preserved || len(conn.transport.pending) != 0 {
		t.Fatal("retention lost the buffer or changed its notification suppression period")
	}
	counter := bufferCycleFailures.WithLabelValues("retired")
	initial := counterValue(t, counter)
	conn.DeleteAssociation(fresh.ID)
	conn.stateMu.RLock()
	stopped := owner.canceled && owner.binding.retired && conn.downlinkSessions[11] == nil
	conn.stateMu.RUnlock()
	if !stopped || counterValue(t, counter) != initial+1 {
		t.Fatal("release did not cancel the suspended cycle before cleanup")
	}
	serviceAfterFence(t, conn, fresh)
	waitBufferRelease(t, conn, owner)
	waitBufferStorage(t, buffering, 0)
	if counterValue(t, counter) != initial+1 {
		t.Fatal("cleanup counted retirement twice")
	}
	checkBufferService(t, conn)
}

// Race the real packet workers and reliable delivery against Setup, restart
// and HTTP readers. The sender blocks outside stateMu. Restart must invalidate
// the second packet before the first send returns, without waiting for I/O.
func TestSessionBindingLockOrder(t *testing.T) {
	plane, buffering, conn, assoc, session, peer := publishPacketBufferFixture(t)
	packetBufferRoute(t, plane)
	if err := buffering.sender.Close(); err != nil {
		t.Fatal(err)
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	var sends atomic.Int32
	buffering.sender = bufferSenderFunc(func(ebpf.RenderedBuffer) error {
		if sends.Add(1) == 1 {
			close(entered)
			<-resume
		}
		return nil
	})
	conn.requestTimeout, conn.requestRetries = time.Millisecond, 1000
	owner := session.buffers.owner
	counter := bufferCycleFailures.WithLabelValues("retired")
	initial := counterValue(t, counter)
	registry := prometheus.NewRegistry()
	registry.MustRegister(bufferCycleFailures, prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "sessions"}, func() float64 {
		return float64(conn.GetSessionCount())
	}))
	metrics := promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
	stop := make(chan struct{})
	var workers sync.WaitGroup
	run := func(work func()) {
		workers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					work()
				}
			}
		})
	}
	var reads atomic.Int32
	run(func() {
		if _, err := json.Marshal(conn.AssociationSnapshots()); err != nil {
			t.Error(err)
		}
		w := httptest.NewRecorder()
		metrics.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if w.Code != http.StatusOK {
			t.Errorf("metrics returned %d", w.Code)
		}
		reads.Add(1)
	})
	run(func() {
		conn.serviceDownlinkNotifications(time.Now())
		conn.serviceTransactions(time.Now())
		time.Sleep(time.Millisecond)
	})
	finish := sync.OnceFunc(func() {
		close(stop)
		workers.Wait()
	})
	defer finish()
	for _, id := range []uint16{100, 101} {
		if _, _, err := plane.UpfIpEntrypointFunc.Test(bufferKernelPacket(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	waitBufferStorage(t, buffering, 2)
	page := identityRead(t, peer).(*message.SessionReportRequest)
	for range 16 {
		assoc = retainSessions(t, conn, assoc)
	}
	if retry := identityRead(t, peer); retry.Sequence() != page.Sequence() {
		t.Fatal("paging retry lost the original transaction")
	}
	switchBufferedFARToForward(t, conn, assoc, session)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("drain failed to reach the sender")
	}
	assoc = retainSessions(t, conn, assoc)
	restarted := make(chan bool, 1)
	go func() {
		conn.stateMu.Lock()
		defer conn.stateMu.Unlock()
		stamp := time.Unix(1700000000, 0)
		conn.observeEntityRecovery(assoc.ID, assoc.Addr, stamp)
		conn.observeEntityRecovery(assoc.ID, assoc.Addr, stamp.Add(time.Second))
		restarted <- owner.canceled && owner.binding.retired && owner.binding.association.retired &&
			owner.binding.session.buffers.cycles[1].canceled && conn.downlinkSessions[11] == nil
	}()
	select {
	case retired := <-restarted:
		if !retired {
			t.Fatal("restart did not immediately retire the in-flight drain")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("restart waited on a blocked sender")
	}
	conn.stateMu.RLock()
	waiting := assoc.fencePending()
	conn.stateMu.RUnlock()
	if !waiting {
		t.Fatal("restart did not wait for the in-flight send")
	}
	unblock()
	serviceAfterFence(t, conn, assoc)
	waitBufferRelease(t, conn, owner)
	finish()
	waitBufferStorage(t, buffering, 0)
	if reads.Load() == 0 || sends.Load() != 1 || counterValue(t, counter) != initial+1 ||
		len(conn.transport.pending) != 0 || conn.sessionBindings[11] != nil {
		t.Fatalf("reads=%d sends=%d pending=%d retired=%g", reads.Load(), sends.Load(), len(conn.transport.pending), counterValue(t, counter)-initial)
	}
	checkBufferService(t, conn)
}

type failingGracePlane struct {
	MapOperationsMock
	failures chan error
}

func (plane *failingGracePlane) RuleFailures() <-chan error { return plane.failures }

func TestSessionBindingSharedFailuresRemainFatal(t *testing.T) {
	t.Run("reader", func(t *testing.T) {
		if err := ebpf.IncreaseResourceLimits(); err != nil {
			t.Fatal(err)
		}
		plane := ebpf.NewBpfObjects()
		if err := plane.Load(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := plane.Close(); err != nil {
				t.Error(err)
			}
		}()
		reader, err := plane.NewBufferReader()
		if err != nil {
			t.Fatal(err)
		}
		reader.SetDeadline(time.Now().Add(-time.Second))
		buffering := &PacketBuffering{reader: reader, failures: make(chan error, 1)}
		buffering.wg.Add(1)
		buffering.readPackets()
		select {
		case err := <-buffering.Failures():
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
		default:
			t.Fatal("reader failure did not reach supervision")
		}
	})
	t.Run("control", func(t *testing.T) {
		buffering := &PacketBuffering{failures: make(chan error, 1)}
		err := errors.New("shared control failure")
		now := time.Now()
		cycle := &bufferCycle{}
		buffering.controlFailure(cycle, now, err)
		buffering.controlFailure(cycle, now.Add(3*time.Second), err)
		select {
		case got := <-buffering.Failures():
			if !errors.Is(got, err) {
				t.Fatal(got)
			}
		default:
			t.Fatal("persistent control failure did not reach supervision")
		}
	})
	t.Run("grace", func(t *testing.T) {
		conn := newProtocolConnection(t)
		plane := &failingGracePlane{failures: make(chan error, 1)}
		conn.mapOperations = plane
		failures := conn.Failures()
		err := errors.New("grace worker stopped")
		plane.failures <- err
		go conn.Run()
		select {
		case got := <-failures:
			if !errors.Is(got, err) || !errors.Is(conn.FatalError(), err) {
				t.Fatal(got)
			}
		case <-time.After(time.Second):
			t.Fatal("grace failure did not reach supervision")
		}
	})
}

// Hold the old FORW cookie in the kernel until the replacement slot is available.
type shortFARPlane struct {
	*ebpf.BpfObjects
	attempts int
}

type shortFARJournal struct {
	ebpf.RuleTransaction
	bufferJournal
	plane *shortFARPlane
}

func (p *shortFARPlane) BeginRuleTransaction(id uint64) (ebpf.RuleTransaction, error) {
	tx, err := p.BpfObjects.BeginRuleTransaction(id)
	if err != nil {
		return nil, err
	}
	return &shortFARJournal{tx, tx.(bufferJournal), p}, nil
}

func (tx *shortFARJournal) GetNextFAR() (uint32, error) {
	tx.plane.attempts++
	return 0, fmt.Errorf("temporary FAR shortage: %w", ebpf.ErrRuleCapacity)
}

func TestDrainGuardRetriesFARCapacity(t *testing.T) {
	plane, _, conn, assoc, session, _ := publishPacketBufferFixture(t)
	hold := make(chan struct{})
	forward := switchBufferedFARToForward(t, conn, assoc, session, hold)
	owner := forward.buffers.owner
	guard := forward.FARs[1]
	short := &shortFARPlane{BpfObjects: plane}
	conn.stateMu.Lock()
	conn.mapOperations = short
	conn.stateMu.Unlock()
	close(hold)
	deadline := time.Now().Add(3 * time.Second)
	for {
		checkBufferService(t, conn)
		conn.stateMu.RLock()
		attempts := short.attempts
		intact := owner.binding.current() == forward && forward.FARs[1] == guard && !owner.canceled && !forward.buffers.cycles[1].canceled
		conn.stateMu.RUnlock()
		if !intact {
			t.Fatal("failed allocation detached the live drain")
		}
		if attempts >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("guard detachment attempts=%d", attempts)
		}
		time.Sleep(time.Millisecond)
	}
	got, err := plane.GetFar(guard.GlobalId)
	if err != nil || got.BufferCookie != guard.FarInfo.BufferCookie || got.BufferCookie == 0 || got.Action != 2 {
		t.Fatalf("kernel guard lost during retry: %+v %v", got, err)
	}
	conn.stateMu.Lock()
	conn.mapOperations = plane
	conn.stateMu.Unlock()
	waitBufferRelease(t, conn, owner)
	conn.stateMu.RLock()
	current := assoc.Sessions[11]
	conn.stateMu.RUnlock()
	ordinary, err := plane.GetFar(current.FARs[1].GlobalId)
	if err != nil || ordinary.Action != 2 || ordinary.BufferCookie != 0 || current.buffers != nil {
		t.Fatalf("recovered drain did not install unguarded forwarding: %+v %v", ordinary, err)
	}
	checkBufferService(t, conn)
}

func TestRemoveIdleBARReclaimsOwner(t *testing.T) {
	plane, buffering, conn, assoc, session, peer := packetBufferFixture(t)
	session.FARs[1] = SFarInfo{FarInfo: ebpf.FarInfo{Action: 1}}
	if err := createBAR(session, ie.NewCreateBAR(ie.NewBARID(0))); err != nil {
		t.Fatal(err)
	}
	publishBufferSession(t, conn, assoc, session, net.IP{198, 51, 100, 2})
	owner := session.buffers.owner
	if len(owner.cycles) != 0 {
		t.Fatal("idle BAR started a cycle")
	}
	request := message.NewSessionModificationRequest(11, 101, ie.NewRemoveBAR(ie.NewBARID(0)))
	conn.Handle(protocolWire(t, request), peer.LocalAddr().(*net.UDPAddr))
	if cause := pipelineCause(t, identityRead(t, peer)); cause != ie.CauseRequestAccepted {
		t.Fatalf("remove BAR cause %d", cause)
	}
	waitBufferRelease(t, conn, owner)
	buffering.mu.Lock()
	leaked := buffering.owners[11] != nil || buffering.work[11] != nil || buffering.reserved != 0
	buffering.mu.Unlock()
	conn.stateMu.RLock()
	current := owner.binding.current()
	detached := current != nil && current.buffers == nil && current.downlink == nil && conn.downlinkSessions[11] == nil
	conn.stateMu.RUnlock()
	if _, _, err := plane.BufferLifetimeDiscards(11); !errors.Is(err, cilium.ErrKeyNotExist) || leaked || !detached {
		t.Fatalf("idle BAR retained state: anchor=%v leaked=%v detached=%v", err, leaked, detached)
	}
}

func TestFailedBARUpdateIsolatesCycles(t *testing.T) {
	for _, drop := range []bool{false, true} {
		t.Run(map[bool]string{false: "BAR", true: "DROBU"}[drop], func(t *testing.T) {
			plane, _, conn, assoc, _, peer := publishPacketBufferFixture(t)
			addr := peer.LocalAddr().(*net.UDPAddr)
			request := message.NewSessionModificationRequest(11, 100,
				ie.NewCreateBAR(ie.NewBARID(0)),
				ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(12), ie.NewBARID(0)),
				ie.NewCreateFAR(ie.NewFARID(3), ie.NewApplyAction(12)))
			conn.Handle(protocolWire(t, request), addr)
			if cause := pipelineCause(t, identityRead(t, peer)); cause != ie.CauseRequestAccepted {
				t.Fatalf("create BAR cause %d", cause)
			}
			hold := make(chan struct{})
			defer close(hold)
			current := switchBufferedFARToForward(t, conn, assoc, assoc.Sessions[11], hold)
			report := message.NewSessionReportRequest(77, 0, ie.NewReportType(ie.ReportTypeUPIR))
			if err := conn.sendAssociationRequest(report, assoc.ID, false, 11); err != nil {
				t.Fatal(err)
			}
			_ = identityRead(t, peer)
			conn.stateMu.Lock()
			for _, id := range []uint32{2, 3} {
				cycle := current.buffers.cycles[id]
				conn.noteDownlinkPacketLocked(current, id, ebpf.BufferRecord{SessionID: 11, Cookie: cycle.cookie, Notify: true, PDRID: id}, time.Now())
			}
			conn.mapOperations = &activityPlane{failBegin: true}
			conn.stateMu.Unlock()
			response := message.NewSessionReportResponse(11, report.Sequence(), ie.NewCause(ie.CauseRequestAccepted),
				ie.NewUpdateBARWithinSessionReportResponse(ie.NewBARID(0), ie.NewDLBufferingDuration(4*time.Second)))
			if drop {
				response.PFCPSRRspFlags = ie.NewPFCPSRRspFlags(1)
			}
			conn.Handle(protocolWire(t, response), addr)
			conn.stateMu.Lock()
			conn.mapOperations = plane
			cycles, notices := current.buffers.cycles, current.downlink
			if !cycles[2].discard || cycles[1].discard != drop || cycles[3].discard != drop {
				t.Errorf("discarded drain=%t BAR=%t other=%t", cycles[1].discard, cycles[2].discard, cycles[3].discard)
			}
			if drop && (len(notices.pending) != 0 || len(notices.fars) != 0) || !drop && (len(notices.pending) != 1 || notices.pending[0].farID != 3 || len(notices.fars) != 1 || notices.fars[3].cookie != cycles[3].cookie) {
				t.Error("failed control removed the wrong notifications")
			}
			conn.stateMu.Unlock()
			checkBufferService(t, conn)
		})
	}
}

type shortCommitPlane struct {
	*ebpf.BpfObjects
	attempts int
}

type shortCommitJournal struct {
	ebpf.RuleTransaction
	bufferJournal
	plane *shortCommitPlane
}

func (p *shortCommitPlane) BeginRuleTransaction(id uint64) (ebpf.RuleTransaction, error) {
	tx, err := p.BpfObjects.BeginRuleTransaction(id)
	if err != nil {
		return nil, err
	}
	return &shortCommitJournal{tx, tx.(bufferJournal), p}, nil
}

func (tx *shortCommitJournal) Commit() error {
	tx.plane.attempts++
	return fmt.Errorf("temporary bucket shortage: %w", ebpf.ErrRuleCapacity)
}

func TestDrainGuardRetriesCommitCapacity(t *testing.T) {
	plane, _, conn, assoc, session, _ := publishPacketBufferFixture(t)
	hold := make(chan struct{})
	forward := switchBufferedFARToForward(t, conn, assoc, session, hold)
	owner := forward.buffers.owner
	guard := forward.FARs[1]
	short := &shortCommitPlane{BpfObjects: plane}
	conn.stateMu.Lock()
	conn.mapOperations = short
	conn.stateMu.Unlock()
	close(hold)
	deadline := time.Now().Add(3 * time.Second)
	for {
		checkBufferService(t, conn)
		conn.stateMu.RLock()
		attempts := short.attempts
		intact := owner.binding.current() == forward && forward.FARs[1] == guard && !owner.canceled && !forward.buffers.cycles[1].canceled
		conn.stateMu.RUnlock()
		if !intact {
			t.Fatal("failed commit detached the live drain")
		}
		if attempts >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("commit retry attempts=%d", attempts)
		}
		time.Sleep(time.Millisecond)
	}
	conn.stateMu.Lock()
	conn.mapOperations = plane
	conn.stateMu.Unlock()
	waitBufferRelease(t, conn, owner)
	conn.stateMu.RLock()
	current := assoc.Sessions[11]
	conn.stateMu.RUnlock()
	ordinary, err := plane.GetFar(current.FARs[1].GlobalId)
	if err != nil || ordinary.Action != 2 || ordinary.BufferCookie != 0 || current.buffers != nil {
		t.Fatalf("recovered commit did not install unguarded forwarding: %+v %v", ordinary, err)
	}
	checkBufferService(t, conn)
}

type deferredRollbackPlane struct {
	*ebpf.BpfObjects
	reclaim func() error
}

type deferredRollbackJournal struct {
	ebpf.RuleTransaction
	bufferJournal
	plane *deferredRollbackPlane
}

func (p *deferredRollbackPlane) BeginRuleTransaction(id uint64) (ebpf.RuleTransaction, error) {
	tx, err := p.BpfObjects.BeginRuleTransaction(id)
	if err != nil {
		return nil, err
	}
	return &deferredRollbackJournal{tx, tx.(bufferJournal), p}, nil
}

func (tx *deferredRollbackJournal) RetireResources(fn func() error) {
	tx.plane.reclaim = fn
}

func (tx *deferredRollbackJournal) UsageCompletion() <-chan error {
	return nil
}

func (tx *deferredRollbackJournal) Commit() error {
	return errors.New("synthetic commit failure")
}

func (tx *deferredRollbackJournal) Rollback() error {
	_ = tx.RuleTransaction.Rollback()
	return errors.New("synthetic transient rollback failure")
}

func TestFailedModificationCreatedOwnerReclaimsAfterRollbackRepair(t *testing.T) {
	plane, buffering, conn, assoc, session, peer := packetBufferFixture(t)
	session.FARs[1] = SFarInfo{FarInfo: ebpf.FarInfo{Action: 1}}
	publishBufferSession(t, conn, assoc, session, net.IP{198, 51, 100, 2})
	if session.buffers != nil {
		t.Fatal("non-buffered session unexpectedly reserved buffers")
	}
	faulty := &deferredRollbackPlane{BpfObjects: plane}
	conn.stateMu.Lock()
	conn.mapOperations = faulty
	conn.stateMu.Unlock()
	request := message.NewSessionModificationRequest(11, 101, ie.NewCreateBAR(ie.NewBARID(0)))
	conn.Handle(protocolWire(t, request), peer.LocalAddr().(*net.UDPAddr))
	if cause := pipelineCause(t, identityRead(t, peer)); cause == ie.CauseRequestAccepted {
		t.Fatalf("failed modification unexpectedly succeeded: cause=%d", cause)
	}
	conn.stateMu.Lock()
	conn.mapOperations = plane
	conn.stateMu.Unlock()
	buffering.mu.Lock()
	owner := buffering.owners[11]
	stillPending := owner != nil && owner.canceled && !owner.terminal
	buffering.mu.Unlock()
	if !stillPending {
		t.Fatalf("expected canceled non-terminal owner awaiting rollback repair, got %+v", owner)
	}
	if faulty.reclaim == nil {
		t.Fatal("rollback did not wire deferred reclamation")
	}
	if err := faulty.reclaim(); err != nil {
		t.Fatalf("reclaim callback failed: %v", err)
	}
	waitBufferRelease(t, conn, owner)
	buffering.mu.Lock()
	leaked := buffering.owners[11] != nil || buffering.work[11] != nil || buffering.reserved != 0
	buffering.mu.Unlock()
	if _, _, err := plane.BufferLifetimeDiscards(11); !errors.Is(err, cilium.ErrKeyNotExist) || leaked {
		t.Fatalf("repaired failed modification leaked owner: anchor=%v leaked=%v", err, leaked)
	}
}
