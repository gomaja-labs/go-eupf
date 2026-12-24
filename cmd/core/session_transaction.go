package core

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
)

// errMutationRollbackFailed marks a mutation failure whose rollback also failed.
var errMutationRollbackFailed = errors.New("session mutation rollback failed")

func joinRollbackError(cause, rollbackErr error) error {
	if rollbackErr == nil {
		return cause
	}
	return errors.Join(cause, errMutationRollbackFailed, rollbackErr)
}

// sessionMapProxy lets a validated plan bind to its journal only when applying.
type sessionMapProxy struct{ ebpf.ForwardingPlaneController }

// Only allocator operations use the journal view. The process shutdown
// latch must remain visible even while the mutation owns stateMu.
func (conn *PfcpConnection) sessionResources() *service.ResourceManager {
	if conn.reservation != nil {
		return conn.reservation
	}
	return conn.ResourceManager
}

type sessionMutation struct {
	install      func()
	discardIndex func()
	markers      *endMarkerBatch
	start        func() error
	publish      func() error
	rollback     func() error
	ready        <-chan error
}

type deferredRetirement interface {
	RetireResources(func() error)
	UsageCompletion() <-chan error
}

func retireAfterGrace(tx deferredRetirement, reclaim func()) {
	if reclaim == nil {
		tx.RetireResources(nil)
		return
	}
	tx.RetireResources(func() error { reclaim(); return nil })
}

// prepareSessionMutation creates the private reservation view under stateMu.
// Parsing and validation finish before map publication. Commit then
// reserves every rule slot before applying the first map write.
func (conn *PfcpConnection) prepareSessionMutation(session *Session, kind sessionMutationKind, resourceChanges bool) *sessionMutation {
	previous := sessionRuleCounts(session)
	if kind == createSessionMutation {
		previous = ebpf.RuleCounts{}
	}
	if session.buffers != nil {
		waitBufferIO(session.buffers.owner)
	}
	maps, resources := conn.mapOperations, conn.ResourceManager
	owner := session.LocalSEID
	unlockReservations := func() {}
	var journal *service.ReservationJournal
	if resourceChanges {
		unlockReservations = resources.LockReservations()
		journal = resources.BeginReservation(owner)
	} else {
		journal = resources.BeginUnchangedReservation(owner)
	}
	proxy := &sessionMapProxy{maps}
	conn.mapOperations, conn.reservation = proxy, journal.View()
	m := new(sessionMutation)
	var tx ebpf.RuleTransaction
	var async deferredRetirement
	m.start = func() error {
		var err error
		tx, err = maps.BeginRuleTransaction(session.LocalSEID)
		if err == nil {
			proxy.ForwardingPlaneController = tx
			async, _ = tx.(deferredRetirement)
		}
		if err != nil {
			return &requestIEError{ie.CauseSystemFailure, 0, err}
		}
		planned := sessionRuleCounts(session)
		if kind == deleteSessionMutation {
			planned = ebpf.RuleCounts{}
		}
		// Use the complete plan, not reservation order: replacements consume
		// no extra live capacity. Reject before buffer publication, rule writes
		// or reservation commit. TS 29.244 V20.2.0 clauses 6.3.2.3, 6.3.3.3
		// and table 8.2.1-1 (Cause 75), with clause 8.2.80 Failed Rule ID.
		change := ebpf.RuleCounts{FAR: planned.FAR - previous.FAR, QER: planned.QER - previous.QER, URR: planned.URR - previous.URR}
		if family, err := tx.CheckRuleCapacity(change); err != nil {
			return &ruleFailure{family, firstCreatedRule(session, family), err}
		}
		if session.bufferPlan != nil {
			if err := session.bufferPlan.begin(conn, tx); err != nil {
				return err
			}
		}
		if kind != deleteSessionMutation {
			keys := make([]ebpf.PDRKey, 0, len(session.PDRs))
			for id, pdr := range session.PDRs {
				for _, key := range pdr.keys.lookups() {
					keys = append(keys, ebpf.PDRKey{ID: id, Lookup: key})
				}
			}
			if err := proxy.CheckPDRPlan(session.LocalSEID, keys); err != nil {
				var plan *ebpf.PDRPlanError
				if errors.As(err, &plan) {
					return &ruleFailure{ie.RuleIDTypePDR, plan.ID, err}
				}
				return &requestIEError{ie.CauseSystemFailure, 0, err}
			}
		}
		return nil
	}
	finished := false
	closeJournal := func() {
		finished = true
		session.bufferPlan = nil
		conn.mapOperations, conn.reservation = maps, nil
		unlockReservations()
	}
	retirement := func(reclaim func(), committing bool) (func(), func()) {
		release := kind == createSessionMutation && !committing || kind == deleteSessionMutation && committing
		activity := session.activity
		releaseActivity := activity != nil && (kind == deleteSessionMutation && committing || !committing && session.activityReserved)
		releaseBufferOwner := !committing && session.bufferPlan != nil && session.bufferPlan.created && session.bufferPlan.owner != nil
		if !release && !releaseActivity && !releaseBufferOwner {
			return reclaim, func() {}
		}
		releaseResources := func() {
			if releaseActivity {
				activity.controller.ReleaseSessionActivity(activity.slot)
			}
			if release {
				resources.ReleaseSession(owner)
			}
		}
		completion := &sessionRetirement{release: func() {
			if releaseActivity {
				activity.afterReadings(releaseResources)
			} else {
				releaseResources()
			}
		}}
		var packetOwner *bufferOwner
		if release && session.buffers != nil && session.bufferPlan != nil && session.bufferPlan.owner != nil {
			packetOwner = session.buffers.owner
		} else if releaseBufferOwner {
			packetOwner = session.bufferPlan.owner
		}
		resourcesDone := make(chan struct{})
		var resourceCompletion sync.Once
		allow := func() {
			if packetOwner != nil {
				packetOwner.resourcesDone = resourcesDone
				if release {
					packetOwner.retirement = completion
				}
			}
			completion.allow()
		}
		return func() {
			if reclaim != nil {
				reclaim()
			}
			if release && packetOwner == nil || !release && releaseActivity {
				completion.retired()
			}
			if packetOwner != nil {
				resourceCompletion.Do(func() { close(resourcesDone) })
				if conn.packetBuffers != nil {
					conn.packetBuffers.signal()
				}
			}
		}, allow
	}
	m.rollback = func() error {
		if finished {
			return nil
		}
		defer closeJournal()
		if m.discardIndex != nil {
			m.discardIndex()
		}
		reclaim, allow := retirement(journal.Rollback(), false)
		if async != nil {
			retireAfterGrace(async, reclaim)
		}
		var err error
		if tx != nil {
			err = tx.Rollback()
		}
		// Deferred reclamation runs only after a successful undo, including
		// when the grace worker repairs a failed first attempt.
		if async == nil && err == nil && reclaim != nil {
			reclaim()
		}
		if async != nil || err == nil {
			allow()
		}
		if session.bufferPlan != nil {
			session.bufferPlan.finish(conn, false, err == nil)
		}
		return err
	}
	// TS 29.244 V20.2.0 §§6.3.2.3, 6.3.3.3. Only failures before
	// publication can reject the draft. A successful Commit has detached
	// the previous versions, so finishing cannot roll back or return an error.
	finish := func(reclaim, allow func()) {
		if session.bufferPlan != nil {
			session.bufferPlan.finish(conn, true, true)
		}
		session.activityReserved = false
		if m.install != nil {
			m.install()
		}
		if async != nil {
			m.ready = async.UsageCompletion()
		} else if reclaim != nil {
			reclaim()
		}
		allow()
		closeJournal()
	}
	m.publish = func() error {
		if finished || tx == nil {
			return errors.New("session mutation is not active")
		}
		if session.bufferPlan != nil {
			if err := session.bufferPlan.prepare(conn, tx); err != nil {
				return joinRollbackError(err, m.rollback())
			}
		}
		if async == nil && (journal.Releases() || m.markers != nil) {
			if err := tx.SynchronizeRules(); err != nil {
				return joinRollbackError(err, m.rollback())
			}
		}
		reclaim, allow := retirement(journal.Commit(), true)
		// TS 29.244 V20.2.0 Table 7.5.4.3-2. Attach the reserved SNDEM
		// batch to this publication's grace, before Commit can succeed.
		if batch := m.markers; batch != nil {
			release := reclaim
			reclaim = func() {
				batch.submit()
				if release != nil {
					release()
				}
			}
		}
		if async != nil {
			retireAfterGrace(async, reclaim)
		}
		if err := tx.Commit(); err != nil {
			return joinRollbackError(err, m.rollback())
		}
		finish(reclaim, allow)
		return nil
	}
	return m
}

func sessionRuleCounts(session *Session) ebpf.RuleCounts {
	return ebpf.RuleCounts{FAR: len(session.FARs), QER: len(session.QERs), URR: len(session.URRs)}
}

// Planned Create rules have no global slot until reservation. Choose the lowest
// local ID so a live shortage identifies a created rule deterministically.
func firstCreatedRule(session *Session, family uint8) uint32 {
	first := ^uint32(0)
	switch family {
	case ie.RuleIDTypeFAR:
		for id, rule := range session.FARs {
			if rule.GlobalId == 0 {
				first = min(first, id)
			}
		}
	case ie.RuleIDTypeQER:
		for id, rule := range session.QERs {
			if rule.GlobalId == 0 {
				first = min(first, id)
			}
		}
	case ie.RuleIDTypeURR:
		for id, rule := range session.URRs {
			if rule.GlobalId == 0 {
				first = min(first, id)
			}
		}
	}
	return first
}

type sessionMutationKind uint8

const (
	updateSessionMutation sessionMutationKind = iota
	createSessionMutation
	deleteSessionMutation
)

// Reclamation may finish before Commit returns. A slot is released only after
// both reclamation and the successful terminal transaction result are known.
// A failed deletion keeps its slot; a successfully rolled-back creation frees it.
type sessionRetirement struct {
	mu                   sync.Mutex
	reclaimed, permitted bool
	release              func()
}

func (completion *sessionRetirement) retired() { completion.finish(false) }
func (completion *sessionRetirement) allow()   { completion.finish(true) }
func (completion *sessionRetirement) finish(permit bool) {
	completion.mu.Lock()
	if permit {
		completion.permitted = true
	} else {
		completion.reclaimed = true
	}
	var release func()
	if completion.permitted && completion.reclaimed {
		release = completion.release
		completion.release = nil
	}
	completion.mu.Unlock()
	if release != nil {
		release()
	}
}

// reconcileSessionResources runs on the reservation view after map changes,
// before commit. An uplink UE-IP constraint also retains its address lease.
func (conn *PfcpConnection) reconcileSessionResources(session *Session) {
	resources := conn.sessionResources()
	if resources == nil {
		return
	}
	teids := make(map[uint32]uint32)
	var ips []net.IP
	var prefixes []netip.Prefix
	for id, pdr := range session.PDRs {
		if pdr.Teid != 0 {
			teids[id] = pdr.Teid
		}
		if v4 := pdr.keys.v4.Prefix(); v4.IsValid() {
			ips = append(ips, v4.Addr().AsSlice())
		}
		if v6 := pdr.keys.v6.Prefix(); v6.IsValid() {
			prefixes = append(prefixes, v6)
		}
	}
	if resources.FTEIDM != nil {
		resources.FTEIDM.ReleaseUnused(session.LocalSEID, teids)
	}
	if resources.IPAM != nil {
		resources.IPAM.ReleaseUnused(session.LocalSEID, ips)
		resources.IPAM.ReleaseUnusedPrefixes(session.LocalSEID, prefixes)
	}
}

func (proxy *sessionMapProxy) DeferUsage(id uint32, report func(ebpf.UrrInfo)) error {
	if deferred, ok := proxy.ForwardingPlaneController.(interface {
		DeferUsage(uint32, func(ebpf.UrrInfo)) error
	}); ok {
		return deferred.DeferUsage(id, report)
	}
	counters, err := proxy.DeleteUrr(id)
	if err == nil {
		report(counters)
	}
	return err
}

func deferUsage(controller ebpf.ForwardingPlaneController, id uint32, report func(ebpf.UrrInfo)) error {
	if deferred, ok := controller.(interface {
		DeferUsage(uint32, func(ebpf.UrrInfo)) error
	}); ok {
		return deferred.DeferUsage(id, report)
	}
	counters, err := controller.DeleteUrr(id)
	if err == nil {
		report(counters)
	}
	return err
}

func (proxy *sessionMapProxy) asynchronousUsage() bool {
	_, ok := proxy.ForwardingPlaneController.(interface{ UsageCompletion() <-chan error })
	return ok
}
