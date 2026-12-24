package ebpf

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	cilium "github.com/cilium/ebpf"
)

// ruleGrace batches reclamation behind a kernel RCU grace period. There is no
// map lookup, store or synchronization instruction in the packet program.
// Linux v5.15 kernel/bpf/syscall.c:maybe_wait_bpf_programs waits for every old
// BPF invocation after a map-in-map update; v7.3 uses the expedited variant.
// https://github.com/torvalds/linux/blob/v5.15/kernel/bpf/syscall.c#L148-L156
// https://github.com/torvalds/linux/blob/v7.3/kernel/bpf/syscall.c#L152-L164
// Native/generic XDP and BPF_PROG_TEST_RUN are non-sleepable RCU readers. Tail
// calls remain inside that reader; redirects consume no rule pointers after
// return. This also covers every local-tunnel tail call in the same invocation.
type ruleGrace struct {
	inner, outer              *cilium.Map
	mu                        sync.Mutex
	firstPending, lastPending *graceWork
	wake                      chan struct{}
	stop                      chan struct{}
	done                      chan struct{}
	err                       error
	failures                  chan error
	synchronize               func() error
	capacityReady             chan struct{}
}

type graceWork struct {
	next      *graceWork
	usage     []func()
	reclaim   func() error
	done      chan error
	graced    bool
	sessionID uint64
	failedAt  time.Time
	delay     time.Duration
}

// A successful barrier settles the detached windows exactly once. Retrying
// unrelated slot cleanup must neither reread a reused ID nor delay the reply.
func (w *graceWork) collectUsage() {
	if len(w.usage) == 0 {
		return
	}
	for _, collect := range w.usage {
		collect()
	}
	w.done <- nil
	w.usage, w.done = nil, nil
}

func newRuleGrace() (*ruleGrace, error) {
	spec := &cilium.MapSpec{Type: cilium.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	inner, err := cilium.NewMap(spec)
	if err != nil {
		return nil, fmt.Errorf("create rule grace inner map: %w", err)
	}
	outer, err := cilium.NewMap(&cilium.MapSpec{Type: cilium.ArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, InnerMap: spec})
	if err != nil {
		_ = inner.Close()
		return nil, fmt.Errorf("create rule grace outer map: %w", err)
	}
	g := &ruleGrace{failures: make(chan error, 1), inner: inner, outer: outer, wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	g.synchronize = func() error { return g.outer.Put(uint32(0), g.inner) }
	go g.run()
	return g, nil
}

// The journal reserves its queue node before publishing descriptors. Linking
// it into the ordered batch requires no growing slice on the commit path.
func (g *ruleGrace) pushLocked(work *graceWork) {
	if g.lastPending == nil {
		g.firstPending = work
	} else {
		g.lastPending.next = work
	}
	g.lastPending = work
}

func (g *ruleGrace) enqueue(work graceWork) { g.enqueuePrepared(&work) }

func (g *ruleGrace) enqueuePrepared(work *graceWork) {
	g.mu.Lock()
	g.pushLocked(work)
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
}
func (g *ruleGrace) retire(reclaims []func() error, graced bool) {
	if len(reclaims) == 0 {
		return
	}
	g.mu.Lock()
	for _, reclaim := range reclaims {
		g.pushLocked(&graceWork{reclaim: reclaim, graced: graced})
	}
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
}
func (g *ruleGrace) failure() error { g.mu.Lock(); defer g.mu.Unlock(); return g.err }
func (g *ruleGrace) wait() error {
	done := make(chan error, 1)
	g.enqueue(graceWork{done: done})
	return <-done
}

// ruleCapacityWait is one transaction's total wait budget after its first slot
// shortage, excluding execution/scheduling time. Exhaustion remains temporary
// resource unavailability (TS 29.244 V20.2.0 table 8.2.1-1, Cause 75).
// The minimum kernel's non-expedited grace period can exceed 100 ms even
// while readers make progress. Leave room for its completion without waiting
// indefinitely when a reader is stalled.
const ruleCapacityWait = time.Second

func (g *ruleGrace) waitForCapacity(deadline time.Time) error {
	delay := time.Until(deadline)
	if delay <= 0 {
		return ErrRuleCapacity
	}
	g.mu.Lock()
	if g.err != nil {
		err := g.err
		g.mu.Unlock()
		return err
	}
	ready := g.capacityReady
	if ready == nil {
		ready = make(chan struct{})
		g.capacityReady = ready
		g.pushLocked(&graceWork{reclaim: func() error {
			g.mu.Lock()
			g.capacityReady = nil
			close(ready)
			g.mu.Unlock()
			return nil
		}})
	}
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
	// One shared completion bounds retained waiter state even if the kernel
	// barrier stalls indefinitely and successive requests exhaust their budget.
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ready:
		return g.failure()
	case <-timer.C:
		if err := g.failure(); err != nil {
			return err
		}
		return fmt.Errorf("rule retirement wait exceeded: %w", ErrRuleCapacity)
	}
}

// ruleRecoveryWindow bounds actual I/O failures, never successful progress.
// Keep all affected identifiers reserved; after retries, the process supervisor
// must restart the UPF with fresh maps. Backoff is 100, 200, 400, then 500 ms.
const ruleRecoveryWindow = 3 * time.Second

// Coalesce adjacent publications before starting the kernel barrier. This
// adds at most one millisecond of intentional retention, within the shared
// capacity wait budget; the barrier still precedes every reclamation.
const ruleGraceBatchWindow = time.Millisecond

func (g *ruleGrace) reclaimBatch(barrier func() error) {
	g.mu.Lock()
	work := g.firstPending
	g.firstPending, g.lastPending = nil, nil
	g.mu.Unlock()
	for work != nil {
		var graceErr error
		for item := work; item != nil; item = item.next {
			if !item.graced {
				graceErr = barrier()
				break
			}
		}

		var retry, last *graceWork
		var delay time.Duration
		for work != nil {
			item := work
			work, item.next = item.next, nil
			err := graceErr
			if err == nil {
				item.graced = true
				item.collectUsage()
				if item.reclaim != nil {
					err = item.reclaim()
				}
			}
			if err == nil {
				if item.done != nil {
					item.done <- nil
				}
			} else if g.retryWork(item, err) {
				if last == nil {
					retry = item
				} else {
					last.next = item
				}
				last = item
				delay = max(delay, item.delay)
			}
		}
		if last == nil {
			return
		}
		time.Sleep(delay)
		g.mu.Lock()
		last.next = g.firstPending
		g.firstPending, g.lastPending = nil, nil
		g.mu.Unlock()
		work = retry
	}
}

func (g *ruleGrace) retryWork(item *graceWork, err error) bool {
	now := time.Now()
	if item.failedAt.IsZero() {
		item.failedAt = now
	}
	log.Error().Err(err).Uint64("session", item.sessionID).Dur("retry_for", now.Sub(item.failedAt)).Msg("Rule reclamation failed; keep identifiers reserved")
	if now.Sub(item.failedAt) >= ruleRecoveryWindow {
		fatal := fmt.Errorf("session %d rule recovery failed for %s: %w", item.sessionID, ruleRecoveryWindow, err)
		g.mu.Lock()
		g.err = errors.Join(g.err, fatal)
		g.mu.Unlock()
		if g.failures != nil {
			select {
			case g.failures <- fatal:
			default:
			}
		}
		if item.done != nil {
			item.done <- fatal
		}
		return false
	}
	if item.delay == 0 {
		item.delay = 100 * time.Millisecond
	} else {
		item.delay = min(500*time.Millisecond, item.delay*2)
	}
	return true
}

// The kernel grace worker only signals completion. The ordered reclaimer
// owns callbacks and drains all outstanding work before map shutdown.
func (g *ruleGrace) run() {
	defer close(g.done)
	requests := make(chan chan error)
	go g.runReclaimer(requests)
	for completed := range requests {
		completed <- g.synchronize()
	}
}

func (g *ruleGrace) runReclaimer(requests chan<- chan error) {
	defer close(requests)
	completed := make(chan error)
	barrier := func() error {
		requests <- completed
		return <-completed
	}
	for {
		select {
		case <-g.wake:
			timer := time.NewTimer(ruleGraceBatchWindow)
			select {
			case <-timer.C:
			case <-g.stop:
				timer.Stop()
				g.reclaimBatch(barrier)
				return
			}
			g.reclaimBatch(barrier)
		case <-g.stop:
			g.reclaimBatch(barrier)
			return
		}
	}
}
func (g *ruleGrace) close() error {
	close(g.stop)
	<-g.done
	return errors.Join(g.failure(), g.outer.Close(), g.inner.Close())
}

// AfterRuleGrace runs work after all XDP invocations preceding this call have
// completed. The work must not acquire a control-plane lock or block on I/O.
func (b *BpfObjects) AfterRuleGrace(work func() error) error {
	b.ruleMutex.Lock()
	defer b.ruleMutex.Unlock()
	if b.ruleClosed || b.grace == nil {
		return errors.New("rule grace is unavailable")
	}
	if err := b.grace.failure(); err != nil {
		return err
	}
	b.grace.enqueue(graceWork{reclaim: work})
	return nil
}
