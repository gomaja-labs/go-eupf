// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"errors"
	"maps"
	"math"
	"syscall"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
)

func (owner *bufferOwner) currentDrain(cycle *bufferCycle) *Session {
	session := owner.binding.current()
	if session == nil || session.buffers == nil || session.buffers.owner != owner || session.buffers.cycles[cycle.farID] != cycle {
		return nil
	}
	far := session.FARs[cycle.farID]
	if far.FarInfo.Action&2 == 0 || far.FarInfo.BufferCookie != cycle.cookie {
		return nil
	}
	return session
}

// An obsolete drain cannot publish a FAR into a replacement session. Stop
// admission on the old cookies and wait for in-flight producers before reuse.
func (buffering *PacketBuffering) cancelSupersededDrain(owner *bufferOwner, cycle *bufferCycle) error {
	if owner.canceled || cycle.canceled {
		return nil
	}
	id := owner.binding.session.LocalSEID
	current := owner.binding.current()
	orphan := current == nil || current.buffers == nil || current.buffers.owner != owner
	grace := make(chan struct{})
	for _, old := range owner.cycles {
		if old == nil || old.canceled || !orphan && old != cycle {
			continue
		}
		if _, err := buffering.plane.BufferControl(ebpf.BufferCommand{SessionID: id, Cookie: old.cookie, Lane: old.lane, Operation: 1, Mode: ebpf.BufferDiscard}); err != nil {
			return err
		}
		old.discardPackets("superseded")
		old.canceled, old.terminal, old.grace = true, true, grace
	}
	if orphan {
		owner.canceled, owner.terminal, owner.grace = true, true, grace
	}
	return buffering.plane.AfterRuleGrace(func() error { close(grace); return nil })
}

// Remove the completed drain guard in a fresh FAR version. Its anchor and
// reservation remain live until this final publication's producer grace.
func isRecoverableDetachError(err error) bool {
	return err != nil &&
		!errors.Is(err, errMutationRollbackFailed) &&
		(errors.Is(err, ebpf.ErrRuleCapacity) || errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.EAGAIN))
}

func (conn *PfcpConnection) detachBufferGuard(owner *bufferOwner, cycle *bufferCycle) (result error) {
	before := owner.currentDrain(cycle)
	if before == nil {
		return conn.packetBuffers.cancelSupersededDrain(owner, cycle)
	}
	if before.buffers.revision == math.MaxUint64 {
		return errors.New("buffering plan revision exhausted")
	}
	after := cloneSession(before)
	state := *before.buffers
	state.cycles = maps.Clone(state.cycles)
	state.revision++
	delete(state.cycles, cycle.farID)
	after.buffers = &state
	far := after.FARs[cycle.farID]
	oldSlot := far.GlobalId
	far.FarInfo.BufferSessionID, far.FarInfo.BufferCookie, far.FarInfo.BufferLane = 0, 0, 0
	mutation := conn.prepareSessionMutation(after, updateSessionMutation, true)
	defer func() { result = errors.Join(result, mutation.rollback()) }()
	if err := mutation.start(); err != nil {
		if isRecoverableDetachError(err) {
			cycle.detachRetryAt = time.Now().Add(100 * time.Millisecond)
			return nil
		}
		return err
	}
	journal, ok := conn.mapOperations.(*sessionMapProxy).ForwardingPlaneController.(bufferJournal)
	if !ok {
		return errors.New("drain guard has no producer grace")
	}
	grace := journal.BufferGrace()
	slot, err := conn.mapOperations.GetNextFAR()
	if err != nil {
		// No replacement has been published. The existing guard already
		// forwards packets and the draining cycle stays on the work list.
		// A failed rollback still propagates through mutation.rollback().
		if isRecoverableDetachError(err) {
			cycle.detachRetryAt = time.Now().Add(100 * time.Millisecond)
			return nil
		}
		return err
	}
	far.GlobalId = slot
	after.FARs[cycle.farID] = far
	if err := conn.mapOperations.UpdateFar(slot, far.FarInfo); err != nil {
		return err
	}
	if err := conn.mapOperations.DeleteFar(oldSlot); err != nil {
		return err
	}
	if err := conn.rebindSessionRules(after); err != nil {
		return err
	}
	if err := conn.bindSessionReplies(after); err != nil {
		return err
	}
	if err := mutation.publish(); err != nil {
		// Commit can exhaust PDR bucket capacity before publishing the
		// replacement. When rollback succeeded, keep the active forwarding
		// guard intact and retry detachment without failing supervision.
		if isRecoverableDetachError(err) {
			cycle.detachRetryAt = time.Now().Add(100 * time.Millisecond)
			return nil
		}
		return err
	}
	owner.binding.publish(after)
	cycle.canceled, cycle.terminal, cycle.grace = true, true, grace
	if after.bar == nil && len(state.cycles) == 0 {
		owner.canceled, owner.terminal, owner.graced, owner.grace = true, true, false, grace
		after.buffers, after.downlink = nil, nil
		delete(conn.downlinkSessions, after.LocalSEID)
	}
	return nil
}

func (buffering *PacketBuffering) retireDrainedCycle(owner *bufferOwner, cycle *bufferCycle) {
	state, err := buffering.plane.BufferControl(ebpf.BufferCommand{SessionID: owner.binding.session.LocalSEID, Cookie: cycle.cookie, Lane: cycle.lane, Operation: 3})
	if err != nil {
		buffering.fail(err)
		return
	}
	if state.Mode != ebpf.BufferForward || state.Preparing != 0 || cycle.received != state.Produced || cycle.completed != state.Produced {
		return
	}
	if err := owner.conn.detachBufferGuard(owner, cycle); err != nil {
		buffering.fail(err)
	}
}
