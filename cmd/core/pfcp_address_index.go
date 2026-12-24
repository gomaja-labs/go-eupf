package core

import "slices"

// Address references are owned by stateMu. Shared CP entity addresses remain
// ambiguous until all but one association drop their final reference.
// TS 29.244 V20.2.0 clauses 4.2.2, 4.3.2 and 5.8.1.
func (conn *PfcpConnection) addressReference(assoc *NodeAssociation, address string, delta int) {
	if address == "" || address == "<nil>" {
		return
	}
	if conn.addressIndex == nil {
		conn.addressIndex = make(map[string]map[*NodeAssociation]int)
	}
	refs := conn.addressIndex[address]
	if refs == nil {
		refs = make(map[*NodeAssociation]int)
		conn.addressIndex[address] = refs
	}
	refs[assoc] += delta
	if refs[assoc] <= 0 {
		delete(refs, assoc)
	}
	if entry, ok := assoc.recoveries[address]; ok && (refs[assoc] == 0 || entry.idle != nil) {
		conn.trackRecovery(assoc, address, entry)
		conn.pruneIdleRecoveries(assoc)
	}
	if len(refs) == 0 {
		delete(conn.addressIndex, address)
	}
}

// Prepare the binding, addresses and timer storage under stateMu. Install
// the draft only after the rule journal commits (TS 29.244 V20.2.0
// §§6.3.2.3, 6.3.3.3). A revision retains its cursor and binding identity.
func (conn *PfcpConnection) stageSessionIndex(m *sessionMutation, assoc *NodeAssociation, before, after *Session, entity string) {
	id := after.LocalSEID
	binding := conn.sessionBindings[id]
	if binding == nil {
		if plan := after.bufferPlan; plan != nil {
			binding = plan.binding
		} else {
			binding = &sessionBinding{association: assoc, session: after}
		}
	}
	if conn.sessionBindings == nil {
		conn.sessionBindings = make(map[uint64]*sessionBinding)
	}
	// Under stateMu there are no new readers. Reserve the bitmap entry
	// now, cloning only if a snapshot holds the previous generation.
	previousIDs := assoc.sessionIDs
	if previousIDs == nil {
		assoc.initSessionIDs()
	}
	if before == nil {
		assoc.indexSessionID(id, 1)
	}
	m.discardIndex = func() {
		if assoc.sessionIDs != previousIDs {
			assoc.sessionIDs = previousIDs
		} else if before == nil {
			assoc.sessionIDs.Remove(id)
		}
	}
	if after.activity != nil {
		if conn.activitySessions == nil {
			conn.activitySessions = make(map[uint64]*sessionBinding)
			conn.activityDirty = make(map[uint64]*sessionBinding)
		}
		conn.activityQueue = slices.Grow(conn.activityQueue, 1)
	}
	addresses := [2]string{after.CPFSEIDIPv4.String(), after.CPFSEIDIPv6.String()}
	var previous [2]string
	if before != nil {
		previous = [2]string{before.CPFSEIDIPv4.String(), before.CPFSEIDIPv6.String()}
	}
	if conn.addressIndex == nil {
		conn.addressIndex = make(map[string]map[*NodeAssociation]int)
	}
	var fresh [2]map[*NodeAssociation]int
	for i, addr := range addresses {
		if addr != "" && addr != "<nil>" && addr != previous[i] && conn.addressIndex[addr] == nil {
			fresh[i] = make(map[*NodeAssociation]int, 1)
			fresh[i][assoc] = 0
		}
	}
	m.install = func() {
		if before != nil {
			conn.watchSessionActivity(assoc, before, -1)
		}
		conn.registerBindingLocked(binding)
		binding.session = after
		assoc.Sessions[id] = after
		conn.indexThresholds(binding)
		assoc.sessionEntities[id] = entity
		conn.watchSessionActivity(assoc, after, 1)
		for i, addr := range addresses {
			if addr != previous[i] {
				conn.addressReference(assoc, previous[i], -1)
				if fresh[i] != nil {
					conn.addressIndex[addr] = fresh[i]
				}
				conn.addressReference(assoc, addr, 1)
			}
		}
	}
}

func (conn *PfcpConnection) indexSession(assoc *NodeAssociation, session *Session, delta int) {
	if delta > 0 {
		binding := conn.bindSessionLocked(assoc, session)
		binding.publish(session)
		conn.indexThresholds(binding)
	}
	conn.watchSessionActivity(assoc, session, delta)
	conn.indexSessionAddresses(assoc, session, delta)
}
func (conn *PfcpConnection) indexSessionAddresses(assoc *NodeAssociation, session *Session, delta int) {
	conn.addressReference(assoc, session.CPFSEIDIPv4.String(), delta)
	conn.addressReference(assoc, session.CPFSEIDIPv6.String(), delta)
}
func (conn *PfcpConnection) indexAssociation(assoc *NodeAssociation, delta int) {
	conn.addressReference(assoc, assoc.Addr, delta)
	conn.addressReference(assoc, assoc.setupSource, delta)
}
func (conn *PfcpConnection) forgetSession(assoc *NodeAssociation, seid uint64) {
	session := assoc.Sessions[seid]
	if session == nil {
		return
	}
	if assoc.retired {
		PfcpCleanupPending.Dec()
	}
	conn.moveSessionLocked(assoc, assoc, seid, true)
	conn.transport.retireReports(conn.sessionBindings[seid])
	delete(conn.sessionBindings, seid)
	assoc.removeSessionLocked(seid)
}
