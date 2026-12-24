// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import "container/list"

// A binding identifies one UP session across Setup retention and committed
// session revisions. stateMu owns both pointers, retirement and the SEID index.
// Workers crossing an unlock must resolve the binding again after locking.
type sessionBinding struct {
	association *NodeAssociation
	session     *Session
	retired     bool
	thresholds  []*list.Element
}

func (b *sessionBinding) current() *Session {
	if b == nil || b.retired || b.association.cleaning || b.association.Sessions[b.session.LocalSEID] != b.session {
		return nil
	}
	return b.session
}

// Register a published session, including associations populated directly by
// embedders. A draft must never replace the binding before its journal commits.
func (conn *PfcpConnection) bindSessionLocked(assoc *NodeAssociation, session *Session) *sessionBinding {
	b := conn.sessionBindings[session.LocalSEID]
	if b == nil {
		b = &sessionBinding{association: assoc, session: session}
		conn.registerBindingLocked(b)
	}
	return b
}

func (conn *PfcpConnection) registerBindingLocked(b *sessionBinding) {
	if conn.sessionBindings == nil {
		conn.sessionBindings = make(map[uint64]*sessionBinding)
	}
	conn.sessionBindings[b.session.LocalSEID] = b
}

func (b *sessionBinding) publish(session *Session) {
	b.session = session
	a, id := b.association, session.LocalSEID
	_, exists := a.Sessions[id]
	a.Sessions[id] = session
	// Revisions keep their position even while a reader pins the index.
	if !exists || a.sessionIDs == nil {
		a.indexSessionID(id, 1)
	}
}

func (a *NodeAssociation) removeSessionLocked(seid uint64) {
	delete(a.Sessions, seid)
	a.indexSessionID(seid, -1)
	delete(a.sessionEntities, seid)
	delete(a.cleanupFailures, seid)
}

// TS 29.244 V20.2.0 §6.2.6.2.2 and TS 23.527 V20.0.0 §4.4.2.1. Move the complete
// lifetime under stateMu. Release can retire an association in place while
// its bounded cleanup still needs the sessions and their resource IDs.
func (conn *PfcpConnection) moveSessionLocked(from, target *NodeAssociation, seid uint64, retire bool) {
	session := from.Sessions[seid]
	b := conn.bindSessionLocked(from, session)
	if b.retired {
		return
	}
	conn.indexSessionAddresses(from, session, -1)
	if from != target {
		entity := from.sessionEntities[seid]
		if entity == "" {
			entity = from.Addr
		}
		from.removeSessionLocked(seid)
		b.association = target
		b.publish(session)
		target.sessionEntities[seid] = entity
	}
	if !retire {
		conn.indexSessionAddresses(target, session, 1)
		return
	}
	conn.unindexThresholds(b)
	b.retired = true
	conn.watchSessionActivity(from, session, -1)
	conn.retireSessionBuffersLocked(session)
}
