package core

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
func (conn *PfcpConnection) indexSession(assoc *NodeAssociation, session *Session, delta int) {
	if delta > 0 {
		conn.bindSessionLocked(assoc, session).publish(session)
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
	delete(conn.sessionBindings, seid)
	assoc.removeSessionLocked(seid)
}
