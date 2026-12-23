// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"maps"
	"slices"
	"strconv"
)

// AssociationKeys copies only the registry keys. A peer can disappear between
// enumeration and SnapshotAssociation.
func (conn *PfcpConnection) AssociationKeys() []string {
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	return slices.AppendSeq(make([]string, 0, len(conn.NodeAssociations)), maps.Keys(conn.NodeAssociations))
}

// SnapshotAssociation returns detached metadata, a SEID-ordered page and the
// number of matches skipped. A zero limit requests metadata only. match must
// only inspect the session during the call, while stateMu protects it.
func (conn *PfcpConnection) SnapshotAssociation(key string, offset, limit int, match func(*Session) bool) (*NodeAssociation, []*Session, int) {
	conn.stateMu.RLock()
	a := conn.NodeAssociations[key]
	if a == nil {
		conn.stateMu.RUnlock()
		return nil, nil, 0
	}
	header := &NodeAssociation{
		ID: a.ID, Addr: a.Addr, RecoveryTimestamp: a.recoveryStamp(a.Addr),
		CPFeatures: slices.Clone(a.CPFeatures), UPFeatures: slices.Clone(a.UPFeatures),
	}
	if limit == 0 || len(a.Sessions) == 0 {
		conn.stateMu.RUnlock()
		return header, nil, 0
	}
	if match == nil && offset >= len(a.Sessions) {
		skipped := len(a.Sessions)
		conn.stateMu.RUnlock()
		return header, nil, skipped
	}
	// Associations populated directly (for example during import) have no
	// index yet. Normal establishment and retention update it incrementally.
	if a.sessionIDs == nil {
		conn.stateMu.RUnlock()
		conn.stateMu.Lock()
		if conn.NodeAssociations[key] == a && a.sessionIDs == nil {
			a.initSessionIDs()
		}
		conn.stateMu.Unlock()
		conn.stateMu.RLock()
		if conn.NodeAssociations[key] != a || a.sessionIDs == nil || a.sessionIDs.IsEmpty() {
			conn.stateMu.RUnlock()
			return header, nil, 0
		}
	}
	defer conn.stateMu.RUnlock()
	// AdvanceIfNeeded traverses preceding high-word containers. Seek once
	// and keep this cursor even if membership changes between batches.
	ids := a.sessionIDs
	it := ids.Iterator()
	skipped := 0
	if match == nil && offset > 0 {
		id, err := ids.Select(uint64(offset))
		if err != nil {
			return header, nil, min(offset, len(a.Sessions))
		}
		it.AdvanceIfNeeded(id)
		skipped = offset
	}
	ids.readers.Add(1)
	defer ids.readers.Add(-1)
	var rows []*Session
	for conn.NodeAssociations[key] == a {
		for range 64 {
			if !it.HasNext() {
				return header, rows, skipped
			}
			// A deleted ID in the pinned index no longer has a live record.
			s := a.Sessions[it.Next()]
			if s == nil || match != nil && !match(s) {
				continue
			}
			if skipped < offset {
				skipped++
				continue
			}
			rows = append(rows, snapshotSession(s))
			if len(rows) == limit {
				return header, rows, skipped
			}
		}
		conn.stateMu.RUnlock()
		conn.stateMu.RLock()
	}
	return header, rows, skipped
}

// The transaction clone retains private runtime handles. A management reader
// must never follow those handles back to a live session.
func snapshotSession(s *Session) *Session {
	snapshot := cloneSession(s)
	snapshot.LocalSEIDString = strconv.FormatUint(s.LocalSEID, 10)
	snapshot.RemoteSEIDString = strconv.FormatUint(s.RemoteSEID, 10)
	snapshot.activity = nil
	snapshot.buffers = nil
	snapshot.bufferPlan = nil
	snapshot.downlink = nil
	snapshot.bar = nil
	return snapshot
}
