// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"fmt"
	"math"
	"runtime"
	"testing"
	"time"
)

func TestSnapshotMoveSessionLocked(t *testing.T) {
	from := NewNodeAssociation("old.example", "192.0.2.1")
	to := NewNodeAssociation("new.example", "192.0.2.2")
	conn := &PfcpConnection{NodeAssociations: map[string]*NodeAssociation{from.ID: from, to.ID: to}}
	for id := uint64(1); id <= 129; id++ {
		conn.indexSession(from, NewSession(id, id, "", "", false), 1)
	}
	conn.indexSession(to, NewSession(130, 130, "", "", false), 1)
	// Warm both indexes. A lazy rebuild on the next GET would mask a missed add.
	conn.SnapshotAssociation(from.ID, 0, 1, nil)
	conn.SnapshotAssociation(to.ID, 0, 1, nil)

	start, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		<-start
		conn.stateMu.Lock()
		defer conn.stateMu.Unlock()
		conn.moveSessionLocked(from, to, 65, false)
	}()
	// Queue the move while the first batch still pins the source cursor.
	_, rows, _ := conn.SnapshotAssociation(from.ID, 0, 129, func(s *Session) bool {
		if s.LocalSEID == 64 {
			close(start)
			for conn.stateMu.TryRLock() {
				conn.stateMu.RUnlock()
				runtime.Gosched()
			}
		}
		return true
	})
	<-done
	if len(rows) != 128 || rows[64].LocalSEID != 66 || rows[127].LocalSEID != 129 {
		t.Fatal("move disrupted the in-flight source page")
	}
	if from.sessionIDs.Contains(65) || !to.sessionIDs.Contains(65) {
		t.Error("session 65 must be indexed only by its new association")
	}
	for _, tc := range []struct {
		peer   string
		offset int
		want   uint64
	}{{from.ID, 65, 67}, {to.ID, 0, 65}, {to.ID, 1, 130}} {
		_, page, skipped := conn.SnapshotAssociation(tc.peer, tc.offset, 1, nil)
		if skipped != tc.offset || len(page) != 1 || page[0].LocalSEID != tc.want {
			t.Errorf("%s offset %d: want SEID %d, got %v", tc.peer, tc.offset, tc.want, page)
		}
	}
}

func TestSnapshotRetentionAndRestart(t *testing.T) {
	conn := newProtocolConnection(t)
	old := NewNodeAssociation("peer.example", "127.0.0.1")
	conn.NodeAssociations[old.ID] = old
	conn.indexSession(old, NewSession(11, 77, "", "", false), 1)
	conn.SnapshotAssociation(old.ID, 0, 1, nil)
	fresh := retainSessions(t, conn, old)
	if !old.sessionIDs.IsEmpty() || fresh.sessionIDs == nil || !fresh.sessionIDs.Contains(11) {
		t.Fatal("retention did not transfer snapshot membership")
	}
	_, page, _ := conn.SnapshotAssociation(fresh.ID, 0, 1, nil)
	if len(page) != 1 || page[0].LocalSEID != 11 {
		t.Fatal("retained session missing from association page")
	}
	conn.stateMu.Lock()
	defer conn.stateMu.Unlock()
	conn.observeEntityRecovery(fresh.ID, fresh.Addr, time.Unix(100, 0))
	conn.observeEntityRecovery(fresh.ID, fresh.Addr, time.Unix(101, 0))
	retired := conn.sessionBindings[11].association
	if !fresh.sessionIDs.IsEmpty() || !retired.retired || retired.sessionIDs == nil || !retired.sessionIDs.Contains(11) {
		t.Fatal("restart did not transfer snapshot membership to the cleanup queue")
	}
	conn.serviceReleasesLocked(time.Now())
	if !retired.sessionIDs.IsEmpty() {
		t.Fatal("cleanup left the retired SEID indexed")
	}
}

func TestSnapshotSparseSinglePass(t *testing.T) {
	// Each high word occupies a separate Roaring container. Starting a new
	// iterator per batch allocates a cursor for every preceding container.
	scan := func(size int) float64 {
		a := NewNodeAssociation("peer.example", "192.0.2.1")
		conn := &PfcpConnection{NodeAssociations: map[string]*NodeAssociation{a.ID: a}}
		for i := 1; i <= size; i++ {
			id := uint64(i) << 32
			a.Sessions[id] = &Session{LocalSEID: id}
			a.indexSessionID(id, 1)
		}
		return testing.AllocsPerRun(3, func() {
			seen := 0
			_, rows, _ := conn.SnapshotAssociation(a.ID, 0, 1, func(s *Session) bool {
				seen++
				if s.LocalSEID != uint64(seen)<<32 {
					t.Fatal("snapshot skipped or repeated an ID")
				}
				return false
			})
			if seen != size || len(rows) != 0 {
				t.Fatalf("visited %d of %d IDs", seen, size)
			}
		})
	}
	small, large := scan(512), scan(2048)
	t.Logf("sparse cursor allocations for 512 and 2048 IDs: %.0f and %.0f", small, large)
	if large > 6*small {
		t.Fatalf("4x sparse IDs grew cursor allocations from %.0f to %.0f", small, large)
	}
}

func TestSnapshotSparseConcurrentMembership(t *testing.T) {
	a := NewNodeAssociation("peer.example", "192.0.2.1")
	conn := &PfcpConnection{NodeAssociations: map[string]*NodeAssociation{a.ID: a}}
	for i := 1; i <= 256; i++ {
		id := uint64(i) << 32
		a.Sessions[id] = &Session{LocalSEID: id}
		a.indexSessionID(id, 1)
	}
	start, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		<-start
		conn.stateMu.Lock()
		defer conn.stateMu.Unlock()
		conn.forgetSession(a, 128<<32)
		conn.forgetSession(a, 1<<32)
	}()
	seen := 0
	_, rows, _ := conn.SnapshotAssociation(a.ID, 0, 1, func(s *Session) bool {
		seen++
		if seen == 64 {
			close(start)
			// A waiting writer prevents new readers. Ensure the write will
			// run when this batch yields the lock.
			for conn.stateMu.TryRLock() {
				conn.stateMu.RUnlock()
				runtime.Gosched()
			}
		}
		if s.LocalSEID == 128<<32 {
			t.Error("removed session returned")
		}
		return s.LocalSEID == 256<<32
	})
	<-done
	if seen != 255 || len(rows) != 1 {
		t.Fatalf("lost cursor position after removal: visited %d, rows %d", seen, len(rows))
	}
}

func TestSnapshotIndexTracksMembership(t *testing.T) {
	a := NewNodeAssociation("peer.example", "192.0.2.1")
	conn := &PfcpConnection{NodeAssociations: map[string]*NodeAssociation{a.ID: a}}
	for i := uint64(200); i > 0; i-- {
		id := i << 32
		a.Sessions[id] = NewSession(id, id, "", "", false)
	}
	a.Sessions[math.MaxUint64] = NewSession(math.MaxUint64, 1, "", "", false)
	conn.indexAssociation(a, 1)
	conn.forgetSession(a, 2<<32)
	_, rows, skip := conn.SnapshotAssociation(a.ID, 1, 1, nil)
	if skip != 1 || len(rows) != 1 || rows[0].LocalSEID != 3<<32 {
		t.Fatal("unfiltered seek returned stale membership")
	}
	_, rows, skip = conn.SnapshotAssociation(a.ID, 1, 3, func(s *Session) bool { return s.LocalSEID >= 199<<32 })
	if skip != 1 || len(rows) != 2 || rows[0].LocalSEID != 200<<32 || rows[1].LocalSEID != math.MaxUint64 {
		t.Fatal("sparse filter or end of ID space lost rows")
	}
	_, rows, skip = conn.SnapshotAssociation(a.ID, 200, 1, nil)
	if skip != 200 || len(rows) != 0 {
		t.Fatal("whole-peer skip")
	}
}

// Compare a one-row seek in a small and a large peer, excluding construction
// of the registry and index from the allocation measurement.
func BenchmarkSnapshotOneRow(b *testing.B) {
	for _, size := range []int{100, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			a := NewNodeAssociation("peer.example", "192.0.2.1")
			conn := &PfcpConnection{NodeAssociations: map[string]*NodeAssociation{a.ID: a}}
			for i := range size {
				id := uint64(i + 1)
				a.Sessions[id] = &Session{LocalSEID: id}
				a.indexSessionID(id, 1)
			}
			b.ReportAllocs()
			for b.Loop() {
				_, rows, _ := conn.SnapshotAssociation(a.ID, size-1, 1, nil)
				if len(rows) != 1 || rows[0].LocalSEID != uint64(size) {
					b.Fatal("wrong last ID")
				}
			}
		})
	}
}
