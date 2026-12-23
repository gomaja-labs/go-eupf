// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"sync/atomic"
	"time"

	"github.com/RoaringBitmap/roaring/roaring64"
)

// NodeAssociation and all reachable session state belong to PfcpConnection.stateMu.
// Handlers run under its write lock; external readers use AssociationSnapshots.
// Heartbeat scheduling uses the connection loop, with no per-peer goroutine.
type NodeAssociation struct {
	ID                 string
	Addr               string
	Sessions           map[uint64]*Session
	sessionIDs         *sessionIDIndex
	RecoveryTimestamp  time.Time
	CPFeatures         []byte
	endpoint           string
	setupSource        string
	UPFeatures         []byte
	sessionEntities    map[uint64]string
	recoveries         map[string]time.Time
	nextHeartbeat      time.Time
	heartbeatInFlight  bool
	failedAt           time.Time
	releaseDeadline    time.Time
	releaseRequestSent bool
	releaseRetryAt     time.Time
	enhancedRelease    uint8
	enhancedDeadline   time.Time
	cleaning           bool
	retired            bool
	cleanupNext        time.Time
	cleanupAttempts    uint32
	cleanupError       error
	cleanupFailures    map[uint64]cleanupFailure
}

type cleanupFailure struct {
	first, next time.Time
	attempts    uint32
	err         error
}

func NewNodeAssociation(remoteNodeID, addr string) *NodeAssociation {
	return &NodeAssociation{ID: remoteNodeID, Addr: addr, Sessions: make(map[uint64]*Session), sessionEntities: make(map[uint64]string), recoveries: make(map[string]time.Time)}
}

// newLocalSEID runs under stateMu, like the session registry it consults.
// TS 29.244 V20.2.0 clause 5.6.2: a SEID identifies a session at the UPF's
// address, independently of the CP peer that owns the session.
func (conn *PfcpConnection) newLocalSEID() uint64 {
	if conn.ResourceManager != nil {
		for {
			id := conn.ResourceManager.NextSessionID()
			if id == 0 {
				return 0
			}
			occupied := false
			for _, assoc := range conn.NodeAssociations {
				if assoc.Sessions[id] != nil {
					occupied = true
					break
				}
			}
			if !occupied {
				return id
			}
		}
	}
	if conn.nextSessionID == 0 {
		conn.nextSessionID = 1
	}
	for {
		conn.nextSessionID++
		if conn.nextSessionID == 0 {
			continue
		}
		occupied := false
		for _, association := range conn.NodeAssociations {
			if _, ok := association.Sessions[conn.nextSessionID]; ok {
				occupied = true
				break
			}
		}
		if !occupied {
			return conn.nextSessionID
		}
	}
}

// Readers pin one generation across stateMu handoffs. Only a membership
// change overlapping a scan needs a new generation. Roaring shares its
// unchanged containers, and all bitmap operations remain under stateMu.
type sessionIDIndex struct {
	*roaring64.Bitmap
	readers atomic.Int64
}

// An imported association can already contain sessions on its first mutation.
func (a *NodeAssociation) initSessionIDs() {
	a.sessionIDs = &sessionIDIndex{Bitmap: roaring64.New()}
	a.sessionIDs.SetCopyOnWrite(true)
	for id := range a.Sessions {
		a.sessionIDs.Add(id)
	}
}

// Call under stateMu after changing Sessions, including moves to retired peers.
func (a *NodeAssociation) indexSessionID(id uint64, delta int) {
	if a.sessionIDs == nil {
		a.initSessionIDs()
		return
	}
	if a.sessionIDs.readers.Load() != 0 {
		a.sessionIDs = &sessionIDIndex{Bitmap: a.sessionIDs.Clone()}
	}
	if delta > 0 {
		a.sessionIDs.Add(id)
	} else {
		a.sessionIDs.Remove(id)
	}
}
