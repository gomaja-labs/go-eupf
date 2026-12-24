// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"container/list"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/core/service"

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
	sessionShare       *service.SessionShare
	RecoveryTimestamp  time.Time // Populated only on snapshots, from the endpoint record.
	CPFeatures         []byte
	endpoint           netip.AddrPort
	setupSource        string
	UPFeatures         []byte
	sessionEntities    map[uint64]string
	recoveries         map[string]recoveryEntry
	idleRecoveries     list.List
	nextHeartbeat      time.Time
	heartbeatInFlight  bool
	failedAt           time.Time
	releaseDeadline    time.Time
	releaseRequestSent bool
	releaseRetryAt     time.Time
	enhancedRelease    uint8
	enhancedDeadline   time.Time
	// A replacement inherits the prior reader barrier even if it has no
	// sessions of its own. Release bypasses ordinary replay capacity.
	fence           <-chan struct{}
	pendingRelease  *sessionResponse
	cleaning        bool
	retired         bool
	cleanupNext     time.Time
	cleanupAttempts uint32
	cleanupError    error
	cleanupFailures map[uint64]cleanupFailure
}

type cleanupFailure struct {
	first, next time.Time
	attempts    uint32
	err         error
}

type recoveryEntry struct {
	stamp time.Time
	// Local time of the last observation or removal of the final reference.
	idleSince time.Time
	idle      *list.Element
}

func NewNodeAssociation(remoteNodeID, addr string) *NodeAssociation {
	ip, _ := netip.ParseAddr(addr)
	return &NodeAssociation{ID: remoteNodeID, Addr: addr, endpoint: netip.AddrPortFrom(ip.Unmap(), 8805), Sessions: make(map[uint64]*Session), sessionEntities: make(map[uint64]string), recoveries: make(map[string]recoveryEntry)}
}

func (assoc *NodeAssociation) peer() *net.UDPAddr {
	return net.UDPAddrFromAddrPort(assoc.endpoint)
}

// TS 29.244 V20.2.0 §§4.3.2 and 5.8.1 NOTE 4. A session's CP SEID
// is scoped to its F-SEID address. Select a literal the listener can reach.
func (s *Session) reportPeer(conn *PfcpConnection) *net.UDPAddr {
	local := conn.nodeAddrV4.Addr().Unmap()
	ip := s.CPFSEIDIPv4
	if local.Is6() && len(s.CPFSEIDIPv6) != 0 {
		ip = s.CPFSEIDIPv6
	}
	addr, ok := netip.AddrFromSlice(ip)
	addr = addr.Unmap()
	if !ok || addr.IsUnspecified() || (local.Is4() && !addr.Is4()) || (local.Is6() && !local.IsUnspecified() && !addr.Is6()) {
		return nil
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 8805))
}

// All endpoints use the forwarding plane's shared allocator. Directly
// populated associations can also contain IDs unknown to that allocator.
func (conn *PfcpConnection) newLocalSEID() uint64 {
	if conn.ResourceManager == nil {
		return 0
	}
	for {
		id := conn.ResourceManager.NextSessionID()
		if id == 0 || conn.sessionAssociation(id) == nil {
			return id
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
