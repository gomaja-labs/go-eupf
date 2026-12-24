// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/core/service"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

var errTransactionCapacity = errors.New("PFCP transaction capacity exhausted")

// transportState owns reliable delivery and serializes invalidation with the
// nonblocking reply syscall. The receive loop calls serviceTransactions and does not
// create a goroutine or timer for each request. TS 29.244 V20.2.0 clause 6.4.
type transportState struct {
	replay          *service.ReplayBudget
	replayEndpoint  uint64
	mu              sync.Mutex
	next            uint32
	pending         map[uint32]*pendingRequest
	reports         map[*sessionBinding]map[uint32]*pendingRequest
	deadlines       requestDeadlines
	writesMu        sync.Mutex
	writes          []releaseWrite
	responses       map[requestKey]*responseIndex
	bytes           int
	pendingBytes    int
	responseExpiry  responseList
	responseBudgets map[string]*responseBudget
}
type requestKey struct {
	peer     string
	sequence uint32
	typ      uint8
	digest   [32]byte
}
type pendingRequest struct {
	sequence               uint32
	heapIndex              int
	localRelease           *localSessionRelease
	localReleaseReport     bool
	localReleaseLast       bool
	wire                   []byte
	peer                   *net.UDPAddr
	typ                    uint8
	retryAt                time.Time
	lastSent               time.Time
	releasePeriod          time.Duration
	interval               time.Duration
	remaining              uint32
	trace                  bool
	entity                 string
	nodeAssociation        *NodeAssociation // Node procedures only.
	binding                *sessionBinding
	socket                 *net.UDPConn
	upFeatures             []byte
	remoteSEID             uint64
	localSEID              uint64
	usage                  []reportedUsage
	downlink               *reportedDownlink
	reportBufferState      *downlinkNotifications
	reportBufferGeneration uint64
	reportBufferRevision   uint64
	bufferUpdate           *bufferReportUpdate
	onComplete             func(requestResult)
	completed              bool
	completedOutcome       requestOutcome
	enhancedPrepare        bool
}

func (conn *PfcpConnection) requestPolicy(typ uint8) (time.Duration, uint32) {
	interval, retries := conn.requestTimeout, conn.requestRetries
	if typ == message.MsgTypeHeartbeatRequest {
		interval, retries = conn.heartbeatTimeout, conn.heartbeatRetries
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	return interval, retries
}
func (conn *PfcpConnection) prepareRequest(msg message.Message, peer *net.UDPAddr, trace bool, socket *net.UDPConn) ([]byte, error) {
	if msg.SEID() != 0 {
		return nil, errors.New("session request requires an explicit local SEID")
	}
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	return conn.prepareRequestContext(msg, peer, trace, socket, peer.IP.String(), conn.GetAssociation(peer.IP.String()), 0)
}

// prepareRequestContext admits reliable delivery using an already resolved
// session context. Report producers may call it while holding stateMu.
func (conn *PfcpConnection) prepareRequestContext(msg message.Message, peer *net.UDPAddr, trace bool, socket *net.UDPConn, entity string, association *NodeAssociation, localSEID uint64) ([]byte, error) {
	conn.transport.mu.Lock()
	defer conn.transport.mu.Unlock()
	return conn.prepareRequestLocked(msg, peer, trace, socket, entity, association, localSEID)
}

func (conn *PfcpConnection) prepareRequestLocked(msg message.Message, peer *net.UDPAddr, trace bool, socket *net.UDPConn, entity string, association *NodeAssociation, localSEID uint64) ([]byte, error) {
	if peer == nil || !peer.AddrPort().IsValid() {
		return nil, errors.New("invalid PFCP transport endpoint")
	}
	state := &conn.transport
	if conn.isClosed() {
		return nil, net.ErrClosed
	}
	if msg.MessageType() == message.MsgTypeAssociationSetupRequest && (conn.ResourceManager.ShuttingDown() || conn.releasing) {
		return nil, errors.New("PFCP association admission stopped")
	}
	if state.pending == nil {
		state.pending = make(map[uint32]*pendingRequest)
	}
	if socket != conn.socket() {
		return nil, fmt.Errorf("PFCP local endpoint changed")
	}
	if len(state.pending) >= conn.originatedRequestLimit() {
		return nil, errTransactionCapacity
	}
	length := msg.MarshalLen()
	if length > 16<<20-state.pendingBytes {
		return nil, errTransactionCapacity
	}
	// Sequence numbers are unique across the entire local endpoint, including
	// different peers, and wrap within the 24-bit wire field (clause 6.4).
	for {
		state.next = (state.next + 1) & 0xffffff
		if _, busy := state.pending[state.next]; !busy {
			break
		}
	}
	msg.SetSequenceNumber(state.next)
	if length <= 0 || length > 65535 {
		return nil, fmt.Errorf("PFCP request exceeds maximum UDP payload")
	}
	wire := make([]byte, length)
	if err := msg.MarshalTo(wire); err != nil {
		return nil, err
	}
	interval, retries := conn.requestPolicy(msg.MessageType())
	copied := *peer
	copied.IP = append(net.IP(nil), peer.IP...)
	state.pending[state.next] = &pendingRequest{wire: wire, peer: &copied, typ: msg.MessageType(), sequence: state.next, heapIndex: -1, interval: interval, remaining: retries, trace: trace, entity: entity, socket: socket}
	if setup, ok := msg.(*message.AssociationSetupRequest); ok {
		if features, err := setup.UPFunctionFeatures.UPFunctionFeatures(); err == nil {
			state.pending[state.next].upFeatures = append([]byte(nil), features...)
		}
	}
	request := state.pending[state.next]
	request.remoteSEID = msg.SEID()
	request.localSEID = localSEID
	if request.typ != message.MsgTypeSessionReportRequest {
		request.nodeAssociation = association
	} else if association != nil {
		if session := association.Sessions[localSEID]; session != nil {
			request.binding = conn.bindSessionLocked(association, session)
			request.entity = entityAddresses(session.CPFSEIDIPv4, session.CPFSEIDIPv6, association.Addr)
			request.reportBufferState = session.downlink
			request.reportBufferRevision = session.bufferControlRevision
			if session.downlink != nil {
				request.reportBufferGeneration = session.downlink.generation
			}
		} else if release := conn.localReleases[localSEID]; release != nil {
			request.binding = release.binding
		}
	}
	if b := request.binding; b != nil {
		if state.reports == nil {
			state.reports = make(map[*sessionBinding]map[uint32]*pendingRequest)
		}
		if state.reports[b] == nil {
			state.reports[b] = make(map[uint32]*pendingRequest)
		}
		state.reports[b][request.sequence] = request
	}
	request.onComplete = conn.originatorCompletion(request)
	state.schedule(request, time.Now())
	state.pendingBytes += len(wire)
	return wire, nil
}
func (conn *PfcpConnection) transactionLimit() int {
	if conn.maxReplayEntries == 0 {
		return 131072
	}
	return int(conn.maxReplayEntries)
}
func (conn *PfcpConnection) originatedRequestLimit() int {
	if conn.maxOriginatedRequests == 0 {
		return 4096
	}
	return int(conn.maxOriginatedRequests)
}
func (conn *PfcpConnection) replayByteLimit() int {
	if conn.replayMemoryMiB == 0 {
		return 128 << 20
	}
	return int(conn.replayMemoryMiB) << 20
}

// matchResponse removes only a response for the same remote endpoint, sequence
// and procedure. Malformed matched responses also stop retries (clause 7.6.1).
func (conn *PfcpConnection) matchResponse(typ uint8, seq uint32, peer *net.UDPAddr) bool {
	return conn.takeResponse(typ, seq, peer, nil) != nil
}
func (conn *PfcpConnection) takeResponse(typ uint8, seq uint32, peer *net.UDPAddr, msg message.Message) *pendingRequest {
	state := &conn.transport
	state.mu.Lock()
	defer state.mu.Unlock()
	req := state.pending[seq]
	if req == nil || req.peer.String() != peer.String() || (typ != req.typ+1 && typ != message.MsgTypeVersionNotSupportedResponse) {
		return nil
	}
	if !conn.permitsResponse(req, msg, peer.AddrPort().Addr().Unmap()) {
		return nil
	}
	state.deletePending(seq)
	return req
}

func (req *pendingRequest) retiredSession() bool {
	return req.binding != nil && req.binding.retired && req.localRelease == nil
}

func (conn *PfcpConnection) serviceTransactions(now time.Time) {
	conn.stateMu.Lock()
	state := &conn.transport
	state.mu.Lock()
	type transmission struct {
		request *pendingRequest
		retry   bool
	}
	var resend []transmission
	var failed []*pendingRequest
	for _, w := range state.takeWrites() {
		req := w.request
		if state.pending[req.sequence] != req {
			continue
		}
		if w.sent.IsZero() {
			// Interrupted before writing. Retry without spending the T1 budget.
			state.schedule(req, now)
			resend = append(resend, transmission{request: req})
		} else {
			state.schedule(req, w.sent)
		}
	}
	for len(state.deadlines) > 0 {
		req := state.deadlines[0]
		if now.Before(req.retryAt) {
			break
		}
		seq := req.sequence
		if req.retiredSession() {
			state.deletePending(seq)
			conn.completeRequestLocked(req, requestResult{outcome: requestCanceled, err: ErrSessionNotFound})
			continue
		}
		if req.remaining == 0 {
			state.deletePending(seq)
			if req.binding != nil {
				// Local release must see the pending report or its final
				// outcome, even when it races the last retry.
				conn.timeoutRequestLocked(req)
			} else {
				failed = append(failed, req)
			}
			continue
		}
		req.remaining--
		state.schedule(req, now)
		resend = append(resend, transmission{request: req, retry: true})
	}
	conn.expireResponsesLocked(now)
	state.mu.Unlock()
	conn.stateMu.Unlock()
	for _, tx := range resend {
		req := tx.request
		if tx.retry {
			PfcpRequestRetransmissions.WithLabelValues(message.MessageTypeName(req.typ)).Inc()
		}
		if err := conn.sendEncodedAtSocket(req.wire, req.typ, req.peer, req.trace, req.socket); err != nil {
			log.Warn().Err(err).Str("peer", req.peer.String()).Str("message", message.MessageTypeName(req.typ)).Msg("PFCP retransmission failed")
		}
		if req.releasePeriod > 0 {
			state.mu.Lock()
			if state.pending[req.sequence] == req {
				state.schedule(req, time.Now())
			}
			state.mu.Unlock()
		}
	}
	for _, req := range failed {
		conn.requestFailed(req)
	}
	conn.flushReportRetries()
}
func (conn *PfcpConnection) timeoutRequestLocked(req *pendingRequest) {
	PfcpRequestTimeouts.WithLabelValues(message.MessageTypeName(req.typ)).Inc()
	conn.completeRequestLocked(req, requestResult{outcome: requestTimeout, err: errRequestTimeout})
}

func (conn *PfcpConnection) requestFailed(req *pendingRequest) {
	conn.stateMu.Lock()
	conn.timeoutRequestLocked(req)
	conn.stateMu.Unlock()
	if req.typ == message.MsgTypeHeartbeatRequest {
		conn.heartbeatFailed(req.associationID(), req.nodeAssociation)
	}
}

// requestResult is the one terminal notification contract for every originator.
// Callbacks execute exactly once under stateMu and may neither wait nor perform
// network I/O or acquire transport.mu. TS 29.244 V20.2.0 clauses 6.4, 7.6.1,
// 7.6.3 and 7.6.6.
type requestOutcome string

const (
	requestAccepted requestOutcome = "accepted"
	requestRejected requestOutcome = "rejected"
	requestInvalid  requestOutcome = "invalid response"
	requestTimeout  requestOutcome = "no response"
	requestCanceled requestOutcome = "canceled"
)

var errRequestTimeout = errors.New("PFCP request retry budget exhausted")

type requestResult struct {
	outcome  requestOutcome
	response message.Message
	err      error
}

func (conn *PfcpConnection) completeRequestLocked(req *pendingRequest, result requestResult) {
	if req == nil || req.completed {
		return
	}
	req.completed = true
	req.completedOutcome = result.outcome
	if req.onComplete != nil {
		req.onComplete(result)
	}
}
func (conn *PfcpConnection) originatorCompletion(req *pendingRequest) func(requestResult) {
	return func(result requestResult) {
		if result.err != nil {
			log.Warn().Err(result.err).Str("peer", req.peer.String()).Str("procedure", message.MessageTypeName(req.typ)).Str("outcome", string(result.outcome)).Uint64("remote_seid", req.remoteSEID).Msg("PFCP requesting procedure completed")
		}
		if req.typ == message.MsgTypeAssociationSetupRequest {
			for _, node := range conn.nodes {
				if node.getAddress() != req.peer.IP.String() {
					continue
				}
				if conn.setupRetryAt == nil {
					conn.setupRetryAt = make(map[string]time.Time)
				}
				if result.outcome == requestAccepted {
					delete(conn.setupRetryAt, node.getAddress())
				} else {
					conn.setupRetryAt[node.getAddress()] = time.Now().Add(conn.setupInterval())
				}
			}
			return
		}
		failedReport := req.typ == message.MsgTypeSessionReportRequest && result.outcome != requestAccepted
		if failedReport {
			PfcpReportFailures.WithLabelValues(string(result.outcome)).Inc()
		}
		if req.localRelease != nil {
			conn.completeLocalReleaseRequestLocked(req, result)
			return
		}
		assoc := conn.associationByID(req.associationID())
		if assoc == nil || assoc != req.boundAssociation() {
			if failedReport {
				recordUndeliveredUsage(req, "association removed or replaced")
			}
			return
		}
		switch req.typ {
		case message.MsgTypeHeartbeatRequest:
			conn.finishProbeLocked(req)
		case message.MsgTypeSessionReportRequest:
			// Bind completion to the original UP session. Its CP F-SEID can
			// change while delivery is pending (TS 29.244 V20.2.0 clauses
			// 6.3.3.3 and 6.3.5); that does not remove its URRs or usage debt.
			session := req.binding.current()
			if session == nil {
				if failedReport {
					recordUndeliveredUsage(req, "session removed or replaced")
				}
				return
			}
			conn.completeReportLocked(req, session, result)
		case message.MsgTypeAssociationUpdateRequest:
			if req.enhancedPrepare && assoc.enhancedRelease == enhancedPreparing && !assoc.cleaning {
				assoc.enhancedRelease = enhancedDraining
				assoc.releaseRequestSent = false
				assoc.cleanupNext = time.Time{}
			}
			// TS 29.244 V20.2.0 clauses 6.2.7.3.2 and 6.4: an identical
			// retransmission grants the CP the full period from reception.
			if req.releasePeriod > 0 && !assoc.cleaning {
				// A response can precede collection of the initial write
				// timestamp. Only the retry timer has observed every write.
				start := time.Now()
				if result.outcome == requestTimeout {
					start = req.lastSent
				}
				assoc.releaseDeadline = start.Add(req.releasePeriod)
			}
		}
	}
}
func responseResult(msg message.Message, err error) requestResult {
	result := requestResult{outcome: requestAccepted, response: msg, err: err}
	if err == nil {
		return result
	}
	result.outcome = requestInvalid
	if msg.MessageType() == message.MsgTypeVersionNotSupportedResponse {
		result.outcome = requestRejected
		return result
	}
	var cause *ie.IE
	switch value := msg.(type) {
	case *message.AssociationSetupResponse:
		cause = value.Cause
	case *message.AssociationUpdateResponse:
		cause = value.Cause
	case *message.AssociationReleaseResponse:
		cause = value.Cause
	case *message.SessionReportResponse:
		cause = value.Cause
	}
	if value, e := normalizedResponseCause(cause); e == nil && value != ie.CauseRequestAccepted {
		result.outcome = requestRejected
	}
	return result
}

// TS 29.244 V20.2.0 clause 6.4: every outcome remains protected for
// the entire operator-configured peer retransmission window.
const responseMetadataBytes = 640

// A final-usage IE with URR ID, sequence, trigger, timestamps and volume
// occupies at least 64 bytes. Reserve one 24-byte window per possible IE.
const responseReservation = 65535 + responseMetadataBytes + 512 + 1024*24

type responseBudget struct {
	host    string // Association Node ID; host only in isolated index tests.
	entries responseList
	bytes   int
}
type responseIndex struct {
	key                        requestKey
	wire                       []byte
	pending                    *sessionResponse
	association                *NodeAssociation
	generation                 uint64
	delivery                   usageDelivery
	entity                     string
	created, expires           time.Time
	budget                     *responseBudget
	ownerPrevious, ownerNext   *responseIndex
	expiryPrevious, expiryNext *responseIndex
	size                       int
}

// responseList embeds both indexes in their existing cache entry, avoiding
// interface-valued list elements and their extra allocations and GC roots.
type responseList struct {
	head, tail *responseIndex
	count      int
}

func (l *responseList) Front() *responseIndex { return l.head }
func (l *responseList) Len() int              { return l.count }
func (l *responseList) append(e *responseIndex, expiry bool) {
	if expiry {
		e.expiryPrevious = l.tail
		e.expiryNext = nil
		if l.tail != nil {
			l.tail.expiryNext = e
		}
	} else {
		e.ownerPrevious = l.tail
		e.ownerNext = nil
		if l.tail != nil {
			l.tail.ownerNext = e
		}
	}
	if l.head == nil {
		l.head = e
	}
	l.tail = e
	l.count++
}
func (l *responseList) remove(e *responseIndex, expiry bool) {
	previous, next := e.ownerPrevious, e.ownerNext
	if expiry {
		previous, next = e.expiryPrevious, e.expiryNext
	}
	if previous == nil {
		l.head = next
	} else if expiry {
		previous.expiryNext = next
	} else {
		previous.ownerNext = next
	}
	if next == nil {
		l.tail = previous
	} else if expiry {
		next.expiryPrevious = previous
	} else {
		next.ownerPrevious = previous
	}
	if expiry {
		e.expiryPrevious, e.expiryNext = nil, nil
	} else {
		e.ownerPrevious, e.ownerNext = nil, nil
	}
	l.count--
}

// Both indexes are intrusive lists: expiration and per-association invalidation
// unlink each entry in O(1). The retention interval is constant per connection,
// so insertion order is also expiration order. No stale accounting remains.
func (state *transportState) removeResponse(e *responseIndex) {
	state.replay.Change(state.replayOwner(e.budget.host), -1, -e.size)
	state.unlinkResponse(e)
}
func (state *transportState) unlinkResponse(e *responseIndex) {
	e.delivery.recordLoss("reply expired or invalidated before delivery")
	state.bytes -= e.size
	delete(state.responses, e.key)
	if e.pending == nil {
		state.responseExpiry.remove(e, true)
	}
	e.budget.entries.remove(e, false)
	e.budget.bytes -= e.size
	if e.budget.entries.Len() == 0 {
		delete(state.responseBudgets, e.budget.host)
	}
}
func (conn *PfcpConnection) expireResponsesLocked(now time.Time) {
	state := &conn.transport
	for front := state.responseExpiry.Front(); front != nil; front = state.responseExpiry.Front() {
		e := front
		if now.Before(e.expires) {
			break
		}
		state.removeResponse(e)
	}
}

func responseOwner(key requestKey, owners []string) string {
	if len(owners) > 0 {
		return owners[0]
	}
	host, _, _ := net.SplitHostPort(key.peer)
	return host
}
func (conn *PfcpConnection) cachedReply(key requestKey, digest [32]byte, owners ...string) (*responseIndex, bool, error) {
	return conn.cachedReplyAt(key, digest, time.Now(), owners...)
}
func (conn *PfcpConnection) cachedReplyAt(key requestKey, digest [32]byte, now time.Time, owners ...string) (*responseIndex, bool, error) {
	state := &conn.transport
	state.mu.Lock()
	defer state.mu.Unlock()
	conn.expireResponsesLocked(now)
	key.digest = digest
	if entry, ok := state.responses[key]; ok {
		if entry.association != nil && !entry.current(conn) {
			// TS 29.244 V20.2.0 §6.4. Keep suppressing identical Setup
			// retransmissions until expiry, even after the endpoint moves.
			return nil, true, net.ErrClosed
		}
		return entry, true, nil
	}
	owner := responseOwner(key, owners)
	if owner == "" {
		return nil, false, nil
	}
	replay := conn.replayBudgetLocked()
	if state.replayEndpoint == 0 || !replay.Reserve(state.replayOwner(owner), responseReservation, conn.transactionLimit(), conn.replayByteLimit()) {
		PfcpReplayDrops.Inc()
		return nil, true, errTransactionCapacity
	}
	// Reserve before executing: independent endpoints cannot overbook the shared
	// budget while another endpoint is building its response.
	conn.cacheReplyLocked(key, nil, "", owner, true)
	return state.responses[key], false, nil
}

func (entry *responseIndex) current(conn *PfcpConnection) bool {
	return entry.generation == conn.socketGeneration && entry.association != nil &&
		activeAssociation(conn.associationByID(entry.budget.host)) == entry.association
}

// The retransmission window starts when final usage is ready (TS 29.244
// §6.4). Keep the original charge and duplicate lookup live during the wait.
func (conn *PfcpConnection) deferReply(ctx RequestContext, response *sessionResponse) *responseIndex {
	state := &conn.transport
	state.mu.Lock()
	defer state.mu.Unlock()
	entry := state.responses[ctx.replayKey]
	if entry == nil || entry != ctx.replayEntry || entry.pending != nil || entry.wire != nil || entry.budget.host != ctx.nodeID {
		return nil
	}
	state.responseExpiry.remove(entry, true)
	entry.pending, entry.entity = response, ctx.entity
	entry.association, entry.generation = ctx.association, ctx.socketGeneration
	return entry
}

// A restart or socket change can invalidate this transaction and admit the
// same key again. Only the original waiter may consume its reservation.
func (conn *PfcpConnection) completeDeferredReply(ctx RequestContext, response *sessionResponse, wire []byte) bool {
	state := &conn.transport
	state.mu.Lock()
	defer state.mu.Unlock()
	entry := state.responses[ctx.replayKey]
	if entry == nil || entry != ctx.replayEntry || entry.pending != response {
		return false
	}
	if wire == nil {
		state.removeResponse(entry)
		return false
	}
	if response.usage != nil {
		entry.delivery = response.usage.delivery
		response.usage.delivery = usageDelivery{}
	}
	conn.cacheReplyLocked(ctx.replayKey, wire, entry.entity, entry.budget.host, false)
	return true
}

// The caller holds stateMu across admission, execution and insertion. Reserve
// the largest possible encoded reply before executing a request. Unknown peers
// never insert; successful initial Setup is charged to its new association.
func (conn *PfcpConnection) cacheReply(key requestKey, digest [32]byte, wire []byte, context ...string) {
	state := &conn.transport
	state.mu.Lock()
	defer state.mu.Unlock()
	key.digest = digest
	owner := responseOwner(key, nil)
	entity := ""
	if len(context) > 0 {
		entity = context[0]
	}
	if len(context) > 1 {
		owner = context[1]
	}
	conn.cacheReplyLocked(key, wire, entity, owner, false)
}

func (conn *PfcpConnection) replayWindow() time.Duration {
	if conn.responseRetention <= 0 {
		return time.Minute
	}
	return conn.responseRetention
}

func (conn *PfcpConnection) cacheReplyLocked(key requestKey, wire []byte, entity, owner string, reserved bool) {
	state := &conn.transport
	budgetAccount := conn.replayBudgetLocked()
	if state.responses == nil {
		state.responses = make(map[requestKey]*responseIndex)
	}
	if state.responseBudgets == nil {
		state.responseBudgets = make(map[string]*responseBudget)
	}
	ttl := conn.replayWindow()
	now := time.Now()
	cost := len(wire) + len(key.peer) + len(entity) + responseMetadataBytes
	if wire == nil {
		cost = responseReservation
	}
	if old, ok := state.responses[key]; ok {
		old.association, old.generation = conn.associationByID(owner), conn.socketGeneration
		cost += 24 * cap(old.delivery.windows)
		delta := cost - old.size
		budgetAccount.Change(state.replayOwner(owner), 0, delta)
		state.bytes += delta
		old.budget.bytes += delta
		old.wire, old.entity, old.created, old.expires, old.size = wire, entity, now, now.Add(ttl), cost
		if old.pending == nil {
			state.responseExpiry.remove(old, true)
		}
		old.pending = nil
		state.responseExpiry.append(old, true)
		return
	}
	if !reserved {
		budgetAccount.Change(state.replayOwner(owner), 1, cost)
	}
	budget := state.responseBudgets[owner]
	if budget == nil {
		budget = &responseBudget{host: owner}
		state.responseBudgets[owner] = budget
	}
	e := &responseIndex{key: key, wire: wire, entity: entity, created: now, expires: now.Add(ttl), budget: budget, size: cost}
	budget.entries.append(e, false)
	state.responseExpiry.append(e, true)
	budget.bytes += cost
	state.responses[key] = e
	state.bytes += cost
}

func (conn *PfcpConnection) replayBudgetLocked() *service.ReplayBudget {
	state := &conn.transport
	if state.replay == nil {
		if conn.ResourceManager != nil {
			state.replay = conn.ResourceManager.ReplayBudget()
		} else {
			state.replay = &service.ReplayBudget{}
		}
		state.replayEndpoint = state.replay.NewEndpoint()
	}
	return state.replay
}

func (state *transportState) replayOwner(nodeID string) service.ReplayOwner {
	return service.ReplayOwner{Endpoint: state.replayEndpoint, NodeID: nodeID}
}

func (conn *PfcpConnection) discardReply(key requestKey, digest [32]byte) {
	conn.transport.mu.Lock()
	defer conn.transport.mu.Unlock()
	key.digest = digest
	if entry, ok := conn.transport.responses[key]; ok {
		conn.transport.removeResponse(entry)
	}
}

func (state *transportState) clearResponses() {
	for _, entry := range state.responses {
		state.removeResponse(entry)
	}
}

func defaultDuration(seconds, fallback uint32) time.Duration {
	if seconds == 0 {
		seconds = fallback
	}
	return time.Duration(seconds) * time.Second
}
func (conn *PfcpConnection) admitPeer(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if len(conn.allowedPeers) == 0 {
		return true
	}
	for _, prefix := range conn.allowedPeers {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (state *transportState) deletePending(seq uint32) {
	if req := state.pending[seq]; req != nil {
		if b := req.binding; b != nil {
			delete(state.reports[b], seq)
			if len(state.reports[b]) == 0 {
				delete(state.reports, b)
			}
		}
		state.unschedule(req)
		state.pendingBytes -= len(req.wire)
		delete(state.pending, seq)
	}
}

func (conn *PfcpConnection) finishProbeLocked(req *pendingRequest) {
	if req == nil || req.typ != message.MsgTypeHeartbeatRequest {
		return
	}
	assoc := conn.GetAssociation(req.associationID())
	if assoc == nil || assoc != req.nodeAssociation {
		return
	}
	assoc.heartbeatInFlight = false
	assoc.nextHeartbeat = time.Now().Add(conn.heartbeatInterval())
}
func (conn *PfcpConnection) failResponse(ctx RequestContext, typ uint8, seq uint32, peer *net.UDPAddr, err error) {
	conn.stateMu.Lock()
	if !ctx.currentSocket(conn) {
		conn.stateMu.Unlock()
		return
	}
	req := conn.takeResponse(typ, seq, peer, nil)
	conn.completeRequestLocked(req, requestResult{outcome: requestInvalid, err: err})
	conn.stateMu.Unlock()
}

// Session procedures resolve their current association under stateMu.
// Heartbeats and node procedures keep the exact association they probed.
func (req *pendingRequest) boundAssociation() *NodeAssociation {
	if req.binding != nil {
		return req.binding.association
	}
	return req.nodeAssociation
}

func (req *pendingRequest) associationID() string {
	if assoc := req.boundAssociation(); assoc != nil {
		return assoc.ID
	}
	return req.peer.IP.String()
}
