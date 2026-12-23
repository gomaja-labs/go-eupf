// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/core/tracing"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/utils"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

type AssociationConnector interface {
	getAddress() string
	sendAssociationSetupRequest(connection *PfcpConnection)
}

var pfcpHandlers = PfcpHandlerMap{
	message.MsgTypeHeartbeatRequest:            HandlePfcpHeartbeatRequest,
	message.MsgTypeHeartbeatResponse:           HandlePfcpHeartbeatResponse,
	message.MsgTypeVersionNotSupportedResponse: HandlePfcpVersionNotSupportedResponse,
	message.MsgTypeAssociationSetupRequest:     HandlePfcpAssociationSetupRequest,
	message.MsgTypeAssociationSetupResponse:    HandlePfcpAssociationSetupResponse,
	message.MsgTypeAssociationUpdateRequest:    HandlePfcpAssociationUpdateRequest,
	message.MsgTypeSessionEstablishmentRequest: HandlePfcpSessionEstablishmentRequest,
	message.MsgTypeSessionDeletionRequest:      HandlePfcpSessionDeletionRequest,
	message.MsgTypeSessionModificationRequest:  HandlePfcpSessionModificationRequest,
	message.MsgTypeAssociationUpdateResponse:   HandlePfcpAssociationUpdateResponse,
	message.MsgTypeAssociationReleaseRequest:   HandlePfcpAssociationReleaseRequest,
	message.MsgTypeSessionReportResponse:       HandlePfcpSessionReportResponse,
	message.MsgTypeAssociationReleaseResponse:  HandlePfcpAssociationUpdateResponse,
}

type PfcpConnection struct {
	referencePoint                  string
	sessionBindings                 map[uint64]*sessionBinding
	activitySessions, activityDirty map[uint64]*sessionBinding
	activityQueue                   activityQueue
	activityCount                   atomic.Int64
	inactivityReleaseTimeout        time.Duration
	packetBuffers                   *PacketBuffering
	downlinkSessions                map[uint64]*sessionBinding
	localReleases                   map[uint64]*localSessionRelease
	localReleaseBytes               int64
	localReleaseLimit               int64
	bufferUpdates                   []*bufferReportUpdate
	socketMu                        sync.RWMutex
	closeOnce                       sync.Once
	done                            chan struct{}

	// stateMu owns associations, session bindings and their indexes. Acquire
	// it before reservations -> rule journal -> render/binding locks, before
	// transport.mu -> socketMu, and before the shared packet registry lock.
	// Grace notifications must not take any of these locks.
	stateMu               sync.RWMutex
	socketGeneration      uint64
	peerBindings          map[string][]netip.Prefix
	transport             transportState
	requestTimeout        time.Duration
	requestRetries        uint32
	heartbeatTimeout      time.Duration
	heartbeatRetries      uint32
	responseRetention     time.Duration
	recoveryClock         func() time.Time
	maxReplayEntries      uint32
	maxOriginatedRequests uint32
	replayMemoryMiB       uint32
	maxAssociations       uint32
	allowedPeers          []netip.Prefix
	nextParseWarning      atomic.Int64
	allowOffLoopback      bool
	heartbeatEvery        time.Duration
	setupEvery            time.Duration
	heartbeatGrace        time.Duration
	setupRetryAt          map[string]time.Time
	connectorNodes        map[string]string
	addressIndex          map[string]map[*NodeAssociation]int
	responseWait          <-chan error
	reportCleanup         []reportCleanup
	reportRetries         []*pendingRequest
	retiredAssociations   []*NodeAssociation // Invalid CP contexts awaiting safe rule reclamation.

	endMarkers    *endMarkerSender
	release       *AssociationRelease
	releasing     bool
	terminalError error
	failures      chan error

	writeMu                sync.Mutex // Serializes write deadline changes with all sends.
	udpConn                *net.UDPConn
	pfcpHandlerMap         PfcpHandlerMap
	NodeAssociations       map[string]*NodeAssociation
	nodeId                 string
	nodeAddrV4             netip.AddrPort
	n3Address              net.IP
	n9Address              net.IP
	mapOperations          ebpf.ForwardingPlaneController
	RecoveryTimestamp      time.Time
	featuresOctets         []uint8
	ResourceManager        *service.ResourceManager // Immutable shared admission and shutdown domain.
	reservation            *service.ResourceManager // Private allocator view under stateMu.
	sdfNotifyC             <-chan ebpf.SdfFlowNotification
	nodes                  []AssociationConnector
	neValidator            *NeValidator
	tracingStorage         tracing.TraceRecordStorage
	dumper                 utils.Dumper
	AssociationSetupTicker *time.Ticker
	PCCRules               map[string]PCCInfo
	PCCRulesNameLinkURRID  map[uint32][]string
	profile                PfcpProfile
}

func NewPfcpConnection(
	addr string,
	nodeId string,
	n3Ip string,
	n9Ip string,
	mapOperations ebpf.ForwardingPlaneController,
	resourceManager *service.ResourceManager,
	dumper utils.Dumper,
	sdfNotifyC <-chan ebpf.SdfFlowNotification,
	profile PfcpProfile,
) (*PfcpConnection, error) {
	return NewPfcpConnectionFor(N4PFCPKeyName, addr, nodeId, n3Ip, n9Ip, mapOperations, resourceManager, dumper, sdfNotifyC, profile)
}

// NewPfcpConnectionFor binds the reference point to the listener, including
// passive listeners without any configured association connectors.
func NewPfcpConnectionFor(
	point string,
	addr string,
	nodeId string,
	n3Ip string,
	n9Ip string,
	mapOperations ebpf.ForwardingPlaneController,
	resourceManager *service.ResourceManager,
	dumper utils.Dumper,
	sdfNotifyC <-chan ebpf.SdfFlowNotification,
	profile PfcpProfile,
) (*PfcpConnection, error) {
	switch point {
	case N4PFCPKeyName, SxaPFCPKeyName, SxbPFCPKeyName:
	default:
		return nil, fmt.Errorf("unknown PFCP reference point %q", point)
	}
	if err := config.Conf.ValidatePFCP(); err != nil {
		return nil, err
	}
	allowedPeers, err := config.Conf.PFCPPeerPrefixes()
	if err != nil {
		return nil, err
	}
	bindings, err := config.Conf.PFCPPeerBindings()
	if err != nil {
		return nil, err
	}
	if err := validateLocalNodeID(profile, nodeId); err != nil {
		return nil, err
	}
	if resourceManager == nil {
		return nil, fmt.Errorf("a shared UPF resource manager is required")
	}
	if config.Conf.MaxSessions > 0 {
		if err := resourceManager.SetSessionCapacity(config.Conf.MaxSessions); err != nil {
			return nil, fmt.Errorf("configure session admission: %w", err)
		}
	}
	allowOffLoopback := len(allowedPeers) > 0 || config.Conf.PfcpAllowAnyPeer
	udpAddr, err := config.ResolvePFCPListener(addr, allowOffLoopback)
	if err != nil {
		log.Warn().Msgf("Can't resolve UDP address: %s", err.Error())
		return nil, err
	}

	n3Addr := net.ParseIP(n3Ip)
	if n3Addr == nil {
		return nil, fmt.Errorf("failed to parse N3 IP address: %s", n3Ip)
	}

	n9Addr := net.ParseIP(n9Ip)
	if n9Addr == nil {
		return nil, fmt.Errorf("failed to parse N9 IP address: %s", n9Ip)
	}

	log.Info().Msgf("Starting PFCP connection: %v with Node ID: %v, N3 address: %v, N9 address: %v", udpAddr, nodeId, n3Addr, n9Addr)

	// TS 29.244 V20.2.0 table 8.2.25-1: DDND (Sxa), DLBD and
	// DBDM (Sxa/N4), and UDBC (Sxb/Sxc/N4). BUCP, DDDS and EDBNC
	// are not implemented.
	featuresOctets := []uint8{0x06, 0x04, 0x40, 0, 0, 0, 0, 0x02} // BUNDL: IE octet 7 (payload byte 2), TS 29.244 V20.2.0 table 8.2.25-1
	// TS 29.244 V20.2.0 table 8.2.25-1: EMPU is payload byte 1, bit 1.
	featuresOctets[1] |= 1
	// TS 29.244 V20.2.0 clauses 5.18.1/8.2.25: Enhanced Association Release.
	featuresOctets[1] |= 0x80
	// TS 29.244 V20.2.0 clause 5.5.1: EPC and 5GC require UP allocation.
	featuresOctets[0] = setBit(featuresOctets[0], 4)
	if config.Conf.FeatureUEIP {
		featuresOctets[2] = setBit(featuresOctets[2], 2)
	}

	validator, err := NewNeValidator(config.Conf.AllowedApns, config.Conf.DeniedApns)
	if err != nil {
		return nil, fmt.Errorf("failed to init network instance validator: %s", err.Error())
	}

	udpConn, err := listenPFCP(udpAddr)
	if err != nil {
		log.Warn().Msgf("Can't listen UDP address: %s", err.Error())
		return nil, err
	}

	pccRule, pccRulesNameLinkURRID := buildPCCRuleMap()

	return &PfcpConnection{
		referencePoint:           point,
		udpConn:                  udpConn,
		peerBindings:             bindings,
		done:                     make(chan struct{}),
		failures:                 make(chan error, 1),
		pfcpHandlerMap:           pfcpHandlers,
		NodeAssociations:         map[string]*NodeAssociation{},
		nodeId:                   nodeId,
		nodeAddrV4:               udpConn.LocalAddr().(*net.UDPAddr).AddrPort(),
		n3Address:                n3Addr,
		n9Address:                n9Addr,
		mapOperations:            mapOperations,
		RecoveryTimestamp:        resourceManager.RecoveryTimestamp,
		featuresOctets:           featuresOctets,
		ResourceManager:          resourceManager,
		sdfNotifyC:               sdfNotifyC,
		nodes:                    []AssociationConnector{},
		neValidator:              validator,
		tracingStorage:           tracing.NewSimpleTraceRecordStorage(),
		dumper:                   dumper,
		PCCRules:                 pccRule,
		PCCRulesNameLinkURRID:    pccRulesNameLinkURRID,
		profile:                  profile,
		inactivityReleaseTimeout: time.Duration(config.Conf.InactivityReleaseTimeout) * time.Second,
		localReleaseLimit:        config.Conf.LocalReleaseMemoryReserve(),
		requestTimeout:           defaultDuration(config.Conf.PfcpRequestTimeout, 5), requestRetries: config.Conf.PfcpRequestRetries,
		responseRetention: defaultDuration(config.Conf.PfcpResponseRetention, 60), maxReplayEntries: config.Conf.PfcpMaxReplayEntries, maxOriginatedRequests: config.Conf.PfcpMaxOriginatedRequests, replayMemoryMiB: config.Conf.PfcpReplayMemoryMiB, maxAssociations: config.Conf.PfcpMaxAssociations, allowedPeers: allowedPeers, allowOffLoopback: allowOffLoopback, heartbeatGrace: time.Duration(config.Conf.HeartbeatFailureGrace) * time.Second,
		heartbeatTimeout: time.Duration(config.Conf.HeartbeatTimeout) * time.Second, heartbeatRetries: config.Conf.HeartbeatRetries,
		heartbeatEvery: time.Duration(config.Conf.HeartbeatInterval) * time.Second,
		setupEvery:     defaultDuration(config.Conf.AssociationSetupTimeout, 5),
	}, nil
}

func (connection *PfcpConnection) Update(
	pfcpAddress string,
	pfcpNodeId string,
) error {
	return connection.updateEndpoint(pfcpAddress, pfcpNodeId, nil, nil)
}

// updateEndpoint prepares every fallible resource first. Under stateMu, commit
// persists the candidate before publishing it, so failure retains the socket,
// transactions, identity and connectors without a lossy rollback.
func (connection *PfcpConnection) updateEndpoint(pfcpAddress, pfcpNodeId string, nodes *[]AssociationConnector, commit func() error) error {
	if connection.isClosed() {
		return net.ErrClosed
	}
	if err := validateLocalNodeID(connection.profile, pfcpNodeId); err != nil {
		return err
	}
	udpAddr, err := config.ResolvePFCPListener(pfcpAddress, connection.allowOffLoopback)
	if err != nil {
		log.Warn().Msgf("Can't resolve UDP address: %s", err.Error())
		return err
	}

	var replacement *net.UDPConn
	if !samePFCPEndpoint(connection.socket().LocalAddr().(*net.UDPAddr), udpAddr) {
		replacement, err = listenPFCP(udpAddr)
		if err != nil {
			return fmt.Errorf("listen updated PFCP endpoint: %w", err)
		}
	}
	connection.stateMu.Lock()
	if connection.isClosed() {
		connection.stateMu.Unlock()
		if replacement != nil {
			_ = replacement.Close()
		}
		return net.ErrClosed
	}
	if commit != nil {
		if err := commit(); err != nil {
			connection.stateMu.Unlock()
			if replacement != nil {
				_ = replacement.Close()
			}
			return err
		}
	}
	if nodes != nil {
		connection.nodes = *nodes
		clear(connection.setupRetryAt)
	}

	var old *net.UDPConn
	if replacement != nil {
		// A retransmission may never migrate to another local endpoint (clause 6.4).
		// Cancel old transactions instead of transmitting them from the new socket.
		connection.transport.mu.Lock()
		connection.socketMu.Lock()
		old = connection.udpConn
		connection.udpConn = replacement
		connection.socketGeneration++
		connection.socketMu.Unlock()
		for _, req := range connection.transport.pending {
			connection.completeRequestLocked(req, requestResult{outcome: requestCanceled, err: net.ErrClosed})
		}
		clear(connection.transport.pending)
		connection.transport.clearResponses()
		connection.transport.pendingBytes = 0
		connection.transport.mu.Unlock()
		connection.nodeAddrV4 = replacement.LocalAddr().(*net.UDPAddr).AddrPort()
		for _, assoc := range connection.NodeAssociations {
			assoc.heartbeatInFlight = false
			assoc.failedAt = time.Time{}
		}
	}
	connection.nodeId = pfcpNodeId
	connection.stateMu.Unlock()
	if old != nil {
		if err := old.Close(); err != nil {
			log.Warn().Err(err).Msg("close previous PFCP endpoint")
		}
	}

	return nil
}

func (connection *PfcpConnection) GetLocalAddr() string {
	return connection.socket().LocalAddr().String()
}

func (connection *PfcpConnection) UpdateN3Address(n3addr net.IP) {
	connection.stateMu.Lock()
	defer connection.stateMu.Unlock()
	connection.n3Address = append(net.IP(nil), n3addr...)
}

func (connection *PfcpConnection) UpdateN9Address(n9addr net.IP) {
	connection.stateMu.Lock()
	defer connection.stateMu.Unlock()
	connection.n9Address = append(net.IP(nil), n9addr...)
}

func (connection *PfcpConnection) GetN3Addr() string {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	return connection.n3Address.String()
}

func (connection *PfcpConnection) GetN9Addr() string {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	return connection.n9Address.String()
}

func (connection *PfcpConnection) GetMapOperations() ebpf.ForwardingPlaneController {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	return connection.mapOperations
}

func (connection *PfcpConnection) GetResourceManager() *service.ResourceManager {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	return connection.ResourceManager
}

func (connection *PfcpConnection) GetDumper() utils.Dumper {
	return connection.dumper
}

// GetAssociation requires stateMu. Identity lookup takes precedence; an address
// resolves only when it belongs to exactly one association (heartbeats carry no
// Node ID). Sessions always resolve through their local SEID instead.
func (connection *PfcpConnection) GetAssociation(identity string) *NodeAssociation {
	if assoc := connection.associationByID(identity); assoc != nil {
		return assoc
	}
	var match *NodeAssociation
	// TS 29.244 V20.2.0 clause 6.2.6.3: a matching UP-initiated Setup
	// Response can confirm another address without replacing the association.
	if nodeID := connection.connectorNodes[identity]; nodeID != "" {
		match = connection.NodeAssociations[nodeID]
	}
	for assoc := range connection.addressIndex[identity] {
		if connection.NodeAssociations[assoc.ID] != assoc {
			continue
		}
		if match != nil && match != assoc {
			return nil
		}
		match = assoc
	}
	// Node associations constructed directly by embedders may have no Setup
	// source. This bounded lookup never walks session state.
	if match == nil {
		for _, assoc := range connection.NodeAssociations {
			if assoc.Addr == identity || assoc.setupSource == identity {
				if match != nil {
					return nil
				}
				match = assoc
			}
		}
	}
	return match
}

func (connection *PfcpConnection) ValidateNetworkInstance(networkInstance string) bool {
	return connection.neValidator.Validate(networkInstance)
}

func buildPCCRuleMap() (map[string]PCCInfo, map[uint32][]string) {
	pccRules := make(map[string]PCCInfo)
	pccRulesURRLinks := make(map[uint32][]string)

	for i := range config.PCCConf.PccRules {
		sdfFilter, err := ParseSdfFilter(config.PCCConf.PccRules[i].SdfFilter)
		if err != nil {
			log.Error().Msgf("Error parsing SDF filter: %s", err.Error())

			continue
		}

		pccRulesURRLinks[config.PCCConf.PccRules[i].Urr.Urrid] = append(
			pccRulesURRLinks[config.PCCConf.PccRules[i].Urr.Urrid],
			config.PCCConf.PccRules[i].PccName,
		)

		pccRules[config.PCCConf.PccRules[i].PccName] = PCCInfo{
			PCCName:      config.PCCConf.PccRules[i].PccName,
			Notify:       config.PCCConf.PccRules[i].Notify,
			SDFFilter:    sdfFilter,
			RawSDFFilter: config.PCCConf.PccRules[i].SdfFilter,
			FAR: ebpf.FarInfo{
				Action:              config.PCCConf.PccRules[i].Far.Action,
				OuterHeaderCreation: config.PCCConf.PccRules[i].Far.OuterHeaderCreation,
				Teid:                config.PCCConf.PccRules[i].Far.Teid,
				RemoteIP:            config.PCCConf.PccRules[i].Far.RemoteIP,
				Dscp:                uint8(config.PCCConf.PccRules[i].Far.TransportLevelMarking>>8) & 0xfc,
				DscpPresent:         config.PCCConf.PccRules[i].Far.TransportLevelMarking != 0,
			},
			QER: ebpf.QerInfo{
				GateStatusDL: 0,
				GateStatusUL: 0,
				Qfi:          config.PCCConf.PccRules[i].Qer.Qfi,
				MaxBitrateDL: uint64(config.PCCConf.PccRules[i].Qer.MaxBitrateDl),
				MaxBitrateUL: uint64(config.PCCConf.PccRules[i].Qer.MaxBitrateUl),
			},
		}
	}

	log.Info().Msgf("loaded pcc rules map %+v", config.PCCConf.PccRules)
	log.Info().Msgf("create pcc rules map %+v", pccRules)

	return pccRules, pccRulesURRLinks
}

func (connection *PfcpConnection) SetRemoteNodes(nodes []AssociationConnector) {
	connection.stateMu.Lock()
	defer connection.stateMu.Unlock()
	connection.nodes = append([]AssociationConnector(nil), nodes...)
	clear(connection.setupRetryAt)
}

func (connection *PfcpConnection) SendAssociationReleaseRequest() *AssociationRelease {
	release, _ := connection.SendAssociationReleaseRequestContext(context.Background())
	return release
}

// SendAssociationReleaseRequestContext owns initiation and the initial writes.
// Cancellation leaves committed requests with the reliable delivery loop.
func (connection *PfcpConnection) SendAssociationReleaseRequestContext(ctx context.Context) (*AssociationRelease, error) {
	if err := lockForRelease(ctx, connection.stateMu.TryLock); err != nil {
		return nil, err
	}
	if err := lockForRelease(ctx, connection.transport.mu.TryLock); err != nil {
		connection.stateMu.Unlock()
		return nil, err
	}
	connection.releasing = true
	release := &AssociationRelease{conn: connection}
	connection.release = release
	for _, assoc := range connection.NodeAssociations {
		release.associations = append(release.associations, assoc)
	}
	// Do not create new UP-initiated associations while releasing this connection.
	for seq, req := range connection.transport.pending {
		if req.typ == message.MsgTypeAssociationSetupRequest {
			connection.completeRequestLocked(req, requestResult{outcome: requestCanceled, err: errors.New("PFCP connection releasing")})
			connection.transport.deletePending(seq)
		}
	}

	var outgoing []*admittedRequest
	now := time.Now()
	for _, assoc := range connection.NodeAssociations {
		if ctx.Err() != nil {
			break
		}
		request, err := connection.prepareReleaseUnderLocks(assoc, now, true)
		if err != nil {
			log.Warn().Err(err).Str("node", assoc.ID).Msg("Start bounded association release procedure")
		}
		if request != nil {
			outgoing = append(outgoing, request)
		}
	}
	if len(connection.NodeAssociations) == 0 {
		connection.releasing = false
	}
	connection.transport.mu.Unlock()
	connection.stateMu.Unlock()
	for _, req := range outgoing {
		err := connection.sendEncodedContext(ctx, req.wire, req.typ, req.peer, req.trace, req.socket)
		interrupted := err != nil && ctx.Err() != nil
		if interrupted {
			req.finished <- time.Time{}
		} else {
			req.finished <- time.Now()
		}
		if err != nil && !interrupted {
			log.Warn().Err(err).Msg("Send release indication failed, reliable delivery retains it")
		}
	}
	return release, ctx.Err()
}

func (connection *PfcpConnection) Run() {
	go connection.runInactivity()
	ticker := connection.associationTicker()
	defer ticker.Stop()
	reportTicker := time.NewTicker(5 * time.Second)
	defer reportTicker.Stop()
	// A reassembled UDP payload can exceed the link MTU. Reading the maximum
	// non-jumbo UDP size avoids silently truncating valid PFCP messages.
	buf := make([]byte, 65535)
	var nextDownlinkService time.Time
	for {
		select {
		case <-connection.done:
			return
		case err := <-connection.ruleFailureChannel():
			connection.stateMu.Lock()
			connection.terminalError = err
			if connection.failures != nil {
				select {
				case connection.failures <- err:
				default:
				}
			}
			connection.stateMu.Unlock()
			return
		case <-ticker.C:
			connection.RefreshAssociations()
		case <-reportTicker.C:
			connection.SendReports()
		case notification, ok := <-connection.sdfNotifyC:
			if ok {
				connection.handleSDFNotification(notification)
			} else {
				connection.sdfNotifyC = nil
			}
		default:
		}
		connection.serviceTransactions(time.Now())
		connection.serviceLocalSessionReleases()
		now := time.Now()
		if !now.Before(nextDownlinkService) {
			connection.serviceDownlinkNotifications(now)
			nextDownlinkService = time.Now().Add(20 * time.Millisecond)
		}
		connection.serviceHeartbeats(time.Now())
		ctx := connection.receiveContext()
		socket := ctx.socket
		_ = socket.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, addr, err := socket.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-connection.done:
				return
			default:
			}
			var networkError net.Error
			if errors.As(err, &networkError) && networkError.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				continue
			}
			log.Warn().Err(err).Msg("Error reading PFCP socket")
			continue
		}
		connection.handleDatagram(buf[:n], addr, ctx)
	}
}

func (connection *PfcpConnection) socket() *net.UDPConn {
	connection.socketMu.RLock()
	defer connection.socketMu.RUnlock()
	return connection.udpConn
}
func (connection *PfcpConnection) isClosed() bool {
	select {
	case <-connection.done:
		return true
	default:
		return false
	}
}
func (connection *PfcpConnection) Close() {
	connection.closeOnce.Do(func() {
		connection.stateMu.Lock()
		if connection.done != nil {
			close(connection.done)
		}
		if connection.AssociationSetupTicker != nil {
			connection.AssociationSetupTicker.Stop()
		}
		socket := connection.socket()
		connection.transport.mu.Lock()
		for _, req := range connection.transport.pending {
			connection.completeRequestLocked(req, requestResult{outcome: requestCanceled, err: net.ErrClosed})
		}
		clear(connection.transport.pending)
		connection.transport.clearResponses()
		connection.transport.pendingBytes = 0
		connection.transport.mu.Unlock()
		markerSender := connection.endMarkers
		connection.stateMu.Unlock()
		connection.closeLocalSessionReleases()
		if markerSender != nil {
			markerSender.close()
		}
		_ = socket.Close()
		connection.cleanupBeforeClose()
	})
}

func (connection *PfcpConnection) Receive(b []byte) (int, *net.UDPAddr, error) {
	return connection.socket().ReadFromUDP(b)
}

func (connection *PfcpConnection) Handle(b []byte, addr *net.UDPAddr) {
	connection.handleDatagram(b, addr, connection.receiveContext())
}

func (connection *PfcpConnection) handleDatagram(b []byte, addr *net.UDPAddr, ctx RequestContext) {
	if connection.isClosed() || addr == nil || len(b) > 65535 || !connection.admitPeer(addr.IP) {
		return
	}

	if err := connection.pfcpHandlerMap.Handle(connection, b, addr, ctx); err != nil {
		var failures message.DatagramErrors
		if errors.As(err, &failures) {
			// Share one warning per second across all peers on this socket.
			next := connection.nextParseWarning.Load()
			now := time.Now()
			if now.UnixNano() >= next && connection.nextParseWarning.CompareAndSwap(next, now.Add(time.Second).UnixNano()) {
				log.Warn().Err(err).Str("peer", addr.String()).Msg("Invalid PFCP datagram")
			}
			return
		}
		log.Warn().Msgf("Error handling PFCP message: %s", err.Error())
	}
}

func (connection *PfcpConnection) Send(b []byte, addr *net.UDPAddr) (int, error) {
	connection.writeMu.Lock()
	defer connection.writeMu.Unlock()
	return connection.socket().WriteTo(b, addr)
}

func (connection *PfcpConnection) SendMessage(msg message.Message, addr *net.UDPAddr) error {
	return connection.SendMessageWithTrace(msg, addr, false)
}

func IsMessageTraceable(msgType uint8) bool {
	switch msgType {
	case message.MsgTypeHeartbeatRequest,
		message.MsgTypeHeartbeatResponse:
		if !config.Conf.TraceHeartbeat {
			return false
		}
	case message.MsgTypeAssociationSetupRequest,
		message.MsgTypeAssociationSetupResponse,
		message.MsgTypeAssociationUpdateRequest,
		message.MsgTypeAssociationUpdateResponse,
		message.MsgTypeAssociationReleaseRequest,
		message.MsgTypeAssociationReleaseResponse,
		message.MsgTypeVersionNotSupportedResponse:
		if !config.Conf.TraceAssociation {
			return false
		}
	}

	return true
}

func (connection *PfcpConnection) SendMessageWithTrace(msg message.Message, addr *net.UDPAddr, trace bool) error {
	err := connection.sendMessageWithTrace(msg, addr, trace)
	var encode *ie.EncodeError
	if errors.As(err, &encode) && !msg.IsRequest() {
		// TS 29.244 V20.2.0 clause 8.2.1: an unencodable response is a system failure.
		log.Error().Err(err).Str("peer", addr.String()).Str("message", msg.MessageTypeName()).Msg("Cannot encode PFCP response")
		fallback := connection.errorResponse(msg.MessageType(), msg.SEID(), msg.Sequence(), ie.CauseSystemFailure, nil)
		if fallback != nil {
			return errors.Join(err, connection.sendMessageWithTrace(fallback, addr, trace))
		}
	}
	return err
}

func (connection *PfcpConnection) sendMessageWithTrace(msg message.Message, addr *net.UDPAddr, trace bool) error {
	var responseBytes []byte
	var err error
	ctx := connection.receiveContext()
	socket := ctx.socket
	if msg.IsRequest() {
		responseBytes, err = connection.prepareRequest(msg, addr, trace, socket)
	} else {
		responseBytes = make([]byte, msg.MarshalLen())
		err = msg.MarshalTo(responseBytes)
	}
	if err != nil {
		return err
	}
	if !msg.IsRequest() {
		ctx.peer = addr.AddrPort()
		return connection.sendResponse(ctx, responseBytes, msg.MessageType(), trace)
	}
	return connection.sendEncodedAtSocket(responseBytes, msg.MessageType(), addr, trace, socket)
}

func (connection *PfcpConnection) sendEncoded(wire []byte, typ uint8, addr *net.UDPAddr, trace bool) error {
	return connection.sendEncodedAtSocket(wire, typ, addr, trace, connection.socket())
}
func (connection *PfcpConnection) sendEncodedAtSocket(wire []byte, typ uint8, addr *net.UDPAddr, trace bool, socket *net.UDPConn) error {
	ctx := context.Background()
	if typ == message.MsgTypeAssociationUpdateRequest || typ == message.MsgTypeSessionReportRequest {
		// A retry or a maintenance pass must also yield the receive loop.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
	}
	return connection.sendEncodedContext(ctx, wire, typ, addr, trace, socket)
}

func (connection *PfcpConnection) sendEncodedContext(ctx context.Context, wire []byte, typ uint8, addr *net.UDPAddr, trace bool, socket *net.UDPConn) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if trace && IsMessageTraceable(typ) {
		connection.traceMessageContext(ctx, wire, addr, socket.LocalAddr().(*net.UDPAddr).AddrPort(), false)
	}
	if ctx.Done() == nil {
		connection.writeMu.Lock()
	} else if err := lockForRelease(ctx, connection.writeMu.TryLock); err != nil {
		return err
	}
	defer connection.writeMu.Unlock()
	if ctx.Done() != nil {
		// A socket deadline also interrupts a write already in the network
		// poller. Join the callback before restoring the shared socket.
		expired := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = socket.SetWriteDeadline(time.Now())
			close(expired)
		})
		defer func() {
			if !stop() {
				<-expired
				_ = socket.SetWriteDeadline(time.Time{})
			}
		}()
	}
	if _, err := socket.WriteToUDP(wire, addr); err != nil {
		return err
	}
	// Message names come from the finite codec type catalogue, never peer values.
	PfcpMessageTx.WithLabelValues(message.MessageTypeName(typ)).Inc()
	return nil
}

func (connection *PfcpConnection) TraceMessage(b []byte, addr *net.UDPAddr, rx bool) {
	connection.stateMu.RLock()
	local := connection.nodeAddrV4
	connection.stateMu.RUnlock()
	connection.traceMessageAtLocal(b, addr, local, rx)
}

func (connection *PfcpConnection) traceMessageAtLocal(b []byte, addr *net.UDPAddr, local netip.AddrPort, rx bool) {
	connection.traceMessageContext(context.Background(), b, addr, local, rx)
}

func (connection *PfcpConnection) traceMessageContext(ctx context.Context, b []byte, addr *net.UDPAddr, local netip.AddrPort, rx bool) {
	if connection.dumper == nil || addr == nil {
		return
	}
	peer := addr.AddrPort()
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	if local.Addr().IsUnspecified() {
		// ReadFromUDP/WriteToUDP do not expose a wildcard socket's chosen
		// local datagram address. Record the matching-family unspecified
		// address; do not substitute a Node ID or guessed interface address.
		ip := netip.IPv6Unspecified()
		if peer.Addr().Is4() {
			ip = netip.IPv4Unspecified()
		}
		local = netip.AddrPortFrom(ip, local.Port())
	}
	if rx {
		connection.dumper.DumpRawIn(peer, local, b)
	} else {
		connection.dumper.DumpRawOutContext(ctx, peer, local, b)
	}
}

func (connection *PfcpConnection) RefreshAssociations() {
	connection.stateMu.RLock()
	nodes := append([]AssociationConnector(nil), connection.nodes...)
	connection.stateMu.RUnlock()
	for _, node := range nodes {
		connection.stateMu.RLock()
		exists := connection.ResourceManager.ShuttingDown() || connection.releasing || connection.associationByID(connection.connectorNodes[node.getAddress()]) != nil || time.Now().Before(connection.setupRetryAt[node.getAddress()])
		connection.stateMu.RUnlock()
		if !exists && !connection.hasOutstanding(message.MsgTypeAssociationSetupRequest, node.getAddress()) {
			node.sendAssociationSetupRequest(connection)
		}
	}
}

func (connection *PfcpConnection) DeleteAllAssociations() {
	connection.stateMu.Lock()
	defer connection.stateMu.Unlock()
	for _, assoc := range connection.NodeAssociations {
		connection.deleteAssociation(assoc.ID)
	}
}

// DeleteAssociation removes an association and its session resources atomically
// with respect to PFCP processing and external snapshots.
func (connection *PfcpConnection) DeleteAssociation(addr string) {
	connection.stateMu.Lock()
	defer connection.stateMu.Unlock()
	connection.deleteAssociation(addr)
}
func (connection *PfcpConnection) deleteAssociation(addr string) {
	if assoc := connection.GetAssociation(addr); assoc != nil {
		connection.beginAssociationCleanupLocked(assoc, time.Now())
	}
}

// DeleteSession removes a session through the same quiesced map journal as
// PFCP deletion. The caller holds stateMu and retains ownership on failure.
// TS 29.244 V20.2.0 clauses 6.2.8.3 and 6.3.4.
func (connection *PfcpConnection) DeleteSession(session *Session) (err error) {
	_, err = connection.deleteSessionWithUsage(session)
	return err
}

type deletedSessionUsage struct {
	detachedUsage
	ready <-chan error
}

func (connection *PfcpConnection) deleteSessionWithUsage(session *Session) (_ *deletedSessionUsage, err error) {
	draft := cloneSession(session)
	start, finish := connection.prepareSessionMutation(draft, deleteSessionMutation, true)
	defer func() { err = errors.Join(err, finish(false)) }()
	pool := NewOperationPool()
	pool.Before = start
	usage := &deletedSessionUsage{}
	context := NewPDRCreationContext(draft, connection.sessionResources())
	if err = processDeletionRequestRules(connection, log.Logger, pool, context, draft, &usage.detachedUsage); err != nil {
		return nil, err
	}
	if draft.buffers != nil {
		connection.stagePacketBuffering(draft.buffers.owner.binding.association, session, draft, deleteSessionMutation, false)
	}
	if err = pool.Commit(); err != nil {
		return nil, err
	}
	connection.ReleaseResources(session.LocalSEID)
	err = finish(true)
	usage.ready = connection.responseWait
	connection.responseWait = nil
	return usage, err
}

func (connection *PfcpConnection) GetSessionCount() int {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	count := 0
	for _, assoc := range connection.NodeAssociations {
		count += len(assoc.Sessions)
	}
	return count
}

func (connection *PfcpConnection) GetAssiciationCount() int {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	return len(connection.NodeAssociations)
}

func (connection *PfcpConnection) ReleaseResources(seID uint64) {
	resources := connection.sessionResources()
	if resources == nil {
		return
	}

	if resources.IPAM != nil {
		resources.IPAM.ReleaseIP(seID)
	}

	if resources.FTEIDM != nil {
		resources.FTEIDM.ReleaseTEID(seID)
	}
}

func (connection *PfcpConnection) SendReports() {
	connection.stateMu.Lock()
	type admittedReport struct {
		wire   []byte
		peer   *net.UDPAddr
		socket *net.UDPConn
		trace  bool
	}
	var admitted []admittedReport
	defer func() {
		connection.stateMu.Unlock()
		for _, r := range admitted {
			if err := connection.sendEncodedAtSocket(r.wire, message.MsgTypeSessionReportRequest, r.peer, r.trace, r.socket); err != nil {
				log.Warn().Err(err).Msg("Send admitted usage report; reliable delivery retains it")
			}
		}
	}()

	for _, association := range connection.NodeAssociations {
		if association.cleaning {
			continue
		}
		for seid, session := range association.Sessions {
			for urrid, urr := range session.URRs {

				newReport, err := connection.mapOperations.GetUrr(urr.GlobalId)
				if err != nil {
					continue
				}

				uplink := newReport.UplinkVolume - urr.UrrInfo.UplinkVolume + urr.UnreportedUplink
				downlink := newReport.DownlinkVolume - urr.UrrInfo.DownlinkVolume + urr.UnreportedDownlink

				// TS 29.244 V20.2.0 clause 5.2.2.3.1: every VOLTH report
				// starts another window using the provisioned threshold. Failed
				// delivery restores the admitted octets (clause 6.3.5.2).
				if urr.UrrInfo.VolumeTrigger && urr.UrrInfo.VolumeThreshold > 0 && uplink+downlink >= urr.UrrInfo.VolumeThreshold {
					end := time.Now()
					report := message.NewSessionReportRequest(session.RemoteSEID, 0, buildSessionReportUsageIEs(connection.profile, urrid, urr.ReportSeqNumber, uplink, downlink, urr.measurementStart(), end)...)
					peer := session.reportPeer(connection)
					if peer == nil {
						continue
					}
					socket := connection.socket()
					entity := association.sessionEntities[seid]
					if entity == "" {
						entity = association.Addr
					}
					wire, err := connection.prepareRequestContext(report, peer, session.IsSessionTraced(), socket, entity, association, seid)
					if err != nil {
						log.Warn().Err(err).Uint64("session", seid).Uint32("urr", urrid).Msg("Retain unreported usage until report admission succeeds")
						continue
					}
					connection.bindReportUsageLocked(report, association, seid)
					urr.UnreportedUplink, urr.UnreportedDownlink = 0, 0
					urr.windowStart, urr.unreportedStart = end, time.Time{}
					admitted = append(admitted, admittedReport{wire, peer, socket, session.IsSessionTraced()})
					urr.ReportSeqNumber++
					urr.UrrInfo.UplinkVolume = newReport.UplinkVolume
					urr.UrrInfo.DownlinkVolume = newReport.DownlinkVolume
					session.URRs[urrid] = urr
				}

			}

		}

	}
}

// SDF events are diagnostics. Unsupported application/start-of-traffic URRs
// are rejected when provisioned; a tuple match must not fabricate Usage Reports.
func (connection *PfcpConnection) handleSDFNotification(notification ebpf.SdfFlowNotification) {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	for _, association := range connection.NodeAssociations {
		session := association.Sessions[notification.SessionID]
		if session == nil {
			continue
		}
		if _, exists := session.PDRs[notification.PDRID]; exists {
			log.Debug().Uint64("session", notification.SessionID).Uint32("pdr", notification.PDRID).Msg("SDF matched")
		}
		return
	}
}

func (connection *PfcpConnection) ReleaseSessionByID(seid uint64) (SessionReleaseResult, error) {
	result, err := connection.ReleaseSessionByIDContext(context.Background(), seid)
	if err == nil {
		connection.serviceLocalSessionReleases()
	}
	return result, err
}

// ReleaseSessionByIDContext commits the deletion and leaves final report
// delivery to Run. A disconnected HTTP client cannot cancel committed usage.
func (connection *PfcpConnection) ReleaseSessionByIDContext(ctx context.Context, seid uint64) (SessionReleaseResult, error) {
	return connection.releaseMatchingSession(ctx, func() uint64 { return seid })
}

// Keep selection and deletion under the same lock. The report sender runs
// after unlocking and owns only the detached release binding.
func (connection *PfcpConnection) releaseMatchingSession(ctx context.Context, selectSEID func() uint64) (SessionReleaseResult, error) {
	if err := lockForRelease(ctx, connection.stateMu.TryLock); err != nil {
		return SessionReleaseResult{}, err
	}
	defer connection.stateMu.Unlock()
	if connection.isClosed() {
		return SessionReleaseResult{}, net.ErrClosed
	}
	seid := selectSEID()
	if err := ctx.Err(); err != nil {
		return SessionReleaseResult{}, err
	}
	assoc := connection.sessionAssociation(seid)
	if seid == 0 || activeAssociation(assoc) == nil {
		return SessionReleaseResult{}, ErrSessionNotFound
	}
	return connection.beginLocalSessionReleaseLocked(assoc, assoc.Sessions[seid])
}

func (connection *PfcpConnection) ReleaseSessionByUserID(imsi, msisdn string) (SessionReleaseResult, error) {
	result, err := connection.ReleaseSessionByUserIDContext(context.Background(), imsi, msisdn)
	if err == nil {
		connection.serviceLocalSessionReleases()
	}
	return result, err
}

// ReleaseSessionByUserIDContext uses the same commit boundary as an ID deletion.
func (connection *PfcpConnection) ReleaseSessionByUserIDContext(ctx context.Context, imsi, msisdn string) (SessionReleaseResult, error) {
	return connection.releaseMatchingSession(ctx, func() uint64 {
		for _, assoc := range connection.NodeAssociations {
			if assoc.cleaning {
				continue
			}
			for id, session := range assoc.Sessions {
				if ctx.Err() != nil {
					return 0
				}
				if imsi != "" && session.IMSI == imsi || msisdn != "" && session.MSISDN == msisdn {
					return id
				}
			}
		}
		return 0
	})
}

func (connection *PfcpConnection) GetConnAddr() string {
	connection.stateMu.RLock()
	defer connection.stateMu.RUnlock()
	return connection.nodeAddrV4.String()
}

func (connection *PfcpConnection) GetAllTracingRecords() ([]tracing.TraceRecord, error) {
	return connection.tracingStorage.GetTraceRecords()
}

func (connection *PfcpConnection) GetTracingRecordByImsi(imsi string) (tracing.TraceRecord, error) {
	return connection.tracingStorage.GetTraceRecordByImsi(imsi)
}

func (connection *PfcpConnection) GetTracingRecordByMsisdn(msisdn string) (tracing.TraceRecord, error) {
	return connection.tracingStorage.GetTraceRecordByMsisdn(msisdn)
}

func (connection *PfcpConnection) NeedSessionTrace(imsi, msisdn string) bool {
	if imsi != "" {
		if _, err := connection.tracingStorage.GetTraceRecordByImsi(imsi); err == nil {
			return true
		}
	}

	if msisdn != "" {
		if _, err := connection.tracingStorage.GetTraceRecordByMsisdn(msisdn); err == nil {
			return true
		}
	}

	return false
}

func (connection *PfcpConnection) EnableTracingByImsi(imsi string) error {
	storage := connection.tracingStorage

	if err := storage.AddTraceRecordByImsi(imsi); err != nil {
		return fmt.Errorf("error adding tracing record: %w", err)
	}

	return nil
}

func (connection *PfcpConnection) EnableTracingByMsisdn(msisdn string) error {
	storage := connection.tracingStorage

	if err := storage.AddTraceRecordByMsisdn(msisdn); err != nil {
		return fmt.Errorf("error adding tracing record: %w", err)
	}

	return nil
}

func (connection *PfcpConnection) DisableTracing() ([]tracing.TraceRecord, error) {
	return connection.tracingStorage.DeleteTraceRecords()
}

func (connection *PfcpConnection) DisableTracingByImsi(imsi string) (tracing.TraceRecord, error) {
	storage := connection.tracingStorage

	if trace, err := storage.DeleteTraceRecordByImsi(imsi); err == nil {
		return trace, nil
	} else {
		return tracing.TraceRecord{}, fmt.Errorf("error deleting tracing record: %w", err)
	}
}

func (connection *PfcpConnection) DisableTracingByMsisdn(msisdn string) (tracing.TraceRecord, error) {
	storage := connection.tracingStorage

	if trace, err := storage.DeleteTraceRecordByMsisdn(msisdn); err == nil {
		return trace, nil
	} else {
		return tracing.TraceRecord{}, fmt.Errorf("error deleting tracing record: %w", err)
	}
}

func SendSessionReportUsage(conn *PfcpConnection, seid uint64, sequenceID uint32, associationAddr string,
	urrid uint32,
	reportSeq uint32,
	uplink uint64,
	downlink uint64,
	start time.Time,
	traced bool) {
	additionalIEs := buildSessionReportUsageIEs(conn.profile, urrid, reportSeq, uplink, downlink, start, time.Now())

	sessionReport := message.NewSessionReportRequest(seid, sequenceID, additionalIEs...)
	log.Debug().Msgf("Sent Session Report Request to: %s", associationAddr)
	if err := conn.sendAssociationRequest(sessionReport, associationAddr, traced, seid); err != nil {
		log.Info().Err(err).Msg("Failed to send Session Report Request")
	}

}

func SendSessionReportADC(conn *PfcpConnection, seid uint64, sequenceID uint32, associationAddr string,
	urrid uint32,
	reportSeq uint32,
	sdfFilter string,
	traced bool) {
	additionalIEs := buildSessionReportADCIEs(conn.profile, urrid, reportSeq, sdfFilter)

	sessionReport := message.NewSessionReportRequest(seid, sequenceID, additionalIEs...)
	log.Debug().Msgf("Sent Session Report Request to: %s", associationAddr)
	if err := conn.sendAssociationRequest(sessionReport, associationAddr, traced, seid); err != nil {
		log.Info().Err(err).Msg("Failed to send Session Report Request")
	}

}

func SendAssociationUpdate(
	conn *PfcpConnection,
	assoc *NodeAssociation,
	traced bool,
	release bool,
) error {
	if release {
		return conn.startAssociationRelease(assoc.ID, traced)
	}
	sequenceID := uint32(0)

	additionalIEs := []*ie.IE{
		conn.profile.NodeID(conn.localNodeID()), // its Node ID;
	}

	pfcpMsg := message.NewAssociationUpdateRequest(sequenceID, additionalIEs...)

	return conn.sendAssociationRequest(pfcpMsg, assoc.ID, traced, 0)

}

func SendDownlinkNotificationReport(
	conn *PfcpConnection,
	seid uint64,
	sequenceID uint32,
	associationAddr string,
	pdrID uint16,
	traced bool,
	vendorSpecificIEs ...*ie.IE,
) {
	additionalIEs := []*ie.IE{
		ie.NewReportType(ie.ReportTypeDLDR),
		ie.NewDownlinkDataReport(
			ie.NewPDRID(pdrID),
		),
	}

	additionalIEs = append(additionalIEs, vendorSpecificIEs...)

	sessionReport := message.NewSessionReportRequest(seid, sequenceID, additionalIEs...)
	log.Debug().Msgf("Sent DLDR Session Report Request to: %s", associationAddr)
	if err := conn.sendAssociationRequest(sessionReport, associationAddr, traced, seid); err != nil {
		log.Info().Err(err).Msg("Failed to send Session Report Request")
	}

}

// resolveConnector is the only DNS boundary for PFCP. Call it during
// connector preparation, before acquiring the edit or connection locks.
func resolveConnector(address string) (netip.AddrPort, error) {
	resolved, err := net.ResolveIPAddr("ip", address)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("failed to resolve remote node address %s: %w", address, err)
	}
	ip, ok := netip.AddrFromSlice(resolved.IP)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("empty PFCP remote node address %q", address)
	}
	return netip.AddrPortFrom(ip.Unmap().WithZone(resolved.Zone), 8805), nil
}

type DefaultAssociationConnector struct {
	endpoint netip.AddrPort
}

func NewDefaultAssociationConnector(address string) (*DefaultAssociationConnector, error) {
	endpoint, err := resolveConnector(address)
	if err != nil {
		return nil, err
	}

	return &DefaultAssociationConnector{
		endpoint: endpoint,
	}, nil
}

func (connector *DefaultAssociationConnector) getAddress() string {
	return connector.endpoint.Addr().String()
}

func (connector *DefaultAssociationConnector) sendAssociationSetupRequest(connection *PfcpConnection) {
	associationAddr := connector.getAddress()
	ies := buildDefaultSetupRequestIEs(connection.profile, connection.localNodeID(), connection.RecoveryTimestamp, connection.featuresOctets[:])
	AssociationSetupRequest := message.NewAssociationSetupRequest(0, ies...)
	log.Info().Msgf("Sent Default Association Setup Request to: %s", associationAddr)

	udpAddr := net.UDPAddrFromAddrPort(connector.endpoint)
	if err := connection.SendMessageWithTrace(AssociationSetupRequest, udpAddr, true); err != nil {
		log.Info().Msgf("Failed to send Association Setup Request: %s\n", err.Error())
	}
}

type SxaAssociationConnector struct {
	endpoint    netip.AddrPort
	s1uAddress  string
	s5s8Address string
}

func NewSxaAssociationConnector(address string, s1uAddress string, s5s8Address string) (*SxaAssociationConnector, error) {
	endpoint, err := resolveConnector(address)
	if err != nil {
		return nil, err
	}

	return &SxaAssociationConnector{
		endpoint:    endpoint,
		s1uAddress:  s1uAddress,
		s5s8Address: s5s8Address,
	}, nil
}

func (connector *SxaAssociationConnector) getAddress() string {
	return connector.endpoint.Addr().String()
}

func (connector *SxaAssociationConnector) sendAssociationSetupRequest(connection *PfcpConnection) {
	associationAddr := connector.getAddress()
	ies, err := buildSxaSetupRequestIEs(connection.profile, connection.localNodeID(), connection.RecoveryTimestamp, connector.s1uAddress, connector.s5s8Address, connection.featuresOctets)
	if err != nil {
		log.Error().Msgf("failed to build Sxa setup request IEs: %v", err)
		return
	}
	AssociationSetupRequest := message.NewAssociationSetupRequest(0, ies...)
	log.Info().Msgf("Sent Sxa Association Setup Request to: %s", associationAddr)

	udpAddr := net.UDPAddrFromAddrPort(connector.endpoint)
	if err := connection.SendMessageWithTrace(AssociationSetupRequest, udpAddr, true); err != nil {
		log.Info().Msgf("Failed to send Association Setup Request: %s\n", err.Error())
	}
}

type SxbAssociationConnector struct {
	endpoint  netip.AddrPort
	paAddress string
}

func NewSxbAssociationConnector(address string, paAddress string) (*SxbAssociationConnector, error) {
	endpoint, err := resolveConnector(address)
	if err != nil {
		return nil, err
	}

	return &SxbAssociationConnector{
		endpoint:  endpoint,
		paAddress: paAddress,
	}, nil
}

func (connector *SxbAssociationConnector) getAddress() string {
	return connector.endpoint.Addr().String()
}

func (connector *SxbAssociationConnector) sendAssociationSetupRequest(connection *PfcpConnection) {
	associationAddr := connector.getAddress()
	ies, err := buildSxbSetupRequestIEs(connection.profile, connection.localNodeID(), connection.RecoveryTimestamp, connector.paAddress, connection.featuresOctets)
	if err != nil {
		log.Error().Msgf("failed to build Sxb setup request IEs: %v", err)
		return
	}
	AssociationSetupRequest := message.NewAssociationSetupRequest(0, ies...)
	log.Info().Msgf("Sent Sxb Association Setup Request to: %s", associationAddr)

	udpAddr := net.UDPAddrFromAddrPort(connector.endpoint)
	if err := connection.SendMessageWithTrace(AssociationSetupRequest, udpAddr, true); err != nil {
		log.Info().Msgf("Failed to send Association Setup Request: %s\n", err.Error())
	}
}

type NeValidator struct {
	reAllowed *regexp.Regexp
	reDenied  *regexp.Regexp
}

func NewNeValidator(allowed string, denied string) (*NeValidator, error) {

	reAllowed, err := regexp.Compile(allowed)
	if err != nil {
		return nil, fmt.Errorf("network instance validator allowed pattern is invalid: %w", err)
	}

	reDenied, err := regexp.Compile(denied)
	if err != nil {
		return nil, fmt.Errorf("network instance validator denied pattern is invalid: %w", err)
	}

	return &NeValidator{reAllowed: reAllowed, reDenied: reDenied}, nil
}

func (v *NeValidator) IsNeAllowed(networkInstance string) bool {
	return len(v.reAllowed.String()) == 0 || v.reAllowed.MatchString(networkInstance)
}

func (v *NeValidator) IsNeDenied(networkInstance string) bool {
	return len(v.reDenied.String()) > 0 && v.reDenied.MatchString(networkInstance)
}

func (v *NeValidator) Validate(networkInstance string) bool {
	return v.IsNeAllowed(networkInstance) && !v.IsNeDenied(networkInstance)
}
