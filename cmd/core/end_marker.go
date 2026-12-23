package core

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
)

const maxPendingEndMarkers = 1024

var endMarkerFailures = promauto.NewCounter(prometheus.CounterOpts{
	Name: "upf_gtp_end_marker_failures_total", Help: "End Markers canceled or not transmitted after a committed path switch",
})

type endMarker struct {
	source, destination net.IP
	teid                uint32
	qfi                 uint8
	withQFI             bool
	dscp                uint8
}
type endMarkerSender struct {
	mu         sync.Mutex
	closed     bool
	send       func(endMarker) error
	slots      chan struct{}
	jobs       chan *endMarkerBatch
	stop, done chan struct{}
}
type endMarkerBatch struct {
	sender  *endMarkerSender
	packets []endMarker
	once    sync.Once
}

func newEndMarkerSender() *endMarkerSender {
	s := &endMarkerSender{slots: make(chan struct{}, maxPendingEndMarkers), jobs: make(chan *endMarkerBatch, maxPendingEndMarkers), stop: make(chan struct{}), done: make(chan struct{}), send: sendEndMarker}
	go s.run()
	return s
}
func (s *endMarkerSender) reserve(packets []endMarker) (*endMarkerBatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	b := &endMarkerBatch{sender: s}
	for _, packet := range packets {
		select {
		case s.slots <- struct{}{}:
			b.packets = append(b.packets, packet)
		default:
			b.release()
			return nil, ebpf.ErrRuleCapacity
		}
	}
	return b, nil
}
func (b *endMarkerBatch) release() {
	b.once.Do(func() {
		for range b.packets {
			<-b.sender.slots
		}
	})
}
func (b *endMarkerBatch) submit() error {
	s := b.sender
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		endMarkerFailures.Add(float64(len(b.packets)))
		b.release()
		return nil
	}
	// Each job owns at least one reserved slot, so this bounded send cannot block.
	s.jobs <- b
	return nil
}
func (s *endMarkerSender) run() {
	defer func() {
		for {
			select {
			case b := <-s.jobs:
				endMarkerFailures.Add(float64(len(b.packets)))
				b.release()
			default:
				close(s.done)
				return
			}
		}
	}()
	for {
		select {
		case <-s.stop:
			return
		case b := <-s.jobs:
			for index, packet := range b.packets {
				select {
				case <-s.stop:
					endMarkerFailures.Add(float64(len(b.packets) - index))
					b.release()
					return
				default:
				}
				if err := s.send(packet); err != nil {
					endMarkerFailures.Inc()
					log.Warn().Err(err).Uint32("teid", packet.teid).Msg("Send End Marker after path switch")
				}
			}
			b.release()
		}
	}
}
func (s *endMarkerSender) close() {
	s.mu.Lock()
	s.closed = true
	close(s.stop)
	s.mu.Unlock()
	<-s.done
}

// TS 29.281 V19.2.0 clauses 4.4.2.6, 4.4.3.6 and 7.3.2:
// use the old tunnel's addresses/ports and TEID, with no T-PDU or Private IE.
// A 5GS handover forwarding tunnel includes its selected mapped QFI.
func sendEndMarker(packet endMarker) error {
	network, level, option := "udp4", syscall.IPPROTO_IP, syscall.IP_TOS
	if packet.destination.To4() == nil {
		network, level, option = "udp6", syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS
	}
	// TS 29.244 V20.2.0 §5.4.13. An originated marker uses the
	// old FAR's DSCP. There is no arriving ECN field to propagate.
	listen := net.ListenConfig{Control: func(network, address string, raw syscall.RawConn) error {
		if err := reuseGTPSourcePort(network, address, raw); err != nil || packet.dscp == 0 {
			return err
		}
		var optErr error
		err := raw.Control(func(fd uintptr) { optErr = syscall.SetsockoptInt(int(fd), level, option, int(packet.dscp&0xfc)) })
		return errors.Join(err, optErr)
	}}
	socket, err := listen.ListenPacket(context.Background(), network, net.JoinHostPort(packet.source.String(), fmt.Sprint(gtpTunnelSourcePort(packet.teid))))
	if err != nil {
		return fmt.Errorf("open End Marker source: %w", err)
	}
	defer func() { _ = socket.Close() }()
	if err := socket.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		return fmt.Errorf("bound End Marker send: %w", err)
	}
	wire := []byte{0x30, 254, 0, 0, 0, 0, 0, 0}
	if packet.withQFI {
		wire[0], wire[3] = 0x34, 8
		wire = append(wire, 0, 0, 0, 0x85, 1, 0, packet.qfi&0x3f, 0)
	}
	binary.BigEndian.PutUint32(wire[4:], packet.teid)
	if _, err := socket.WriteTo(wire, &net.UDPAddr{IP: packet.destination, Port: 2152}); err != nil {
		return fmt.Errorf("transmit End Marker: %w", err)
	}
	return nil
}

// TS 29.244 V20.2.0 table 7.5.4.3-1: SNDEM belongs to the
// updated FAR, rather than the top-level Session Modification flags.
func (conn *PfcpConnection) prepareEndMarkers(updates []farUpdate, old, next *Session) (*endMarkerBatch, error) {
	var packets []endMarker
	seen := make(map[string]bool)
	for _, update := range updates {
		if update.forwarding == nil || !update.forwarding.PFCPSMReqFlags.HasSNDEM() {
			continue
		}
		id := update.id
		before, exists := old.FARs[id]
		after, remains := next.FARs[id]
		if !exists || !remains || before.FarInfo.OuterHeaderCreation&3 == 0 || after.FarInfo.OuterHeaderCreation&3 == 0 {
			continue
		}
		if before.InterfaceTypePresent {
			switch before.InterfaceType {
			case ie.TGPPInterfaceTypeN19, ie.TGPPInterfaceTypeN19mb:
				continue // TS 29.281 V19.2.0 clause 7.3.2.3.
			}
		}

		a, b := before.FarInfo, after.FarInfo
		if a.Teid == b.Teid && a.PeerIP().Equal(b.PeerIP()) {
			continue
		}
		mappings, err := handoverMarkerQFIs(old, next, id, before)
		if err != nil {
			return nil, err
		}
		destination := a.PeerIP()
		var dscp uint8
		if a.DscpPresent {
			dscp = a.Dscp
		}
		for _, mapping := range mappings {
			readers := old
			if mapping.pdrPresent {
				one := *old
				one.PDRs = map[uint32]SPDRInfo{mapping.pdrID: old.PDRs[mapping.pdrID]}
				readers = &one
			}
			sources, err := conn.oldTunnelSources(readers, id, before)
			if err != nil {
				return nil, err
			}
			for _, source := range sources {
				// Each E-RAB/PDR owns its marker, even on one shared FAR.
				key := fmt.Sprintf("%s/%s/%d/%t/%d/%t/%d", source, destination, a.Teid, mapping.withQFI, mapping.qfi, mapping.pdrPresent, mapping.pdrID)
				if seen[key] {
					continue
				}
				seen[key] = true
				packets = append(packets, endMarker{source: source, destination: destination, teid: a.Teid, dscp: dscp, qfi: mapping.qfi, withQFI: mapping.withQFI})
			}
		}
	}
	if len(packets) == 0 {
		return nil, nil
	}
	if conn.endMarkers == nil {
		conn.endMarkers = newEndMarkerSender()
	}
	return conn.endMarkers.reserve(packets)
}

func (conn *PfcpConnection) commitEndMarkers(batch *endMarkerBatch) {
	if batch == nil {
		return
	}
	// Publication is committed before this barrier is enqueued. No old-path
	// XDP invocation remains when submit runs. TS 29.281 clause 7.3.2.2/.3.
	if graced, ok := conn.mapOperations.(interface{ AfterRuleGrace(func() error) error }); ok {
		if err := graced.AfterRuleGrace(batch.submit); err != nil {
			batch.release()
			endMarkerFailures.Add(float64(len(batch.packets)))
			log.Error().Err(err).Msg("Schedule End Marker grace period")
		}
		return
	}
	// Controllers without asynchronous reclamation still obey the barrier.
	if err := conn.mapOperations.SynchronizeRules(); err != nil {
		batch.release()
		endMarkerFailures.Add(float64(len(batch.packets)))
		log.Error().Err(err).Msg("Synchronize End Marker path")
		return
	}
	_ = batch.submit()
}

// TS 29.244 V20.2.0 clause 5.6.3: a null interface label removes it.
func retainFarInterfaceType(value *ie.IE, far *SFarInfo) error {
	if value == nil {
		return nil
	}
	if isNullIE(value) {
		far.InterfaceType, far.InterfaceTypePresent = 0, false
		far.FarInfo.EndMarkerSuppressed = false
		far.FarInfo.InsertHandoverContainer = false
		return nil
	}
	typ, err := value.TGPPInterfaceType()
	if err != nil {
		return err
	}
	// TS 29.244 V20.2.0 table 8.2.118-1: 32..63 are spare.
	// Clause 7.6.8 continues processing without applying spare values.
	if typ >= 32 {
		return nil
	}
	far.InterfaceType, far.InterfaceTypePresent = typ, true
	// TS 29.244 V20.2.0 clause 5.17.3: insertion belongs only
	// to EPS-to-5GS data forwarding, explicitly labelled by the CP.
	far.FarInfo.InsertHandoverContainer = typ == ie.TGPPInterfaceTypeN3ForDataForwarding || typ == ie.TGPPInterfaceTypeN9DataForwarding
	far.FarInfo.EndMarkerSuppressed = typ == ie.TGPPInterfaceTypeN19 || typ == ie.TGPPInterfaceTypeN19mb
	return nil
}

// Match the existing data-plane source selection for each old ingress path:
// native N6 and CP-originated re-encapsulation use N3; ordinary GTP relay
// uses N9 unless forwarding towards the CP function. A shared FAR can serve
// both paths, requiring one marker for each distinct old local endpoint.
// TS 29.281 V19.2.0 clause 4.4.3.6 requires the tunnel's same source address.
func (conn *PfcpConnection) oldTunnelSources(session *Session, id uint32, far SFarInfo) ([]net.IP, error) {
	native, relay := false, false
	for _, pdr := range session.PDRs {
		if pdr.FARID != nil {
			if *pdr.FARID != id {
				continue
			}
		} else if far.GlobalId == 0 || pdr.PdrInfo.FarId != far.GlobalId {
			continue
		}
		toCP := far.FarInfo.DestinationInterfacePresent && far.FarInfo.DestinationInterface == ie.DstInterfaceCPFunction
		if pdr.Teid != 0 && pdr.SourceInterface != ie.SrcInterfaceCPFunction && !toCP {
			relay = true
		} else {
			native = true
		}
	}
	if !native && !relay {
		// An inactive FAR has no old readers; retain its configured local role.
		relay = far.FarInfo.DestinationInterfacePresent && far.FarInfo.DestinationInterface == ie.DstInterfaceCore
		native = !relay
	}
	var sources []net.IP
	n3, n9, err := conn.mapOperations.TunnelSourceAddresses()
	if err != nil {
		// TS 29.244 V20.2.0 table 8.2.1-1: a local data-plane
		// read failure is System failure, not an invalid requested rule.
		return nil, &requestIEError{ie.CauseSystemFailure, 0, err}
	}
	if far.FarInfo.OuterHeaderCreation == 2 {
		n3, n9 = net.ParseIP(config.Conf.N3IPv6Address), net.ParseIP(config.Conf.N9IPv6Address)
	}
	if native {
		sources = append(sources, n3)
	}
	if relay {
		sources = append(sources, n9)
	}
	return sources, nil
}

// TS 29.281 V19.2.0 clauses 4.4.2.0 and 4.4.2.6: the same
// per-tunnel source port is used by XDP forwarding and End Markers.
func gtpTunnelSourcePort(teid uint32) uint16 { return 49152 | uint16(teid&0x3fff) }

type handoverMarkerMapping struct {
	pdrID               uint32
	qfi                 uint8
	withQFI, pdrPresent bool
}

// TS 29.244 V20.2.0 clause 5.17.3 and TS 29.281 V19.2.0 clause
// 7.3.2.3: each E-RAB/PDR on a labelled forwarding FAR sends its own
// mapped marker. The first QFI-bearing QER follows G-PDU binding order.
func handoverMarkerQFIs(session, next *Session, farID uint32, far SFarInfo) ([]handoverMarkerMapping, error) {
	if !far.InterfaceTypePresent || (far.InterfaceType != ie.TGPPInterfaceTypeN3ForDataForwarding && far.InterfaceType != ie.TGPPInterfaceTypeN9DataForwarding) {
		return []handoverMarkerMapping{{}}, nil
	}
	ids := make([]uint32, 0, len(session.PDRs))
	for id := range session.PDRs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var mappings []handoverMarkerMapping
	for _, id := range ids {
		pdr := session.PDRs[id]
		if pdr.FARID == nil || *pdr.FARID != farID {
			continue
		}
		mapping := handoverMarkerMapping{pdrID: id, pdrPresent: true}
		if pdr.PdrInfo.GtpExtensionHeaderDeletion&1 == 0 {
			for _, qid := range pdr.QERIDs {
				if qer, ok := session.QERs[qid]; ok && qer.QerInfo.QFIPresent {
					mapping.qfi, mapping.withQFI = qer.QerInfo.Qfi&0x3f, true
					break
				}
			}
			// TS 29.244 V20.2.0 clauses 7.2.3.2 and 7.6.6: the
			// same request may supply the previously absent conditional QFI.
			if !mapping.withQFI && next != nil {
				for _, qid := range next.PDRs[id].QERIDs {
					if qer, ok := next.QERs[qid]; ok && qer.QerInfo.QFIPresent {
						mapping.qfi, mapping.withQFI = qer.QerInfo.Qfi&0x3f, true
						break
					}
				}
			}
			if !mapping.withQFI {
				return nil, &ruleFailure{ie.RuleIDTypeFAR, farID, &requestIEError{ie.CauseConditionalIEMissing, ie.QFI, ie.ErrIENotFound}}
			}
		}
		mappings = append(mappings, mapping)
	}
	return mappings, nil
}
