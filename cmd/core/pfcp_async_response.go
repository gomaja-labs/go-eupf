package core

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

// TS 29.244 V20.2.0 Tables 7.5.5.2-1 and 7.5.7.2-1. Keep the known
// debt even if reclamation fails before producing a report IE. Each callback
// owns one window until the reclaimer signals completion.
type detachedUsage struct {
	reports  []*ie.IE
	volumes  []*ie.IE
	delivery usageDelivery
}
type usageDelivery struct {
	seid    uint64
	windows []detachedCounter
}
type detachedCounter struct {
	id        uint32
	collected bool
	up, down  uint64
}

// Build the complete group while the journal is private. End Time marks the
// measurement cut, not the later completion of the RCU wait (TS 29.244
// V20.2.0 §§5.2.2.3.1, 8.2.53 and Tables 7.5.5.2-1, 7.5.7.2-1).
func (u *detachedUsage) report(profile PfcpProfile, id uint32, urr SUrrInfo, deletion bool) func(ebpf.UrrInfo) {
	volume := ie.NewVolumeMeasurement(7, 0, 0, 0, 0, 0, 0)
	fields := []*ie.IE{ie.NewURRID(id), profile.URSEQN(urr.ReportSeqNumber), ie.NewUsageReportTrigger(0, 1<<3, 0), ie.NewStartTime(urr.measurementStart()), ie.NewEndTime(time.Now()), volume}
	var report *ie.IE
	if deletion {
		report = ie.NewUsageReportWithinSessionDeletionResponse(append(fields, profile.UsageReportDeletionVendorIEs()...)...)
	} else {
		report = ie.NewUsageReportWithinSessionModificationResponse(fields...)
	}
	u.reports = append(u.reports, report)
	u.volumes = append(u.volumes, volume)
	i := len(u.delivery.windows)
	u.delivery.windows = append(u.delivery.windows, detachedCounter{id: id, up: urr.UnreportedUplink, down: urr.UnreportedDownlink})
	return func(c ebpf.UrrInfo) {
		w := &u.delivery.windows[i]
		w.up = c.UplinkVolume - urr.UrrInfo.UplinkVolume + urr.UnreportedUplink
		w.down = c.DownlinkVolume - urr.UrrInfo.DownlinkVolume + urr.UnreportedDownlink
		w.collected = true
		// TS 29.244 V20.2.0 §8.2.44, flags 0x07. The three 64-bit
		// fields are the only bytes still unknown at publication.
		binary.BigEndian.PutUint64(volume.Payload[1:], w.up+w.down)
		binary.BigEndian.PutUint64(volume.Payload[9:], w.up)
		binary.BigEndian.PutUint64(volume.Payload[17:], w.down)
	}
}

func (d *usageDelivery) recordLoss(reason string) {
	for _, w := range d.windows {
		if !w.collected {
			unavailableUsageCounters.Inc()
		}
		recordUndeliveredUsage(&pendingRequest{localSEID: d.seid, usage: []reportedUsage{{id: w.id, uplink: w.up, downlink: w.down}}}, reason)
	}
	d.windows = nil
}

type sessionResponse struct {
	message.Message
	wire        []byte
	usage       *detachedUsage
	ready       <-chan error
	fence       <-chan struct{}
	release     *NodeAssociation
	done        chan struct{}
	waitStarted time.Time
}

// TS 29.244 V20.2.0 §§6.3.2.3, 6.3.3.3, 7.2.2. Check both the PFCP
// encoding and the UDP payload limit before making any rule visible.
func prepareSessionResponse(msg message.Message, usage *detachedUsage, seid uint64, ipv6 bool) (*sessionResponse, error) {
	if usage != nil {
		usage.delivery.seid = seid
		switch m := msg.(type) {
		case *message.SessionDeletionResponse:
			m.UsageReport = usage.reports
		case *message.SessionModificationResponse:
			m.UsageReport = usage.reports
		}
	}
	limit := 65507
	if ipv6 {
		limit = 65527
	}
	n := msg.MarshalLen()
	if n <= 0 || n > limit {
		return nil, fmt.Errorf("PFCP response length %d exceeds datagram bounds", n)
	}
	r := &sessionResponse{Message: msg, wire: make([]byte, n), usage: usage}
	if err := msg.MarshalTo(r.wire); err != nil {
		return nil, err
	}
	if usage == nil || len(usage.volumes) == 0 {
		return r, nil
	}
	r.done = make(chan struct{})
	// The decoder borrows the encoded bytes. Bind each private callback
	// to its fixed-size payload in the final datagram before it can run.
	decoded, err := message.Parse(r.wire)
	if err != nil {
		return nil, err
	}
	var reports []*ie.IE
	switch m := decoded.(type) {
	case *message.SessionDeletionResponse:
		reports = m.UsageReport
	case *message.SessionModificationResponse:
		reports = m.UsageReport
	}
	if len(reports) != len(usage.volumes) {
		return nil, fmt.Errorf("missing encoded usage reports")
	}
	for i, report := range reports {
		var payload []byte
		for _, field := range report.ChildIEs {
			if field.Type == ie.VolumeMeasurement {
				payload = field.Payload
				break
			}
		}
		if len(payload) != 25 || payload[0] != 7 {
			return nil, fmt.Errorf("invalid encoded usage volume")
		}
		usage.volumes[i].Payload = payload
	}
	return r, nil
}

func (r *sessionResponse) committed(ctx RequestContext, ready <-chan error) message.Message {
	r.ready = ready
	if ready != nil {
		r.waitStarted = time.Now()
	} else if ctx.replayEntry == nil {
		// Direct handler callers consume the concrete response.
		return r.Message
	}
	return r
}

// State and admission have committed. No post-commit error may be encoded
// as a rejection. Setup uses the replacement's replay entry. Release keeps
// one pending reply on the closing association even at full replay capacity.
func (conn *PfcpConnection) associationResponse(assoc *NodeAssociation, msg message.Message) (message.Message, bool, error) {
	if assoc == nil || (assoc.fence == nil && conn.terminalError == nil) {
		return msg, true, nil
	}
	r := &sessionResponse{Message: msg, fence: assoc.fence, wire: make([]byte, msg.MarshalLen()), done: make(chan struct{})}
	if err := msg.MarshalTo(r.wire); err != nil {
		conn.failRulesLocked(err)
	}
	if r.fence == nil {
		done := make(chan struct{})
		close(done)
		r.fence = done
	}
	if msg.MessageType() == message.MsgTypeAssociationReleaseResponse {
		r.release = assoc
		assoc.pendingRelease = r
	}
	return r, true, nil
}

func (conn *PfcpConnection) completeDeferredResponse(response *sessionResponse, ctx RequestContext, trace bool, started time.Time) {
	// Even on shutdown the grace callback owns the counters until it signals.
	// Drain it once so an invalidated response still accounts for every octet.
	defer close(response.done)
	name := message.MessageTypeName(ctx.replayKey.typ)
	if response.fence != nil {
		<-response.fence
		conn.stateMu.Lock()
		if conn.terminalError != nil {
			conn.stateMu.Unlock()
			return
		}
		valid := ctx.currentSocket(conn)
		if assoc := response.release; assoc != nil {
			valid = valid && conn.associationByID(assoc.ID) == assoc && assoc.pendingRelease == response
		} else {
			var wire []byte
			if valid && activeAssociation(conn.associationByID(ctx.nodeID)) == ctx.association {
				wire = response.wire
			}
			valid = conn.completeDeferredReply(ctx, response, wire)
		}
		conn.stateMu.Unlock()
		if valid {
			UpfMessageRxLatency.WithLabelValues(name).Observe(time.Since(started).Seconds())
			if err := conn.sendResponse(ctx, response.wire, response.MessageType(), trace); err != nil {
				log.Warn().Err(err).Msg("Send fenced PFCP association response")
			}
		}
		// Keep the retiring epoch and its duplicate guard until the socket
		// attempt returns, even if maintenance runs between validation and I/O.
		if assoc := response.release; assoc != nil {
			conn.stateMu.Lock()
			if assoc.pendingRelease == response {
				assoc.pendingRelease = nil
				assoc.fence = nil
			}
			conn.stateMu.Unlock()
		}
		return
	}
	err := <-response.ready
	PfcpFinalUsageWait.WithLabelValues(name).Observe(time.Since(response.waitStarted).Seconds())
	if err != nil {
		// Never complete the in-progress replay entry with a rejection.
		// Restart is observable in Heartbeats (TS 29.244 V20.2.0 §§6.2.2,
		// 7.4.2, 8.2.65). Association Setup (§6.2.6) ignores the stamp.
		response.usage.delivery.recordLoss("final usage reclamation failed")
		conn.stateMu.Lock()
		conn.failRulesLocked(err)
		conn.stateMu.Unlock()
		return
	}
	wire := response.wire
	conn.stateMu.Lock()
	// A later Deletion cannot revoke a committed Modification's reply
	// or its retransmissions (TS 29.244 V20.2.0 §6.4).
	if !ctx.currentSocket(conn) || ctx.association == nil || activeAssociation(conn.associationByID(ctx.nodeID)) != ctx.association {
		wire = nil
	}
	completed := conn.completeDeferredReply(ctx, response, wire)
	conn.stateMu.Unlock()
	if !completed {
		response.usage.delivery.recordLoss("deferred response invalidated")
		return
	}
	UpfMessageRxLatency.WithLabelValues(name).Observe(time.Since(started).Seconds())
	if sendErr := conn.sendResponse(ctx, wire, response.MessageType(), trace); sendErr != nil {
		log.Warn().Err(sendErr).Msg("Send final PFCP usage response")
	}
}

func (conn *PfcpConnection) ruleFailureChannel() <-chan error {
	conn.stateMu.RLock()
	defer conn.stateMu.RUnlock()
	if plane, ok := conn.mapOperations.(interface{ RuleFailures() <-chan error }); ok {
		return plane.RuleFailures()
	}
	return nil
}

// The supervisor owns shutdown and drains outstanding work before unmapping.
func (conn *PfcpConnection) failRulesLocked(err error) {
	if conn.terminalError != nil {
		return
	}
	conn.terminalError = err
	if conn.failures == nil {
		conn.failures = make(chan error, 1)
	}
	select {
	case conn.failures <- err:
	default:
	}
}
