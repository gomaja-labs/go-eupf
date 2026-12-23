package core

import (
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

func (u *detachedUsage) detach(id uint32, urr SUrrInfo) func(ebpf.UrrInfo) (uint64, uint64) {
	i := len(u.delivery.windows)
	u.delivery.windows = append(u.delivery.windows, detachedCounter{id: id, up: urr.UnreportedUplink, down: urr.UnreportedDownlink})
	return func(c ebpf.UrrInfo) (uint64, uint64) {
		w := &u.delivery.windows[i]
		w.up = c.UplinkVolume - urr.UrrInfo.UplinkVolume + urr.UnreportedUplink
		w.down = c.DownlinkVolume - urr.UrrInfo.DownlinkVolume + urr.UnreportedDownlink
		w.collected = true
		return w.up, w.down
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

type usageResponse struct {
	message.Message
	binding     *sessionBinding
	usage       *detachedUsage
	ready       <-chan error
	done        chan struct{}
	waitStarted time.Time
}

func (r *usageResponse) finalize() {
	switch m := r.Message.(type) {
	case *message.SessionDeletionResponse:
		m.UsageReport = r.usage.reports
	case *message.SessionModificationResponse:
		m.UsageReport = r.usage.reports
	}
}

func (conn *PfcpConnection) deferredUsageResponse(ctx RequestContext, binding *sessionBinding, msg message.Message, usage *detachedUsage) message.Message {
	usage.delivery.seid = binding.session.LocalSEID
	result := &usageResponse{Message: msg, binding: binding, usage: usage, ready: conn.responseWait}
	conn.responseWait = nil
	if result.ready == nil {
		result.finalize()
		if ctx.replayEntry != nil {
			conn.transport.mu.Lock()
			ctx.replayEntry.delivery = usage.delivery
			conn.transport.mu.Unlock()
		}
		return msg
	}
	result.done = make(chan struct{})
	result.waitStarted = time.Now()
	return result
}

// Final usage is the only response work that waits for reclamation. State and
// admission have already committed. A duplicate finds the nil cached outcome
// and is dropped while this one response waits (TS 29.244 V20.2.0 clause 6.4).
func (conn *PfcpConnection) completeUsageResponse(response *usageResponse, ctx RequestContext, trace bool, started time.Time) {
	// Even on shutdown the grace callback owns the counters until it signals.
	// Drain it once so an invalidated response still accounts for every octet.
	defer close(response.done)
	err := <-response.ready
	name := message.MessageTypeName(ctx.replayKey.typ)
	PfcpFinalUsageWait.WithLabelValues(name).Observe(time.Since(response.waitStarted).Seconds())
	msg := response.Message
	response.finalize()
	if err != nil {
		log.Error().Err(err).Uint64("seid", msg.SEID()).Msg("Final usage unavailable after bounded data-plane recovery")
		conn.stateMu.RLock()
		msg = conn.errorResponse(msg.MessageType(), msg.SEID(), msg.Sequence(), ie.CauseSystemFailure, nil)
		conn.stateMu.RUnlock()
	}
	var wire []byte
	if msg != nil {
		wire = make([]byte, msg.MarshalLen())
		if encodeErr := msg.MarshalTo(wire); encodeErr != nil {
			log.Error().Err(encodeErr).Msg("Encode deferred PFCP response")
			wire = nil
		}
	}
	if err != nil {
		response.usage.delivery.recordLoss("final usage reclamation failed")
	}
	conn.stateMu.Lock()
	if !ctx.currentSocket(conn) || ctx.association == nil || activeAssociation(conn.associationByID(ctx.nodeID)) != ctx.association || (ctx.replayKey.typ == message.MsgTypeSessionModificationRequest && response.binding.current() == nil) {
		wire = nil
	}
	completed := conn.completeDeferredReply(ctx, response, wire)
	conn.stateMu.Unlock()
	if !completed {
		response.usage.delivery.recordLoss("deferred response invalidated")
		return
	}
	UpfMessageRxLatency.WithLabelValues(name).Observe(time.Since(started).Seconds())
	if sendErr := conn.sendResponse(ctx, wire, msg.MessageType(), trace); sendErr != nil {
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
