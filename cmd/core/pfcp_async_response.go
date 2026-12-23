package core

import (
	"net"
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

type usageResponse struct {
	message.Message
	binding     *sessionBinding
	ready       <-chan error
	finalize    func()
	waitStarted time.Time
}

func (conn *PfcpConnection) deferredUsageResponse(binding *sessionBinding, msg message.Message, finalize func()) message.Message {
	if conn.responseWait == nil {
		finalize()
		return msg
	}
	result := &usageResponse{Message: msg, binding: binding, ready: conn.responseWait, finalize: finalize, waitStarted: time.Now()}
	conn.responseWait = nil
	return result
}

// Final usage is the only response work that waits for reclamation. State and
// admission have already committed. A duplicate finds the nil cached outcome
// and is dropped while this one response waits (TS 29.244 V20.2.0 clause 6.4).
func (conn *PfcpConnection) completeUsageResponse(response *usageResponse, key requestKey, peer *net.UDPAddr, trace bool, started time.Time) {
	var err error
	select {
	case <-conn.done:
		return
	case err = <-response.ready:
	}
	PfcpFinalUsageWait.WithLabelValues(message.MessageTypeName(key.typ)).Observe(time.Since(response.waitStarted).Seconds())
	msg := response.Message
	if err != nil {
		log.Error().Err(err).Uint64("seid", msg.SEID()).Msg("Final usage unavailable after bounded data-plane recovery")
		conn.stateMu.RLock()
		msg = conn.errorResponse(msg.MessageType(), msg.SEID(), msg.Sequence(), ie.CauseSystemFailure, nil)
		conn.stateMu.RUnlock()
	} else {
		response.finalize()
	}
	var wire []byte
	if msg != nil {
		wire = make([]byte, msg.MarshalLen())
		if err := msg.MarshalTo(wire); err != nil {
			log.Error().Err(err).Msg("Encode deferred PFCP response")
			wire = nil
		}
	}
	conn.stateMu.Lock()
	assoc := response.binding.association
	if conn.isClosed() || activeAssociation(conn.associationByID(assoc.ID)) != assoc {
		wire = nil
	}
	completed := conn.completeDeferredReply(key, response, wire)
	conn.stateMu.Unlock()
	if !completed {
		return
	}
	UpfMessageRxLatency.WithLabelValues(message.MessageTypeName(key.typ)).Observe(time.Since(started).Seconds())
	if err := conn.sendEncoded(wire, msg.MessageType(), peer, trace); err != nil {
		log.Warn().Err(err).Msg("Send final PFCP usage response")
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
