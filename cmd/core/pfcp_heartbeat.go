// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package core

import (
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

func HandlePfcpHeartbeatRequest(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	hbreq := msg.(*message.HeartbeatRequest)
	ts, err := hbreq.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		log.Warn().Msgf("Got Heartbeat Request with invalid TS: %s, from: %s", err, ctx.peer)
		return nil, true, err
	} else {
		log.Debug().Msgf("Got Heartbeat Request with TS: %s, from: %s", ts, ctx.peer)
	}

	// TS 29.244 V20.2.0 clause 6.2.2.2: answer even unknown peers.
	// Untrusted stamps cannot mutate
	// an association (TS 23.007 V19.2.0 §19A).
	if assoc := ctx.association; assoc != nil && conn.allowsNode(assoc.ID, ctx.peer.Addr()) && !ts.After(time.Now().Add(time.Hour)) && !conn.observeEntityRecovery(assoc.ID, ctx.entity, ts) {
		return nil, true, nil
	}

	hbres := message.NewHeartbeatResponse(hbreq.SequenceNumber, ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp))
	log.Debug().Msgf("Sent Heartbeat Response to: %s", ctx.peer)
	return hbres, true, nil
}

func HandlePfcpHeartbeatResponse(conn *PfcpConnection, msg message.Message, ctx RequestContext) (message.Message, bool, error) {
	hbresp := msg.(*message.HeartbeatResponse)
	ts, err := hbresp.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		log.Warn().Msgf("Got Heartbeat Response with invalid TS: %s, from: %s", err, ctx.peer)
		return nil, true, err
	}

	log.Debug().Msgf("Got Heartbeat Response with TS: %s, from: %s", ts, ctx.peer)

	if association := ctx.association; association != nil {
		association.heartbeatInFlight = false
		association.nextHeartbeat = time.Now().Add(conn.heartbeatInterval())
		// TS 23.007 V19.2.0 §19A. A response belongs to its source
		// address, which an explicit binding may distinguish from the Node ID.
		conn.observeEntityRecovery(association.ID, ctx.peer.Addr().String(), ts)
	}
	return nil, true, nil
}

func SendHeartbeatRequest(conn *PfcpConnection, sequenceID uint32, associationAddr string) error {
	hbreq := message.NewHeartbeatRequest(sequenceID, append([]*ie.IE{ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp)}, conn.profile.HeartbeatRequestAdditionalIEs()...)...)
	log.Debug().Msgf("Sent Heartbeat Request to: %s", associationAddr)
	return conn.sendAssociationRequest(hbreq, associationAddr, true, 0)
}
