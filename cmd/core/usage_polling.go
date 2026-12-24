package core

import (
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog/log"
)

type thresholdRule struct {
	binding *sessionBinding
	id      uint32
}

func (c *PfcpConnection) unindexThresholds(b *sessionBinding) {
	for _, entry := range b.thresholds {
		c.thresholds.Remove(entry)
	}
	clear(b.thresholds)
	b.thresholds = b.thresholds[:0]
}

// Publish only after commit. A retained Setup moves the binding itself.
func (c *PfcpConnection) indexThresholds(b *sessionBinding) {
	c.unindexThresholds(b)
	for id, urr := range b.session.URRs {
		if urr.thresholdEnabled() {
			b.thresholds = append(b.thresholds, c.thresholds.PushBack(thresholdRule{b, id}))
		}
	}
}

type thresholdSample struct {
	thresholdRule
	session        *Session
	association    *NodeAssociation
	generation     uint64
	slot, sequence uint32
	counters       ebpf.UrrInfo
	err            error
}

// SendReports advances each indexed URR once. A marker separates this pass
// from newly committed revisions. Removals can unlink entries at any time
// between batches without invalidating a cursor or retaining old sessions.
func (c *PfcpConnection) SendReports() {
	if !c.pollMu.TryLock() {
		return
	}
	defer c.pollMu.Unlock()
	c.stateMu.Lock()
	if c.thresholds.Len() == 0 {
		c.stateMu.Unlock()
		return
	}
	marker := c.thresholds.PushBack(nil)
	var batch [64]thresholdSample
	var admitted []admittedRequest
	for {
		n := 0
		for visited := 0; visited < len(batch) && c.thresholds.Front() != marker; visited++ {
			entry := c.thresholds.Front()
			c.thresholds.MoveToBack(entry)
			r := entry.Value.(thresholdRule)
			s := r.binding.current()
			if s == nil {
				continue
			}
			u := s.URRs[r.id]
			batch[n] = thresholdSample{thresholdRule: r, session: s, association: r.binding.association, generation: u.generation, slot: u.GlobalId, sequence: u.ReportSeqNumber}
			n++
		}
		last := c.thresholds.Front() == marker
		if last {
			c.thresholds.Remove(marker)
		}
		maps := c.mapOperations
		c.stateMu.Unlock()

		for i := range batch[:n] {
			batch[i].counters, batch[i].err = maps.GetUrr(batch[i].slot)
		}

		c.stateMu.Lock()
		admitted = admitted[:0]
		for i := range batch[:n] {
			admitted = c.applyThresholdLocked(&batch[i], admitted)
		}
		c.stateMu.Unlock()
		_ = c.sendAdmitted(admitted)
		if last {
			return
		}
		c.stateMu.Lock()
	}
}

func (connection *PfcpConnection) applyThresholdLocked(sample *thresholdSample, admitted []admittedRequest) []admittedRequest {
	session := sample.binding.current()
	association := sample.binding.association
	// A committed session revision replaces the pointer. The URR generation
	// distinguishes reuse of both the logical rule ID and the mmap slot.
	if session != sample.session || association != sample.association {
		return admitted
	}
	urrid := sample.id
	urr := session.URRs[urrid]
	if !urr.thresholdEnabled() || urr.generation != sample.generation || urr.GlobalId != sample.slot || urr.ReportSeqNumber != sample.sequence {
		return admitted
	}
	if sample.err != nil {
		urrReadFailures.Inc()
		return admitted
	}
	newReport := sample.counters
	seid := session.LocalSEID
	uplink := newReport.UplinkVolume - urr.UrrInfo.UplinkVolume + urr.UnreportedUplink
	downlink := newReport.DownlinkVolume - urr.UrrInfo.DownlinkVolume + urr.UnreportedDownlink

	// TS 29.244 V20.2.0 clause 5.2.2.3.1: every VOLTH report
	// starts another window using the provisioned threshold. Failed
	// delivery restores the admitted octets (clause 6.3.5.2).
	if uplink+downlink >= urr.UrrInfo.VolumeThreshold {
		end := time.Now()
		report := message.NewSessionReportRequest(session.RemoteSEID, 0, buildSessionReportUsageIEs(connection.profile, urrid, urr.ReportSeqNumber, uplink, downlink, urr.measurementStart(), end)...)
		peer := session.reportPeer(connection)
		if peer == nil {
			return admitted
		}
		socket := connection.socket()
		entity := association.sessionEntities[seid]
		if entity == "" {
			entity = association.Addr
		}
		wire, err := connection.prepareRequestContext(report, peer, session.IsSessionTraced(), socket, entity, association, seid)
		if err != nil {
			log.Warn().Err(err).Uint64("session", seid).Uint32("urr", urrid).Msg("Retain unreported usage until report admission succeeds")
			return admitted
		}
		connection.bindReportUsageLocked(report, association, seid)
		urr.UnreportedUplink, urr.UnreportedDownlink = 0, 0
		urr.windowStart, urr.unreportedStart = end, time.Time{}
		admitted = append(admitted, admittedRequest{wire: wire, typ: report.MessageType(), peer: peer, socket: socket, trace: session.IsSessionTraced()})
		urr.ReportSeqNumber++
		urr.UrrInfo.UplinkVolume = newReport.UplinkVolume
		urr.UrrInfo.DownlinkVolume = newReport.DownlinkVolume
		session.URRs[urrid] = urr
	}
	return admitted
}
