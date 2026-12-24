package core

import (
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
)

func usageReferences(session *Session) map[uint32]bool {
	refs := make(map[uint32]bool)
	for _, pdr := range session.PDRs {
		for _, id := range pdr.URRIDs {
			refs[id] = true
		}
	}
	return refs
}

// TS 29.244 V20.2.0 clause 5.2.2.3.1: dissociation from the last
// PDR stops measurement and retains a reset URR. Read/reset happens after the
// PDR operations, after the reclamation grace period, under the same map journal.
func (conn *PfcpConnection) planStoppedUsage(pool *OperationPool, session *Session, previous map[uint32]bool, usage *detachedUsage) {
	current := usageReferences(session)
	maps := conn.mapOperations
	for id := range previous {
		if current[id] {
			continue
		}
		if _, exists := session.URRs[id]; !exists {
			continue
		}
		old := session.URRs[id]
		replacement := uint32(0)
		pool.AddRule(ie.RuleIDTypeURR, id, Operation{
			Reserve: func() error {
				proxy, ok := maps.(*sessionMapProxy)
				if !ok || !proxy.asynchronousUsage() {
					return nil
				}
				var err error
				replacement, err = maps.GetNextURR()
				if err != nil {
					return err
				}
				urr := old
				urr.GlobalId = replacement
				urr.ReportSeqNumber++
				urr.UrrInfo.UplinkVolume, urr.UrrInfo.DownlinkVolume = 0, 0
				urr.UnreportedUplink, urr.UnreportedDownlink = 0, 0
				urr.windowStart, urr.unreportedStart = time.Now(), time.Time{}
				session.URRs[id] = urr
				return nil
			},
			Apply: func() error {
				if replacement == 0 {
					return nil
				}
				return maps.UpdateUrr(replacement, session.URRs[id].UrrInfo)
			},
			Retire: func() error {
				if replacement != 0 {
					return deferUsage(maps, old.GlobalId, usage.report(conn.profile, id, old, false))
				}
				counters, err := maps.GetUrr(old.GlobalId)
				if err != nil {
					return err
				}
				if err := maps.ResetUrr(old.GlobalId); err != nil {
					return err
				}
				urr := old
				if counters.UplinkVolume != old.UrrInfo.UplinkVolume || counters.DownlinkVolume != old.UrrInfo.DownlinkVolume || old.UnreportedUplink+old.UnreportedDownlink > 0 {
					usage.report(conn.profile, id, old, false)(counters)
					urr.ReportSeqNumber++
				}
				urr.UrrInfo.UplinkVolume, urr.UrrInfo.DownlinkVolume = 0, 0
				urr.UnreportedUplink, urr.UnreportedDownlink = 0, 0
				urr.windowStart, urr.unreportedStart = time.Now(), time.Time{}
				session.URRs[id] = urr
				return nil
			},
		})
	}
}
