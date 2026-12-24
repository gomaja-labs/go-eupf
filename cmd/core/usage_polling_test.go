package core

import (
	"errors"
	"slices"
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
)

type usageOnlyPollMaps struct {
	MapOperationsMock
	farReads int
}

func (m *usageOnlyPollMaps) GetFar(uint32) (ebpf.FarInfo, error) {
	m.farReads++
	return ebpf.FarInfo{Action: 8}, nil
}

func TestUsagePollingDoesNotInspectPublishedFARs(t *testing.T) {
	maps := &usageOnlyPollMaps{}
	conn, peer := PreparePfcpConnectionWithMock(t, maps, config.UpfConfig{})
	s := NewSession(1, 2, "", "", false)
	s.PutPDR(1, SPDRInfo{PdrID: 1, PdrInfo: ebpf.PdrInfo{FarId: 1}})
	conn.GetAssociation(peer).Sessions[1] = s
	conn.SendReports()
	if maps.farReads != 0 {
		t.Fatalf("usage polling inspected %d published FARs", maps.farReads)
	}
}

type pollProbe struct {
	MapOperationsMock
	calls []uint32
	read  func()
}

func (p *pollProbe) GetUrr(id uint32) (ebpf.UrrInfo, error) {
	p.calls = append(p.calls, id)
	if p.read != nil {
		p.read()
	}
	if id == 2 {
		return ebpf.UrrInfo{}, errors.New("counter unavailable")
	}
	return ebpf.UrrInfo{UplinkVolume: 100}, nil
}

func TestThresholdPollRechecksGenerationOutsideLock(t *testing.T) {
	plane := &pollProbe{}
	c, peer := PreparePfcpConnectionWithMock(t, plane, config.UpfConfig{})
	a := c.GetAssociation(peer)
	s := NewSession(1, 2, "", "", false)
	rule := ebpf.UrrInfo{VolumeTrigger: true, VolumeThreshold: 10}
	s.NewUrr(1, 1, rule)
	s.NewUrr(2, 2, rule)
	s.NewUrr(3, 3, ebpf.UrrInfo{})
	c.indexSession(a, s, 1)
	plane.read = func() {
		if !c.stateMu.TryLock() {
			t.Error("counter read held stateMu")
			return
		}
		defer c.stateMu.Unlock()
		s.NewUrr(1, 1, rule)
	}
	before := pfcpCounterSample(t, "upf_pfcp_urr_read_failures_total", "", "")
	c.SendReports()
	slices.Sort(plane.calls)
	if !slices.Equal(plane.calls, []uint32{1, 2}) || s.URRs[1].ReportSeqNumber != 0 || len(c.transport.pending) != 0 {
		t.Errorf("reads %v, stale report applied %+v", plane.calls, s.URRs[1])
	}
	if n := pfcpCounterSample(t, "upf_pfcp_urr_read_failures_total", "", "") - before; n != 1 {
		t.Errorf("read failures %v", n)
	}
	c.forgetSession(a, 1)
	plane.calls = nil
	c.SendReports()
	if len(plane.calls) != 0 {
		t.Errorf("retired URRs polled: %v", plane.calls)
	}
}

func TestThresholdPollBatchesFollowCommittedRevisions(t *testing.T) {
	plane := &pollProbe{}
	c, peer := PreparePfcpConnectionWithMock(t, plane, config.UpfConfig{})
	a := c.GetAssociation(peer)
	publish := func(id uint64, enabled bool) {
		s := NewSession(id, id, "", "", false)
		s.NewUrr(1, uint32(id), ebpf.UrrInfo{VolumeTrigger: enabled, VolumeThreshold: 1000})
		var m sessionMutation
		c.stageSessionIndex(&m, a, a.Sessions[id], s, peer)
		m.install()
	}
	for id := uint64(1); id <= 130; id++ {
		publish(id, true)
	}
	plane.read = func() {
		if len(plane.calls) != 1 {
			return
		}
		c.stateMu.Lock()
		defer c.stateMu.Unlock()
		publish(1, false)
		c.forgetSession(a, 65)
		publish(131, true)
	}
	c.SendReports()
	if len(plane.calls) != 129 || slices.Contains(plane.calls, 65) || slices.Contains(plane.calls, 131) {
		t.Fatalf("first pass %v", plane.calls)
	}
	plane.calls, plane.read = nil, nil
	c.SendReports()
	if len(plane.calls) != 129 || slices.Contains(plane.calls, 1) || !slices.Contains(plane.calls, 131) {
		t.Fatalf("second pass %v", plane.calls)
	}
	c.DeleteAssociation(peer)
	if n := c.thresholds.Len(); n != 0 {
		t.Fatalf("association cleanup left %d threshold entries", n)
	}
}
