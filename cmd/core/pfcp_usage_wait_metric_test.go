package core

import (
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/prometheus/client_golang/prometheus"
)

func usageWaitSample(t *testing.T) (count uint64, sum float64) {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "upf_pfcp_final_usage_wait_seconds" {
			for _, metric := range family.GetMetric() {
				for _, label := range metric.GetLabel() {
					if label.GetName() == "message_type" && label.GetValue() == message.MessageTypeName(message.MsgTypeSessionDeletionRequest) {
						return metric.GetHistogram().GetSampleCount(), metric.GetHistogram().GetSampleSum()
					}
				}
			}
		}
	}
	return
}

func TestFinalUsageResponseRecordsItsGraceWait(t *testing.T) {
	conn := newProtocolConnection(t)
	plane := &delayedUsagePlane{}
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.31", 0)
	identitySetup(t, conn, cp, "wait.example")
	s := NewSession(11, 77, "", "", false)
	s.CPFSEIDIPv4 = net.ParseIP("127.0.0.31")
	s.NewUrr(9, 1, ebpf.UrrInfo{})
	conn.associationByID("wait.example").Sessions[11] = s
	latency := func() float64 {
		return pfcpCounterSample(t, "upf_pfcp_rx_duration_seconds", message.MessageTypeName(message.MsgTypeSessionDeletionRequest), "")
	}
	baseline := latency()
	count, before := usageWaitSample(t)
	conn.Handle(protocolWire(t, message.NewSessionDeletionRequest(11, 2)), cp.LocalAddr().(*net.UDPAddr))
	time.Sleep(20 * time.Millisecond)
	plane.transaction.finish(t)
	_ = identityRead(t, cp)
	afterCount, after := usageWaitSample(t)
	if n := latency() - baseline; n != 1 {
		t.Errorf("deferred deletion added %g processing observations", n)
	}
	if afterCount-count != 1 || after-before < 0.020 {
		t.Fatalf("grace wait samples %d duration %g", afterCount-count, after-before)
	}
}

func pfcpCounterSample(t *testing.T, name, request, cause string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, metric := range f.GetMetric() {
			var typ, code string
			for _, l := range metric.GetLabel() {
				switch l.GetName() {
				case "message_name", "message_type":
					typ = l.GetValue()
				case "cause_code":
					code = l.GetValue()
				}
			}
			if typ == request && code == cause {
				if metric.GetSummary() != nil {
					return float64(metric.GetSummary().GetSampleCount())
				}
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func TestSessionOutcomesCountFinalCauseOnce(t *testing.T) {
	c := sessionLimitConnection(t, 1, nil, nil)
	peer := transactionPeer(t)
	identitySetup(t, c, peer, "metrics.example")
	for i, want := range []uint8{1, 75} {
		req := sessionLimitRequest("metrics.example", uint32(i+2), 1)
		sample := func() float64 {
			return pfcpCounterSample(t, "upf_pfcp_session_outcomes_total", req.MessageTypeName(), causeToString(want))
		}
		before := sample()
		for range 2 {
			if got := pipelineCause(t, sessionLimitExchange(t, c, peer, req)); got != want {
				t.Fatal(got)
			}
		}
		if n := sample() - before; n != 1 {
			t.Errorf("cause %d outcomes=%g with replay", want, n)
		}
	}
}
