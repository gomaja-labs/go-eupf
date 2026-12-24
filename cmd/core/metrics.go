// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package core

import (
	"net/http"
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	PfcpRequestRetransmissions = promauto.NewCounterVec(prometheus.CounterOpts{Name: "upf_pfcp_retransmissions", Help: "PFCP request retransmission attempts"}, []string{"message_name"})
	PfcpRequestTimeouts        = promauto.NewCounterVec(prometheus.CounterOpts{Name: "upf_pfcp_request_timeouts", Help: "PFCP requests that exhausted the retransmission budget"}, []string{"message_name"})
	PfcpAssociationPrunes      = promauto.NewCounter(prometheus.CounterOpts{Name: "upf_pfcp_association_prunes", Help: "PFCP associations removed after the configured unreachable period"})

	PfcpDatagramParseErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "upf_pfcp_datagram_parse_errors_total",
		Help: "PFCP datagrams with a parse error, counted once per datagram",
	}, []string{"reason"})

	PfcpMessageRx = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "upf_pfcp_rx",
		Help: "The total number of received PFCP messages",
	}, []string{"message_name"})

	PfcpMessageTx = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "upf_pfcp_tx",
		Help: "The total number of transmitted PFCP messages",
	}, []string{"message_name"})

	PfcpSessionOutcomes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "upf_pfcp_session_outcomes_total",
		Help: "PFCP session requests by final response cause, excluding replays",
	}, []string{"message_name", "cause_code"})

	UpfPfcpSessions          prometheus.GaugeFunc
	UpfPfcpAssociationsTotal prometheus.GaugeFunc

	UpfMessageRxLatency = promauto.NewSummaryVec(prometheus.SummaryOpts{
		Name:       "upf_pfcp_rx_duration_seconds",
		Help:       "PFCP processing time through response preparation, including final usage wait",
		Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
	}, []string{"message_type"})
)

// Count the final cause after publication, rollback and encoding. Replayed
// responses bypass this point. Deferred requests arrive here only at send.
func observeProcessing(name string, started time.Time, reply message.Message) {
	UpfMessageRxLatency.WithLabelValues(name).Observe(time.Since(started).Seconds())
	if prepared, ok := reply.(*sessionResponse); ok {
		reply = prepared.Message
	}
	var cause *ie.IE
	switch r := reply.(type) {
	case *message.SessionEstablishmentResponse:
		cause = r.Cause
	case *message.SessionModificationResponse:
		cause = r.Cause
	case *message.SessionDeletionResponse:
		cause = r.Cause
	default:
		return
	}
	if code, err := cause.Cause(); err == nil {
		PfcpSessionOutcomes.WithLabelValues(name, causeToString(code)).Inc()
	}
}

func StartMetrics(addr string) error {
	http.Handle("/metrics", promhttp.Handler())
	err := http.ListenAndServe(addr, nil)
	return err
}

func RegisterMetrics(stats ebpf.UpfXdpActionStatistic, conn []*PfcpConnection) {
	collector := newDataplaneCollector(stats.BpfObjects.UpfExtStat, stats.BpfObjects.UpfRouteStat)
	prometheus.MustRegister(collector)

	UpfPfcpSessions = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "upf_pfcp_sessions",
		Help: "The current number of PFCP sessions",
	}, func() float64 {
		sum := float64(0)
		for _, c := range conn {
			sum += float64(c.GetSessionCount())
		}
		return float64(sum)
	})

	UpfPfcpAssociationsTotal = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "upf_pfcp_associations_total",
		Help: "The current number of PFCP associations",
	}, func() float64 {
		sum := float64(0)
		for _, c := range conn {
			sum += float64(c.GetAssiciationCount())
		}
		return float64(sum)
	})

	prometheus.MustRegister(UpfPfcpSessions)
	prometheus.MustRegister(UpfPfcpAssociationsTotal)
}
