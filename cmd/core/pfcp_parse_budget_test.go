package core

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestPFCPParseBudgetLargeSession(t *testing.T) {
	resources, err := service.NewResourceManager("", 128)
	if err != nil {
		t.Fatal(err)
	}
	conn := sessionLimitConnection(t, 1, resources, nil)
	peer := identityPeer(t, "127.0.0.25", 0)
	const node = "cp.example"
	identitySetup(t, conn, peer, node)
	fields := []*ie.IE{ie.NewNodeIDFQDN(node), ie.NewFSEID(77, net.ParseIP("127.0.0.25"), nil)}
	const rules = 64
	for id := uint32(1); id <= rules; id++ {
		fields = append(fields,
			ie.NewCreatePDR(ie.NewPDRID(uint16(id)), ie.NewPrecedence(id), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), ie.NewFTEID(5, 0, nil, nil, 0)), ie.NewOuterHeaderRemoval(0), ie.NewFARID(id), ie.NewQERID(id), ie.NewURRID(id)),
			ie.NewCreateFAR(ie.NewFARID(id), ie.NewApplyAction(1)),
			ie.NewCreateQER(ie.NewQERID(id), ie.NewGateStatus(0, 0)),
			ie.NewCreateURR(ie.NewURRID(id), ie.NewMeasurementMethod(false, true, false), ie.NewReportingTriggers(2, 0), ie.NewVolumeThreshold(1, 1000000, 0, 0)))
	}
	response := sessionLimitExchange(t, conn, peer, message.NewSessionEstablishmentRequest(0, 2, fields...)).(*message.SessionEstablishmentResponse)
	if cause := pipelineCause(t, response); cause != ie.CauseRequestAccepted {
		t.Fatalf("large session rejected with cause %d", cause)
	}
	up, err := response.UPFSEID.FSEID()
	if err != nil {
		t.Fatal(err)
	}
	s := conn.associationByID(node).Sessions[up.SEID]
	if len(s.PDRs) != rules || len(s.FARs) != rules || len(s.QERs) != rules || len(s.URRs) != rules {
		t.Fatalf("installed PDR/FAR/QER/URR counts = %d/%d/%d/%d", len(s.PDRs), len(s.FARs), len(s.QERs), len(s.URRs))
	}
}

func TestPFCPParseBudgetDropsEntireBundle(t *testing.T) {
	conn := newProtocolConnection(t)
	peer := identityPeer(t, "127.0.0.2", 0)
	address := peer.LocalAddr().(*net.UDPAddr)
	sessionLimitExchange(t, conn, peer, message.NewAssociationSetupRequest(1, ie.NewNodeIDFQDN("cp.example"), ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp), ie.NewCPFunctionFeatures(0x10)))
	assoc := conn.associationByID("cp.example")
	if !conn.supportsBundle(assoc) {
		t.Fatal("bundling not negotiated")
	}
	session := NewSession(11, 22, "", "", false)
	assoc.Sessions[11] = session
	first := message.NewSessionDeletionRequest(11, 2)
	nested := ie.NewPDRID(1)
	for range 9 {
		nested = ie.NewPDI(nested)
	}
	// The IE budget spans both frames.
	fields := make([]*ie.IE, 4096)
	for i := range fields {
		fields[i] = ie.New(4000, nil)
	}
	frames := []message.Message{first}
	for i := range 256 {
		frames = append(frames, message.NewSessionDeletionRequest(11, uint32(i+3)))
	}
	for _, tc := range []struct {
		resource string
		limit    int
		messages []message.Message
	}{
		{"grouped depth", 8, []message.Message{first, message.NewSessionModificationRequest(11, 3, nested)}},
		{"IE count", 8192, []message.Message{message.NewSessionDeletionRequest(11, 2, fields...), message.NewSessionModificationRequest(11, 3, append(fields, ie.New(4000, nil))...)}},
		{"frame count", 256, frames},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			wire, err := message.MarshalDatagram(tc.messages...)
			if err != nil {
				t.Fatal(err)
			}
			counter := PfcpDatagramParseErrors.WithLabelValues("budget")
			before := counterValue(t, counter)
			err = conn.pfcpHandlerMap.Handle(conn, wire, address, conn.receiveContext())
			var limit *ie.LimitError
			if !errors.As(err, &limit) || limit.Resource != tc.resource || limit.Limit != tc.limit {
				t.Fatalf("unexpected parse result: %v", err)
			}
			conn.Handle(wire, address)
			if delta := counterValue(t, counter) - before; delta != 2 {
				t.Fatalf("counted %v budget failures, want 2", delta)
			}
			if assoc.Sessions[11] != session || isolationRead(t, peer, 20*time.Millisecond) != nil {
				t.Fatal("processed part of over-budget bundle")
			}
		})
	}
}

func TestPFCPParseWarningsRateLimited(t *testing.T) {
	conn := newProtocolConnection(t)
	var output bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&output).Level(zerolog.WarnLevel)
	defer func() { log.Logger = previous }()
	counter := PfcpDatagramParseErrors.WithLabelValues("malformed")
	before := counterValue(t, counter)
	budget := PfcpDatagramParseErrors.WithLabelValues("budget")
	beforeBudget := counterValue(t, budget)
	group := ie.NewPDRID(1)
	for range 9 {
		group = ie.NewPDI(group)
	}
	overBudget := protocolWire(t, message.NewSessionModificationRequest(11, 1, group))
	address := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8805}
	for range 100 {
		conn.Handle([]byte{0x20}, address)
		conn.Handle(overBudget, address)
	}
	if delta := counterValue(t, counter) - before; delta != 100 {
		t.Fatalf("counted %v malformed datagrams", delta)
	}
	if delta := counterValue(t, budget) - beforeBudget; delta != 100 {
		t.Fatalf("counted %v over-budget datagrams", delta)
	}
	if bytes.Count(output.Bytes(), []byte("\n")) != 1 || !bytes.Contains(output.Bytes(), []byte("Invalid PFCP datagram")) {
		t.Fatalf("unexpected warnings: %s", output.String())
	}
	conn.nextParseWarning.Store(time.Now().Add(-time.Second).UnixNano())
	conn.Handle([]byte{0x20}, address)
	if bytes.Count(output.Bytes(), []byte("\n")) != 2 {
		t.Fatal("warnings did not resume after the interval")
	}
}
