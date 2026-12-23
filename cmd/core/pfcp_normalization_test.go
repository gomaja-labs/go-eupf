package core

import (
	"net"
	"slices"
	"strconv"
	"testing"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

// TS 29.244 V20.2.0 §§7.2.3.2, 7.6.6–8. Exercise actual TLVs, including
// children whose own Length exceeds the remaining bytes of a valid group.
func TestSessionIENormalization(t *testing.T) {
	pipelineQuiet(t)
	const node = "normalize.example"
	tunnel := ie.NewFTEID(5, 0, nil, nil, 0)
	pdr := func(precedence, pdi, far *ie.IE, extra ...*ie.IE) *ie.IE {
		return ie.NewCreatePDR(append([]*ie.IE{ie.NewPDRID(2), precedence, pdi, far}, extra...)...)
	}
	precedence, far := ie.NewPrecedence(1), ie.NewFARID(1)
	pdi := ie.NewPDI(ie.NewSourceInterface(0), tunnel)
	withOptions := func(options ...*ie.IE) *ie.IE {
		return pdr(precedence, ie.NewPDI(append([]*ie.IE{ie.NewSourceInterface(0), tunnel}, options...)...), far)
	}
	addressless := ie.New(ie.FSEID, make([]byte, 9))
	badBAR := ie.NewCreateBAR(ie.New(ie.BARID, nil))
	brokenBAR := ie.New(ie.CreateBAR, []byte{0, 88, 0, 1})
	brokenPDI := ie.New(ie.PDI, []byte{0, 20, 0, 1, 0, 0, 23, 0, 3, 1})
	for _, point := range []string{N4PFCPKeyName, SxaPFCPKeyName, SxbPFCPKeyName} {
		for _, procedure := range []string{"establishment", "modification"} {
			mod := procedure == "modification"
			group, missing := "M", uint8(66)
			bar, barCause, barIE := "O", uint8(1), ie.IEType(0)
			timerCause, timerIE := uint8(1), ie.IEType(0)
			if mod {
				group, missing = "C", 67
				bar, barCause, barIE = "C", 69, 88
				timerCause, timerIE = 69, 117
			}
			precedenceCause, precedenceIE := missing, ie.IEType(29)
			if point == SxaPFCPKeyName {
				precedenceCause, precedenceIE = 1, 0
				timerCause, timerIE = 1, 0
			}
			if point == SxbPFCPKeyName {
				barCause, barIE = 1, 0
			}
			barMissing := uint8(1)
			if mod && point != SxbPFCPKeyName {
				barMissing = 67
			}
			unsupported, unsupportedIE := uint8(76), ie.IEType(23)
			if point == SxaPFCPKeyName {
				unsupported, unsupportedIE = 1, 0
			}
			qerCause, qerIE, windowCause, windowIE := uint8(69), ie.MBR, uint8(76), ie.AveragingWindow
			if point == SxaPFCPKeyName {
				qerCause, qerIE, windowCause, windowIE = 1, 0, 1, 0
			}
			qer := func(option *ie.IE) *ie.IE { return ie.NewCreateQER(ie.NewQERID(2), ie.NewGateStatus(0, 0), option) }
			for _, tc := range []struct {
				name      string
				field     *ie.IE
				cause     uint8
				offending ie.IEType
			}{
				{group + "-FSEID-addressless", addressless, 69, 57},
				{group + "-precedence-missing", pdr(nil, pdi, far), precedenceCause, precedenceIE},
				{group + "-source-missing", pdr(precedence, ie.NewPDI(tunnel), far), missing, 20},
				{group + "-source-bad", pdr(precedence, ie.NewPDI(ie.New(ie.SourceInterface, nil), tunnel), far), 69, 20},
				{group + "-PDRID-framing", ie.New(ie.CreatePDR, []byte{0, 56, 0, 2, 1}), 68, 56},
				{"C-FARID-missing", pdr(precedence, pdi, nil), 67, 108},
				{"C-FARID-bad", pdr(precedence, pdi, ie.New(ie.FARID, []byte{1})), 69, 108},
				{"C-OHR-unknown", pdr(precedence, pdi, far, ie.New(ie.OuterHeaderRemoval, []byte{255})), 69, 95},
				{"C-OHR-unsupported", pdr(precedence, pdi, far, ie.NewOuterHeaderRemoval(2)), ie.CauseServiceNotSupported, 95},
				{"C-MBR-bad", qer(ie.New(ie.MBR, []byte{1})), qerCause, qerIE},
				{"O-averaging-window-bad", qer(ie.New(ie.AveragingWindow, []byte{1})), 1, 0},
				{"O-averaging-window-unsupported", qer(ie.NewAveragingWindow(2)), windowCause, windowIE},
				{"C-forwarding-missing", ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(2)), 67, 4},
				{"C-destination-missing", ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(2), ie.NewForwardingParameters()), 67, 42},
				{"O-SDF-framing", pdr(precedence, brokenPDI, far), 68, 23},
				{"O-SDF-bad-inner-length", withOptions(ie.New(ie.SDFFilter, []byte{1, 0, 255, 255, 1})), 1, 0},
				{"O-QFI-bad", withOptions(ie.New(ie.QFI, nil)), 1, 0},
				{"O-UE-bad", withOptions(ie.New(ie.UEIPAddress, []byte{2, 1})), 1, 0},
				{"O-no-key-after-discard", pdr(precedence, ie.NewPDI(ie.NewSourceInterface(0), ie.New(ie.FTEID, []byte{1})), far), 73, 0},
				{"O-SDF-unsupported", withOptions(ie.NewSDFFilter("", nil, nil, nil, 1)), unsupported, unsupportedIE},
				{bar + "-BARID-missing", ie.NewCreateBAR(), barMissing, barIE},
				{bar + "-BARID-bad", badBAR, barCause, barIE},
				{bar + "-BARID-framing", brokenBAR, 68, 88},
				{bar + "-timer-bad", ie.New(ie.UserPlaneInactivityTimer, []byte{1}), timerCause, timerIE},
			} {
				t.Run(point+"/"+procedure+"/"+tc.name, func(t *testing.T) {
					conn := sessionLimitConnection(t, 4, nil, nil)
					conn.referencePoint = point
					peer := identityPeer(t, "127.0.0.1", 0)
					identitySetup(t, conn, peer, node)
					req := sessionLimitRequest(node, 2, 1)
					var reply message.Message
					var offending *ie.IE
					assoc := conn.associationByID(node)
					if mod {
						est := sessionLimitExchange(t, conn, peer, req).(*message.SessionEstablishmentResponse)
						up, err := est.UPFSEID.FSEID()
						if err != nil {
							t.Fatal(err)
						}
						before := assoc.Sessions[up.SEID]
						result := sessionLimitExchange(t, conn, peer, message.NewSessionModificationRequest(up.SEID, 3, tc.field)).(*message.SessionModificationResponse)
						reply, offending = result, result.OffendingIE
						if tc.cause != 1 && (assoc.Sessions[up.SEID] != before || before.RemoteSEID != 1002 || !before.CPFSEIDIPv4.Equal(net.ParseIP("127.0.0.25"))) {
							t.Error("rejected update replaced session")
						}
					} else {
						fields := []*ie.IE{req.NodeID, req.CreateFAR[0], req.CreatePDR[0]}
						if tc.field.Type != ie.FSEID {
							fields = append(fields, req.CPFSEID)
						}
						fields = append(fields, tc.field)
						result := sessionLimitExchange(t, conn, peer, message.NewSessionEstablishmentRequest(0, 2, fields...)).(*message.SessionEstablishmentResponse)
						reply, offending = result, result.OffendingIE
						if tc.cause != 1 && len(assoc.Sessions) != 0 {
							t.Error("rejected request created session")
						}
					}
					var got ie.IEType
					if offending != nil {
						var err error
						got, err = offending.OffendingIE()
						if err != nil {
							t.Fatal(err)
						}
					}
					if cause := pipelineCause(t, reply); cause != tc.cause || got != tc.offending {
						t.Fatalf("cause %d, offending IE %d, want %d and %d", cause, got, tc.cause, tc.offending)
					}
				})
			}
		}
	}
}

// A valid BAR requires a packet-buffer journal at installation. Check
// normalization independently, before the journal or any maps are opened.
func TestBARParameterApplicability(t *testing.T) {
	for _, point := range []string{N4PFCPKeyName, SxaPFCPKeyName, SxbPFCPKeyName} {
		for _, typ := range []ie.IEType{ie.DownlinkDataNotificationDelay, ie.SuggestedBufferingPacketsCount} {
			t.Run(point+"/"+typ.String(), func(t *testing.T) {
				applies := (point == SxaPFCPKeyName && typ == ie.DownlinkDataNotificationDelay) || (point == N4PFCPKeyName && typ == ie.SuggestedBufferingPacketsCount)
				field := ie.NewCreateBAR(ie.NewBARID(1), ie.New(typ, nil))
				req := sessionLimitRequest("bar.example", 2, 1)
				req.CreateBAR = field
				var wantDiscards []ie.IEType
				if applies {
					wantDiscards = []ie.IEType{typ}
				}
				v, fail := normalizeRequest(req, point, DefaultProfile{})
				if fail != nil || (v.msg.(*message.SessionEstablishmentRequest).CreateBAR == nil) != (point == SxbPFCPKeyName) || !slices.Equal(v.discards, wantDiscards) {
					t.Fatalf("establishment failure %v, discards %v", fail, v.discards)
				}
				_, fail = normalizeRequest(message.NewSessionModificationRequest(1, 3, field), point, DefaultProfile{})
				if applies && (fail == nil || fail.cause != 69 || fail.offending != typ) || !applies && fail != nil {
					t.Fatalf("modification failure %v", fail)
				}
			})
		}
	}
}

// A bad element of a repeated optional IE must not discard its siblings,
// contribute to their capacity, or be counted again on a retransmission.
func TestOptionalDiscardsAndReplay(t *testing.T) {
	pipelineQuiet(t)
	conn := sessionLimitConnection(t, 1, nil, nil)
	peer := identityPeer(t, "127.0.0.1", 0)
	const node = "discards.example"
	identitySetup(t, conn, peer, node)
	req := sessionLimitRequest(node, 2, 1)
	req.CreateBAR = ie.NewCreateBAR(ie.New(ie.BARID, nil))
	req.RecoveryTimeStamp = ie.New(ie.RecoveryTimeStamp, []byte{1})
	req.CreatePDR = []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewFARID(1),
		ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(5, 0, nil, nil, 0),
			ie.New(ie.UEIPAddress, []byte{0}),
			ie.New(ie.SDFFilter, []byte{1, 0, 255, 255}), ie.NewSDFFilter("permit out udp from 192.0.2.1 53 to 10.0.0.1 1234", nil, nil, nil, 0),
			ie.NewSDFFilter("invalid", nil, nil, nil, 0), ie.New(ie.QFI, nil), ie.NewQFI(5)))}
	counts := map[string]float64{"85": 1, "96": 1, "93": 1, "23": 2, "124": 1}
	before := map[string]float64{}
	for typ := range counts {
		before[typ] = counterValue(t, discardedRequestIEs.WithLabelValues(typ))
	}
	sdfBefore := counterValue(t, ignoredSDFFilters)
	for range 2 {
		reply := sessionLimitExchange(t, conn, peer, req).(*message.SessionEstablishmentResponse)
		if cause := pipelineCause(t, reply); cause != 1 {
			t.Fatalf("cause %d", cause)
		}
		up, err := reply.UPFSEID.FSEID()
		if err != nil {
			t.Fatal(err)
		}
		s := conn.associationByID(node).Sessions[up.SEID]
		pdr := s.PDRs[1].PdrInfo
		if s.bar != nil || len(pdr.SdfFilter) != 1 || len(pdr.QFIs) != 1 || pdr.QFIs[0] != 5 {
			t.Fatal("incorrect optional discard or lost valid sibling")
		}
	}
	for typ, want := range counts {
		if delta := counterValue(t, discardedRequestIEs.WithLabelValues(typ)) - before[typ]; delta != want {
			t.Errorf("IE %s discarded %g times, want %g", typ, delta, want)
		}
	}
	if delta := counterValue(t, ignoredSDFFilters) - sdfBefore; delta != 2 {
		t.Fatalf("ignored SDF count %g, want 2", delta)
	}
}

func TestSessionHeaderAndRuleViewsAreReused(t *testing.T) {
	pipelineQuiet(t)
	conn := sessionLimitConnection(t, 1, nil, nil)
	peer := identityPeer(t, "127.0.0.1", 0)
	const node = "views.example"
	identitySetup(t, conn, peer, node)
	req := sessionLimitRequest(node, 2, 1)
	v, failure := normalizeRequest(req, N4PFCPKeyName, conn.profile)
	if failure != nil {
		t.Fatal(failure)
	}
	ctx := testContext(conn, "127.0.0.1")
	ctx.validated = v
	// Invalidate the original syntax after validation. The session, the
	// response and its replay entity must all use the same validated identity.
	req.CPFSEID.Payload = nil
	req.CreatePDR[0].ChildIEs = nil
	req.CreateFAR[0].ChildIEs = nil
	ctx.bind(conn, req, nil)
	reply, _, err := HandlePfcpSessionEstablishmentRequest(conn, req, ctx)
	if err != nil || pipelineCause(t, reply) != 1 || reply.SEID() != 1002 || ctx.entity != "127.0.0.25" {
		t.Fatalf("validated request lost: %v %v", reply, err)
	}
	up, err := reply.(*message.SessionEstablishmentResponse).UPFSEID.FSEID()
	if err != nil {
		t.Fatal(err)
	}
	mod := message.NewSessionModificationRequest(up.SEID, 3, ie.NewFSEID(333, net.ParseIP("192.0.2.9"), nil))
	ctx.validated, failure = normalizeRequest(mod, N4PFCPKeyName, conn.profile)
	if failure != nil {
		t.Fatal(failure)
	}
	mod.CPFSEID.Payload = nil
	ctx.bind(conn, mod, nil)
	reply, _, err = HandlePfcpSessionModificationRequest(conn, mod, ctx)
	assoc := conn.associationByID(node)
	if err != nil || pipelineCause(t, reply) != 1 || reply.SEID() != 333 || assoc.sessionEntities[up.SEID] != "192.0.2.9" {
		t.Fatalf("replacement lost: %v %v", reply, err)
	}
}

// TS 29.244 V20.2.0 Table 7.5.4.1-1 defines null Trace Information as
// a stop request. Some peers also send an empty HPLMN S-NSSAI and a DNN
// consisting of just the network identifier.
func TestSessionMetadataCompatibility(t *testing.T) {
	pipelineQuiet(t)
	const node = "metadata.example"
	conn := sessionLimitConnection(t, 1, nil, nil)
	peer := identityPeer(t, "127.0.0.1", 0)
	identitySetup(t, conn, peer, node)
	counters := map[ie.IEType]float64{}
	for _, typ := range []ie.IEType{ie.APNDNN, ie.HPLMNSNSSAI, ie.TraceInformation} {
		counters[typ] = counterValue(t, discardedRequestIEs.WithLabelValues(strconv.Itoa(int(typ))))
	}
	req := sessionLimitRequest(node, 2, 1)
	req.APNDNN = ie.New(ie.APNDNN, []byte("\x08internet"))
	req.HPLMNSNSSAI = ie.New(ie.HPLMNSNSSAI, nil)
	resp := sessionLimitExchange(t, conn, peer, req).(*message.SessionEstablishmentResponse)
	if cause := pipelineCause(t, resp); cause != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", cause)
	}
	up, err := resp.UPFSEID.FSEID()
	if err != nil {
		t.Fatal(err)
	}
	update := message.NewSessionModificationRequest(up.SEID, 3, req.APNDNN, req.HPLMNSNSSAI, ie.New(ie.TraceInformation, nil))
	if cause := pipelineCause(t, sessionLimitExchange(t, conn, peer, update)); cause != ie.CauseRequestAccepted {
		t.Fatalf("modification cause %d", cause)
	}
	for typ, before := range counters {
		if delta := counterValue(t, discardedRequestIEs.WithLabelValues(strconv.Itoa(int(typ)))) - before; delta != 0 {
			t.Errorf("IE %d discarded %g times", typ, delta)
		}
	}
}

// TS 29.244 V20.2.0 Tables 7.4.4.1-1/2 and 7.4.4.3-1. Treat empty CP
// Function Features as absent on both Setup and Update.
func TestAssociationIENormalization(t *testing.T) {
	pipelineQuiet(t)
	conn := sessionLimitConnection(t, 1, nil, nil)
	peer := identityPeer(t, "127.0.0.1", 0)
	node := ie.NewNodeIDFQDN("association.example")
	stamp := ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp)
	counters := map[ie.IEType]float64{}
	for _, typ := range []ie.IEType{ie.CPPFCPEntityIPAddress, ie.CPFunctionFeatures, ie.PFCPAUReqFlags} {
		counters[typ] = counterValue(t, discardedRequestIEs.WithLabelValues(strconv.Itoa(int(typ))))
	}
	empty := ie.New(ie.CPFunctionFeatures, nil)
	resp := sessionLimitExchange(t, conn, peer, message.NewAssociationSetupRequest(1, node, stamp, empty)).(*message.AssociationSetupResponse)
	if cause := pipelineCause(t, resp); cause != ie.CauseRequestAccepted || len(conn.associationByID("association.example").CPFeatures) != 0 {
		t.Errorf("empty features on setup: cause %d or unexpected features", cause)
	}
	retention := ie.NewPFCPSessionRetentionInformation(ie.New(ie.CPPFCPEntityIPAddress, []byte{2}))
	resp = sessionLimitExchange(t, conn, peer, message.NewAssociationSetupRequest(2, node, stamp, ie.NewCPFunctionFeatures(16), retention)).(*message.AssociationSetupResponse)
	if cause, _ := resp.Cause.Cause(); cause != 1 {
		t.Fatalf("setup cause %d", cause)
	}
	update := message.NewAssociationUpdateRequest(3, node, empty, ie.New(ie.PFCPAUReqFlags, nil))
	reply := sessionLimitExchange(t, conn, peer, update).(*message.AssociationUpdateResponse)
	if cause, _ := reply.Cause.Cause(); cause != 1 || !slices.Equal(conn.associationByID("association.example").CPFeatures, []byte{16}) {
		t.Fatalf("update cause %d or lost existing features", cause)
	}
	for typ, before := range counters {
		want := 1.0
		if typ == ie.CPFunctionFeatures {
			want = 0
		}
		if delta := counterValue(t, discardedRequestIEs.WithLabelValues(strconv.Itoa(int(typ)))) - before; delta != want {
			t.Errorf("IE %d discarded %g times, want %g", typ, delta, want)
		}
	}
}
