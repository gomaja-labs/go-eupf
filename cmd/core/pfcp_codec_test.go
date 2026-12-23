package core

import (
	"fmt"
	"testing"
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

// Complete frames captured with go-pfcp 7abe21e4877c, before the V20.2.0 migration.
func TestOriginatedPFCPWire(t *testing.T) {
	profile := DefaultProfile{}
	start := time.Unix(1700000000, 0)
	node := profile.NodeID("up.example")
	for _, tc := range []struct {
		name string
		msg  message.Message
		want string
	}{
		{"heartbeat", message.NewHeartbeatRequest(1, ie.NewRecoveryTimeStamp(start)),
			"2001000c0000010000600004e8fe6f80"},
		{"setup", message.NewAssociationSetupRequest(1, buildDefaultSetupRequestIEs(profile, "up.example", start, []byte{0, 0x10})...),
			"2005002200000100003c000c02027570076578616d706c6500600004e8fe6f80002b00020010"},
		{"release preparation", message.NewAssociationUpdateRequest(1, node, ie.NewPFCPAUReqFlags(1)),
			"2007001900000100003c000c02027570076578616d706c6500a2000101"},
		{"local release", message.NewSessionReportRequest(77, 1, ie.NewReportType(ie.ReportTypeUISR), ie.NewPFCPSRReqFlags(1)),
			"21380016000000000000004d00000100002700014000a1000101"},
		{"downlink", message.NewSessionReportRequest(77, 1, ie.NewReportType(ie.ReportTypeDLDR), ie.NewDownlinkDataReport(ie.NewPDRID(9))),
			"2138001b000000000000004d00000100002700010100530006003800020009"},
		{"notification", message.NewSessionReportRequest(77, 1, ie.NewReportType(ie.ReportTypeDLDR), ie.NewDownlinkDataReport(ie.NewPDRID(9), ie.NewDownlinkDataServiceInformation(true, true, 3, 5))),
			"21380022000000000000004d0000010000270001010053000d003800020009002d0003030305"},
		{"inactivity", message.NewSessionReportRequest(77, 1, ie.NewReportType(ie.ReportTypeUPIR)),
			"21380011000000000000004d000001000027000108"},
		{"usage", message.NewSessionReportRequest(77, 1, buildSessionReportUsageIEs(profile, 1, 7, 100, 200, start, start.Add(time.Minute))...),
			"21380059000000000000004d0000010000270001020050004400510004000000010068000400000007003f0003020000004b0004e8fe6f80004c0004e8fe6fbc0042001907000000000000012c000000000000006400000000000000c8"},
		{"adc", message.NewSessionReportRequest(77, 1, buildSessionReportADCIEs(testHuaweiProfile, 1, 7, "permit out ip from any to assigned")...),
			"21380089000000000000004d000001000027000102005000740051000400000001006800040000000784d0000507db010306804b000307db018ca1000307db048cb1004907dbff2f0000227065726d6974206f75742069702066726f6d20616e7920746f2061737369676e65640001ff0040000001000000054101010000000000000000000000000000000000"},
		{"graceful", message.NewAssociationUpdateRequest(1, node, ie.NewPFCPAssociationReleaseRequest(true, false), ie.NewGracefulReleasePeriod(time.Minute)),
			"2007001e00000100003c000c02027570076578616d706c65006f0001010070000121"},
		{"enhanced", message.NewAssociationUpdateRequest(1, node, ie.NewPFCPAssociationReleaseRequest(false, true)),
			"2007001900000100003c000c02027570076578616d706c65006f000102"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fmt.Sprintf("%x", protocolWire(t, tc.msg)); got != tc.want {
				t.Errorf("%s wire = %s, want %s", tc.name, got, tc.want)
			}
		})
	}
}

// TS 29.244 V20.2.0 Table 8.2.1-1, notes 1 and 2.
func TestPFCPResponseCauseRanges(t *testing.T) {
	for code := uint8(4); code <= 63; code++ {
		response := message.NewSessionReportResponse(11, 1, ie.NewCause(code))
		if err := validateIncomingResponse(response); err != nil {
			t.Fatalf("cause %d rejected: %v", code, err)
		}
		// An unrelated validation failure must not become a peer rejection.
		if got := responseResult(response, ie.ErrInvalidValue).outcome; got != requestInvalid {
			t.Fatalf("cause %d classified as %s", code, got)
		}
	}
	for _, code := range []uint8{0, 64, ie.CauseUnknownRule, 255} {
		response := message.NewSessionReportResponse(11, 1, ie.New(ie.Cause, []byte{code}))
		want := requestRejected
		if code == 0 {
			want = requestInvalid
		}
		if got := responseResult(response, validateIncomingResponse(response)).outcome; got != want {
			t.Fatalf("cause %d classified as %s, want %s", code, got, want)
		}
	}
}

func TestPFCPSetupAcceptsUnrecognizedAcceptance(t *testing.T) {
	conn := newProtocolConnection(t)
	response := message.NewAssociationSetupResponse(1, ie.NewNodeIDFQDN("cp.example"), ie.NewCause(63), ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp))
	if _, _, err := handleFrom(HandlePfcpAssociationSetupResponse, conn, response, "127.0.0.2"); err != nil || conn.associationByID("cp.example") == nil {
		t.Fatalf("setup failed for acceptance cause 63: %v", err)
	}
	response.NodeID = nil
	if got := responseResult(response, validateIncomingResponse(response)).outcome; got != requestInvalid {
		t.Fatalf("accepted setup without Node ID classified as %s", got)
	}
}

// TS 29.244 V20.2.0 §§8.2.19, 8.2.31 and 8.2.287.
func TestPFCPUnsupportedAndInvalidSessionIEs(t *testing.T) {
	conn := sessionLimitConnection(t, 1, nil, nil)
	peer := identityPeer(t, "127.0.0.25", 0)
	const node = "cp.example"
	identitySetup(t, conn, peer, node)
	media := ie.NewMediaDistributionControlInformation(ie.MediaDistributionControlMDFEI)
	req := sessionLimitRequest(node, 2, 1)
	req.MediaDistributionControlInformation = media
	rejected := sessionLimitExchange(t, conn, peer, req).(*message.SessionEstablishmentResponse)
	if typ, err := rejected.OffendingIE.OffendingIE(); err != nil || typ != ie.MediaDistributionControlInformation || pipelineCause(t, rejected) != ie.CauseServiceNotSupported {
		t.Fatalf("establishment with media distribution: cause %d, offending IE %d (%v)", pipelineCause(t, rejected), typ, err)
	}
	established := sessionLimitExchange(t, conn, peer, sessionLimitRequest(node, 3, 1)).(*message.SessionEstablishmentResponse)
	up, err := established.UPFSEID.FSEID()
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		name      string
		field     *ie.IE
		offending ie.IEType
		cause     uint8
	}{
		{"media distribution", media, ie.MediaDistributionControlInformation, ie.CauseServiceNotSupported},
		{"simultaneous stop and resume", ie.New(ie.PFCPSMReqFlags, []byte{0x18}), ie.PFCPSMReqFlags, ie.CauseServiceNotSupported},
		{"spare triggers only", ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethod(false, true, false), ie.New(ie.ReportingTriggers, []byte{0, 0, 0xfc})), ie.ReportingTriggers, ie.CauseMandatoryIEIncorrect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := message.NewSessionModificationRequest(up.SEID, uint32(i+4), tc.field)
			reply := sessionLimitExchange(t, conn, peer, msg).(*message.SessionModificationResponse)
			if typ, err := reply.OffendingIE.OffendingIE(); err != nil || typ != tc.offending || pipelineCause(t, reply) != tc.cause {
				t.Fatalf("cause %d, offending IE %d (%v)", pipelineCause(t, reply), typ, err)
			}
		})
	}
}

// TS 29.244 V20.2.0 Tables 8.2.7-1 and 8.2.7-2 map reserved received GateStatus
// values 2 and 3 to CLOSED (1).
func TestPFCPReservedGateStatusMapsToClosed(t *testing.T) {
	conn := sessionLimitConnection(t, 1, nil, nil)
	peer := identityPeer(t, "127.0.0.25", 0)
	const node = "cp-gate.example"
	identitySetup(t, conn, peer, node)

	req := sessionLimitRequest(node, 2, 1)
	req.CreateQER = append(req.CreateQER,
		ie.NewCreateQER(ie.NewQERID(1), ie.New(ie.GateStatus, []byte{0x08})), // ul=2 (reserved), dl=0
		ie.NewCreateQER(ie.NewQERID(2), ie.New(ie.GateStatus, []byte{0x03})), // ul=0, dl=3 (reserved)
	)
	reply := sessionLimitExchange(t, conn, peer, req).(*message.SessionEstablishmentResponse)
	if got := pipelineCause(t, reply); got != ie.CauseRequestAccepted {
		t.Fatalf("reserved gate status establishment cause = %d, want %d", got, ie.CauseRequestAccepted)
	}
	up, err := reply.UPFSEID.FSEID()
	if err != nil {
		t.Fatal(err)
	}
	assoc := conn.associationByID(node)
	if assoc == nil {
		t.Fatal("missing association")
	}
	sess := assoc.Sessions[up.SEID]
	if sess == nil {
		t.Fatal("missing session")
	}
	if q1 := sess.GetQer(1); q1.QerInfo.GateStatusUL != ie.GateStatusClosed || q1.QerInfo.GateStatusDL != ie.GateStatusOpen {
		t.Fatalf("QER 1 gate = (%d,%d), want (%d,%d)", q1.QerInfo.GateStatusUL, q1.QerInfo.GateStatusDL, ie.GateStatusClosed, ie.GateStatusOpen)
	}
	if q2 := sess.GetQer(2); q2.QerInfo.GateStatusUL != ie.GateStatusOpen || q2.QerInfo.GateStatusDL != ie.GateStatusClosed {
		t.Fatalf("QER 2 gate = (%d,%d), want (%d,%d)", q2.QerInfo.GateStatusUL, q2.QerInfo.GateStatusDL, ie.GateStatusOpen, ie.GateStatusClosed)
	}
}
