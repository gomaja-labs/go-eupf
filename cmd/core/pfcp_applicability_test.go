package core

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// captureWarnings returns the warnings written while f runs.
func captureWarnings(f func()) string {
	var out bytes.Buffer
	logger, level := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(&out)
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	defer func() { log.Logger = logger; zerolog.SetGlobalLevel(level) }()
	f()
	return out.String()
}

// TS 29.244 V20.2.0 Tables 7.5.2.2-2, 7.5.2.5-1 and 7.5.4.5-1. QFI applies on
// N4 only, so an EPC reference point must store neither a QFI match nor a mark.
func TestQFIAppliesOnN4Only(t *testing.T) {
	const node = "qfi.example"
	for _, point := range []string{N4PFCPKeyName, SxaPFCPKeyName, SxbPFCPKeyName} {
		t.Run(point, func(t *testing.T) {
			applies := point == N4PFCPKeyName
			conn := sessionLimitConnection(t, 8, nil, nil)
			conn.referencePoint = point
			peer := identityPeer(t, "127.0.0.1", 0)
			identitySetup(t, conn, peer, node)
			request := sessionLimitRequest(node, 2, 1)
			request.CreatePDR = []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewFARID(1), ie.NewQERID(1),
				ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(5, 0, nil, nil, 0), ie.NewQFI(9)))}
			request.CreateQER = []*ie.IE{ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(0, 0), ie.NewQFI(9))}
			response := sessionLimitExchange(t, conn, peer, request).(*message.SessionEstablishmentResponse)
			if cause := pipelineCause(t, response); cause != ie.CauseRequestAccepted {
				t.Fatalf("establishment cause %d", cause)
			}
			fseid, err := response.UPFSEID.FSEID()
			if err != nil {
				t.Fatal(err)
			}
			check := func(step string, want uint8) {
				t.Helper()
				session := conn.associationByID(node).Sessions[fseid.SEID]
				if got := len(session.QERs); point == SxaPFCPKeyName && got != 0 || point != SxaPFCPKeyName && got != 1 {
					t.Errorf("%s: unexpected QER count %d on %s", step, got, point)
				}
				if got := len(session.PDRs[1].PdrInfo.QFIs) > 0; got != applies {
					t.Errorf("%s: PDI QFI stored = %t, want %t", step, got, applies)
				}
				for id, qer := range session.QERs {
					if qer.QerInfo.QFIPresent != applies || applies && qer.QerInfo.Qfi != want {
						t.Errorf("%s: QER %d QFIPresent = %t, Qfi = %d", step, id, qer.QerInfo.QFIPresent, qer.QerInfo.Qfi)
					}
				}
			}
			check("create", 9)
			update := message.NewSessionModificationRequest(fseid.SEID, 3, ie.NewUpdateQER(ie.NewQERID(1), ie.NewQFI(8)))
			if cause := pipelineCause(t, sessionLimitExchange(t, conn, peer, update)); cause != ie.CauseRequestAccepted {
				t.Fatalf("modification cause %d", cause)
			}
			check("update", 8)
		})
	}
}

// TS 29.244 V20.2.0 §7.6.9: discard an IE which the message does not define for
// this reference point, log an error and process the message.
func TestInapplicableIEIsReported(t *testing.T) {
	const node = "applicability.example"
	for _, tc := range []struct {
		point, want string
		set         func(*message.SessionEstablishmentRequest)
	}{
		{SxaPFCPKeyName, "7", func(r *message.SessionEstablishmentRequest) {
			r.CreateQER = []*ie.IE{ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(1, 1))}
		}},
		{SxbPFCPKeyName, "85", func(r *message.SessionEstablishmentRequest) { r.CreateBAR = ie.NewCreateBAR(ie.NewBARID(1)) }},
	} {
		t.Run(tc.point, func(t *testing.T) {
			conn := sessionLimitConnection(t, 8, nil, nil)
			conn.referencePoint = tc.point
			peer := identityPeer(t, "127.0.0.1", 0)
			identitySetup(t, conn, peer, node)
			request := sessionLimitRequest(node, 2, 1)
			tc.set(request)
			counter := inapplicableRequestIEs.WithLabelValues(tc.want)
			before := counterValue(t, counter)
			var cause uint8
			warnings := captureWarnings(func() { cause = pipelineCause(t, sessionLimitExchange(t, conn, peer, request)) })
			if cause != ie.CauseRequestAccepted || !strings.Contains(warnings, `"ie_type":`+tc.want+",") {
				t.Errorf("cause %d, warnings %q, want %s", cause, warnings, tc.want)
			}
			if got := counterValue(t, counter) - before; got != 1 {
				t.Errorf("counted %g inapplicable IEs of type %s, want 1", got, tc.want)
			}
		})
	}
}

// A datagram can hold thousands of discarded IEs, also from a peer without an
// association. The counter takes each one; the log takes one line per IE type.
func TestDiscardLogIsBounded(t *testing.T) {
	const discarded = 4000
	conn := sessionLimitConnection(t, 8, nil, nil)
	peer := identityPeer(t, "127.0.0.1", 0)
	children := []*ie.IE{ie.NewSourceInterface(0), ie.NewFTEID(5, 0, nil, nil, 0)}
	for range discarded {
		children = append(children, ie.New(ie.SDFFilter, nil))
	}
	request := sessionLimitRequest("bounded.example", 2, 1)
	request.CreatePDR = []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewFARID(1), ie.NewPDI(children...))}
	counter := discardedRequestIEs.WithLabelValues("23")
	before := counterValue(t, counter)
	var cause uint8
	warnings := captureWarnings(func() { cause = pipelineCause(t, sessionLimitExchange(t, conn, peer, request)) })
	if cause != ie.CauseNoEstablishedPFCPAssociation {
		t.Errorf("cause %d", cause)
	}
	if got := counterValue(t, counter) - before; got != discarded {
		t.Errorf("counted %g discards, want %d", got, discarded)
	}
	if lines := strings.Count(warnings, "\n"); lines > 3 {
		t.Errorf("one datagram wrote %d log lines", lines)
	}
	if strings.Count(warnings, `"ie_type":23,`) != 1 || !strings.Contains(warnings, `"count":4000`) {
		t.Errorf("missing SDF discard summary for %d IEs", discarded)
	}
}
