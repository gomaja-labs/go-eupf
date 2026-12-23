package core

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestAddresslessCPFSEID(t *testing.T) {
	for _, procedure := range []string{"establishment", "modification"} {
		t.Run(procedure, func(t *testing.T) {
			conn := sessionLimitConnection(t, 1, nil, nil)
			peer := identityPeer(t, "127.0.0.1", 0)
			const node = "cp.example"
			identitySetup(t, conn, peer, node)
			assoc := conn.associationByID(node)
			request := sessionLimitRequest(node, 2, 1)
			// A raw IE bypasses the encoder's address check.
			invalid := ie.New(ie.FSEID, []byte{0, 0, 0, 0, 0, 0, 0, 0, 99})
			if _, err := invalid.FSEID(); !errors.Is(err, ie.ErrInvalidValue) {
				t.Fatalf("address-less F-SEID decode error = %v", err)
			}
			var response message.Message
			var offending *ie.IE
			switch procedure {
			case "establishment":
				request.CPFSEID = invalid
				reply := sessionLimitExchange(t, conn, peer, request).(*message.SessionEstablishmentResponse)
				response, offending = reply, reply.OffendingIE
				if len(assoc.Sessions) != 0 {
					t.Error("invalid establishment admitted a session")
				}
			case "modification":
				reply := sessionLimitExchange(t, conn, peer, request).(*message.SessionEstablishmentResponse)
				up, err := reply.UPFSEID.FSEID()
				if err != nil {
					t.Fatal(err)
				}
				before := assoc.Sessions[up.SEID]
				change := message.NewSessionModificationRequest(up.SEID, 3, invalid)
				result := sessionLimitExchange(t, conn, peer, change).(*message.SessionModificationResponse)
				response, offending = result, result.OffendingIE
				if assoc.Sessions[up.SEID] != before || result.SEID() != 1002 {
					t.Error("invalid modification changed the session or response SEID")
				}
			}
			if cause := pipelineCause(t, response); cause != ie.CauseMandatoryIEIncorrect {
				t.Errorf("cause = %d, want 69", cause)
			}
			if typ, err := offending.OffendingIE(); err != nil || typ != ie.FSEID {
				t.Errorf("offending IE = %d, want 57 (error %v)", typ, err)
			}
		})
	}
}

func TestInactivityReportFailureIsLocal(t *testing.T) {
	for _, target := range []string{"missing address", "IPv6 on IPv4 socket"} {
		t.Run(target, func(t *testing.T) {
			conn := sessionLimitConnection(t, 1, nil, &activityPlane{MapOperationsMock: &MapOperationsMock{}})
			peer := identityPeer(t, "127.0.0.1", 0)
			const node = "cp.example"
			identitySetup(t, conn, peer, node)
			req := sessionLimitRequest(node, 2, 1)
			req.UserPlaneInactivityTimer = ie.NewUserPlaneInactivityTimer(time.Second)
			reply := sessionLimitExchange(t, conn, peer, req).(*message.SessionEstablishmentResponse)
			up, err := reply.UPFSEID.FSEID()
			if err != nil {
				t.Fatal(err)
			}
			session := conn.associationByID(node).Sessions[up.SEID]
			session.CPFSEIDIPv4 = nil
			if target == "IPv6 on IPv4 socket" {
				session.CPFSEIDIPv6 = net.IPv6loopback
			}
			session.activity.last = time.Now().Add(-time.Minute)
			failures := conn.Failures()
			initial := counterValue(t, PfcpReportFailures.WithLabelValues("missing_address"))
			forceInactivityPoll(conn)
			conn.serviceInactivity(time.Now())
			if err := conn.FatalError(); err != nil || conn.isClosed() {
				t.Fatalf("report failure stopped connection: %v", err)
			}
			select {
			case err := <-failures:
				t.Fatal(err)
			default:
			}
			if session.inactivityArmed || counterValue(t, PfcpReportFailures.WithLabelValues("missing_address")) != initial+1 || len(conn.transport.pending) != 0 {
				t.Fatal("unreachable CP entity admitted for report delivery")
			}
			if got := sessionLimitExchange(t, conn, peer, message.NewHeartbeatRequest(4, ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0)), nil)); got.MessageType() != message.MsgTypeHeartbeatResponse {
				t.Fatalf("connection failed to answer heartbeat: %T", got)
			}
		})
	}
}
