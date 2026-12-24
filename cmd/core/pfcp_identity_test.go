package core

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func identityPeer(t *testing.T, address string, port int) *net.UDPConn {
	t.Helper()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(address), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	return peer
}

func identityRead(t *testing.T, peer *net.UDPConn) message.Message {
	t.Helper()
	msg, err := message.Parse(readTransaction(t, peer))
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func identitySetup(t *testing.T, conn *PfcpConnection, peer *net.UDPConn, node string) {
	t.Helper()
	conn.Handle(protocolWire(t, message.NewAssociationSetupRequest(1, newIeNodeID(node), ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0)))), peer.LocalAddr().(*net.UDPAddr))
	response := identityRead(t, peer).(*message.AssociationSetupResponse)
	if cause, err := response.Cause.Cause(); err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("setup cause %d: %v", cause, err)
	}
	if stamp, err := response.RecoveryTimeStamp.RecoveryTimeStamp(); err != nil || !stamp.Equal(conn.RecoveryTimestamp.Truncate(time.Second)) {
		t.Fatalf("setup recovery time stamp %v: %v", stamp, err)
	}
}

// identityConnection returns a protocol connection with a TEID pool, so that the
// UP function can allocate the F-TEIDs it must allocate (TS 29.244 V20.2.0 clause 5.5.1).
func identityConnection(t *testing.T) *PfcpConnection {
	t.Helper()
	conn := newProtocolConnection(t)
	resources, err := service.NewResourceManager("", 16)
	if err != nil {
		t.Fatal(err)
	}
	conn.ResourceManager = resources
	return conn
}

func identityEstablish(t *testing.T, conn *PfcpConnection, peer *net.UDPConn, node, entity string) uint64 {
	t.Helper()
	request := message.NewSessionEstablishmentRequest(0, 2,
		newIeNodeID(node), ie.NewFSEID(77, net.ParseIP(entity).To4(), nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), ie.NewFTEID(5, 0, nil, nil, 0)), ie.NewFARID(1)), // TS 29.244 V20.2.0 clause 5.5.1: the UP function allocates the F-TEID.
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(1)))
	conn.Handle(protocolWire(t, request), peer.LocalAddr().(*net.UDPAddr))
	response := identityRead(t, peer).(*message.SessionEstablishmentResponse)
	if cause, err := response.Cause.Cause(); err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d: %v", cause, err)
	}
	fseid, err := response.UPFSEID.FSEID()
	if err != nil {
		t.Fatal(err)
	}
	return fseid.SEID
}

func TestOriginatedNodeRequestUsesNodeIDAndRegisteredPort(t *testing.T) {
	conn := policyConnection(t, config.UpfConfig{PfcpPeers: []config.PFCPPeerConfig{{NodeID: "127.0.0.3", Addresses: []string{"127.0.0.2"}}}})
	source := identityPeer(t, "127.0.0.2", 0)
	node := identityPeer(t, "127.0.0.3", 8805)
	identitySetup(t, conn, source, "127.0.0.3")
	if err := SendHeartbeatRequest(conn, 0, "127.0.0.2"); err != nil {
		t.Fatal(err)
	}
	if got := identityRead(t, node); got.MessageType() != message.MsgTypeHeartbeatRequest {
		t.Fatalf("request %T", got)
	}
	if err := SendAssociationUpdate(conn, conn.GetAssociation("127.0.0.2"), false, true); err != nil {
		t.Fatal(err)
	}
	if got := identityRead(t, node); got.MessageType() != message.MsgTypeAssociationUpdateRequest {
		t.Fatalf("request %T", got)
	}
}

func TestSessionIdentityIndependentOfSourceAddress(t *testing.T) {
	conn := identityConnection(t)
	source := identityPeer(t, "127.0.0.2", 0)
	second := identityPeer(t, "127.0.0.4", 0)
	third := identityPeer(t, "127.0.0.7", 0)
	endpoint := identityPeer(t, "127.0.0.6", 8805)
	identitySetup(t, conn, source, "cp.example")
	seid := identityEstablish(t, conn, second, "cp.example", "127.0.0.6")
	SendSessionReportUsage(conn, seid, 0, "cp.example", 9, 0, 1, 0, time.Now(), false)
	if got := identityRead(t, endpoint); got.MessageType() != message.MsgTypeSessionReportRequest || got.SEID() != 77 {
		t.Fatalf("report %T SEID %d", got, got.SEID())
	}
	for _, request := range []message.Message{message.NewSessionModificationRequest(seid, 3), message.NewSessionDeletionRequest(seid, 4)} {
		conn.Handle(protocolWire(t, request), third.LocalAddr().(*net.UDPAddr))
		response := identityRead(t, third)
		var cause *ie.IE
		switch response := response.(type) {
		case *message.SessionModificationResponse:
			cause = response.Cause
		case *message.SessionDeletionResponse:
			cause = response.Cause
		}
		if value, err := cause.Cause(); err != nil || value != ie.CauseRequestAccepted || response.SEID() != 77 {
			t.Fatalf("%T cause %d SEID %d: %v", response, value, response.SEID(), err)
		}
	}
}

func TestSharedSourceKeepsSeparateNodeIdentities(t *testing.T) {
	conn := newProtocolConnection(t)
	peer := identityPeer(t, "127.0.0.2", 0)
	identitySetup(t, conn, peer, "first.example")
	identitySetup(t, conn, peer, "second.example")
	if conn.GetAssiciationCount() != 2 {
		t.Fatal("different Node IDs sharing a source did not coexist")
	}
	conn.Handle(protocolWire(t, message.NewAssociationReleaseRequest(5, ie.NewNodeIDFQDN("second.example"))), peer.LocalAddr().(*net.UDPAddr))
	_ = identityRead(t, peer)
	if conn.GetAssiciationCount() != 1 {
		t.Fatal("release changed another node")
	}
}

func TestEstablishmentCannotBorrowAssociationOfDifferentNode(t *testing.T) {
	conn := newProtocolConnection(t)
	peer := identityPeer(t, "127.0.0.2", 0)
	identitySetup(t, conn, peer, "first.example")
	request := message.NewSessionEstablishmentRequest(0, 2, ie.NewNodeIDAddress(netip.MustParseAddr("127.0.0.2")), ie.NewFSEID(77, net.ParseIP("127.0.0.2"), nil), ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(0)), ie.NewFARID(1)), ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(1)))
	conn.Handle(protocolWire(t, request), peer.LocalAddr().(*net.UDPAddr))
	response := identityRead(t, peer).(*message.SessionEstablishmentResponse)
	if cause, _ := response.Cause.Cause(); cause != ie.CauseNoEstablishedPFCPAssociation {
		t.Fatalf("unknown Node ID borrowed association: cause %d", cause)
	}
}

func TestSessionControlAddressesChangeOnlyAfterAcceptedModification(t *testing.T) {
	conn := identityConnection(t)
	peer := identityPeer(t, "127.0.0.2", 0)
	identitySetup(t, conn, peer, "cp.example")
	seid := identityEstablish(t, conn, peer, "cp.example", "127.0.0.6")
	v4, v6 := net.ParseIP("127.0.0.7"), net.ParseIP("2001:db8::7")
	for _, reject := range []bool{true, false} {
		ies := []*ie.IE{ie.NewFSEID(88, v4, v6)}
		if reject {
			ies = append(ies, ie.NewUpdateFAR(ie.NewFARID(999), ie.NewApplyAction(1)))
		}
		req := message.NewSessionModificationRequest(seid, uint32(3+len(ies)), ies...)
		conn.Handle(protocolWire(t, req), peer.LocalAddr().(*net.UDPAddr))
		response := identityRead(t, peer).(*message.SessionModificationResponse)
		cause, _ := response.Cause.Cause()
		session := conn.associationByID("cp.example").Sessions[seid]
		if reject {
			if cause == ie.CauseRequestAccepted || session.RemoteSEID != 77 || !session.CPFSEIDIPv4.Equal(net.ParseIP("127.0.0.6")) || len(session.CPFSEIDIPv6) != 0 {
				t.Fatal("rejected modification changed CP F-SEID")
			}
		} else {
			if cause != ie.CauseRequestAccepted || session.RemoteSEID != 88 || !session.CPFSEIDIPv4.Equal(v4) || !session.CPFSEIDIPv6.Equal(v6) {
				t.Fatal("accepted modification did not retain both CP addresses")
			}
			snapshot := conn.AssociationSnapshots()["cp.example"].Sessions[seid]
			snapshot.CPFSEIDIPv4[0]++
			snapshot.CPFSEIDIPv6[0]++
			if !session.CPFSEIDIPv4.Equal(v4) || !session.CPFSEIDIPv6.Equal(v6) {
				t.Fatal("snapshot aliases CP addresses")
			}
		}
	}
}

func testContext(conn *PfcpConnection, source string) RequestContext {
	ctx := conn.receiveContext()
	ctx.peer = netip.AddrPortFrom(netip.MustParseAddr(source).Unmap(), 8805)
	return ctx
}

// Direct rule tests bypass wire validation but use the same identity lookup.
func handleFrom(handler PfcpFunc, conn *PfcpConnection, msg message.Message, source string) (message.Message, bool, error) {
	ctx := testContext(conn, source)
	// Planner fixtures deliberately omit unrelated mandatory rule groups.
	// Supply their session header here. Protocol tests use conn.Handle.
	v := &validatedRequest{msg: msg, point: N4PFCPKeyName, profile: conn.profile}
	switch r := msg.(type) {
	case *message.SessionEstablishmentRequest:
		v.establishmentHeader(r)
		v.hasQFI = requestHasQFI(r.CreateQER)
		ctx.validated = v
	case *message.SessionModificationRequest:
		v.modificationHeader(r)
		v.hasQFI = requestHasQFI(r.CreateQER) || requestHasQFI(r.UpdateQER)
		ctx.validated = v
	}
	ctx.bind(conn, msg, nil)
	return handler(conn, msg, ctx)
}

func testSEID(m *service.ResourceManager, index uint64) uint64 {
	return uint64(m.RecoveryTimestamp.Unix())<<32 | index
}

// Dual-stack fixtures intentionally signal from addresses other than the IP
// Node ID, including NAT and the peer's other address family.
func bindTestSources(conn *PfcpConnection, node string) {
	conn.peerBindings = map[string][]netip.Prefix{node: {netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}}
}

func restartTestEndpoint(t *testing.T, conn *PfcpConnection, cp *net.UDPConn, node string) *net.UDPConn {
	t.Helper()
	bindTestSources(conn, node)
	if node != "::1" {
		return cp
	}
	// Admit IPv4 signalling for an IPv6 Node ID on the dual-stack socket.
	conn.allowOffLoopback = true
	if err := conn.Update(":0", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	endpoint, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 8805})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = endpoint.Close() })
	return endpoint
}

func requestHasQFI(rules []*ie.IE) bool {
	for _, rule := range rules {
		field, _, err := qerQFI(rule)
		if err == nil && field != nil && !isNullIE(field) {
			return true
		}
	}
	return false
}
