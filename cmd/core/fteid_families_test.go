package core

import (
	"net"
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestFTEIDChooseOfferedAddressFamilies(t *testing.T) {
	for _, test := range []struct {
		name  string
		flags uint8
		want  uint8
		ipv6  bool
	}{
		{"IPv4", 5, 1, false}, {"IPv4AndIPv6", 7, 1, false}, {"IPv6Unavailable", 6, 76, false},
		{"IPv6", 6, 1, true}, {"IPv4AndIPv6WithIPv6Removal", 7, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var removal uint8
			if test.ipv6 {
				old := config.Conf
				t.Cleanup(func() { config.Conf = old })
				config.Conf.N3IPv6Address, config.Conf.N9IPv6Address = "2001:db8::1", "2001:db8::2"
				removal = 1
			}
			conn, peer := PreparePfcpConnectionWithConfig(t, config.UpfConfig{})
			conn.ResourceManager, _ = service.NewResourceManager("", 32)
			req := message.NewSessionEstablishmentRequest(0, 1, ie.NewNodeIDFQDN("test"), ie.NewFSEID(42, net.ParseIP(peer), nil),
				ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2), ie.NewForwardingParameters(ie.NewDestinationInterface(1))),
				ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(test.flags, 0, nil, nil, 0)), ie.NewOuterHeaderRemoval(removal), ie.NewFARID(1)))
			reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, req, peer)
			if err != nil {
				t.Fatal(err)
			}
			response := reply.(*message.SessionEstablishmentResponse)
			cause, _ := response.Cause.Cause()
			if cause != test.want {
				t.Fatalf("Cause %d, want %d", cause, test.want)
			}
			if cause == 1 {
				if len(response.CreatedPDR) != 1 {
					t.Fatal("missing allocated F-TEID")
				}
				created, err := response.CreatedPDR[0].CreatedPDR()
				if err != nil {
					t.Fatal(err)
				}
				allocated, err := created.FTEID[0].FTEID()
				if err != nil {
					t.Fatal(err)
				}
				if test.ipv6 {
					if allocated.Flags != 2 || allocated.TEID == 0 || !allocated.IPv6Address.Equal(net.ParseIP(config.Conf.N3IPv6Address)) || allocated.IPv4Address != nil {
						t.Fatalf("wrong allocated families: %+v", allocated)
					}
				} else if allocated.Flags != 1 || allocated.TEID == 0 || !allocated.IPv4Address.Equal(conn.n3Address) || allocated.IPv6Address != nil {
					t.Fatalf("wrong allocated families: %+v", allocated)
				}
				// Changing just the FAR clones the session. The untouched PDR
				// must still match its provisioned tunnel family.
				seid, err := response.UPFSEID.FSEID()
				if err != nil {
					t.Fatal(err)
				}
				mod := message.NewSessionModificationRequest(seid.SEID, 2, ie.NewUpdateFAR(ie.NewFARID(1),
					ie.NewUpdateForwardingParameters(ie.NewTransportLevelMarking([]byte{0, 0xfc}))))
				updated, _, err := handleFrom(HandlePfcpSessionModificationRequest, conn, mod, peer)
				if err != nil {
					t.Fatal(err)
				}
				if cause, err := updated.(*message.SessionModificationResponse).Cause.Cause(); err != nil || cause != ie.CauseRequestAccepted {
					t.Fatalf("marking-only modification: cause %d err %v", cause, err)
				}
				session := conn.GetAssociation(peer).Sessions[seid.SEID]
				pdr, far := session.PDRs[1], session.FARs[1].FarInfo
				if (pdr.LocalFTEIDIPv6 != nil) != test.ipv6 || (pdr.LocalFTEIDIPv4 != nil) == test.ipv6 || !far.DscpPresent || far.Dscp != 0 {
					t.Fatalf("after modification: IPv4=%v IPv6=%v FAR=%+v", pdr.LocalFTEIDIPv4, pdr.LocalFTEIDIPv6, far)
				}
			}
		})
	}
}

func TestIPv6CoreTunnelUsesIPv6InterfaceAddresses(t *testing.T) {
	old := config.Conf
	t.Cleanup(func() { config.Conf = old })
	conn, _ := PreparePfcpConnectionWithConfig(t, config.UpfConfig{})
	conn.n3Address, conn.n9Address = net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.1")
	config.Conf.N3IPv6Address, config.Conf.N9IPv6Address = "2001:db8::1", "2001:db8::2"
	session := NewSession(1, 2, "", "", false)
	pdr := SPDRInfo{Teid: 1, SourceInterface: ie.SrcInterfaceCore, LocalFTEIDIPv6: net.ParseIP(config.Conf.N9IPv6Address)}
	pdr.PdrInfo.SourceInterfacePresent = true
	session.PutPDR(1, pdr)
	if err := validateSessionRuleShapes(conn, session); err != nil {
		t.Fatal(err)
	}
	conn.n9Address = net.ParseIP("192.0.2.2")
	config.Conf.N3IPv6Address = "2001:db8:0::2"
	if err := validateSessionRuleShapes(conn, session); err == nil {
		t.Fatal("accepted indistinguishable IPv6 N3 and N9 ingress")
	}
	oldRoles := config.Conf.InterfaceRoles
	t.Cleanup(func() { config.Conf.InterfaceRoles = oldRoles })
	config.Conf.InterfaceRoles = map[string][]string{"access": {"n3", "n9"}}
	if validateSessionRuleShapes(conn, session) == nil {
		t.Fatal("combined N3 and N9 cannot identify Core on a shared address")
	}
	config.Conf.InterfaceRoles["core"] = []string{"n9"}
	if err := validateSessionRuleShapes(conn, session); err != nil {
		t.Fatalf("dedicated N9 ingress: %v", err)
	}
}

func TestCPFunctionTunnelRules(t *testing.T) {
	for _, rule := range []*ie.IE{
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCPFunction), ie.NewFTEID(7, 0, nil, nil, 0)), ie.NewOuterHeaderRemoval(6)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2), ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCPFunction), ie.NewOuterHeaderCreation(0x100, 200, "192.0.2.10", "", 0, 0, 0))),
	} {
		if err := validateRuleCapability(rule, nil); err != nil {
			t.Errorf("CP-function tunnel rejected: %v", err)
		}
	}
}
