package core

import (
	"net"
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestUplinkIPv6PrefixesCannotBelongToTwoSessions(t *testing.T) {
	conn, peer := PreparePfcpConnectionWithConfig(t, config.UpfConfig{})
	conn.ResourceManager, _ = service.NewResourceManager("", 4)
	for i, address := range []string{"2001:db8::1", "2001:db8::2"} {
		req := message.NewSessionEstablishmentRequest(0, uint32(i+1), ie.NewNodeIDFQDN("test"), ie.NewFSEID(uint64(i+1), net.ParseIP(peer), nil), ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2)), ie.NewCreatePDR(ie.NewOuterHeaderRemoval(0), ie.NewPDRID(1), ie.NewPrecedence(100), ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), ie.NewFTEID(5, 0, nil, nil, 0), ie.NewUEIPAddress(1, "", address, 0, 0)), ie.NewFARID(1)))
		reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, req, peer)
		if err != nil {
			t.Fatal(err)
		}
		cause, _ := reply.(*message.SessionEstablishmentResponse).Cause.Cause()
		want := ie.CauseRequestAccepted
		if i == 1 {
			want = ie.CauseRuleCreationModificationFailure
		}
		if cause != want {
			t.Fatalf("session %d cause=%d want=%d", i, cause, want)
		}
	}
}

func TestMinimumUEIPv6PrefixLength(t *testing.T) {
	saved := config.Conf.MinUEIPv6PrefixLength
	t.Cleanup(func() { config.Conf.MinUEIPv6PrefixLength = saved })
	for _, tc := range []struct {
		minimum                   int
		flags, delegation, length uint8
		want                      int
	}{
		{0, 13, 64, 0, -1}, {0, 13, 17, 0, -1}, {0, 69, 0, 47, -1}, {0, 13, 16, 0, 48}, {0, 5, 0, 0, 64}, {56, 69, 0, 55, -1}, {56, 69, 0, 56, 56}, {40, 69, 0, 44, 44},
	} {
		config.Conf.MinUEIPv6PrefixLength = tc.minimum
		ctx := NewPDRCreationContext(NewSession(1, 2, "", "", false), emptyResources(t))
		var pdr SPDRInfo
		err := ctx.extractPDR(ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPDI(ie.NewSourceInterface(1), ie.NewUEIPAddress(tc.flags, "", "2001:db8:abcd:9876::1234", tc.delegation, tc.length))), &pdr)
		if (err != nil) != (tc.want < 0) || pdr.keys.v6.Prefix().Bits() != tc.want {
			t.Fatalf("%+v got %v err=%v", tc, pdr.keys.v6.Prefix(), err)
		}
		if err == nil && (!pdr.Ipv6.Equal(net.ParseIP("2001:db8:abcd:9876::1234")) || !pdr.PdrInfo.UEIPv6.Equal(pdr.keys.v6.Prefix().Addr().AsSlice())) {
			t.Fatal("raw and masked addresses not preserved separately")
		}
	}
}
