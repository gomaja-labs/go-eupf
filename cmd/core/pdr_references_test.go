package core

import (
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestPDRReferenceLists(t *testing.T) {
	session := NewSession(9, 42, "", "", false)
	session.NewQer(20, 101, ebpf.QerInfo{Qfi: 9, QFIPresent: true})
	session.NewQer(10, 102, ebpf.QerInfo{Qfi: 5, QFIPresent: true})
	session.NewUrr(7, 103, ebpf.UrrInfo{})
	ctx := NewPDRCreationContext(session, nil)
	pdr := SPDRInfo{PdrID: 3}
	create := ie.NewCreatePDR(ie.NewPDRID(3), ie.NewPDI(ie.NewSourceInterface(1), ie.NewUEIPAddress(6, "192.0.2.3", "", 0, 0)),
		ie.NewQERID(20), ie.NewQERID(10), ie.NewQERID(20), ie.NewQERID(10), ie.NewQERID(20),
		ie.NewURRID(7), ie.NewURRID(7), ie.NewURRID(7), ie.NewURRID(7))
	if err := validateSessionRuleIDs(session, &ctx.views, []*ie.IE{create}); err != nil {
		t.Fatal(err)
	}
	if err := ctx.extractPDR(create, &pdr); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pdr.QERIDs, []uint32{20, 10}) || !slices.Equal(pdr.PdrInfo.QerIDs, []uint32{101, 102}) || !slices.Equal(pdr.URRIDs, []uint32{7}) || !slices.Equal(pdr.PdrInfo.UrrIDs, []uint32{103}) {
		t.Fatalf("bindings: %+v", pdr)
	}
	session.PutPDR(3, pdr)
	update := ie.NewUpdatePDR(ie.NewPDRID(3), ie.NewQERID(10), ie.NewQERID(10), ie.NewQERID(20))
	if err := ctx.extractPDR(update, &pdr); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pdr.PdrInfo.QerIDs, []uint32{102, 101}) || !slices.Equal(pdr.PdrInfo.UrrIDs, []uint32{103}) {
		t.Fatal("update changed order or cleared absent URRs")
	}
	update = ie.NewUpdatePDR(ie.NewPDRID(3), ie.NewQERID(123), ie.NewQERID(124), ie.NewQERID(125), ie.NewQERID(126), ie.NewQERID(127), ie.New(ie.QERID, nil), ie.NewQERID(10), ie.New(ie.URRID, nil), ie.NewURRID(999))
	if err := validateSessionRuleIDs(session, &ctx.views, []*ie.IE{update}); err != nil {
		t.Fatal(err)
	}
	if err := ctx.extractPDR(update, &pdr); err != nil {
		t.Fatal(err)
	}
	if pdr.QERIDs != nil || pdr.URRIDs != nil || pdr.PdrInfo.QerIDs != nil || pdr.PdrInfo.UrrIDs != nil {
		t.Fatal("null occurrence did not clear all bindings")
	}
	for _, typ := range []ie.IEType{ie.QERID, ie.URRID} {
		invalid := ie.NewCreatePDR(ie.NewPDRID(4), ie.New(typ, nil))
		if err := validateSessionRuleIDs(session, nil, []*ie.IE{invalid}); err == nil {
			t.Fatalf("preflight accepted null reference %d", typ)
		}
		if err := ctx.extractPDR(invalid, &SPDRInfo{}); err == nil {
			t.Fatalf("extraction accepted null reference %d", typ)
		}
	}
	if _, _, err := parseReferenceList(ie.UpdatePDR, []*ie.IE{ie.NewURRID(1), ie.NewURRID(1), ie.NewURRID(2)}, 1); !errors.Is(err, ebpf.ErrRuleCapacity) {
		t.Fatalf("distinct ID capacity: %v", err)
	}
}

func TestSwapQERAtSessionLimit(t *testing.T) {
	conn, peer := PreparePfcpConnectionWithMock(t, &MapOperationsMock{}, config.UpfConfig{})
	req := message.NewSessionEstablishmentRequest(0, 1, ie.NewNodeIDFQDN("test"), ie.NewFSEID(42, net.ParseIP(peer), nil),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(1)),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(1), ie.NewUEIPAddress(6, "192.0.2.5", "", 0, 0)), ie.NewFARID(1), ie.NewQERID(1)))
	create := func(id uint32) *ie.IE { return ie.NewCreateQER(ie.NewQERID(id), ie.NewGateStatus(0, 0)) }
	for id := uint32(1); id <= ebpf.MaxRulesPerSession; id++ {
		req.CreateQER = append(req.CreateQER, create(id))
	}
	reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, req, peer)
	if err != nil {
		t.Fatal(err)
	}
	accepted := reply.(*message.SessionEstablishmentResponse)
	if cause, _ := accepted.Cause.Cause(); cause != ie.CauseRequestAccepted {
		t.Fatalf("setup cause %d", cause)
	}
	fseid, _ := accepted.UPFSEID.FSEID()
	modify := func(seq uint32, want uint8, rules ...*ie.IE) {
		t.Helper()
		reply, _, err := handleFrom(HandlePfcpSessionModificationRequest, conn, message.NewSessionModificationRequest(fseid.SEID, seq, rules...), peer)
		if err != nil {
			t.Fatal(err)
		}
		if cause, _ := reply.(*message.SessionModificationResponse).Cause.Cause(); cause != want {
			t.Fatalf("cause=%d want %d", cause, want)
		}
	}
	modify(2, ie.CauseNoResourcesAvailable, create(65))
	modify(3, ie.CauseRequestAccepted, create(65), ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewQERID(65)), ie.NewRemoveQER(ie.NewQERID(1)))
	session := conn.GetAssociation(peer).Sessions[fseid.SEID]
	if _, exists := session.QERs[1]; exists || len(session.QERs) != 64 || session.QERs[65].GlobalId == 0 || !slices.Equal(session.PDRs[1].PdrInfo.QerIDs, []uint32{session.QERs[65].GlobalId}) {
		t.Fatal("QER swap did not preserve capacity and rebind PDR")
	}
}
