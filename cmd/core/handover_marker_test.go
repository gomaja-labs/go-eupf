package core

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-eupf/cmd/ebpf"

	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

// TS 29.244 V20.2.0 clauses 5.17.3, 5.6.3 and 8.2.64.
func TestHandoverContainerDeletionSurvivesPDRTransactions(t *testing.T) {
	conn := newProtocolConnection(t)
	conn.ResourceManager, _ = service.NewResourceManager("", 32)
	associationSetup(t, conn, "127.0.0.1", 1)
	req := message.NewSessionEstablishmentRequest(0, 2, ie.NewNodeIDFQDN("synthetic.example"), ie.NewFSEID(77, net.IPv4(127, 0, 0, 1), nil),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2), ie.NewForwardingParameters(ie.NewDestinationInterface(1), ie.NewOuterHeaderCreation(0x100, 200, "127.0.0.30", "", 0, 0, 0))),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(5, 0, nil, nil, 0), ie.NewQFI(9)), ie.New(ie.OuterHeaderRemoval, []byte{0, 0xff}), ie.NewFARID(1)))
	reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, req, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	response := reply.(*message.SessionEstablishmentResponse)
	if cause, _ := response.Cause.Cause(); cause != ie.CauseRequestAccepted {
		t.Fatal(cause)
	}
	seid, err := response.UPFSEID.FSEID()
	if err != nil {
		t.Fatal(err)
	}
	session := conn.GetAssociation("127.0.0.1").Sessions[seid.SEID]
	if session.PDRs[1].PdrInfo.GtpExtensionHeaderDeletion != 1 {
		t.Fatal("deletion instruction or spare-bit handling lost")
	}
	for index, removal := range []*ie.IE{nil, ie.NewOuterHeaderRemoval(6), ie.NewOuterHeaderRemovalWithExtHeaderDeletion(0, 1), ie.New(ie.OuterHeaderRemoval, nil)} {
		fields := []*ie.IE{ie.NewPDRID(1)}
		if removal != nil {
			fields = append(fields, removal)
		}
		updates := []*ie.IE{ie.NewUpdatePDR(fields...)}
		if index == 3 {
			updates = append(updates, ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(1)))
		}
		reply, _, err = handleFrom(HandlePfcpSessionModificationRequest, conn, message.NewSessionModificationRequest(seid.SEID, uint32(index+3), updates...), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if cause, _ := reply.(*message.SessionModificationResponse).Cause.Cause(); cause != ie.CauseRequestAccepted {
			t.Fatal(cause)
		}
		session = conn.GetAssociation("127.0.0.1").Sessions[seid.SEID]
		want := uint8(0)
		if index == 0 || index == 2 {
			want = 1
		}
		if session.PDRs[1].PdrInfo.GtpExtensionHeaderDeletion != want {
			t.Fatalf("update %d lost deletion semantics", index)
		}
	}
}

func TestGeneratedHandoverMarkerCarriesOneMappedFlow(t *testing.T) {
	conn := newProtocolConnection(t)
	old, next := NewSession(1, 2, "", "", false), NewSession(1, 2, "", "", false)
	old.NewFar(1, 1, ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 200, RemoteIP: 1})
	f := old.FARs[1]
	f.InterfaceType, f.InterfaceTypePresent = ie.TGPPInterfaceTypeN3ForDataForwarding, true
	old.FARs[1] = f
	next.NewFar(1, 2, ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 201, RemoteIP: 1})
	fid := uint32(1)
	old.PutPDR(1, SPDRInfo{FARID: &fid, QERIDs: []uint32{1}, PdrID: 1})
	old.NewQer(1, 1, ebpf.QerInfo{Qfi: 9, QFIPresent: true, RQI: 1})
	req := message.NewSessionModificationRequest(1, 1, ie.NewUpdateFAR(ie.NewFARID(1), ie.NewUpdateForwardingParameters(ie.NewPFCPSMReqFlags(2))))
	batch, err := conn.prepareEndMarkers(decodedMarkerUpdates(t, req.UpdateFAR), old, next)
	if err != nil {
		t.Fatal(err)
	}
	if batch == nil {
		t.Fatal("missing handover marker")
	}
	defer batch.release()
	// Decode actual UDP output independently of the marker's Go representation.
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 31), Port: 2152})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	packet := batch.packets[0]
	packet.destination = peer.LocalAddr().(*net.UDPAddr).IP
	if err := sendEndMarker(packet); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 64)
	n, from, err := peer.ReadFromUDP(wire)
	if err != nil {
		t.Fatal(err)
	}
	if n != 16 || wire[0] != 0x34 || wire[1] != 254 || wire[11] != 0x85 || wire[12] != 1 || wire[13] != 0 || wire[14] != 9 || wire[15] != 0 {
		t.Fatal("generated marker lacks mapped DL container")
	}
	if from.Port != int(gtpTunnelSourcePort(200)) {
		t.Fatal("wrong old tunnel source port")
	}
}

func TestHandoverMarkerMappingDistinguishesZeroAndAbsentQFI(t *testing.T) {
	for _, tc := range []struct {
		name                                            string
		label                                           uint8
		present, deletion, inactive, wantQFI, wantError bool
	}{
		{name: "zero QFI", label: ie.TGPPInterfaceTypeN3ForDataForwarding, present: true, wantQFI: true},
		{name: "absent QFI", label: ie.TGPPInterfaceTypeN9DataForwarding, wantError: true},
		{name: "EPS output", label: ie.TGPPInterfaceTypeN3ForDataForwarding, deletion: true},
		{name: "ordinary old tunnel", label: ie.TGPPInterfaceTypeN33GPPAccess, present: true},
		{name: "inactive forwarding tunnel", label: ie.TGPPInterfaceTypeN9DataForwarding, inactive: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSession(1, 2, "", "", false)
			fid := uint32(1)
			f := SFarInfo{InterfaceType: tc.label, InterfaceTypePresent: true}
			if !tc.inactive {
				p := SPDRInfo{PdrID: 1, FARID: &fid, QERIDs: []uint32{1}}
				if tc.deletion {
					p.PdrInfo.GtpExtensionHeaderDeletion = 1
				}
				s.PutPDR(1, p)
			}
			s.NewQer(1, 1, ebpf.QerInfo{QFIPresent: tc.present, Qfi: 0})
			mappings, err := handoverMarkerQFIs(s, s, fid, f)
			var mapping handoverMarkerMapping
			if len(mappings) > 0 {
				mapping = mappings[0]
			}
			if (err != nil) != tc.wantError || mapping.qfi != 0 || mapping.withQFI != tc.wantQFI {
				t.Fatalf("mappings=%+v err=%v", mappings, err)
			}
			if tc.wantError {
				fields := ruleFailureIEs(err)
				cause, _ := fields[0].Cause()
				if cause != ie.CauseConditionalIEMissing {
					t.Fatalf("cause %d", cause)
				}
			}
		})
	}
}

// TS 29.244 V20.2.0 table 8.2.64-1 NOTE 7 distinguishes unknown
// descriptions from assigned header formats outside this implementation.
func TestUnknownOuterRemovalUsesMandatoryIEIncorrect(t *testing.T) {
	// TS 29.244 V20.2.0 Table 8.2.64-1. GTP-U removal supports
	// IPv4 (0), IPv6 (1) and either family (6).
	for _, description := range []uint8{0, 1, 6} {
		if err := new(ruleViews).validateOuterRemoval(ie.NewOuterHeaderRemoval(description)); err != nil {
			t.Fatalf("GTP-U description %d: %v", description, err)
		}
	}
	for _, description := range []uint8{9, 255} {
		fields := ruleFailureIEs(new(ruleViews).validateOuterRemoval(ie.New(ie.OuterHeaderRemoval, []byte{description})))
		cause, err := fields[0].Cause()
		if err != nil || cause != ie.CauseMandatoryIEIncorrect {
			t.Fatalf("description %d: cause=%d err=%v", description, cause, err)
		}
	}
	for _, description := range []uint8{2, 3, 4, 5, 7, 8} {
		fields := ruleFailureIEs(new(ruleViews).validateOuterRemoval(ie.NewOuterHeaderRemoval(description)))
		cause, err := fields[0].Cause()
		if err != nil || cause != ie.CauseServiceNotSupported {
			t.Fatalf("assigned unsupported description %d: cause=%d err=%v", description, cause, err)
		}
	}
}

func TestInactiveHandoverMarkerSendsNothing(t *testing.T) {
	conn := newProtocolConnection(t)
	old, next := NewSession(1, 2, "", "", false), NewSession(1, 2, "", "", false)
	old.NewFar(1, 1, ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 200, RemoteIP: 1})
	f := old.FARs[1]
	f.InterfaceType, f.InterfaceTypePresent = ie.TGPPInterfaceTypeN3ForDataForwarding, true
	old.FARs[1] = f
	next.NewFar(1, 2, ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 201, RemoteIP: 1})
	req := message.NewSessionModificationRequest(1, 1, ie.NewUpdateFAR(ie.NewFARID(1), ie.NewUpdateForwardingParameters(ie.NewPFCPSMReqFlags(2))))
	batch, err := conn.prepareEndMarkers(decodedMarkerUpdates(t, req.UpdateFAR), old, next)
	if batch != nil {
		batch.release()
		t.Fatal("marker created without a mapped QFI")
	}
	if err != nil {
		t.Fatalf("inactive forwarding FAR rejected: %v", err)
	}
}

func TestHandoverMarkerUsesNewMappingOnlyWhenOldQFIIsAbsent(t *testing.T) {
	for _, oldPresent := range []bool{false, true} {
		t.Run(fmt.Sprint(oldPresent), func(t *testing.T) {
			conn := newProtocolConnection(t)
			old := NewSession(1, 2, "", "", false)
			fid := uint32(1)
			old.NewFar(fid, 1, ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 200, RemoteIP: 1})
			far := old.FARs[fid]
			far.InterfaceType, far.InterfaceTypePresent = ie.TGPPInterfaceTypeN3ForDataForwarding, true
			old.FARs[fid] = far
			old.PutPDR(1, SPDRInfo{PdrID: 1, FARID: &fid, QERIDs: []uint32{1}})
			old.NewQer(1, 1, ebpf.QerInfo{Qfi: 5, QFIPresent: oldPresent})
			next := cloneSession(old)
			far = next.FARs[fid]
			far.FarInfo.Teid = 201
			next.FARs[fid] = far
			next.NewQer(1, 2, ebpf.QerInfo{Qfi: 9, QFIPresent: true})
			request := message.NewSessionModificationRequest(1, 1, ie.NewUpdateFAR(ie.NewFARID(1), ie.NewUpdateForwardingParameters(ie.NewPFCPSMReqFlags(2))))
			batch, err := conn.prepareEndMarkers(decodedMarkerUpdates(t, request.UpdateFAR), old, next)
			if err != nil {
				t.Fatal(err)
			}
			if batch == nil {
				t.Fatal("missing marker")
			}
			defer batch.release()
			want := uint8(9)
			if oldPresent {
				want = 5
			}
			if len(batch.packets) != 1 || !batch.packets[0].withQFI || batch.packets[0].qfi != want {
				t.Fatalf("markers=%+v want QFI %d", batch.packets, want)
			}
		})
	}
}

func TestForwardingLabelControlsContainerInsertion(t *testing.T) {
	far := SFarInfo{}
	for _, tc := range []struct {
		value *ie.IE
		want  bool
	}{
		{ie.NewTGPPInterfaceType(ie.TGPPInterfaceTypeN3ForDataForwarding), true},
		{ie.New(ie.TGPPInterfaceType, []byte{63}), true},
		{nil, true},
		{ie.New(ie.TGPPInterfaceType, nil), false},
		{ie.NewTGPPInterfaceType(ie.TGPPInterfaceTypeN9DataForwarding), true},
		{ie.NewTGPPInterfaceType(ie.TGPPInterfaceTypeN9), false},
	} {
		if err := retainFarInterfaceType(tc.value, &far); err != nil {
			t.Fatal(err)
		}
		if far.FarInfo.InsertHandoverContainer != tc.want {
			t.Fatalf("insertion=%t want=%t", far.FarInfo.InsertHandoverContainer, tc.want)
		}
	}
}
