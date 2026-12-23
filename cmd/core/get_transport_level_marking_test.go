// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package core

import (
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
)

func TestGetTransportLevelMarking(t *testing.T) {
	// TS 29.244 V20.2.0 Table 7.5.2.3-2: marking belongs inside Forwarding Parameters.
	CreateFAR := ie.NewCreateFAR(
		ie.NewFARID(10),
		ie.NewForwardingParameters(ie.NewTransportLevelMarking([]byte{0, 0xfc})),
	)

	tlm, err := GetTransportLevelMarking(CreateFAR)
	if err != nil {
		t.Errorf("Error getting TransportLevelMarking: %s", err.Error())
	}
	if tlm != 0xfc {
		t.Errorf("Expected TransportLevelMarking to be 252, got %d", tlm)
	}
}

func TestFARMarkingPresenceAndMask(t *testing.T) {
	// TS 29.244 V20.2.0 §§5.6.3 and 8.2.12.
	far := ebpf.FarInfo{Dscp: 0xb8, DscpPresent: true}
	for _, tc := range []struct {
		name    string
		ie      *ie.IE
		want    uint8
		present bool
	}{
		{"absent", nil, 0xb8, true},
		{"zero", ie.NewTransportLevelMarking([]byte{0, 0xfc}), 0, true},
		{"without-ecn", ie.NewTransportLevelMarking([]byte{0xab, 0xfc}), 0xa8, true},
		{"clear", ie.New(ie.TransportLevelMarking, nil), 0, false},
	} {
		got, err := new(ruleViews).composeDecodedFarInfo(ie.UpdateFAR, nil, nil, tc.ie, nil, far, DefaultProfile{})
		if err != nil || got.Dscp != tc.want || got.DscpPresent != tc.present {
			t.Errorf("%s: %+v %v", tc.name, got, err)
		}
	}
	if _, err := new(ruleViews).composeDecodedFarInfo(ie.CreateFAR, nil, nil, ie.NewTransportLevelMarking([]byte{1, 0xff}), nil, ebpf.FarInfo{}, DefaultProfile{}); err == nil {
		t.Fatal("accepted a mask that includes ECN")
	}
}

func TestQERMarkingKinds(t *testing.T) {
	old := config.Conf.Qci2DscpMapping
	config.Conf.Qci2DscpMapping = map[string]int{"0": 0, "9": 32, "201": 187}
	t.Cleanup(func() { config.Conf.Qci2DscpMapping = old })
	var q ebpf.QerInfo
	apply := func(rule *ie.IE, want ebpf.QerInfo) {
		t.Helper()
		new(ruleViews).updateQer(&q, rule, testHuaweiProfile)
		if q != want {
			t.Fatalf("got %+v, want %+v", q, want)
		}
	}
	apply(ie.NewCreateQER(ie.NewQERID(1)), ebpf.QerInfo{})
	apply(ie.NewUpdateQER(ie.NewQFI(0)), ebpf.QerInfo{QFIPresent: true, DscpPresent: true})
	apply(ie.NewUpdateQER(ie.NewQFI(9), ie.NewRQI(1)), ebpf.QerInfo{QFIPresent: true, Qfi: 9, RQI: 1, DscpPresent: true, Dscp: 32})
	vendor := ie.NewUpdateQER(ie.NewVendorSpecificIE(32785, 2011, []byte{201}))
	apply(vendor, ebpf.QerInfo{Dscp: 184, DscpPresent: true})
	apply(ie.NewUpdateQER(ie.NewQERID(1)), ebpf.QerInfo{Dscp: 184, DscpPresent: true})
	apply(ie.NewUpdateQER(ie.New(ie.QFI, nil)), ebpf.QerInfo{})
	if new(ruleViews).qfi(vendor, testHuaweiProfile).Kind == QFIStandard {
		t.Fatal("vendor mapping selected 5GS")
	}

	// TS 29.244 V20.2.0 Table 7.5.4.5-1. An inapplicable QFI on Sxb
	// must not override the vendor marking in the same Update QER.
	mixed := ie.NewUpdateQER(ie.NewQERID(1), ie.NewQFI(9), ie.NewVendorSpecificIE(32785, 2011, []byte{201}))
	v, failure := normalizeRequest(message.NewSessionModificationRequest(1, 2, mixed), SxbPFCPKeyName, testHuaweiProfile)
	if failure != nil {
		t.Fatal(failure)
	}
	v.views.updateQer(&q, mixed, testHuaweiProfile)
	if v.hasQFI || q != (ebpf.QerInfo{Dscp: 184, DscpPresent: true}) {
		t.Fatalf("Sxb update selected 5GS or lost the vendor marking: hasQFI=%t QER=%+v", v.hasQFI, q)
	}
}

func TestFARMarkingECNPeerSelection(t *testing.T) {
	old := config.Conf
	t.Cleanup(func() { config.Conf = old })
	config.Conf.N3IPv6Address, config.Conf.N9IPv6Address = "2001:db8::1", "2001:db8::2"
	config.Conf.GTPECNPeers = []string{"192.0.2.3", "2001:db8::3"}
	var far ebpf.FarInfo
	for _, tc := range []struct {
		outer   *ie.IE
		peer    string
		capable bool
	}{
		{ie.NewOuterHeaderCreation(0x100, 42, "192.0.2.3", "", 0, 0, 0), "192.0.2.3", true},
		{nil, "192.0.2.3", true},
		{ie.NewOuterHeaderCreation(0x200, 42, "", "2001:db8::4", 0, 0, 0), "2001:db8::4", false},
		{ie.NewOuterHeaderCreation(0x200, 42, "", "2001:db8::3", 0, 0, 0), "2001:db8::3", true},
		{ie.NewOuterHeaderCreation(0x100, 42, "192.0.2.4", "", 0, 0, 0), "192.0.2.4", false},
		{ie.New(ie.OuterHeaderCreation, nil), "0.0.0.0", false},
	} {
		var err error
		far, err = new(ruleViews).composeDecodedFarInfo(ie.UpdateFAR, nil, tc.outer, nil, nil, far, DefaultProfile{})
		if err != nil || far.ECNCapable != tc.capable || far.PeerIP().String() != tc.peer {
			t.Fatalf("peer %s: got %+v err %v", tc.peer, far, err)
		}
	}
}
