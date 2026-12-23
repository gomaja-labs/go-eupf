//go:build linux

package core

import (
	"errors"
	"net"
	"testing"

	cilium "github.com/cilium/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core/service"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestAllMovingPDRsPublishNewPrefixBeforeDetachment(t *testing.T) {
	if err := ebpf.IncreaseResourceLimits(); err != nil {
		t.Fatal(err)
	}
	maps := ebpf.NewBpfObjects()
	if err := maps.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = maps.Close() })
	conn, peer := PreparePfcpConnectionWithMock(t, maps, config.UpfConfig{})
	conn.ResourceManager, _ = service.NewResourceManager("", 0)
	request := message.NewSessionEstablishmentRequest(0, 1, ie.NewNodeIDFQDN("test"), ie.NewFSEID(42, []byte{127, 0, 0, 1}, nil), ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(1)))
	for _, id := range []uint16{1, 2} {
		request.CreatePDR = append(request.CreatePDR, ie.NewCreatePDR(ie.NewPDRID(id), ie.NewPrecedence(100), ie.NewPDI(ie.NewSourceInterface(1), ie.NewUEIPAddress(5, "", "2001:db8::1", 0, 0)), ie.NewFARID(1)))
	}
	reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, request, peer)
	if err != nil {
		t.Fatal(err)
	}
	initial := reply.(*message.SessionEstablishmentResponse)
	if cause, _ := initial.Cause.Cause(); cause != 1 {
		t.Fatal(cause)
	}
	fseid, _ := initial.UPFSEID.FSEID()
	update := message.NewSessionModificationRequest(fseid.SEID, 2)
	for _, id := range []uint16{1, 2} {
		update.UpdatePDR = append(update.UpdatePDR, ie.NewUpdatePDR(ie.NewPDRID(id), ie.NewPDI(ie.NewSourceInterface(1), ie.NewUEIPAddress(69, "", "2001:db8::1", 0, 128))))
	}
	changed, _, err := handleFrom(HandlePfcpSessionModificationRequest, conn, update, peer)
	if err != nil {
		t.Fatal(err)
	}
	if cause, _ := changed.(*message.SessionModificationResponse).Cause.Cause(); cause != 1 {
		t.Fatalf("valid shared-prefix replacement rejected with cause %d", cause)
	}
	for _, pdr := range conn.GetAssociation(peer).Sessions[fseid.SEID].PDRs {
		ones, bits := pdr.PdrInfo.UEIPv6Mask.Size()
		if ones != 128 || bits != 128 {
			t.Fatal("old prefix survived")
		}
	}
}

func TestCanonicalPDRSharedPrefixAndIIDChange(t *testing.T) {
	maps := ebpf.NewBpfObjects()
	if err := maps.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = maps.Close() })
	conn, peer := PreparePfcpConnectionWithMock(t, maps, config.UpfConfig{})
	pdi := func(ip string) *ie.IE { return ie.NewPDI(ie.NewSourceInterface(1), ie.NewUEIPAddress(5, "", ip, 0, 0)) }
	req := message.NewSessionEstablishmentRequest(0, 1, ie.NewNodeIDFQDN("test"), ie.NewFSEID(42, net.ParseIP(peer), nil),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(1)),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), pdi("2001:db8:1::1"), ie.NewFARID(1)),
		ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(2), pdi("2001:db8:1::2"), ie.NewFARID(1)))
	reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, req, peer)
	if err != nil {
		t.Fatal(err)
	}
	initial := reply.(*message.SessionEstablishmentResponse)
	if cause, _ := initial.Cause.Cause(); cause != ie.CauseRequestAccepted {
		t.Fatalf("setup cause %d", cause)
	}
	fseid, _ := initial.UPFSEID.FSEID()
	check := func(ip string, ids ...uint32) {
		t.Helper()
		bucket, err := maps.LookupDownlinkPDR(net.ParseIP(ip))
		if len(ids) == 0 {
			if !errors.Is(err, cilium.ErrKeyNotExist) {
				t.Fatalf("old prefix %s still resolves: %v", ip, err)
			}
			return
		}
		if err != nil || bucket.SessionId != fseid.SEID || int(bucket.Count) != len(ids) {
			t.Fatalf("%s count=%d owner=%d err=%v", ip, bucket.Count, bucket.SessionId, err)
		}
		for i, id := range ids {
			if bucket.Entries[i].PdrId != id {
				t.Fatalf("%s entry %d has PDR %d, want %d", ip, i, bucket.Entries[i].PdrId, id)
			}
		}
	}
	move := func(seq uint32, id uint16, ip string) {
		t.Helper()
		reply, _, err := handleFrom(HandlePfcpSessionModificationRequest, conn, message.NewSessionModificationRequest(fseid.SEID, seq, ie.NewUpdatePDR(ie.NewPDRID(id), pdi(ip))), peer)
		if err != nil {
			t.Fatal(err)
		}
		if cause, _ := reply.(*message.SessionModificationResponse).Cause.Cause(); cause != ie.CauseRequestAccepted {
			t.Fatalf("move %d to %s cause %d", id, ip, cause)
		}
	}
	check("2001:db8:1::abcd", 1, 2)
	move(2, 1, "2001:db8:1::3")
	check("2001:db8:1::abcd", 1, 2)
	move(3, 1, "2001:db8:2::1")
	check("2001:db8:1::abcd", 2)
	check("2001:db8:2::abcd", 1)
	move(4, 2, "2001:db8:2::2")
	check("2001:db8:1::abcd")
	check("2001:db8:2::abcd", 1, 2)
}

func TestXDPDuplicateURRCountsOnceAndFirstQERSelectsQFI(t *testing.T) {
	maps := ebpf.NewBpfObjects()
	if err := maps.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = maps.Close() })
	conn, peer := PreparePfcpConnectionWithMock(t, maps, config.UpfConfig{})
	req := message.NewSessionEstablishmentRequest(0, 1, ie.NewNodeIDFQDN("test"), ie.NewFSEID(42, net.ParseIP(peer), nil),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2), ie.NewForwardingParameters(ie.NewDestinationInterface(0), ie.NewOuterHeaderCreation(0x100, 200, "192.0.2.30", "", 0, 0, 0))),
		ie.NewCreateQER(ie.NewQERID(10), ie.NewGateStatus(0, 0), ie.NewQFI(5)),
		ie.NewCreateQER(ie.NewQERID(20), ie.NewGateStatus(0, 0), ie.NewQFI(9)),
		capacityCreateRule(ie.RuleIDTypeURR, 7),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(1), ie.NewUEIPAddress(6, "198.51.100.2", "", 0, 0)), ie.NewFARID(1),
			ie.NewQERID(20), ie.NewQERID(10), ie.NewQERID(20), ie.NewURRID(7), ie.NewURRID(7)))
	reply, _, err := handleFrom(HandlePfcpSessionEstablishmentRequest, conn, req, peer)
	if err != nil {
		t.Fatal(err)
	}
	initial := reply.(*message.SessionEstablishmentResponse)
	if cause, _ := initial.Cause.Cause(); cause != ie.CauseRequestAccepted {
		t.Fatalf("setup cause %d", cause)
	}
	fseid, _ := initial.UPFSEID.FSEID()
	slot := conn.GetAssociation(peer).Sessions[fseid.SEID].URRs[7].GlobalId
	// TS 29.244 V20.2.0 §8.2.44. The inner datagram is exactly 1000 bytes.
	ether := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{198, 51, 100, 1}, DstIP: net.IP{198, 51, 100, 2}}
	udp := &layers.UDP{SrcPort: 1234, DstPort: 4321}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ether, ip, udp, gopacket.Payload(make([]byte, 1000-20-8))); err != nil {
		t.Fatal(err)
	}
	action, out, err := maps.UpfIpEntrypointFunc.Test(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	usage, err := maps.GetUrr(slot)
	if err != nil || usage.DownlinkVolume != 1000 || usage.UplinkVolume != 0 {
		t.Fatalf("slot %d after one packet: %+v err=%v", slot, usage, err)
	}
	// TS 38.415 V19.2.0 §5.5.2.1. The downlink container follows
	// Ethernet, outer IPv4, UDP and the GTP header with optional fields.
	const container = 14 + 20 + 8 + 12
	if len(out) < container+4 || out[container-1] != 0x85 || out[container+2]&0x3f != 9 {
		t.Fatalf("expected first QER's QFI 9, action=%d length=%d", action, len(out))
	}
	t.Logf("one 1000-byte datagram, downlink volume=%d, QFI=%d", usage.DownlinkVolume, out[container+2]&0x3f)
}
