//go:build linux

package ebpf

import (
	"encoding/binary"
	"maps"
	"net"
	"testing"

	"github.com/gomaja-labs/go-eupf/cmd/config"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vishvananda/netlink"
)

func setIngress(t *testing.T, b *BpfObjects, policy config.UpfConfig) {
	t.Helper()
	var cfg IpEntrypointDataplaneConfig
	if err := b.GlobalConfig.Get(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := b.ConfigureIngress(&policy, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := b.GlobalConfig.Set(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestUplinkSourcePolicy(t *testing.T) {
	b, reader := markingDatapath(t)
	if err := b.DeletePdrUplink(10, 0, 1); err != nil {
		t.Fatal(err)
	}
	stats := &UpfXdpActionStatistic{BpfObjects: b}
	udp6 := func(src, dst string) []byte {
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
		udp := &layers.UDP{SrcPort: 1234, DstPort: 53}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		return serializeDatapath(t, ip, udp, gopacket.Payload("test"))
	}
	for _, tc := range []struct {
		name, v4, v6 string
		inner        []byte
		want         uint32
	}{
		{"v4", "198.51.100.1", "", udpDatapath(t, false), 2},
		{"v6", "", "2001:db8::", udpDatapath(t, true), 2},
		{"classified4", "198.51.100.9", "", udpDatapath(t, false), 1},
		{"classified6", "", "2001:db8:0:1::", udpDatapath(t, true), 1},
		{"spoof4", "198.51.100.9", "", udpDatapath(t, false), 1},
		{"spoof6", "", "2001:db8:0:1::", udpDatapath(t, true), 1},
		{"v6-only", "", "2001:db8::", udpDatapath(t, false), 1},
		{"v4-only", "198.51.100.1", "", udpDatapath(t, true), 1},
		{"teid-only", "", "", udpDatapath(t, true), 2},
		{"unspecified-global", "198.51.100.1", "", udp6("::", "2001:db8:0:1::3"), 1},
		{"link-local-global", "", "2001:db8::", udp6("fe80::7", "2001:db8:0:1::3"), 1},
		{"before-allocation", "", "", udp6("::", "2001:db8:0:1::3"), 1},
		{"outside-ff02", "198.51.100.1", "", udp6("febf::7", "ff12::2"), 1},
		{"unspecified", "198.51.100.1", "", rsDatapath(t, "::", 255, 0), 4},
		{"link-local", "", "2001:db8::", rsDatapath(t, "fe80::1234", 255, 0), 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := PdrInfo{SessionID: 42, PdrID: 1, FarId: 1, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6, ReturnFarID: 3, AssignedIPv4: net.ParseIP(tc.v4), AssignedIPv6: net.ParseIP(tc.v6), AssignedIPv6Mask: net.CIDRMask(64, 128)}
			if tc.name == "classified4" || tc.name == "classified6" {
				info.SdfFilter = []SdfFilter{anyDatapathFilter(17)}
			}
			before := stats.GetUpfRouteStat().SpoofedSourceDrops
			if err := b.PutPdrUplink(10, info); err != nil {
				t.Fatal(err)
			}
			far := FarInfo{Action: 2}
			packet := markedTunnel(t, false, 0, tc.inner)
			live, out := runDatapath(t, b, packet)
			record := bufferMarking(t, b, reader, 1, far, packet)
			rendered := renderMarking(t, b, record)
			wantDrops := uint64(0)
			if tc.want == 1 {
				wantDrops = 2
			}
			if got := stats.GetUpfRouteStat().SpoofedSourceDrops - before; got != wantDrops || record.SourceMismatch != (tc.want == 1) {
				t.Errorf("source mismatch=%v drops=%d want %d", record.SourceMismatch, got, wantDrops)
			}
			if live != tc.want || rendered.Action != tc.want {
				t.Errorf("want %d got live=%d buffered=%d", tc.want, live, rendered.Action)
			}
			if tc.want == 4 {
				for _, frame := range [][]byte{out, rendered.Frame} {
					if gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default).Layer(layers.LayerTypeICMPv6RouterAdvertisement) == nil {
						t.Error("missing RA")
					}
				}
			}
		})
	}
}

func TestIngressMapDefinitions(t *testing.T) {
	s, err := LoadIpEntrypoint()
	if err != nil {
		t.Fatal(err)
	}
	for name, keySize := range map[string]uint32{"interface_roles": 4, "protected_ip4": 8, "protected_ip6": 20} {
		m := s.Maps[name]
		if m == nil || m.KeySize != keySize {
			t.Errorf("missing or wrong key size for %s", name)
		}
	}
}

func nestedTunnel(t *testing.T) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{198, 51, 100, 1}, DstIP: net.IP{192, 0, 2, 3}}
	udp := &layers.UDP{SrcPort: 2152, DstPort: 2152}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	return serializeDatapath(t, ip, udp, gopacket.Payload([]byte{0x32, 1, 0, 4, 0, 0, 0, 0, 0, 1, 0, 0}))
}

func TestIngressPolicyMaps(t *testing.T) {
	b, reader := markingDatapath(t)
	setIngress(t, b, config.UpfConfig{ProtectedPrefixes: []string{"198.51.100.0/25", "2001:db8::/73", "192.0.2.0/24"}})
	stats := &UpfXdpActionStatistic{BpfObjects: b}
	info := PdrInfo{PdrID: 1, FarId: 1, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6}
	if err := b.PutPdrUplink(10, info); err != nil {
		t.Fatal(err)
	}
	for _, inner := range [][]byte{udpDatapath(t, false), udpDatapath(t, true), nestedTunnel(t)} {
		before := stats.GetUpfRouteStat().ProtectedPrefixDrops
		packet := markedTunnel(t, true, 0, inner)
		live, _ := runDatapath(t, b, packet)
		record := bufferMarking(t, b, reader, 1, FarInfo{Action: 2}, packet)
		if rendered := renderMarking(t, b, record); live != 1 || rendered.Action != 1 {
			t.Errorf("protected destination live=%d buffered=%d", live, rendered.Action)
		}
		if got := stats.GetUpfRouteStat().ProtectedPrefixDrops - before; got != 2 {
			t.Errorf("protected drops=%d", got)
		}
	}
	if err := b.PutPdrDownlink(net.IP{198, 51, 100, 1}, PdrInfo{FarId: 3}); err != nil {
		t.Fatal(err)
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: net.IP{198, 51, 100, 1}, DstIP: net.IP{192, 0, 2, 1}}
	packet := markedTunnel(t, false, 0, serializeDatapath(t, ip, &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0)}))
	live, _ := runDatapath(t, b, packet)
	reply := renderMarking(t, b, bufferMarking(t, b, reader, 1, FarInfo{Action: 2}, packet))
	if live != 4 || reply.Action != 4 || stats.GetUpfRouteStat().ProtectedPrefixDrops != 6 {
		t.Fatalf("protected N3 echo live=%d buffered=%d", live, reply.Action)
	}
}

func TestIngressRoles(t *testing.T) {
	b, _ := markingDatapath(t)
	setIngress(t, b, config.UpfConfig{InterfaceName: []string{"test-egress", "test-peer", "lo"}, InterfaceRoles: map[string][]string{"test-egress": {"n6"}, "test-peer": {"n3"}, "lo": {"n9"}}})
	iface, err := net.InterfaceByName("test-egress")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &datapathContext{IngressIfindex: uint32(iface.Index)}
	for _, outer6 := range []bool{false, true} {
		packet := markedTunnel(t, outer6, 0, udpDatapath(t, false))
		if action, _ := runDatapath(t, b, packet, ctx); action != 1 {
			t.Errorf("N6-only GTP action %d", action)
		}
	}
	echo := outerDatapath(t, []byte{0x32, 1, 0, 4, 0, 0, 0, 0, 0, 1, 0, 0}, false)
	if action, _ := runDatapath(t, b, echo, ctx); action != 1 {
		t.Errorf("N6-only echo action %d", action)
	}
	binary.BigEndian.PutUint32(echo[30:], 0xc0000202)
	if action, _ := runDatapath(t, b, echo, ctx); action != 1 {
		t.Errorf("N6-only N9 echo action %d", action)
	}

	stats := &UpfXdpActionStatistic{BpfObjects: b}
	if got := stats.GetUpfRouteStat().InterfaceRoleDrops; got != 4 {
		t.Fatalf("N6 role drops=%d", got)
	}
	if err := b.PutPdrDownlink(net.IP{198, 51, 100, 2}, PdrInfo{FarId: 2}); err != nil {
		t.Fatal(err)
	}
	downlink := ethernetDatapath(t, layers.EthernetTypeIPv4, udpDatapath(t, false))
	if action, _ := runDatapath(t, b, downlink, ctx); action != 1 {
		t.Errorf("N6 did not apply drop FAR: %d", action)
	}
	for _, tc := range []struct {
		name string
		addr byte
	}{{"test-peer", 1}, {"lo", 2}} {
		dev, err := net.InterfaceByName(tc.name)
		if err != nil {
			t.Fatal(err)
		}
		ctx.IngressIfindex = uint32(dev.Index)
		if action, _ := runDatapath(t, b, downlink, ctx); action != 2 {
			t.Errorf("%s entered N6: %d", tc.name, action)
		}
		echo[33] = tc.addr
		if action, _ := runDatapath(t, b, echo, ctx); action != 3 {
			t.Errorf("%s echo action %d", tc.name, action)
		}
		echo[33] = 3 - tc.addr
		if action, _ := runDatapath(t, b, echo, ctx); action != 1 {
			t.Errorf("%s wrong endpoint action %d", tc.name, action)
		}
	}
	if got := stats.GetUpfRouteStat().InterfaceRoleDrops; got != 6 {
		t.Fatalf("role drops=%d", got)
	}
}

func TestIngressRelay(t *testing.T) {
	b, reader := markingDatapath(t)
	setIngress(t, b, config.UpfConfig{ProtectedPrefixes: []string{"198.51.100.0/24", "2001:db8::/64"}})
	info := PdrInfo{PdrID: 1, FarId: 1, AssignedIPv4: net.IP{198, 51, 100, 99}, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6}
	if err := b.PutPdrUplink(10, info); err != nil {
		t.Fatal(err)
	}
	far := markedFar(false)
	if err := b.UpdateFar(1, far); err != nil {
		t.Fatal(err)
	}
	for _, v6 := range []bool{false, true} {
		packet := markedTunnel(t, false, 0, udpDatapath(t, v6))
		live, _ := runDatapath(t, b, packet)
		buffered := renderMarking(t, b, bufferMarking(t, b, reader, 1, far, packet))
		if live != 4 || buffered.Action != 4 {
			t.Errorf("relay live=%d buffered=%d", live, buffered.Action)
		}
	}
	stats := (&UpfXdpActionStatistic{BpfObjects: b}).GetUpfRouteStat()
	if stats.SpoofedSourceDrops != 0 || stats.ProtectedPrefixDrops != 0 {
		t.Fatal(stats)
	}
}

// RFC 4861 §4.3 and RFC 4862 §5.4.2. The source check admits NS on-link.
// The FIB can still refuse to route a link-local packet to another link.
func TestIngressNeighborSolicitation(t *testing.T) {
	b, reader := markingDatapath(t)
	info := PdrInfo{PdrID: 1, FarId: 1, OuterHeaderRemovalPresent: true, AssignedIPv4: net.IP{198, 51, 100, 1}}
	if err := b.PutPdrUplink(10, info); err != nil {
		t.Fatal(err)
	}
	stats := &UpfXdpActionStatistic{BpfObjects: b}
	for _, tc := range []struct{ src, dst string }{
		{"::", "ff02::1:ff00:1"},
		{"fe80::7", "ff02::1:ff00:1"},
		{"fe80::7", "fe80::1"},
	} {
		ip := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: net.ParseIP(tc.src), DstIP: net.ParseIP(tc.dst)}
		icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeNeighborSolicitation, 0)}
		if err := icmp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		ns := &layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1")}
		packet := markedTunnel(t, false, 0, serializeDatapath(t, ip, icmp, ns))
		before := stats.GetUpfRouteStat()
		live, _ := runDatapath(t, b, packet)
		record := bufferMarking(t, b, reader, 1, FarInfo{Action: 2}, packet)
		released := renderMarking(t, b, record)
		after := stats.GetUpfRouteStat()
		lookups := (after.FibLookupIp6Ok - before.FibLookupIp6Ok) +
			(after.FibLookupIp6ErrorDrop - before.FibLookupIp6ErrorDrop) +
			(after.FibLookupIp6ErrorPass - before.FibLookupIp6ErrorPass)
		if record.SourceMismatch || after.SpoofedSourceDrops != 0 || lookups != 2 || live != released.Action {
			t.Errorf("%s to %s: mismatch=%t lookups=%d live=%d released=%d", tc.src, tc.dst, record.SourceMismatch, lookups, live, released.Action)
		}
	}
}

func TestIngressLocalTunnel(t *testing.T) {
	b, reader := markingDatapath(t)
	setIngress(t, b, config.UpfConfig{
		InterfaceName:  []string{"test-peer", "test-egress"},
		InterfaceRoles: map[string][]string{"test-peer": {"n3", "n9"}, "test-egress": {"n6"}},
	})
	data, err := net.InterfaceByName("test-egress")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &datapathContext{IngressIfindex: uint32(data.Index)}
	// The anchor encapsulates to the local I-UPF. Its Core PDR relays to TEID 200.
	local := FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 20, RemoteIP: binary.LittleEndian.Uint32(net.IP{192, 0, 2, 2})}
	if err := b.UpdateFar(5, local); err != nil {
		t.Fatal(err)
	}
	if err := b.PutPdrDownlink(net.IP{198, 51, 100, 2}, PdrInfo{SessionID: 42, PdrID: 2, FarId: 5, SourceInterfacePresent: true, SourceInterface: 1}); err != nil {
		t.Fatal(err)
	}
	if err := b.PutPdrUplink(20, PdrInfo{SessionID: 43, PdrID: 1, FarId: 3, SourceInterfacePresent: true, SourceInterface: 1, OuterHeaderRemovalPresent: true}); err != nil {
		t.Fatal(err)
	}
	packet := ethernetDatapath(t, layers.EthernetTypeIPv4, udpDatapath(t, false))
	live, out := runDatapath(t, b, packet, ctx)
	released := renderMarking(t, b, bufferMarking(t, b, reader, 5, local, packet, ctx))
	stats := &UpfXdpActionStatistic{BpfObjects: b}
	if live != 3 || released.Action != 3 || stats.GetUpfRouteStat().InterfaceRoleDrops != 0 {
		t.Fatalf("local N9 tunnel live=%d released=%d stats=%+v", live, released.Action, stats.GetUpfRouteStat())
	}
	for _, frame := range [][]byte{out, released.Frame} {
		decoded := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
		gtp, ok := decoded.Layer(layers.LayerTypeGTPv1U).(*layers.GTPv1U)
		if !ok || gtp.TEID != 200 {
			t.Fatalf("missing second tunnel: %v", decoded)
		}
	}
	// The same outer addresses and TEID from the wire have no re-entry privilege.
	external := gtpDatapath(t, udpDatapath(t, false), nil, 0x30, false)
	copy(external[26:34], []byte{192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint16(external[40:], 0)
	binary.BigEndian.PutUint32(external[46:], 20)
	if action, _ := runDatapath(t, b, external, ctx); action != 1 || stats.GetUpfRouteStat().InterfaceRoleDrops != 1 {
		t.Fatalf("external N9 on N6 action=%d stats=%+v", action, stats.GetUpfRouteStat())
	}
	// Force a failed tail call. Inspect every CPU since the next test packet
	// may run on a different CPU and miss a leaked flag.
	if err := b.JmpTable.Delete(uint32(0)); err != nil {
		t.Fatal(err)
	}
	if action, _ := runDatapath(t, b, packet, ctx); action != 0 {
		t.Fatalf("missing slot 0: action=%d, want XDP_ABORTED", action)
	}
	var flags []uint8
	if err := b.LocalReentry.Lookup(uint32(0), &flags); err != nil {
		t.Fatal(err)
	}
	for cpu, flag := range flags {
		if flag != 0 {
			t.Errorf("CPU %d retained re-entry permission", cpu)
		}
	}
}

func TestIngressBondMembers(t *testing.T) {
	links := []netlink.Link{
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "p1", Index: 1, MasterIndex: 2}},
		&netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: "bond0", Index: 2}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", Index: 3}},
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "p2", Index: 4, MasterIndex: 3}},
	}
	masks := map[string]uint8{"bond0": config.RoleN3 | config.RoleN9, "br0": config.RoleN6}
	got, err := ingressIndexes(masks, links)
	if err != nil || !maps.Equal(got, map[uint32]uint8{1: masks["bond0"], 2: masks["bond0"], 3: masks["br0"]}) {
		t.Fatalf("indexes=%v err=%v", got, err)
	}
	masks["p1"] = config.RoleN6
	if _, err := ingressIndexes(masks, links); err == nil {
		t.Fatal("conflicting member roles accepted")
	}
}
