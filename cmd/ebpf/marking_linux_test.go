//go:build linux

package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// TS 38.415 V19.2.0 §§5.5.3.1, 5.5.3.3. A reserved format cannot
// satisfy a QFI predicate even when its second byte looks like a QFI.
func TestContainerPDUTypeQFI(t *testing.T) {
	b := loadBufferContinuationDatapath(t)
	// With no QFI constraint, every otherwise valid frame must pass.
	// This distinguishes skipping a reserved format from rejecting the packet.
	for typ := byte(2); typ < 16; typ++ {
		opt := []byte{0, 0, 0, 0x85, 1, typ << 4, 9, 0}
		if action, _ := runDatapath(t, b, gtpDatapath(t, udpDatapath(t, false), opt, 0x34, false)); action != 2 {
			t.Errorf("reserved PDU type %d without a QFI predicate: action %d", typ, action)
		}
	}
	if err := b.PutPdrUplink(10, PdrInfo{PdrID: 1, FarId: 1, QFIs: []uint8{9}, OuterHeaderRemovalPresent: true}); err != nil {
		t.Fatal(err)
	}
	for typ := range byte(16) {
		opt := []byte{0, 0, 0, 0x85, 1, typ << 4, 9, 0}
		action, _ := runDatapath(t, b, gtpDatapath(t, udpDatapath(t, false), opt, 0x34, false))
		want := uint32(1)
		if typ <= 1 {
			want = 2
		}
		if action != want {
			t.Errorf("PDU type %d: action %d want %d", typ, action, want)
		}
	}
}

func setClass4(ip []byte, class byte) {
	ip[1] = class
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], checksumDatapath(ip[:(ip[0]&15)*4]))
}

func markingDatapath(t *testing.T) (*BpfObjects, *BufferReader) {
	t.Helper()
	b := loadDatapath(t, func(b *BpfObjects) {
		b.SetPdrMapSize(64)
		b.SetFarMapSize(64)
		b.SetQerMapSize(64)
		b.SetUrrMapSize(64)
		b.SetBufferCapacity(64, 256)
	})
	var cfg IpEntrypointDataplaneConfig
	if err := b.GlobalConfig.Get(&cfg); err != nil {
		t.Fatal(err)
	}
	copy(cfg.N3Ipv6Address[:], net.ParseIP("2001:db8:0:1::1"))
	copy(cfg.N9Ipv6Address[:], net.ParseIP("2001:db8:0:1::2"))
	if err := b.GlobalConfig.Set(cfg); err != nil {
		t.Fatal(err)
	}
	addr := "2001:db8:0:1::3"
	if out, err := exec.Command("ip", "-6", "neigh", "add", addr, "lladdr", "02:00:00:00:00:02", "nud", "permanent", "dev", "test-peer").CombinedOutput(); err != nil {
		t.Fatalf("neighbour: %v %s", err, out)
	}
	t.Cleanup(func() {
		if err := exec.Command("ip", "-6", "neigh", "del", addr, "dev", "test-peer").Run(); err != nil {
			t.Error(err)
		}
	})
	reader, err := b.NewBufferReader()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := b.CreateBufferAnchor(42, 4, []BufferLane{{Cookie: 7, Mode: BufferHold}}); err != nil {
		t.Fatal(err)
	}
	return b, reader
}

func markedInner(t *testing.T, v6 bool, tc byte) []byte {
	t.Helper()
	ip := udpDatapath(t, v6)
	if v6 {
		binary.BigEndian.PutUint32(ip, 6<<28|uint32(tc)<<20|0x80001)
	} else {
		setClass4(ip, tc)
	}
	return ip
}

func markedTunnel(t *testing.T, v6 bool, tc byte, inner []byte) []byte {
	t.Helper()
	g := []byte{0x30, 255, 0, 0, 0, 0, 0, 10}
	if inner == nil {
		g[1] = 254
	}
	binary.BigEndian.PutUint16(g[2:], uint16(len(inner)))
	g = append(g, inner...)
	if !v6 {
		frame := outerDatapath(t, g, true)
		setClass4(frame[14:], tc)
		return frame
	}
	return markedOuterIPv6(t, tc, g)
}

func markedOuterIPv6(t *testing.T, tc byte, g []byte) []byte {
	t.Helper()
	ip := &layers.IPv6{Version: 6, HopLimit: 64, TrafficClass: tc, FlowLabel: 0xabcde, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("2001:db8:0:1::9"), DstIP: net.ParseIP("2001:db8:0:1::1")}
	udp := &layers.UDP{SrcPort: 2152, DstPort: 2152}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	return ethernetDatapath(t, layers.EthernetTypeIPv6, serializeDatapath(t, ip, udp, gopacket.Payload(g)))
}

func checkClass(t *testing.T, ip []byte, v6 bool, want byte, label uint32) {
	t.Helper()
	if len(ip) < 20 {
		t.Fatalf("short IP output %x", ip)
	}
	if v6 {
		v := binary.BigEndian.Uint32(ip)
		if v != 6<<28|uint32(want)<<20|label {
			t.Fatalf("IPv6 first word %08x, want class %02x label %05x", v, want, label)
		}
	} else if ip[0]>>4 != 4 || ip[1] != want || checksumDatapath(ip[:(ip[0]&15)*4]) != 0 {
		t.Fatalf("IPv4 class %02x, want %02x and valid checksum: %x", ip[1], want, ip)
	}
}

func checkOuter(t *testing.T, frame []byte, v6 bool, want byte, label uint32) []byte {
	t.Helper()
	ip := frame[14:]
	checkClass(t, ip, v6, want, label)
	if !v6 {
		return ip[4*(ip[0]&15)+8:]
	}
	// RFC 8200 §8.1. Check the returned UDP checksum independently.
	n := int(binary.BigEndian.Uint16(ip[4:]))
	if n < 16 || n+40 > len(ip) || int(binary.BigEndian.Uint16(ip[44:])) != n {
		t.Fatalf("bad outer length %d", n)
	}
	pseudo := append([]byte{}, ip[8:40]...)
	pseudo = append(pseudo, 0, 0, byte(n>>8), byte(n), 0, 0, 0, 17)
	if ip[46] == 0 && ip[47] == 0 || checksumDatapath(append(pseudo, ip[40:40+n]...)) != 0 {
		t.Fatalf("bad UDP6 checksum %x", ip)
	}
	return ip[48:]
}

func markedFar(v6 bool) FarInfo {
	f := FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 200, RemoteIP: binary.LittleEndian.Uint32(net.IP{198, 18, 1, 2})}
	if v6 {
		f.OuterHeaderCreation, f.RemoteIP = 2, 0
		copy(f.RemoteIPv6[:], net.ParseIP("2001:db8:0:1::3"))
	}
	return f
}

// Send the same input through BUFF and read the actual admission record.
// Reinstall the live FAR before rendering against a separate release slot.
func bufferMarking(t *testing.T, b *BpfObjects, reader *BufferReader, slot uint32, far FarInfo, packet []byte, context ...*datapathContext) BufferRecord {
	t.Helper()
	if err := b.UpdateFar(slot, FarInfo{Action: 12, BufferSessionID: 42, BufferCookie: 7}); err != nil {
		t.Fatal(err)
	}
	if action, _ := runDatapath(t, b, packet, context...); action != 1 {
		t.Fatalf("admission action %d", action)
	}
	reader.SetDeadline(time.Now().Add(time.Second))
	record, err := reader.Read()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateFar(slot, far); err != nil {
		t.Fatal(err)
	}
	far.BufferSessionID, far.BufferCookie = record.SessionID, record.Cookie
	if err := b.UpdateFar(4, far); err != nil {
		t.Fatal(err)
	}
	return record
}

func renderMarking(t *testing.T, b *BpfObjects, record BufferRecord) RenderedBuffer {
	t.Helper()
	rendered, err := b.RenderBufferedPacket(record, 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.BufferControl(BufferCommand{SessionID: record.SessionID, Cookie: record.Cookie, Sequence: record.Sequence, Downlink: record.Downlink}); err != nil {
		t.Fatal(err)
	}
	return rendered
}

func TestMarkingDecapsulationMatrix(t *testing.T) {
	b, reader := markingDatapath(t)
	if err := b.PutPdrUplink(10, PdrInfo{PdrID: 1, FarId: 1, QerIDs: []uint32{1}, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6}); err != nil {
		t.Fatal(err)
	}
	putDatapath(t, b.QerMap.Put, uint32(1), &IpEntrypointQerInfo{Dscp: 0x84, DscpPresent: 1})
	// RFC 6040 §4.2 Figure 4 in binary order 00,01,10,11 on both axes.
	const drop = 0xff
	table := [4][4]byte{{0, 0, 0, drop}, {1, 1, 1, 3}, {2, 1, 2, 3}, {3, 3, 3, 3}}
	stats := UpfXdpActionStatistic{BpfObjects: b}
	for _, outer6 := range []bool{false, true} {
		for _, inner6 := range []bool{false, true} {
			for _, ds := range []int{-1, 0, 0xb8} {
				far := FarInfo{Action: 2, DscpPresent: ds >= 0}
				wantDS := byte(0x54)
				if ds >= 0 {
					far.Dscp = byte(ds)
					wantDS = byte(ds)
				}
				if err := b.UpdateFar(1, far); err != nil {
					t.Fatal(err)
				}
				for i, row := range table {
					for o, ecn := range row {
						t.Run(fmt.Sprintf("outer6=%t/inner6=%t/dscp=%d/inner=%d/outer=%d", outer6, inner6, ds, i, o), func(t *testing.T) {
							packet := markedTunnel(t, outer6, 0xc0|byte(o), markedInner(t, inner6, 0x54|byte(i)))
							before, drops := stats.GetUpfExtStat().EcnCeNotEctDrops, stats.GetDrop()
							action, live := runDatapath(t, b, packet)
							if ecn == drop && (action != 1 || stats.GetUpfExtStat().EcnCeNotEctDrops != before+1 || stats.GetDrop() != drops+1) {
								t.Fatalf("live CE drop: action=%d stats=%+v", action, stats.GetUpfExtStat())
							}
							record := bufferMarking(t, b, reader, 1, far, packet)
							beforeRender := stats.GetDrop()
							rendered := renderMarking(t, b, record)
							delta := stats.GetUpfExtStat().EcnCeNotEctDrops - before
							if ecn == drop {
								if rendered.Action != 1 || delta != 2 || stats.GetDrop() != beforeRender+1 {
									t.Fatalf("buffered CE drop: action=%d delta=%d", rendered.Action, delta)
								}
								return
							}
							if action != 2 || rendered.Action != action || delta != 0 || !bytes.Equal(live, rendered.Frame) {
								t.Fatalf("live=%d buffered=%d drops=%d equal=%t", action, rendered.Action, delta, bytes.Equal(live, rendered.Frame))
							}
							checkClass(t, live[14:], inner6, wantDS|ecn, 0x80001)
						})
					}
				}
			}
		}
	}
}

func TestMarkingEncapsulation(t *testing.T) {
	b, reader := markingDatapath(t)
	info := PdrInfo{SessionID: 42, PdrID: 9, FarId: 3, QerIDs: []uint32{1, 2}, NRFlag: true}
	if err := b.PutPdrDownlink(net.IP{198, 51, 100, 2}, info); err != nil {
		t.Fatal(err)
	}
	info.UEIPv6Mask = net.CIDRMask(128, 128)
	if err := b.PutPdrDownlink(net.ParseIP("2001:db8::2"), info); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		far, first, second int
		want               byte
	}{
		{"far_zero", 0, 0x68, -1, 0},
		{"far", 0xb8, 0x68, -1, 0xb8},
		{"local", -1, 0x68, -1, 0x68},
		{"unmapped", -1, -1, -1, 0},
		{"mapped_zero", -1, 0, 0xb8, 0},
		{"late_mapping", -1, -1, 0x68, 0x68},
	} {
		for i, value := range []int{tc.first, tc.second} {
			var q IpEntrypointQerInfo
			if i == 0 {
				q.Qfi, q.QfiPresent = 9, 1
			}
			if value >= 0 {
				q.Dscp, q.DscpPresent = byte(value), 1
			}
			putDatapath(t, b.QerMap.Put, uint32(i+1), &q)
		}
		for _, inner6 := range []bool{false, true} {
			typ := layers.EthernetTypeIPv4
			if inner6 {
				typ = layers.EthernetTypeIPv6
			}
			for _, outer6 := range []bool{false, true} {
				far := markedFar(outer6)
				if tc.far >= 0 {
					far.Dscp, far.DscpPresent = byte(tc.far), true
				}
				for _, capable := range []bool{false, true} {
					far.ECNCapable = capable
					for ecn := range byte(4) {
						t.Run(fmt.Sprintf("%s/inner6=%t/outer6=%t/capable=%t/ecn=%d", tc.name, inner6, outer6, capable, ecn), func(t *testing.T) {
							if err := b.UpdateFar(3, far); err != nil {
								t.Fatal(err)
							}
							packet := ethernetDatapath(t, typ, markedInner(t, inner6, 0x54|ecn))
							action, live := runDatapath(t, b, packet)
							if action != 4 {
								t.Fatalf("encapsulation action %d", action)
							}
							want := tc.want
							if capable {
								want |= ecn
							}
							g := checkOuter(t, live, outer6, want, 0)
							if len(g) < 16 || g[0] != 0x34 || g[11] != 0x85 || g[14] != 9 {
								t.Fatalf("bad QFI %x", g)
							}
							checkClass(t, g[16:], inner6, 0x54|ecn, 0x80001)
							record := bufferMarking(t, b, reader, 3, far, packet)
							if !record.QFIPresent || record.QFI != 9 {
								t.Fatalf("admitted QFI %d present=%t", record.QFI, record.QFIPresent)
							}
							rendered := renderMarking(t, b, record)
							if rendered.Action != 4 || !bytes.Equal(rendered.Frame, live) {
								t.Fatalf("marking=%04x buffered=%d got %x want %x", record.Marking, rendered.Action, rendered.Frame, live)
							}
						})
					}
				}
			}
		}
	}
}

// An eight-bit QCI has already selected a DSCP by the time the QER is
// published. Even on a 5GS PDR, that QER cannot supply a QFI or RQI.
func TestMarkingDSCPWithoutQFI(t *testing.T) {
	b, reader := markingDatapath(t)
	info := PdrInfo{SessionID: 42, PdrID: 9, FarId: 3, QerIDs: []uint32{1, 2}, NRFlag: true}
	if err := b.PutPdrDownlink(net.IP{198, 51, 100, 2}, info); err != nil {
		t.Fatal(err)
	}
	putDatapath(t, b.QerMap.Put, uint32(1), &IpEntrypointQerInfo{Dscp: 0xb8, DscpPresent: 1})
	for _, withQFI := range []bool{false, true} {
		q := IpEntrypointQerInfo{}
		if withQFI {
			q = IpEntrypointQerInfo{QfiPresent: 1, Qfi: 0, Rqi: 1, Dscp: 0x20, DscpPresent: 1}
		}
		putDatapath(t, b.QerMap.Put, uint32(2), &q)
		for _, v6 := range []bool{false, true} {
			far := markedFar(v6)
			if err := b.UpdateFar(3, far); err != nil {
				t.Fatal(err)
			}
			packet := ethernetDatapath(t, layers.EthernetTypeIPv4, markedInner(t, false, 3))
			action, live := runDatapath(t, b, packet)
			record := bufferMarking(t, b, reader, 3, far, packet)
			rendered := renderMarking(t, b, record)
			if action != 4 || rendered.Action != action || !bytes.Equal(live, rendered.Frame) || record.QFIPresent != withQFI || record.QFI != 0 {
				t.Fatalf("QFI present=%t: live=%d rendered=%d record=%+v", withQFI, action, rendered.Action, record)
			}
			g := checkOuter(t, live, v6, 0xb8, 0)
			if withQFI {
				if len(g) < 16 || g[0] != 0x34 || !bytes.Equal(g[11:16], []byte{0x85, 1, 0, 0x40, 0}) {
					t.Fatalf("missing standard QFI zero and RQI: %x", g)
				}
			} else if len(g) < 9 || g[0] != 0x30 || g[8]>>4 != 4 {
				t.Fatalf("unexpected PDU Session Container: %x", g)
			}
		}
	}
}

func TestMarkingIPv6UDPChecksum(t *testing.T) {
	b, reader := markingDatapath(t)
	far := markedFar(true)
	far.Dscp, far.DscpPresent = 0xb8, true
	if err := b.UpdateFar(1, far); err != nil {
		t.Fatal(err)
	}
	// Cross the checksum helper's 256-byte boundaries with each tail size.
	for _, n := range []int{255, 256, 257, 258, 259, 511, 512, 1027, 1400} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{198, 51, 100, 1}, DstIP: net.IP{198, 51, 100, 2}}
			udp := &layers.UDP{SrcPort: 1234, DstPort: 4321}
			if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			inner := serializeDatapath(t, ip, udp, gopacket.Payload(bytes.Repeat([]byte{0xad}, n-16-28)))
			packet := markedTunnel(t, true, 3, inner)
			action, live := runDatapath(t, b, packet)
			if action != 4 {
				t.Fatalf("relay action %d", action)
			}
			checkOuter(t, live, true, 0xbb, 0xabcde)
			record := bufferMarking(t, b, reader, 1, far, packet)
			if rendered := renderMarking(t, b, record); rendered.Action != action || !bytes.Equal(rendered.Frame, live) {
				t.Fatal("buffered UDP6 relay differs from live")
			}
			// RFC 8200 §8.1 requires a valid, nonzero UDP checksum.
			packet[len(packet)-1] ^= 1
			if action, _ := runDatapath(t, b, packet); action != 1 {
				t.Fatalf("corrupted UDP datagram: action %d", action)
			}
			packet[len(packet)-1] ^= 1
			binary.BigEndian.PutUint16(packet[14+40+6:], 0)
			if action, _ := runDatapath(t, b, packet); action != 1 {
				t.Fatalf("zero UDP checksum: action %d", action)
			}
		})
	}
}

func TestMarkingCPReencapsulation(t *testing.T) {
	b, reader := markingDatapath(t)
	if err := b.PutPdrUplink(10, PdrInfo{PdrID: 1, FarId: 1, SourceInterfacePresent: true, SourceInterface: 3, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6}); err != nil {
		t.Fatal(err)
	}
	// CP-to-access terminates the first tunnel and creates a new one.
	// RFC 6040 §§4.1–4.2 and RFC 9601 §4 apply independently on each leg.
	for _, v6 := range []bool{false, true} {
		for _, capable := range []bool{false, true} {
			far := markedFar(v6)
			far.Dscp, far.DscpPresent, far.ECNCapable = 0xb8, true, capable
			if err := b.UpdateFar(1, far); err != nil {
				t.Fatal(err)
			}
			packet := markedTunnel(t, !v6, 3, markedInner(t, v6, 0x56))
			action, live := runDatapath(t, b, packet)
			record := bufferMarking(t, b, reader, 1, far, packet)
			rendered := renderMarking(t, b, record)
			if action != 4 || rendered.Action != action || !bytes.Equal(live, rendered.Frame) {
				t.Fatalf("CP-to-access live=%d buffered=%d", action, rendered.Action)
			}
			want := byte(0xb8)
			if capable {
				want |= 3
			}
			g := checkOuter(t, live, v6, want, 0)
			checkClass(t, g[8:], v6, 0x57, 0x80001)
		}
	}
}

// TS 29.244 V20.2.0 §5.17.3 and TS 38.415 V19.2.0 §5.5.2.1.
// Inserting or removing the only container also changes the optional word.
func TestIPv6HandoverContainer(t *testing.T) {
	b, reader := markingDatapath(t)
	far := markedFar(true)
	far.InsertHandoverContainer = true
	if err := b.UpdateFar(1, far); err != nil {
		t.Fatal(err)
	}
	putDatapath(t, b.QerMap.Put, uint32(1), &IpEntrypointQerInfo{Qfi: 9, QfiPresent: 1})
	inner := markedInner(t, true, 0x56)
	plain := append([]byte{0x30, 255, 0, byte(len(inner)), 0, 0, 0, 10}, inner...)
	withQFI := append([]byte{0x34, 255, 0, byte(len(inner) + 8), 0, 0, 0, 10,
		0, 0, 0, 0x85, 1, 0, 9, 0}, inner...)
	for _, tc := range []struct {
		name     string
		deletion uint8
		in, want []byte
	}{
		{"insert", 0, plain, withQFI},
		{"delete", 1, withQFI, plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pdr := PdrInfo{PdrID: 1, FarId: 1, QerIDs: []uint32{1}, OuterHeaderRemovalPresent: true,
				OuterHeaderRemoval: 1, GtpExtensionHeaderDeletion: tc.deletion}
			if err := b.PutPdrUplink(10, pdr); err != nil {
				t.Fatal(err)
			}
			packet := markedOuterIPv6(t, 0x57, tc.in)
			action, live := runDatapath(t, b, packet)
			rendered := renderMarking(t, b, bufferMarking(t, b, reader, 1, far, packet))
			if action != 4 || rendered.Action != action || !bytes.Equal(live, rendered.Frame) {
				t.Fatalf("live=%d buffered=%d frames %x %x", action, rendered.Action, live, rendered.Frame)
			}
			gtp := checkOuter(t, live, true, 0x57, 0xabcde)
			want := bytes.Clone(tc.want)
			binary.BigEndian.PutUint32(want[4:], far.Teid)
			if !bytes.Equal(gtp, want) || int(binary.BigEndian.Uint16(live[14+4:])) != 8+len(want) {
				t.Fatalf("IPv6 relay returned %x, want GTP-U %x", live, want)
			}
		})
	}
}

func TestMarkingRelayAndEndMarker(t *testing.T) {
	b, reader := markingDatapath(t)
	if err := b.PutPdrUplink(10, PdrInfo{PdrID: 1, FarId: 1, QerIDs: []uint32{1}, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6}); err != nil {
		t.Fatal(err)
	}
	putDatapath(t, b.QerMap.Put, uint32(1), &IpEntrypointQerInfo{Dscp: 0x84, DscpPresent: 1})
	for _, in6 := range []bool{false, true} {
		for _, out6 := range []bool{false, true} {
			var label uint32
			if in6 && out6 {
				label = 0xabcde
			}
			for _, marker := range []bool{false, true} {
				var inner []byte
				msg := byte(254)
				if !marker {
					inner = markedInner(t, !in6, 0x54)
					msg = 255
				}
				for _, ds := range []int{-1, 0, 0xb8} {
					far := markedFar(out6)
					want := byte(0x54)
					if ds >= 0 {
						far.Dscp, far.DscpPresent = byte(ds), true
						want = byte(ds)
					}
					if err := b.UpdateFar(1, far); err != nil {
						t.Fatal(err)
					}
					for ecn := range byte(4) {
						t.Run(fmt.Sprintf("in6=%t/out6=%t/marker=%t/dscp=%d/ecn=%d", in6, out6, marker, ds, ecn), func(t *testing.T) {
							packet := markedTunnel(t, in6, 0x54|ecn, inner)
							action, live := runDatapath(t, b, packet)
							record := bufferMarking(t, b, reader, 1, far, packet)
							if record.Kind != 3 || marker && (record.Notify || record.Marking != 0) {
								t.Fatalf("unexpected buffered tunnel metadata %+v", record)
							}
							rendered := renderMarking(t, b, record)
							if action != 4 || rendered.Action != action || !bytes.Equal(live, rendered.Frame) {
								t.Fatalf("live=%d buffered=%d frames %x %x", action, rendered.Action, live, rendered.Frame)
							}
							g := checkOuter(t, live, out6, want|ecn, label)
							if len(g) < 8+len(inner) || g[1] != msg || binary.BigEndian.Uint32(g[4:]) != 200 || !bytes.Equal(g[8:8+len(inner)], inner) {
								t.Fatalf("unexpected GTP %x", g)
							}
						})
					}
				}
			}
		}
	}
}
