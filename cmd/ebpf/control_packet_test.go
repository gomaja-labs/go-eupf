//go:build linux

package ebpf

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	cilium "github.com/cilium/ebpf"

	"github.com/gopacket/gopacket/layers"

	"github.com/gomaja-labs/go-eupf/cmd/config"
)

func TestUnknownTunnelErrorIndication(t *testing.T) {
	b := loadDatapath(t)
	if err := b.DeletePdrUplink(10, 0, 1); err != nil {
		t.Fatal(err)
	}
	packet := gtpDatapath(t, udpDatapath(t, false), nil, 0x30, false)
	action, out := runDatapath(t, b, packet)
	offset := 14 + 20 + 8
	if action != 3 || len(out) < offset+24 {
		t.Fatalf("unknown TEID did not produce Error Indication: action=%d length=%d", action, len(out))
	}
	g := out[offset:]
	if g[1] != 26 || binary.BigEndian.Uint32(g[4:8]) != 0 || binary.BigEndian.Uint16(g[2:4]) != 16 {
		t.Fatal("wrong Error Indication envelope")
	}
	if g[12] != 16 || binary.BigEndian.Uint32(g[13:17]) != 10 || g[17] != 133 || binary.BigEndian.Uint16(g[18:20]) != 4 || !net.IP(g[20:24]).Equal(net.IP{192, 0, 2, 1}) {
		t.Fatal("wrong Error Indication TEID/peer address")
	}
	peer := IpEntrypointGtpPeer{Family: 4, Address: [16]byte{192, 0, 2, 2}}
	var next uint64
	if err := b.GtpErrorBudget.Lookup(peer, &next); err != nil {
		t.Fatal(err)
	}
	if next == 0 {
		t.Fatal("reply did not charge the diagnostic budget")
	}
	// Force the deterministic future-time boundary, independent of capture I/O.
	next = ^uint64(0)
	if err := b.GtpErrorBudget.Put(peer, &next); err != nil {
		t.Fatal(err)
	}
	action, _ = runDatapath(t, b, packet)
	if action != 1 {
		t.Error("repeated Error Indication was not rate limited")
	}
}

func TestZeroTunnelDoesNotIndicateError(t *testing.T) {
	b := loadDatapath(t)
	g := make([]byte, 8)
	g[0] = 0x30
	g[1] = 255
	inner := udpDatapath(t, false)
	binary.BigEndian.PutUint16(g[2:4], uint16(len(inner)))
	g = append(g, inner...)
	action, _ := runDatapath(t, b, outerDatapath(t, g, false))
	if action != 1 {
		t.Errorf("zero TEID action=%d, want silent discard", action)
	}
}

func TestEndMarkerForwarding(t *testing.T) {
	for _, known := range []bool{true, false} {
		t.Run(map[bool]string{true: "known", false: "unknown"}[known], func(t *testing.T) {
			b := loadDatapath(t)
			putDatapath(t, b.FarMap.Put, uint32(1), &IpEntrypointFarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 20, Remoteip: binary.LittleEndian.Uint32(net.IP{192, 0, 2, 3})})
			g := make([]byte, 8)
			g[0] = 0x30
			g[1] = 254
			binary.BigEndian.PutUint32(g[4:8], 10)
			if !known {
				if err := b.DeletePdrUplink(10, 0, 1); err != nil {
					t.Fatal(err)
				}
			}
			action, out := runDatapath(t, b, outerDatapath(t, g, false))
			if known {
				if action != 4 || len(out) < 50 || out[43] != 254 || binary.BigEndian.Uint32(out[46:50]) != 20 {
					t.Errorf("End Marker not forwarded: action=%d", action)
				}
			} else if action != 1 {
				t.Errorf("unknown End Marker action=%d", action)
			}
			usage, err := b.GetUrr(1)
			if err != nil {
				t.Fatal(err)
			}
			if usage.UplinkVolume != 0 || usage.DownlinkVolume != 0 {
				t.Error("End Marker charged as user data")
			}
		})
	}
}

func TestUnknownRequiredExtensionNotification(t *testing.T) {
	b := loadDatapath(t)
	packet := gtpDatapath(t, udpDatapath(t, false), []byte{0, 0, 0, 0xe0, 1, 0, 0, 0}, 0x34, false)
	action, out := runDatapath(t, b, packet)
	offset := 14 + 20 + 8
	if action != 3 || len(out) < offset+16 {
		t.Fatalf("missing supported-extension notification: action=%d", action)
	}
	g := out[offset:]
	if g[1] != 31 || g[12] != 141 || g[13] != 0 || g[14] != 1 || g[15] != 0x85 {
		t.Fatal("wrong supported extension list")
	}
	usage, err := b.GetUrr(1)
	if err != nil {
		t.Fatal(err)
	}
	if usage.UplinkVolume != 0 {
		t.Error("unsupported extension charged as user data")
	}
}

func TestIntermediateUnknownExtensionComprehension(t *testing.T) {
	b := loadDatapath(t)
	putDatapath(t, b.FarMap.Put, uint32(1), &IpEntrypointFarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 20, Remoteip: binary.LittleEndian.Uint32(net.IP{192, 0, 2, 3})})
	// TS 29.281 V19.2.0 figure 5.2.1-2: bits 10 require comprehension
	// only at the ultimate endpoint; an intermediate UPF forwards the header.
	packet := gtpDatapath(t, udpDatapath(t, false), []byte{0, 0, 0, 0xa0, 1, 0, 0, 0}, 0x34, false)
	action, out := runDatapath(t, b, packet)
	if action != 4 || len(out) < 58 || out[43] != 255 || out[53] != 0xa0 {
		t.Errorf("intermediate discarded endpoint-only extension: action=%d", action)
	}
}

func TestControlReplyDestinationPort(t *testing.T) {
	for _, kind := range []string{"echo", "error", "extension"} {
		t.Run(kind, func(t *testing.T) {
			b := loadDatapath(t)
			g := make([]byte, 8)
			g[0], g[1] = 0x30, 255
			binary.BigEndian.PutUint32(g[4:8], 10)
			want := uint16(2152)
			switch kind {
			case "echo":
				g[0], g[1] = 0x32, 1
				g = append(g, 0x12, 0x34, 0, 0)
				want = 43210
			case "error":
				if err := b.DeletePdrUplink(10, 0, 1); err != nil {
					t.Fatal(err)
				}
				g = append(g, udpDatapath(t, false)...)
			case "extension":
				g[0] = 0x34
				g = append(g, 0, 0, 0, 0xe0, 1, 0, 0, 0)
				g = append(g, udpDatapath(t, false)...)
			}
			binary.BigEndian.PutUint16(g[2:4], uint16(len(g)-8))
			action, out := runDatapath(t, b, outerDatapath(t, g, false, layers.UDPPort(43210)))
			if action != 3 || len(out) < 42 {
				t.Fatalf("no control response: action=%d", action)
			}
			if port := binary.BigEndian.Uint16(out[36:38]); port != want {
				t.Errorf("%s destination port=%d, want %d", kind, port, want)
			}
		})
	}
}

// TS 23.527 V20.0.0 clause 4.3.2: allow session restoration before
// unknown G-PDUs can make the RAN release the corresponding bearers.
func TestRestartSuppressesUnknownTunnelErrorIndication(t *testing.T) {
	original := config.Conf
	t.Cleanup(func() { config.Conf = original })
	for _, period := range []uint32{0, 86400} {
		t.Run(map[uint32]string{0: "disabled", 86400: "restoring"}[period], func(t *testing.T) {
			config.Conf.RestorationPeriod = period
			b := loadDatapath(t)
			if err := b.DeletePdrUplink(10, 0, 1); err != nil {
				t.Fatal(err)
			}
			packet := gtpDatapath(t, udpDatapath(t, false), nil, 0x30, false)
			action, _ := runDatapath(t, b, packet)
			want := uint32(3)
			if period != 0 {
				want = 1
			}
			if action != want {
				t.Fatalf("restoration_period=%d: action=%d, want %d", period, action, want)
			}
			stats := UpfXdpActionStatistic{BpfObjects: b}
			if got := stats.GetUpfExtStat().GtpErrorSuppressed; got != uint64(3-want)/2 {
				t.Fatalf("suppressed counter=%d for action=%d", got, action)
			}
			if period != 0 {
				var budget uint64
				peer := IpEntrypointGtpPeer{Family: 4, Address: [16]byte{192, 0, 2, 2}}
				if err := b.GtpErrorBudget.Lookup(peer, &budget); !errors.Is(err, cilium.ErrKeyNotExist) {
					t.Fatalf("suppression changed budget %d: %v", budget, err)
				}
				// An expired monotonic deadline permits the normal control path.
				if err := b.GtpErrorSuppressUntil.Set(uint64(1)); err != nil {
					t.Fatal(err)
				}
				action, _ = runDatapath(t, b, packet)
				if action != 3 {
					t.Fatalf("expired restoration deadline still suppressed: action=%d", action)
				}
				if got := stats.GetUpfExtStat().GtpErrorSuppressed; got != 1 {
					t.Fatalf("expired packet charged suppression: %d", got)
				}
			}
		})
	}
}

func TestGTPErrorBudgetAcrossSources(t *testing.T) {
	b := loadDatapath(t)
	if err := b.DeletePdrUplink(10, 0, 1); err != nil {
		t.Fatal(err)
	}
	var cfg IpEntrypointDataplaneConfig
	if err := b.GlobalConfig.Get(&cfg); err != nil {
		t.Fatal(err)
	}
	copy(cfg.N3Ipv6Address[:], net.ParseIP("2001:db8:0:1::1"))
	if err := b.GlobalConfig.Set(cfg); err != nil {
		t.Fatal(err)
	}
	inner := udpDatapath(t, false)
	v4 := gtpDatapath(t, inner, nil, 0x30, false)
	v6 := markedTunnel(t, true, 0, inner)
	v4[40], v4[41] = 0, 0 // IPv4 UDP checksum omitted.
	replies := 0
	start := time.Now()
	for i := uint16(1); i <= 5000; i++ {
		binary.BigEndian.PutUint16(v4[28:], i)
		v4[24], v4[25] = 0, 0
		binary.BigEndian.PutUint16(v4[24:], checksumDatapath(v4[14:34]))
		// Complementary source words preserve the IPv6 UDP checksum.
		binary.BigEndian.PutUint16(v6[32:], i)
		binary.BigEndian.PutUint16(v6[34:], ^i)
		// Exercise both a new IPv4 bucket and an expired IPv6 bucket.
		peer := IpEntrypointGtpPeer{Family: 6}
		copy(peer.Address[:], v6[22:38])
		if err := b.GtpErrorBudget.Put(peer, uint64(0)); err != nil {
			t.Fatal(err)
		}
		for _, packet := range [][]byte{v4, v6} {
			action, _, err := b.UpfIpEntrypointFunc.Test(packet)
			if err != nil {
				t.Fatal(err)
			}
			switch action {
			case 3: // XDP_TX
				replies++
			case 1: // XDP_DROP
			default:
				t.Fatalf("unexpected action %d", action)
			}
		}
	}
	// Account for refill during the run, including on slow or race builds.
	elapsed := time.Since(start)
	limit := 100 + int((elapsed+time.Millisecond-1)/time.Millisecond)
	if replies < 100 || replies > limit {
		t.Fatalf("%d replies to 10,000 sources in %v, want 100..%d", replies, elapsed, limit)
	}
	t.Logf("%d replies to 10,000 sources in %v (limit %d)", replies, elapsed, limit)
}

func TestGTPErrorBudgetIsolatesPeers(t *testing.T) {
	b := loadDatapath(t, func(b *BpfObjects) {
		if err := b.ResizeAllMaps(8, 8, 8, 8); err != nil {
			t.Fatal(err)
		}
	})
	if err := b.DeletePdrUplink(10, 0, 1); err != nil {
		t.Fatal(err)
	}
	inner := udpDatapath(t, false)
	a := gtpDatapath(t, inner, nil, 0x30, false)
	peer := append([]byte(nil), a...)
	peer[29] = 3
	peer[24], peer[25], peer[40], peer[41] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(peer[24:], checksumDatapath(peer[14:34]))
	drops := 0
	for range 128 {
		if action, _ := runDatapath(t, b, a); action == 1 {
			drops++
		} else if action != 3 {
			t.Fatalf("peer A action %d", action)
		}
	}
	if drops == 0 {
		t.Fatal("burst from peer A was never limited")
	}
	if action, out := runDatapath(t, b, peer); action != 3 || len(out) != 66 || out[43] != 26 || out[33] != 3 {
		t.Errorf("peer B did not receive Error Indication: action=%d frame=%x", action, out)
	}
	var cfg IpEntrypointDataplaneConfig
	if err := b.GlobalConfig.Get(&cfg); err != nil {
		t.Fatal(err)
	}
	copy(cfg.N3Ipv6Address[:], net.ParseIP("2001:db8:0:1::1"))
	if err := b.GlobalConfig.Set(cfg); err != nil {
		t.Fatal(err)
	}
	v6 := markedTunnel(t, true, 0, inner)
	action, out := runDatapath(t, b, v6)
	if action != 3 || len(out) != 98 {
		t.Fatalf("IPv6 peer action=%d frame=%x", action, out)
	}
	g := checkOuter(t, out, true, 0, 0)
	if g[1] != 26 || binary.BigEndian.Uint32(g[13:]) != 10 || g[17] != 133 || binary.BigEndian.Uint16(g[18:]) != 16 || !net.IP(g[20:]).Equal(net.IP(v6[38:54])) || !net.IP(out[38:54]).Equal(net.IP(v6[22:38])) {
		t.Fatalf("incorrect IPv6 Error Indication %x", out)
	}
}
