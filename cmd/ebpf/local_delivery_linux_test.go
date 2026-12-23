// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"golang.org/x/sys/unix"
)

// A TCP listener would not accept a lone SYN even if XDP passed it.
// Observe TCP at IP delivery as well, before the handshake is required.
func localSocketProbe(t *testing.T, dst net.IP, port uint16, ttl uint8) ([]byte, net.PacketConn) {
	t.Helper()
	v6 := dst.To4() == nil
	src, family := net.ParseIP("198.18.1.2"), "4"
	if v6 {
		src, family = net.ParseIP("2001:db8:1::2"), "6"
	} else if dst.IsUnspecified() {
		// Linux treats 0.0.0.0 as broadcast only with a zero source too.
		src = net.IPv4zero
	}
	addr := net.JoinHostPort(dst.String(), fmt.Sprint(port))
	protocol := layers.IPProtocolUDP
	var socket net.PacketConn
	var err error
	if port == 9090 {
		protocol = layers.IPProtocolTCP
		listener, err := net.Listen("tcp"+family, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		socket, err = net.ListenPacket("ip"+family+":tcp", dst.String())
		if err != nil {
			t.Fatal(err)
		}
	} else {
		if !v6 && port == 8805 {
			addr = ":8805"
		}
		socket, err = net.ListenPacket("udp"+family, addr)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = socket.Close() })
	var ip interface {
		gopacket.NetworkLayer
		gopacket.SerializableLayer
	} = &layers.IPv4{Version: 4, TTL: ttl, SrcIP: src, DstIP: dst, Protocol: protocol}
	if v6 {
		ip = &layers.IPv6{Version: 6, HopLimit: ttl, SrcIP: src, DstIP: dst, NextHeader: protocol}
	}
	if protocol == layers.IPProtocolTCP {
		tcp := &layers.TCP{SrcPort: 12345, DstPort: layers.TCPPort(port), SYN: true, Window: 4096}
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		return serializeDatapath(t, ip, tcp), socket
	}
	udp := &layers.UDP{SrcPort: 12345, DstPort: layers.UDPPort(port)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	return serializeDatapath(t, ip, udp, gopacket.Payload("probe")), socket
}

func TestDecapsulatedLocalDelivery(t *testing.T) {
	b := loadBufferContinuationDatapath(t)
	ingress, err := net.InterfaceByName("test-egress")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.InterfaceByName("test-peer")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", ingress.Name, "nodad").CombinedOutput(); err != nil {
		t.Fatalf("add local IPv6: %v %s", err, out)
	}
	t.Cleanup(func() {
		if err := exec.Command("ip", "-6", "addr", "del", "2001:db8:1::1/64", "dev", ingress.Name).Run(); err != nil {
			t.Error(err)
		}
	})
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	send := func(t *testing.T, frame []byte) {
		t.Helper()
		copy(frame, ingress.HardwareAddr)
		copy(frame[6:], peer.HardwareAddr)
		if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: peer.Index, Protocol: binary.NativeEndian.Uint16(frame[12:14])}); err != nil {
			t.Fatal(err)
		}
	}

	reader, err := b.NewBufferReader()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	if err := b.CreateBufferAnchor(42, 4, []BufferLane{{Cookie: 7, Mode: BufferHold}}); err != nil {
		t.Fatal(err)
	}
	if err := b.DeletePdrUplink(10, 0, 1); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateFar(4, FarInfo{Action: 4, BufferSessionID: 42, BufferCookie: 7}); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateFar(5, FarInfo{Action: 2, BufferSessionID: 42, BufferCookie: 7}); err != nil {
		t.Fatal(err)
	}
	stats := &UpfXdpActionStatistic{BpfObjects: b}
	for _, tc := range []struct {
		name              string
		dst               string
		port              uint16
		ttl               uint8
		gateway           string
		disableForwarding bool
	}{
		{"IPv4/8805", "198.18.1.1", 8805, 64, "", false},
		{"IPv4/9090", "198.18.1.1", 9090, 64, "", false},
		{"IPv4/2152", "198.18.1.1", 2152, 64, "", false},
		{"IPv6/8805", "2001:db8:1::1", 8805, 64, "", false},
		{"IPv6/9090", "2001:db8:1::1", 9090, 64, "", false},
		{"IPv6/2152", "2001:db8:1::1", 2152, 64, "", false},
		{"IPv6/forwarding-disabled", "2001:db8:1::1", 8805, 64, "", true},
		// The fixture has a permanent neighbour for .2 and none for .3.
		{"IPv4/broadcast-TTL", "255.255.255.255", 8805, 1, "198.18.1.2", false},
		{"IPv4/broadcast-no-neighbour", "255.255.255.255", 8805, 64, "198.18.1.3", false},
		{"IPv4/multicast", "224.0.0.1", 8805, 1, "198.18.1.2", false},
		{"IPv4/unspecified", "0.0.0.0", 8805, 1, "198.18.1.2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.disableForwarding {
				path := "/proc/sys/net/ipv6/conf/" + ingress.Name + "/forwarding"
				old, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("0\n"), 0600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.WriteFile(path, old, 0600); err != nil {
						t.Error(err)
					}
				})
			}
			if tc.gateway != "" {
				if out, err := exec.Command("ip", "route", "add", "default", "via", tc.gateway, "dev", ingress.Name).CombinedOutput(); err != nil {
					t.Fatalf("add default route: %v %s", err, out)
				}
				t.Cleanup(func() {
					if err := exec.Command("ip", "route", "del", "default", "via", tc.gateway, "dev", ingress.Name).Run(); err != nil {
						t.Error(err)
					}
				})
			}
			dst := net.ParseIP(tc.dst)
			typ := layers.EthernetTypeIPv4
			if dst.To4() == nil {
				typ = layers.EthernetTypeIPv6
			}
			drops := func() uint64 {
				s := stats.GetUpfRouteStat()
				if typ == layers.EthernetTypeIPv6 {
					return s.FibLookupIp6ErrorDrop
				}
				return s.FibLookupIp4ErrorDrop
			}
			inner, socket := localSocketProbe(t, dst, tc.port, tc.ttl)
			read := func(timeout time.Duration) error {
				if err := socket.SetReadDeadline(time.Now().Add(timeout)); err != nil {
					t.Fatal(err)
				}
				_, _, err := socket.ReadFrom(make([]byte, 1024))
				return err
			}
			// Positive control through the same veth and local address.
			send(t, ethernetDatapath(t, typ, inner))
			if err := read(time.Second); err != nil {
				t.Fatalf("direct delivery failed: %v", err)
			}
			attached, err := link.AttachXDP(link.XDPOptions{Program: b.UpfIpEntrypointFunc, Interface: ingress.Index, Flags: link.XDPGenericMode})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = attached.Close() })
			frame := gtpDatapath(t, inner, nil, 0x30, false)
			for _, far := range []uint32{1, 4} {
				mode := "live"
				if far == 4 {
					mode = "buffered"
				}
				t.Run(mode, func(t *testing.T) {
					if err := b.PutPdrUplink(10, PdrInfo{SessionID: 42, PdrID: 1, FarId: far, OuterHeaderRemovalPresent: true}); err != nil {
						t.Fatal(err)
					}
					before := drops()
					send(t, frame)
					if far == 4 {
						reader.SetDeadline(time.Now().Add(time.Second))
						record, err := reader.Read()
						if err != nil {
							t.Fatal(err)
						}
						result, err := b.RenderBufferedPacket(record, 5)
						if err != nil || result.Action != 1 || len(result.Frame) != 0 {
							t.Fatalf("buffered action=%d length=%d err=%v", result.Action, len(result.Frame), err)
						}
						if _, err := b.BufferControl(BufferCommand{SessionID: 42, Cookie: 7, Sequence: record.Sequence, Downlink: record.Downlink}); err != nil {
							t.Fatal(err)
						}
					}
					if err := read(100 * time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("FAR %d: unexpected socket read: %v", far, err)
					}
					if got := drops() - before; got != 1 {
						t.Fatalf("FAR %d: got %d route drops, want 1", far, got)
					}
				})
			}
		})
	}
}
