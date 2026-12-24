// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-pfcp/ie"
	"github.com/gomaja-labs/go-pfcp/message"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/sys/unix"
)

const fenceSessions = 10000

// One independently identifiable egress tunnel per session. Exercise all
// three ingress maps in rotation, including relay of an incoming G-PDU.
func fenceFrame(t *testing.T, id uint32, ingress *net.Interface, pdr *SPDRInfo) []byte {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: ingress.HardwareAddr, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{198, 51, 100, 1}, DstIP: net.IP{10, 1, byte(id >> 8), byte(id)}}
	udp := &layers.UDP{SrcPort: 1234, DstPort: 4321}
	data := []byte{1, 2, 3, 4}
	var network gopacket.SerializableLayer = ip
	switch id % 3 {
	case 0:
		pdr.Teid = 100000 + id
		pdr.keys.tunnel = ebpf.TunnelKey(pdr.Teid)
		ip.DstIP = net.IP{192, 0, 2, 1}
		udp.DstPort = 2152
		inner := bufferKernelPacket(t, uint16(id))[14:46]
		data = append([]byte{0x30, 0xff, 0, 32, 0, 0, 0, 0}, inner...)
		binary.BigEndian.PutUint32(data[4:], pdr.Teid)
	case 1:
		pdr.Ipv4 = ip.DstIP
		pdr.keys.v4 = fixtureUEKey(t, ip.DstIP, 32)
	case 2:
		pdr.Ipv6 = net.ParseIP("2001:db8:1::")
		binary.BigEndian.PutUint32(pdr.Ipv6[12:], id)
		pdr.keys.v6 = fixtureUEKey(t, pdr.Ipv6, 128)
		ethernet.EthernetType = layers.EthernetTypeIPv6
		network = &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: pdr.Ipv6}
	}
	if err := udp.SetNetworkLayerForChecksum(network.(gopacket.NetworkLayer)); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, network, udp, gopacket.Payload(data)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TS 29.244 V20.2.0 §§6.2.8.2–3. One kernel capture clock covers PFCP,
// the sender and the far side of the XDP redirect. No API polling gap.
func TestReleaseForwardingFenceWire(t *testing.T) {
	pipelineQuiet(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(ebpf.IncreaseResourceLimits())
	plane := ebpf.NewBpfObjects()
	plane.SetPdrMapSize((fenceSessions + 2) / 3)
	plane.SetFarMapSize(fenceSessions)
	plane.SetQerMapSize(4)
	plane.SetUrrMapSize(4)
	plane.SetBufferCapacity(4, 4)
	must(plane.Load())
	t.Cleanup(func() {
		if err := plane.Close(); err != nil {
			t.Error(err)
		}
	})
	packetBufferRoute(t, plane)
	must(os.WriteFile("/proc/sys/net/ipv4/conf/buffer-input/forwarding", []byte("0\n"), 0600))
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s %v", args, out, err)
		}
	}
	ip("link", "add", "fence-source", "type", "veth", "peer", "name", "fence-in")
	t.Cleanup(func() {
		if err := exec.Command("ip", "link", "del", "fence-source").Run(); err != nil {
			t.Error(err)
		}
	})
	ip("link", "set", "fence-source", "up")
	ip("link", "set", "fence-in", "up")
	ip("link", "set", "buffer-input", "address", "02:00:00:00:00:02")
	ip("link", "set", "buffer-input", "xdp", "obj", "../ebpf/zeroentrypoint_bpf.o", "sec", "xdp/upf_zero_entrypoint")
	ip("route", "add", "192.0.2.0/24", "dev", "fence-in")
	source, err := net.InterfaceByName("fence-source")
	must(err)
	ingress, err := net.InterfaceByName("fence-in")
	must(err)
	receiver, err := net.InterfaceByName("buffer-input")
	must(err)
	attached, err := link.AttachXDP(link.XDPOptions{Program: plane.UpfIpEntrypointFunc, Interface: ingress.Index, Flags: link.XDPDriverMode})
	must(err)
	t.Cleanup(func() {
		if err := attached.Close(); err != nil {
			t.Error(err)
		}
	})
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	must(err)
	defer func() { _ = unix.Close(fd) }()
	conn := newProtocolConnection(t)
	conn.mapOperations = plane
	cp := identityPeer(t, "127.0.0.2", 8805)
	node := ie.NewNodeIDFQDN("wire.example")
	pipelineSetup(t, conn, cp, node, 1)
	assoc := conn.associationByID("wire.example")
	frames := make([][]byte, fenceSessions)
	for i := range frames {
		id := uint32(i + 1)
		session := NewSession(uint64(id), uint64(id), "", "", false)
		far := ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: id, RemoteIP: binary.LittleEndian.Uint32(net.IP{198, 18, 1, 2})}
		slot, err := plane.NewFar(far)
		must(err)
		session.NewFar(1, slot, far)
		pdr := SPDRInfo{PdrID: 1, PdrInfo: ebpf.PdrInfo{PdrID: 1, SessionID: uint64(id), FarId: slot, OuterHeaderRemovalPresent: true}}
		frames[i] = fenceFrame(t, id, ingress, &pdr)
		session.PutPDR(1, pdr)
		must(applyPDR(pdr, plane))
		assoc.Sessions[session.LocalSEID] = session
	}
	// Retention must leave every live binding usable across Setup.
	retain := message.NewAssociationSetupRequest(2, node, ie.NewRecoveryTimeStamp(time.Unix(1700000000, 0)), ie.NewPFCPSessionRetentionInformation())
	conn.Handle(protocolWire(t, retain), cp.LocalAddr().(*net.UDPAddr))
	setup, ok := pipelineRead(t, cp, time.Second).(*message.AssociationSetupResponse)
	if !ok || !setup.PFCPASRspFlags.HasPSREI() {
		t.Fatal("session retention failed")
	}
	path := os.Getenv("EUPF_FENCE_PCAP")
	if path == "" {
		path = filepath.Join(t.TempDir(), "fence.pcap")
	}
	capture := exec.Command("tcpdump", "-i", "any", "-y", "LINUX_SLL2", "-B", "16384", "--immediate-mode", "-s", "128", "-w", path, "udp")
	log, err := capture.StderrPipe()
	must(err)
	must(capture.Start())
	defer func() {
		if capture.ProcessState == nil {
			_ = capture.Process.Kill()
			_ = capture.Wait()
		}
	}()
	scan := bufio.NewScanner(log)
	for {
		if !scan.Scan() {
			t.Fatal("capture did not start", scan.Err())
		}
		if strings.Contains(scan.Text(), "listening on") {
			break
		}
	}
	// Run a complete sweep on either side of the response, and keep sending
	// during dispatch so premature success cannot hide in a quiet interval.
	sweep := func() error {
		for i, frame := range frames {
			if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: source.Index, Protocol: binary.NativeEndian.Uint16(frame[12:14])}); err != nil {
				return err
			}
			if i%128 == 0 {
				time.Sleep(100 * time.Microsecond)
			}
		}
		return nil
	}
	must(sweep())
	must(sweep())
	req := protocolWire(t, message.NewAssociationReleaseRequest(3, node))
	_, err = cp.WriteToUDP(req, conn.socket().LocalAddr().(*net.UDPAddr))
	must(err)
	buf := make([]byte, 1024)
	must(conn.socket().SetReadDeadline(time.Now().Add(time.Second)))
	n, addr, err := conn.Receive(buf)
	must(err)
	handled := make(chan struct{})
	go func() { defer close(handled); conn.Handle(buf[:n], addr) }()
	must(sweep())
	<-handled
	reply := pipelineRead(t, cp, 3*time.Second)
	if _, ok := reply.(*message.AssociationReleaseResponse); !ok || pipelineCause(t, reply) != ie.CauseRequestAccepted {
		t.Fatalf("Release failed: %v", reply)
	}
	must(sweep())
	time.Sleep(100 * time.Millisecond)
	must(capture.Process.Signal(os.Interrupt))
	clean := false
	for scan.Scan() {
		t.Log(scan.Text())
		if strings.HasPrefix(scan.Text(), "0 packets dropped by kernel") {
			clean = true
		}
	}
	must(scan.Err())
	must(capture.Wait())
	if !clean {
		t.Fatal("lossy capture")
	}
	deadline := time.Now().Add(10 * time.Second)
	for conn.cleanupPending() && conn.FatalError() == nil {
		if time.Now().After(deadline) {
			t.Fatal("association cleanup stalled")
		}
		conn.serviceHeartbeats(time.Now())
	}
	must(conn.FatalError())
	checkFenceCapture(t, path, source.Index, receiver.Index)
}

func checkFenceCapture(t *testing.T, path string, source, receiver int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	reader, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var request, response, last time.Time
	var before, after [3]int
	seen := make(map[uint32]bool)
	probed := make(map[uint32]bool)
	inputs := 0
	late := 0
	for {
		frame, info, err := reader.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		// Linux cooked v2 has a 20-byte header with the interface at offset 4.
		if len(frame) < 50 {
			continue
		}
		index := int(binary.BigEndian.Uint32(frame[4:]))
		payload := frame[20:]
		switch index {
		case receiver:
			if len(payload) < 36 || binary.BigEndian.Uint16(payload[22:]) != 2152 {
				continue
			}
			id := binary.BigEndian.Uint32(payload[32:])
			if id == 0 || id > fenceSessions {
				t.Fatalf("unexpected tunnel %d", id)
			}
			if info.Timestamp.After(last) {
				last = info.Timestamp
			}
			if !response.IsZero() && !info.Timestamp.Before(response) {
				late++
			}
			before[id%3]++
			seen[id] = true
		case source:
			inputs++
			if response.IsZero() || !info.Timestamp.After(response) {
				continue
			}
			var id uint32
			switch {
			case payload[0]>>4 == 6 && len(payload) >= 40:
				id = binary.BigEndian.Uint32(payload[36:])
			case binary.BigEndian.Uint16(payload[22:]) == 2152 && len(payload) >= 36:
				id = binary.BigEndian.Uint32(payload[32:]) - 100000
			default:
				id = uint32(binary.BigEndian.Uint16(payload[18:]))
			}
			if id == 0 || id > fenceSessions {
				t.Fatalf("unexpected probe %d", id)
			}
			probed[id] = true
			after[id%3]++
		default:
			if payload[0]>>4 == 4 && binary.BigEndian.Uint16(payload[20:]) == 8805 && payload[29] == message.MsgTypeAssociationReleaseRequest {
				request = info.Timestamp
			}
			if payload[0]>>4 == 4 && binary.BigEndian.Uint16(payload[22:]) == 8805 && payload[29] == message.MsgTypeAssociationReleaseResponse {
				if !response.IsZero() {
					t.Fatal("duplicate response")
				}
				response = info.Timestamp
			}
		}
	}
	t.Logf("response=%v inputs=%d distinct tunnels=%d forwarded=%v probes after=%v distinct after=%d forwarded after=%d", response, inputs, len(seen), before, after, len(probed), late)
	if request.IsZero() || !response.After(request) || !last.Before(response) || len(seen) != fenceSessions || late != 0 || len(probed) != fenceSessions || inputs != 4*fenceSessions {
		t.Fatal("incomplete or violated forwarding fence")
	}
}
