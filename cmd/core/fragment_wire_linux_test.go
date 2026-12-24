// SPDX-License-Identifier: Apache-2.0

package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
)

// Exercise attached XDP, both directions of the worker and the receiving
// interfaces. No host routing, offload or neighbour state enters the test.
func TestTunnelFragmentWire(t *testing.T) {
	if os.Getenv("EUPF_FRAGMENT_NAMESPACE") == "" {
		cmd := exec.Command("unshare", "-mn", "--", os.Args[0], "-test.run=^TestTunnelFragmentWire$", "-test.v")
		cmd.Env = append(os.Environ(), "EUPF_FRAGMENT_NAMESPACE=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Log(string(out))
		return
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	run("mkdir", "-p", "/run/netns")
	run("mount", "-t", "tmpfs", "tmpfs", "/run/netns")
	run("ip", "netns", "add", "peer")
	run("ip", "link", "set", "lo", "up")
	for _, n := range []string{"3", "6"} {
		dev := "n" + n
		run("ip", "link", "add", dev, "type", "veth", "peer", "name", "p"+n, "netns", "peer")
		run("ip", "link", "set", dev, "address", "02:00:00:00:00:0"+n, "up")
		run("ip", "-n", "peer", "link", "set", "p"+n, "address", "02:00:00:00:00:1"+n, "up")
		run("ip", "addr", "add", "192.0."+n+".1/24", "dev", dev)
		run("ip", "-6", "addr", "add", "2001:db8:"+n+"::1/64", "dev", dev, "nodad")
		run("ip", "-n", "peer", "addr", "add", "192.0."+n+".2/24", "dev", "p"+n)
		run("ip", "-n", "peer", "-6", "addr", "add", "2001:db8:"+n+"::2/64", "dev", "p"+n, "nodad")
	}
	run("ip", "link", "set", "n3", "mtu", "1280")
	// A local socket using only the main table would leak GTP-U onto N6.
	run("ip", "rule", "add", "iif", "n6", "table", "100")
	run("ip", "route", "add", "table", "100", "192.0.3.0/24", "dev", "n3")
	run("ip", "route", "add", "192.0.3.2/32", "via", "192.0.6.2", "dev", "n6")
	run("ip", "-n", "peer", "addr", "add", "192.0.3.3/24", "dev", "p3")
	run("ip", "neigh", "replace", "192.0.6.2", "lladdr", "02:00:00:00:00:16", "dev", "n6", "nud", "permanent")
	for _, family := range []string{"ipv4", "ipv6"} {
		if err := os.WriteFile("/proc/sys/net/"+family+"/conf/all/forwarding", []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	plane, buffers, _, _, _, _ := packetBufferFixtureOptions(t, BufferingOptions{Packets: 8, PerSession: 4, FrameBytes: ebpf.BufferFrameSize, Retention: time.Minute}, func(b *ebpf.BpfObjects) {
		b.SetPdrMapSize(64)
		b.SetFarMapSize(64)
		b.SetQerMapSize(64)
		b.SetUrrMapSize(64)
		b.SetBufferCapacity(64, 64)
	})
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(buffers.prepareError)
	cfg := ebpf.IpEntrypointDataplaneConfig{
		N3Ipv4Address: binary.LittleEndian.Uint32(net.IP{192, 0, 3, 1}),
		N9Ipv4Address: binary.LittleEndian.Uint32(net.IP{192, 0, 6, 1}),
	}
	copy(cfg.N3Ipv6Address[:], net.ParseIP("2001:db8:3::1"))
	names := []string{"n3", "n6"}
	check(plane.ConfigureIngress(&config.UpfConfig{InterfaceName: names, InterfaceRoles: map[string][]string{"n3": {"n3"}, "n6": {"n6", "n9"}}, ProtectedPrefixes: []string{"192.0.6.99/32"}}, &cfg))
	check(plane.GlobalConfig.Set(cfg))
	check(plane.UpdateFar(1, ebpf.FarInfo{Action: 2, DscpPresent: true, Dscp: 0x28}))
	check(plane.UpdateQer(1, ebpf.QerInfo{MaxBitrateUL: 1000000000}))
	check(plane.PutPdrUplink(10, ebpf.PdrInfo{PdrID: 1, FarId: 1, AssignedIPv4: net.IP{198, 51, 100, 1}, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6, QerIDs: []uint32{1}, UrrIDs: []uint32{1}}))
	check(plane.UpdateFar(4, ebpf.FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 30, RemoteIP: binary.LittleEndian.Uint32(net.IP{192, 0, 3, 3})}))
	check(plane.PutPdrUplink(11, ebpf.PdrInfo{PdrID: 4, FarId: 4, SourceInterfacePresent: true, SourceInterface: 1, OuterHeaderRemovalPresent: true, OuterHeaderRemoval: 6}))
	for i, ue := range []string{"198.51.100.1", "2001:db8:7::1"} {
		far := ebpf.FarInfo{Action: 2, OuterHeaderCreation: uint8(i + 1), Teid: 20, RemoteIP: binary.LittleEndian.Uint32(net.IP{192, 0, 3, 2})}
		if i == 1 {
			far.RemoteIP = 0
			copy(far.RemoteIPv6[:], net.ParseIP("2001:db8:3::2"))
		}
		check(plane.UpdateFar(uint32(i+2), far))
		check(plane.PutPdrDownlink(net.ParseIP(ue), ebpf.PdrInfo{UEIPv6Mask: net.CIDRMask(64, 128), PdrID: uint32(i + 2), FarId: uint32(i + 2), UrrIDs: []uint32{2}}))
	}
	var links []link.Link
	check(BindDataPlaneInterfaces(plane, &links, names, "generic"))
	t.Cleanup(func() {
		if err := plane.CloseDataPlaneLinks(&links); err != nil {
			t.Error(err)
		}
	})
	var listeners []*net.UDPConn
	for _, address := range []string{"192.0.3.1", "2001:db8:3::1"} {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(address), Port: 9001})
		check(err)
		t.Cleanup(func() { check(conn.Close()) })
		listeners = append(listeners, conn)
	}
	out, err := exec.Command("ip", "netns", "exec", "peer", "/opt/py/bin/python", "testdata/fragment_wire.py").CombinedOutput()
	if err != nil {
		t.Errorf("peer: %v\n%s", err, out)
	}
	for _, conn := range listeners {
		check(conn.SetReadDeadline(time.Now().Add(time.Second)))
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], bytes.Repeat([]byte{0x5a}, 1300)) {
			t.Errorf("fragmented host UDP on %s: %d bytes, %v", conn.LocalAddr(), n, err)
		}
	}
	for suffix, label := range map[string]string{"": "FRAG", "6": "FRAG6"} {
		data, err := os.ReadFile("/proc/net/sockstat" + suffix)
		check(err)
		var queues, memory int
		_, line, found := bytes.Cut(data, []byte(label+":"))
		if _, err := fmt.Sscanf(string(line), " inuse %d memory %d", &queues, &memory); !found || err != nil || queues != 0 || memory != 0 {
			t.Errorf("expected empty %s cache: %s", label, data)
		}
	}
	stats := (&ebpf.UpfXdpActionStatistic{BpfObjects: plane}).GetUpfRouteStat()
	ul, err := plane.GetUrr(1)
	check(err)
	dl, err := plane.GetUrr(2)
	check(err)
	var qer ebpf.IpEntrypointQerInfo
	check(plane.QerMap.Lookup(uint32(1), &qer))
	// Protected packets reach routing after accounting. Spoofs never do.
	t.Logf("routes=%+v UL=%d DL=%d QER=%d", stats, ul.UplinkVolume, dl.DownlinkVolume, qer.UlStart)
	if stats.TunnelSlowPath != 6 || stats.TunnelQueueDrops != 0 || stats.SpoofedSourceDrops != 2 || stats.ProtectedPrefixDrops != 2 || qer.UlStart == 0 || ul.UplinkVolume != 4*1328 || dl.DownlinkVolume != 3*1400+100 {
		t.Error("unexpected policy or metering")
	}

	// The private renderer returns the interface directly instead of
	// publishing a live tunnel record.
	n3, err := net.InterfaceByName("n3")
	check(err)
	n6, err := net.InterfaceByName("n6")
	check(err)
	frame := bufferKernelPacketFor(t, 7, net.IP{198, 51, 100, 1}, make([]byte, 1300))
	result, err := plane.RenderReassembledPacket(uint32(n6.Index), frame)
	check(err)
	if result.TunnelOutput != ebpf.TunnelFragment || result.Ifindex != uint32(n3.Index) {
		t.Errorf("rendered tunnel kind=%d egress=%d, want fragmentation on %d", result.TunnelOutput, result.Ifindex, n3.Index)
	}
}
