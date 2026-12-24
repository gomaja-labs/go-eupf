"""PFCP rules exercised through attached XDP and the peer end of the N6 veth."""

import socket
import subprocess
import time
import urllib.request
from contextlib import closing
from pathlib import Path

import pytest
from scapy.contrib import pfcp
from scapy.contrib.gtp import GTP_U_Header
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from conftest import Peer, far, pdr, uplink_far


def metric(name):
    with urllib.request.urlopen("http://127.0.0.1:19090/metrics", timeout=2) as response:
        return next(float(line.split()[1]) for line in response.read().decode().splitlines()
                    if line.startswith(name + " "))


def wait_for_metric(name, expected):
    deadline = time.monotonic() + 3
    while metric(name) != expected:
        assert time.monotonic() < deadline, (name, metric(name), expected)
        time.sleep(0.02)


def set_buffering(peer, seid, hold):
    action = pfcp.IE_ApplyAction(BUFF=1) if hold else pfcp.IE_ApplyAction(FORW=1)
    rule = pfcp.IE_UpdateFAR(IE_list=[pfcp.IE_FAR_Id(id=1), action])
    # During startup Cause 75 is replayable. Use a fresh PFCP sequence on
    # each retry so the first request after verification can be admitted.
    deadline = time.monotonic() + 15
    while True:
        response = peer.request(pfcp.PFCPSessionModificationRequest(IE_list=[rule]), seid)
        if not hold or response[pfcp.IE_Cause].cause != 75:
            break
        assert time.monotonic() < deadline, "buffer forwarding did not become ready"
        time.sleep(0.05)
    assert response[pfcp.IE_Cause].cause == 1


def test_error_indication_budget_per_peer(server):
    server(("--iface", "smoke-n6", "--restoration-period", "0"))
    mac = Path("/sys/class/net/smoke-n6/address").read_text().strip()
    ethernet = Ether(src="02:00:00:00:00:02", dst=mac)
    inner = IP(src="198.18.0.10", dst="198.18.0.20") / UDP() / Raw(b"unknown tunnel")

    def frame(address):
        outer = IP(src=address, dst="127.0.0.1") / UDP(sport=2152, dport=2152)
        return bytes(ethernet / outer / GTP_U_Header(gtp_type=255, teid=0x4567) / inner)

    a, b = "192.0.2.21", "192.0.2.22"
    burst, probe = frame(a), frame(b)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender, \
            socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as receiver:
        sender.bind(("smoke-dn", 0))
        receiver.bind(("smoke-dn", 0x0800))
        started = time.monotonic()
        for _ in range(128):
            sender.send(burst)
        sender.send(probe)
        assert time.monotonic() - started < 1.28
        replies = 0
        while True:
            packet = receive_udp(receiver)
            indication = bytes(packet[UDP].payload)
            assert packet[UDP].dport == 2152 and indication[1] == 26
            assert int.from_bytes(indication[13:17], "big") == 0x4567
            if packet.dst == b:
                break
            assert packet.dst == a
            replies += 1
        assert 0 < replies < 128


def tunnel_pdr(identifier, source, tunnel, prefix=None):
    detection = [pfcp.IE_SourceInterface(interface=source), tunnel]
    if prefix:
        detection.append(pfcp.IE_UE_IP_Address(V6=1, ipv6=prefix))
    return pfcp.IE_CreatePDR(IE_list=[
        pfcp.IE_PDR_Id(id=identifier), pfcp.IE_Precedence(precedence=identifier),
        pfcp.IE_PDI(IE_list=detection), pfcp.IE_OuterHeaderRemoval(header=0),
        pfcp.IE_FAR_Id(id=identifier),
    ])


def tunnel_far(identifier, teid, address="198.18.0.2", destination=0):
    return pfcp.IE_CreateFAR(IE_list=[
        pfcp.IE_FAR_Id(id=identifier), pfcp.IE_ApplyAction(FORW=1),
        pfcp.IE_ForwardingParameters(IE_list=[
            pfcp.IE_DestinationInterface(interface=destination),
            pfcp.IE_OuterHeaderCreation(GTPUUDPIPV4=1, TEID=teid, ipv4=address),
        ]),
    ])


def receive_udp(receiver, version=IP, timeout=3):
    # Ignore outgoing test injections and unrelated IPv6 control traffic.
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        receiver.settimeout(max(0.001, deadline - time.monotonic()))
        frame, address = receiver.recvfrom(2048)
        if address[2] == socket.PACKET_OUTGOING:
            continue
        packet = version(frame)
        if UDP in packet and packet[UDP].dport in (2152, 4321):
            return packet
    raise socket.timeout


def receive_tunnel(receiver, expected, label):
    packet = receive_udp(receiver)
    assert packet[UDP].dport == 2152
    tunnel = GTP_U_Header(bytes(packet[UDP].payload))
    assert tunnel.teid == expected
    assert bytes(tunnel)[:8 + tunnel.length].endswith(label)


def no_output(receiver, version=IP):
    with pytest.raises(socket.timeout):
        receive_udp(receiver, version, 0.2)


@pytest.fixture
def ipv6_network(data_network):
    # Keep the receiving veth from routing captured packets back to the UPF.
    root = Path("/proc/sys/net/ipv6/conf")
    settings = {root / dev / "disable_ipv6": value for dev, value in
                (("lo", "0"), ("smoke-n6", "0"), ("smoke-dn", "1"))}
    settings[root / "all" / "forwarding"] = "1"
    original = {path: path.read_text() for path in settings}
    host = "2001:db8:0:1::3"
    address = ["2001:db8:0:1::1/64", "dev", "smoke-n6"]
    try:
        for path, value in settings.items():
            path.write_text(value)
        subprocess.run(["ip", "-6", "addr", "add", *address, "nodad"], check=True)
        subprocess.run(["ip", "-6", "neigh", "replace", host, "lladdr", "02:00:00:00:00:02",
                        "nud", "permanent", "dev", "smoke-n6"], check=True)
        yield host
    finally:
        subprocess.run(["ip", "-6", "neigh", "del", host, "dev", "smoke-n6"], check=False)
        subprocess.run(["ip", "-6", "addr", "del", *address], check=False)
        for path, value in original.items():
            path.write_text(value)


def test_link_scope_sources_cannot_reach_n6(peer, ipv6_network):
    downlink = pfcp.IE_CreatePDR(IE_list=[
        pfcp.IE_PDR_Id(id=2), pfcp.IE_Precedence(precedence=2),
        pfcp.IE_PDI(IE_list=[pfcp.IE_SourceInterface(interface=1),
                            pfcp.IE_UE_IP_Address(V6=1, SD=1, ipv6="2001:db8:a::1")]),
        pfcp.IE_FAR_Id(id=2),
    ])
    response = peer.establish([uplink_far(), far(2), downlink,
                               tunnel_pdr(1, 0, pfcp.IE_FTEID(V4=1, CH=1))])
    assert response[pfcp.IE_Cause].cause == 1
    teid, seid = response[pfcp.IE_FTEID].TEID, response[pfcp.IE_FSEID].seid
    drops = "upf_spoofed_source_drops_total"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
            socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as receiver:
        sender.bind(("127.0.0.2", 0))
        receiver.bind(("smoke-dn", 0x86dd))
        for buffered in (False, True):
            before = metric(drops)
            if buffered:
                set_buffering(peer, seid, True)
            for src in ("::", "fe80::7", "2001:db8:a::7"):
                inner = IPv6(src=src, dst=ipv6_network) / UDP(sport=54321, dport=4321) / Raw(b"check")
                sender.sendto(bytes(GTP_U_Header(gtp_type=255, teid=teid) / inner), ("127.0.0.1", 2152))
            if buffered:
                wait_for_metric("upf_buffer_retained_packets", 3)
                assert metric(drops) == before
                set_buffering(peer, seid, False)
            packet = receive_udp(receiver, IPv6)
            assert packet.src == "2001:db8:a::7" and bytes(packet[UDP].payload) == b"check"
            wait_for_metric(drops, before + 2)
            no_output(receiver, IPv6)


def test_local_n9_reentry_on_n6(server):
    options = ("--iface", "smoke-n6", "--n9addr", "127.0.0.9",
               "--interface-roles", '{"lo":["n3","n9"],"smoke-n6":["n6"]}')
    with closing(Peer(server(options))) as peer, \
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender, \
            socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as receiver:
        peer.associate()
        response = peer.establish([tunnel_far(1, 0x777), tunnel_pdr(1, 1, pfcp.IE_FTEID(V4=1, CH=1))])
        assert response[pfcp.IE_Cause].cause == 1
        teid = response[pfcp.IE_FTEID].TEID
        response = peer.establish([tunnel_far(1, teid, "127.0.0.9"), pdr(ue_address="198.18.0.99")])
        assert response[pfcp.IE_Cause].cause == 1
        seid = response[pfcp.IE_FSEID].seid
        sender.bind(("smoke-dn", 0))
        receiver.bind(("smoke-dn", 0x0800))
        mac = Path("/sys/class/net/smoke-n6/address").read_text().strip()
        ethernet = Ether(src="02:00:00:00:00:02", dst=mac)
        drops = "upf_interface_role_drops_total"
        for buffered in (False, True):
            label = b"buffered-downlink" if buffered else b"live-downlink"
            inner = IP(src="198.18.0.2", dst="198.18.0.99") / UDP(sport=54321, dport=4321) / Raw(label)
            before = metric(drops)
            if buffered:
                set_buffering(peer, seid, True)
            sender.send(bytes(ethernet / inner))
            if buffered:
                wait_for_metric("upf_buffer_retained_packets", 1)
                no_output(receiver)
                set_buffering(peer, seid, False)
            receive_tunnel(receiver, 0x777, label)
            assert metric(drops) == before
            outer = IP(src="127.0.0.1", dst="127.0.0.9") / UDP(sport=2152, dport=2152)
            sender.send(bytes(ethernet / outer / GTP_U_Header(gtp_type=255, teid=teid) / inner))
            wait_for_metric(drops, before + 1)
            no_output(receiver)


@pytest.mark.parametrize("operation", ["establish", "modify"])
def test_branching_by_source_prefix(peer, operation):
    # TS 23.501 V20.4.0 §5.6.4.3. Observe which anchor receives each packet.
    choose = pfcp.IE_FTEID(V4=1, CH=1, CHID=1, choose_id=1)
    rules = [tunnel_far(1, 0x101, destination=1), tunnel_pdr(1, 0, choose, "2001:db8:a::1")]
    second = tunnel_far(2, 0x102, destination=1)
    if operation == "establish":
        rules.extend([second, tunnel_pdr(2, 0, choose, "2001:db8:b::1")])
    response = peer.establish(rules)
    assert response[pfcp.IE_Cause].cause == 1
    teid = response[pfcp.IE_FTEID].TEID
    if operation == "modify":
        shared = pfcp.IE_FTEID(V4=1, TEID=teid, ipv4="127.0.0.1")
        response = peer.request(pfcp.PFCPSessionModificationRequest(IE_list=[
            second, tunnel_pdr(2, 0, shared, "2001:db8:b::1"),
        ]), response[pfcp.IE_FSEID].seid)
        assert response[pfcp.IE_Cause].cause == 1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
            socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as receiver:
        sender.bind(("127.0.0.2", 0))
        receiver.bind(("smoke-dn", 0x0800))
        for src, anchor in (("2001:db8:a::7", 0x101), ("2001:db8:c::7", None), ("2001:db8:b::7", 0x102)):
            inner = IPv6(src=src, dst="2001:db8:ffff::1") / UDP(sport=54321, dport=4321) / Raw(src.encode())
            sender.sendto(bytes(GTP_U_Header(gtp_type=255, teid=teid) / inner), ("127.0.0.1", 2152))
            if anchor is None:
                no_output(receiver)
            else:
                receive_tunnel(receiver, anchor, src.encode())
