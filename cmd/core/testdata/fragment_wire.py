"""Peer namespace. Compare complete UDP payloads after independent IP reassembly."""
import os
import struct
import threading
import time
from scapy.all import (AsyncSniffer, Ether, IP, IPv6, IPv6ExtHdrFragment, UDP,
                       fragment, fragment6, sendp, wrpcap)
from scapy.layers.inet import checksum, in4_chksum
from scapy.layers.inet6 import in6_chksum

def send(link, packets):
    eth = Ether(src=f"02:00:00:00:00:1{link}", dst=f"02:00:00:00:00:0{link}")
    sendp([eth / p for p in packets], iface=f"p{link}", verbose=False)

def tunnel(ip, teid):
    return struct.pack("!BBHI", 0x30, 255, len(ip), teid) + bytes(ip)

ready = threading.Event()
capture = AsyncSniffer(iface=["p3", "p6"], started_callback=ready.set)
capture.start()
assert ready.wait(2)
# Start with a cold neighbour cache. The first datagram must survive ARP.
down = [IP(src="192.0.6.2", dst="198.51.100.1", id=i, flags=df) /
        UDP(sport=6000, dport=8000) / bytes(size - 28)
        for i, (df, size) in enumerate([(0, 100), (0, 1400), (2, 1400)], 1)]
down.append(IPv6(src="2001:db8:6::2", dst="2001:db8:7::1") /
            UDP(sport=6000, dport=8000) / bytes(1352))
for pkt in down:
    send(6, [pkt])
    time.sleep(.04)

# N9 shares the N6 link. The first relay needs ARP, the second exceeds
# the egress MTU. A relay must preserve the entire T-PDU.
relays = []
for ttl, size in [(2, 100), (37, 1400)]:
    inner = (IP(src="198.51.100.3", dst="198.51.100.4", id=ttl) /
             UDP(sport=6001, dport=8001) / bytes(size - 28))
    relays.append((ttl, inner))
    send(6, [IP(src="192.0.6.2", dst="192.0.6.1", ttl=ttl) /
             UDP(sport=50000, dport=2152) / tunnel(inner, 11)])
    time.sleep(.04)

for v6 in (False, True):
    host = UDP(sport=50001, dport=9001) / (b"Z" * 1300)
    for i, (src, dst) in enumerate([(1, 2), (9, 2), (1, 99)], 1):
        inner = IP(src=f"198.51.100.{src}", dst=f"192.0.6.{dst}", tos=2, id=100+i+10*v6)
        inner = inner / UDP(sport=7000, dport=9000) / bytes(1300)
        data = UDP(sport=50000, dport=2152) / tunnel(inner, 10)
        if v6:
            outer = IPv6(src="2001:db8:3::2", dst="2001:db8:3::1", tc=2)
            parts = fragment6(outer / IPv6ExtHdrFragment(id=i) / data, 1000)
            parts[-1].tc = 3
        else:
            outer = IP(src="192.0.3.2", dst="192.0.3.1", id=i, tos=2)
            parts = fragment(outer / data, fragsize=960)
            parts[-1].tos = 3
        if i == 1:
            if v6:
                plain = fragment6(outer / IPv6ExtHdrFragment(id=99) / host, 1000)
            else:
                plain = fragment(IP(src=outer.src, dst=outer.dst, id=99) / host, fragsize=960)
            send(3, [parts[-1], plain[0], parts[0], plain[-1]])
            send(6, parts)  # No N3 role here.
        else:
            send(3, parts)
time.sleep(.4)
frames = capture.stop()
if os.getenv("EUPF_WIRE_CAPTURE"):
    wrpcap(os.environ["EUPF_WIRE_CAPTURE"], frames)
up = [p[IP] for p in frames if p.src == "02:00:00:00:00:06" and
      IP in p and p[IP].proto == 17]
leaks = [p for p in frames if p.sniffed_on == "p6" and
         p.src == "02:00:00:00:00:06" and UDP in p and p[UDP].dport == 2152]
assert not leaks, [p.summary() for p in leaks]
groups = {}
for p in frames:
    if p.src != "02:00:00:00:00:03":
        continue
    if IP in p and p[IP].proto == 17:
        ip = p[IP]
        assert checksum(bytes(ip)[:20]) == 0
        key = (4, ip.dst, ip.id)
        part = (ip.frag * 8, int(ip.flags.MF), bytes(ip.payload))
    elif IPv6ExtHdrFragment in p:
        ip = p[IPv6]
        frag = p[IPv6ExtHdrFragment]
        key = (6, ip.dst, frag.id)
        part = (frag.offset * 8, frag.m, bytes(frag.payload))
    else:
        continue
    assert len(ip) <= 1280
    groups.setdefault(key, []).append((part, ip))
print("N6", [p.summary() for p in up], "N3", {k: len(v) for k,v in groups.items()})
assert sorted((p.id, p.tos, p.ttl) for p in up) == [(101, 43, 63), (111, 43, 63)]
got = []
for (family, dst, _), pieces in groups.items():
    payload = b""
    for j, ((offset, more, part), ip) in enumerate(sorted(pieces, key=lambda x:x[0][0])):
        assert len(payload) == offset and more == (j+1 < len(pieces))
        payload += part
    udp = UDP(payload)
    relay = dst == "192.0.3.3"
    assert udp.dport == 2152 and udp.sport == (49182 if relay else 49172) and udp.len == len(payload)
    header = 20 if family == 4 else 40
    assert (len(pieces) > 1) == (header + len(payload) > 1280)
    hops = {ip.ttl if family == 4 else ip.hlim for _, ip in pieces}
    assert len(hops) == 1
    if family == 6:
        assert udp.chksum and in6_chksum(17, ip, payload) == 0
    elif udp.chksum:
        assert in4_chksum(17, ip, payload) == 0
    got.append((dst, hops.pop(), payload[8:]))
for pkt in down:
    if IP in pkt:
        pkt.ttl -= 1
    else:
        pkt.hlim -= 1
want = [("192.0.3.2" if IP in pkt else "2001:db8:3::2", 63, tunnel(pkt, 20)) for pkt in down]
want.extend(("192.0.3.3", ttl - 1, tunnel(pkt, 30)) for ttl, pkt in relays)
assert sorted(got) == sorted(want)
