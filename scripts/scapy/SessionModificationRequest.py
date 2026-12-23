#!/usr/bin/env python3

import argparse

from scapy.all import *
from scapy.contrib.pfcp import *
from scapy.layers.inet import IP # Fix python linter

parser = argparse.ArgumentParser(description="Send a PFCP session modification request")
parser.add_argument("seid", type=int, help="decimal UP F-SEID from the establishment response")
args = parser.parse_args()
if not 0 < args.seid < 1 << 64:
    parser.error("SEID must be a nonzero unsigned 64-bit integer")

pfcp_session_modification_no_sdf = PFCP(version=1, S=1, seq=3, seid=args.seid, spare_oct=0) / \
     PFCPSessionModificationRequest(IE_list=[
         IE_UpdateFAR(IE_list=[
             IE_ApplyAction(FORW=1),
             IE_FAR_Id(id=2),
             IE_UpdateForwardingParameters(IE_list=[
                 IE_DestinationInterface(interface="Access"),
                 IE_NetworkInstance(instance="access"),
                 IE_OuterHeaderCreation(GTPUUDPIPV4=1, TEID=0x01000001, ipv4="10.23.118.69"),
             ])
         ]),
         # Keep the PDI and its UPF-allocated F-TEID unchanged.
         IE_NodeId(id_type="FQDN", id="BIG-IMPORTANT-CP")
       ])

# https://stackoverflow.com/questions/41166420/sending-a-packet-over-physical-loopback-in-scapy
conf.L3socket=L3RawSocket

target = IP(dst="127.0.0.1")/UDP(sport=33100,dport=8805)

ans = sr1(target/pfcp_session_modification_no_sdf, iface='lo', timeout=3)
if ans is None:
    raise SystemExit("No PFCP response")
ans.show()
if not ans.haslayer(PFCPSessionModificationResponse) or ans[PFCP].seq != 3 or ans[IE_Cause].cause != 1:
    raise SystemExit("Session modification was not accepted")
