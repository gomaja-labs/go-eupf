#!/usr/bin/env python3

import argparse

from scapy.all import *
from scapy.contrib.pfcp import *

parser = argparse.ArgumentParser(description="Send a PFCP session deletion request")
parser.add_argument("seid", type=int, help="decimal UP F-SEID from the establishment response")
args = parser.parse_args()
if not 0 < args.seid < 1 << 64:
    parser.error("SEID must be a nonzero unsigned 64-bit integer")

pfcp_session_delete = PFCP(version=1, S=1, seq=4, seid=args.seid, spare_oct=0) / \
     PFCPSessionDeletionRequest()

# https://stackoverflow.com/questions/41166420/sending-a-packet-over-physical-loopback-in-scapy
conf.L3socket=L3RawSocket

target = IP(dst="127.0.0.1")/UDP(sport=33100,dport=8805)

ans = sr1(target/pfcp_session_delete, iface='lo', timeout=3)
if ans is None:
    raise SystemExit("No PFCP response")
ans.show()
if not ans.haslayer(PFCPSessionDeletionResponse) or ans[PFCP].seq != 4 or ans[IE_Cause].cause != 1:
    raise SystemExit("Session deletion was not accepted")
