#!/usr/bin/env python3

from scapy.all import *
from scapy.contrib.pfcp import *
from scapy.layers.inet import IP

pfcpASReq = PFCP(version=1, S=0, seq=1) / \
  PFCPAssociationSetupRequest(IE_list=[
      IE_RecoveryTimeStamp(timestamp=3785653512),
      IE_NodeId(id_type="FQDN", id="BIG-IMPORTANT-CP")
  ])

pfcpSESReqNoSDF = PFCP(version=1, S=1, seq=2, seid=0, spare_oct=0) / \
     PFCPSessionEstablishmentRequest(IE_list=[
         IE_CreateFAR(IE_list=[
             IE_ApplyAction(FORW=1),
             IE_FAR_Id(id=1),
             IE_ForwardingParameters(IE_list=[
                 IE_DestinationInterface(interface="Access"),
                 IE_NetworkInstance(instance="access"),
                 IE_OuterHeaderCreation(GTPUUDPIPV4=1, TEID=0x01000000, ipv4="10.23.118.70"),
             ])
         ]),
         IE_CreateFAR(IE_list=[
             IE_ApplyAction(DROP=1),
             IE_FAR_Id(id=2)
         ]),
         IE_CreatePDR(IE_list=[
             IE_FAR_Id(id=1),
             IE_OuterHeaderRemoval(header="GTP-U/UDP/IPv4"),
             IE_PDI(IE_list=[
                 # TS 29.244 V20.2.0 §5.5.1 and §8.2.3. Let the UPF allocate the tunnel.
                 IE_FTEID(V4=1, CH=1),
                 IE_NetworkInstance(instance="access"),
                 IE_SourceInterface(interface="Access"),
             ]),
             IE_PDR_Id(id=1),
             IE_Precedence(precedence=100)
         ]),
         IE_FSEID(v4=1, seid=0xffde7230bf97810a, ipv4="172.18.1.1"),
         IE_NodeId(id_type="FQDN", id="BIG-IMPORTANT-CP")
       ])


# https://stackoverflow.com/questions/41166420/sending-a-packet-over-physical-loopback-in-scapy
conf.L3socket=L3RawSocket

target = IP(dst="127.0.0.1")/UDP(sport=33100,dport=8805)


def exchange(packet, expected):
    answer = sr1(target / packet, iface="lo", timeout=3)
    if answer is None:
        raise SystemExit("No PFCP response")
    answer.show()
    if not answer.haslayer(expected) or answer[PFCP].seq != packet.seq or answer[IE_Cause].cause != 1:
        raise SystemExit("PFCP request was not accepted")
    return answer


exchange(pfcpASReq, PFCPAssociationSetupResponse)
ans = exchange(pfcpSESReqNoSDF, PFCPSessionEstablishmentResponse)
print(f"UP F-SEID {ans[IE_FSEID].seid}")
