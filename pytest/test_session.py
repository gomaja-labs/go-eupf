#!/usr/bin/env python3

from scapy.all import *
from scapy.contrib.pfcp import *
import itertools
import socket
import time

import pytest

association_request = PFCP(version=1, S=0, seq=1) / \
                      PFCPAssociationSetupRequest(IE_list=[
                          IE_RecoveryTimeStamp(timestamp=3785653512),
                          IE_NodeId(id_type="FQDN", id="BIG-IMPORTANT-CP")
                      ])

session_establish = PFCP(version=1, S=1, seq=2, seid=0, spare_oct=0) / \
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


def modification(seid, teid, address):
    return PFCP(version=1, S=1, seid=seid) / PFCPSessionModificationRequest(IE_list=[
        IE_UpdateFAR(IE_list=[
            IE_ApplyAction(FORW=1),
            IE_FAR_Id(id=2),
            IE_UpdateForwardingParameters(IE_list=[
                IE_DestinationInterface(interface="Access"),
                IE_NetworkInstance(instance="access"),
                IE_OuterHeaderCreation(GTPUUDPIPV4=1, TEID=0x01000001, ipv4="10.23.118.69"),
            ])
        ]),
        IE_UpdatePDR(IE_list=[
            IE_FAR_Id(id=1),
            IE_OuterHeaderRemoval(header="GTP-U/UDP/IPv4"),
            IE_PDI(IE_list=[
                IE_FTEID(V4=1, TEID=teid, ipv4=address),
                IE_NetworkInstance(instance="access"),
                IE_SourceInterface(interface="Access"),
            ]),
            IE_PDR_Id(id=1),
            IE_Precedence(precedence=100)
        ]),
        IE_FSEID(v4=1, seid=0xffde7230bf97810a, ipv4="172.18.1.1"),
        IE_NodeId(id_type="FQDN", id="BIG-IMPORTANT-CP")
    ])

heartbeat_response = PFCP(version=1, S=0, seq=1, spare_oct=0) / \
                     PFCPHeartbeatResponse(IE_list=[
                         IE_RecoveryTimeStamp(timestamp=int(time.time()))
                     ])

# Scapy's IE_UE_IP_Address predates the CHV4/CHV6/IPv6D/IP6PL flags of
# TS 29.244 V20.2.0 clause 8.2.62 and keeps those bits in "spare": spare=2 sets
# octet 5 bit 5, CHV4, so the UP function allocates the IPv4 address.
# https://github.com/secdev/scapy/issues/5282
ue_ip_address = IE_UE_IP_Address(spare=2, SD=1, V4=0)
# Create FAR is mandatory in a Session Establishment Request (TS 29.244
# V20.2.0 table 7.5.2.1-1); the PDR forwards uplink traffic to the core.
session_establish_ueip = PFCP(version=1, S=1, seq=2, seid=0, spare_oct=0) / \
                         PFCPSessionEstablishmentRequest(IE_list=[
                             IE_CreateFAR(IE_list=[
                                 IE_ApplyAction(FORW=1),
                                 IE_FAR_Id(id=1),
                                 IE_ForwardingParameters(IE_list=[
                                     IE_DestinationInterface(interface="Access"),
                                     IE_OuterHeaderCreation(GTPUUDPIPV4=1,TEID=100,ipv4="198.51.100.20"),
                                 ])
                             ]),
                             IE_CreatePDR(IE_list=[
                                 IE_FAR_Id(id=1),
                                 IE_PDI(IE_list=[
                                     ue_ip_address,
                                     # IE_NetworkInstance(instance="access"),
                                     IE_SourceInterface(interface="Core"),
                                 ]),
                                 IE_PDR_Id(id=1),
                                 IE_Precedence(precedence=100)
                             ]),
                             IE_FSEID(v4=1, seid=0xffde7230bf97810a, ipv4="172.18.1.1"),
                             IE_NodeId(id_type="FQDN", id="BIG-IMPORTANT-CP")
                         ])


@pytest.fixture(scope="module")
def peer():
    # Keep one endpoint and a fresh sequence per procedure (TS 29.244 §6.4).
    sequences = itertools.count(1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect(("127.0.0.1", 8805))

        def exchange(template, expected):
            packet = template.copy()
            packet.seq = next(sequences)
            sock.send(bytes(packet))
            if expected is None:
                return None
            answer = PFCP(sock.recv(65535))
            assert answer.seq == packet.seq
            assert answer.haslayer(expected)
            assert answer[IE_Cause].cause == 1
            return answer

        setup = exchange(association_request, PFCPAssociationSetupResponse)
        yield exchange, setup
        release = PFCP(version=1, S=0) / PFCPAssociationReleaseRequest(IE_list=[
            IE_NodeId(id_type="FQDN", id="BIG-IMPORTANT-CP")
        ])
        exchange(release, PFCPAssociationReleaseResponse)


@pytest.fixture
def established_session(peer):
    exchange, _ = peer
    answer = exchange(session_establish, PFCPSessionEstablishmentResponse)
    allocated = answer[IE_CreatedPDR][IE_FTEID]
    return answer[IE_FSEID].seid, allocated.TEID, allocated.ipv4


def delete_session(exchange, seid):
    request = PFCP(version=1, S=1, seid=seid) / PFCPSessionDeletionRequest()
    return exchange(request, PFCPSessionDeletionResponse)


def test_create_association(peer):
    _, setup = peer
    assert setup.haslayer(IE_RecoveryTimeStamp)


def test_create_session(peer, established_session):
    exchange, _ = peer
    seid, teid, address = established_session
    assert seid >> 32 and teid and address
    delete_session(exchange, seid)


def test_modify_session(peer, established_session):
    exchange, _ = peer
    exchange(modification(*established_session), PFCPSessionModificationResponse)
    delete_session(exchange, established_session[0])


def test_delete_session(peer, established_session):
    exchange, _ = peer
    answer = delete_session(exchange, established_session[0])
    assert answer.seid == session_establish[IE_FSEID].seid


def test_send_heartbeat(peer):
    # Unsolicited Heartbeat Responses must leave the association intact.
    exchange, _ = peer
    exchange(heartbeat_response, None)


def test_create_session_ueip(peer):
    exchange, _ = peer
    answer = exchange(session_establish_ueip, PFCPSessionEstablishmentResponse)
    assert answer[IE_CreatedPDR][IE_UE_IP_Address].ipv4 == "10.60.0.1"
    delete_session(exchange, answer[IE_FSEID].seid)
