# Rule capability audit

This table covers every direct child IE in the Create/Update PDR, PDI, FAR,
Forwarding Parameters, QER, URR and BAR tables of **TS 29.244 V20.2.0**.
Each source cell names the actual table. An implemented group supports only its
listed children. A rejected grouped feature includes its nested children.
Unknown/unexpected IEs and excess singular occurrences are ignored under
clauses 7.6.9–7.6.10. Semantically invalid optional SDF Filters are logged and
ignored under clause 7.6.8. Flow Description uses the restricted grammar of
TS 29.212 V20.0.0 clause 5.4.2, as required by TS 29.244 clause 8.2.5.

Rejections normally use Cause 76 (Service not supported), Failed Rule ID and
Offending IE. Capacity exhaustion uses Cause 75 (No resources available) and
Failed Rule ID. Invalid new CP F-TEID allocation uses Cause 71. Missing/invalid
mandatory fields retain the procedural causes specified in clauses 7.5–7.6.
The old FAR-trigger polling path is removed; usage polling never reads or mutates
published FARs. BUFF/NOCP and BAR control the bounded application packet pool.
DDND, DLBD, UDBC and DBDM advertise the implemented buffering parameters
(TS 29.244 V20.2.0 table 8.2.25-1). These tables do not claim compatibility
with every SMF feature.

## Request validation

The receiving listener selects N4, Sxa or Sxb. Combined Sxa/Sxb associations
(TS 29.244 V20.2.0 §5.2.6) are unsupported. On Sxa, QERs, QER references,
SDF Filters and UE IP addresses are inapplicable (Tables 7.5.2.1-1,
7.5.2.2-1, 7.5.2.2-2 and 7.5.4.1-1). QFI applies only on N4.

Framing is checked before
applicability, including inside optional groups. A broken IE length in a session
request returns Cause 68 and identifies the offending IE when its type is
available (TS 29.244 V20.2.0 §7.6.7). A short value inside an intact IE,
including an inconsistent Flow Description length, is a content error.

| Condition after framing | Result | TS 29.244 V20.2.0 |
|---|---|---|
| Missing mandatory IE | Cause 66 | §§7.2.3.2, 7.6.6 |
| Missing conditional IE whose presence the receiver can verify | Cause 67 | §§7.2.3.2, 7.6.6 |
| Incorrect mandatory or verifiable conditional IE | Cause 69 | §7.6.8 |
| Incorrect optional IE | Discard that occurrence and continue | §7.6.8 |
| IE inapplicable on this reference point | Log and discard the IE, then continue | §7.6.9 |
| Unknown Outer Header Removal description | Cause 69, IE 95 | §8.2.64 note 7 |
| CP F-SEID with neither address flag set | Cause 69, IE 57 on both establishment and modification | §8.2.37, Tables 7.5.2.1-1 and 7.5.4.1-1 |
| PDR left without a local F-TEID or UE address | Cause 73 and Failed Rule ID | Table 7.5.2.2-2, §8.2.1 |

Under §7.2.3.2 a mandatory child of a conditional group is conditional.
For example, Create PDR is mandatory on establishment and conditional on
modification. All children of an optional group are optional. On N4 and Sxa,
an unusable BAR ID discards the entire optional Create BAR on establishment
and counts one discard of IE 85. During modification a missing BAR ID returns
67 and an incorrect one returns 69, both with IE 88. Create BAR does not
apply on Sxb (Tables 7.5.2.1-1, 7.5.2.6-1 and 7.5.4.1-1).

`upf_pfcp_discarded_ies_total` counts incorrect optional IEs and
`upf_pfcp_inapplicable_ies_total` counts inapplicable IEs. Both use the decimal
IE type as their only label. Warnings include the SEID, interface and count
per IE type. On N4 and Sxb, a malformed SDF Filter increments both the IE 23
counter and `upf_ignored_sdf_filters_total`. Valid siblings remain in force.
**Discarding the last filter broadens the match to all traffic satisfying the
remaining PDI.** A well-formed request for unsupported matching features still
goes through capability checks. A cached reply adds no further discards.

## PDR

| IE | Treatment | Reason / supported subset | TS 29.244 V20.2.0 table |
|---|---|---|---|
| PDR ID | Implemented | Session-local identity. | 7.5.2.2-1, 7.5.4.2-1 |
| Precedence | Implemented | Required in Create PDR on N4 and Sxb. Inapplicable on Sxa. Lower numeric value wins. | 7.5.2.2-1, 7.5.4.2-1 |
| PDI | Implemented | Complete replacement when supplied in Update PDR. | 7.5.2.2-1, 7.5.4.2-1 |
| Outer Header Removal | Implemented | GTP-U/UDP removal for IPv4, IPv6 or either IP family, including PDU Session Container deletion for handover relay. | 7.5.2.2-1, 7.5.4.2-1 |
| FAR ID | Implemented | Session-local forwarding binding. | 7.5.2.2-1, 7.5.4.2-1 |
| URR ID | Implemented | Up to three session-local usage bindings. | 7.5.2.2-1, 7.5.4.2-1 |
| QER ID | Implemented | Up to four session-local QoS bindings on N4 and Sxb. | 7.5.2.2-1, 7.5.4.2-1 |
| Activate Predefined Rules | Rejected | No predefined packet-processing rules are installed. | 7.5.2.2-1, 7.5.4.2-1 |
| Activation Time | Rejected | Deferred rule activation is not advertised or scheduled. | 7.5.2.2-1, 7.5.4.2-1 |
| Deactivation Time | Rejected | Deferred rule deactivation is not advertised or scheduled. | 7.5.2.2-1, 7.5.4.2-1 |
| MAR ID | Rejected | ATSSS/multi-access scheduling is not implemented. | 7.5.2.2-1 |
| Packet Replication and Detection Carry-On Information | Rejected | Cross-session replication and continued PDR lookup are not implemented. | 7.5.2.2-1 |
| IP Multicast Addressing Info | Rejected | Multicast membership and multicast PDR selection are not implemented. | 7.5.2.2-1, 7.5.4.2-1 |
| UE IP address Pool Identity | Rejected | Named UE address pools are not configured; only the single IPv4 pool exists. | 7.5.2.2-1 |
| Multipath Applicable Indication | Rejected | MPTCP/MPQUIC handling is not implemented. | 7.5.2.2-1 |
| Transport Delay Reporting | Rejected | GTP-U path-delay measurement/marking is not implemented. | 7.5.2.2-1, 7.5.4.2-1 |
| RAT Type | Ignored | Statistics metadata; packet matching and routing do not use RAT-specific statistics. | 7.5.2.2-1, 7.5.4.2-1 |
| Deactivate Predefined Rules | Rejected | No predefined rules can be activated. | 7.5.4.2-1 |

## PDI

| IE | Treatment | Reason / supported subset | TS 29.244 V20.2.0 table |
|---|---|---|---|
| Source Interface | Implemented | Access, Core or CP-function; Core GTP needs a distinct N9 address. | 7.5.2.2-2 |
| Local F-TEID | Implemented | UP allocation with CHOOSE; an existing UP-allocated tunnel may be referenced. RESTI permits restoration. | 7.5.2.2-2 |
| Local Ingress Tunnel | Rejected | N4mb generic UDP tunnel handling is not implemented. | 7.5.2.2-2 |
| Network Instance | Implemented | Admission-policy alias of the sole routing domain; see below. | 7.5.2.2-2 |
| Redundant Transmission Detection Parameters | Rejected | Duplicate detection and redundant N3/N9 reception are not implemented. | 7.5.2.2-2 |
| UE IP address | Implemented | N4 and Sxb only. One IE with IPv4 and/or an explicit IPv6 prefix. Allocation is IPv4 only. | 7.5.2.2-2 |
| Mapped N6 IP Address | Rejected | Mapped N6 address allocation/NAT is not implemented. | 7.5.2.2-2 |
| N6 Routing Information | Rejected | HR-SBO N6 tunnel selection is not implemented. | 7.5.2.2-2 |
| Traffic Endpoint ID | Rejected | PDI optimization/traffic endpoint indirection is not advertised. | 7.5.2.2-2 |
| SDF Filter | Implemented | N4 and Sxb only. Up to five OR alternatives using the IP tuple subset including assigned. | 7.5.2.2-2 |
| Application ID | Rejected | Application detection/classification is not implemented. | 7.5.2.2-2 |
| Ethernet PDU Session Information | Rejected | Ethernet PDU sessions are not advertised. | 7.5.2.2-2 |
| Ethernet Packet Filter | Rejected | Ethernet PDU filtering is not implemented. | 7.5.2.2-2 |
| QFI | Implemented | N4 only. Up to eight OR alternatives, with presence required even for QFI zero. | 7.5.2.2-2 |
| Framed-Route | Rejected | Framed-route packet matching and route installation are not advertised. | 7.5.2.2-2 |
| Framed-Routing | Rejected | Framed-routing behavior is not advertised. | 7.5.2.2-2 |
| Framed-IPv6-Route | Rejected | Framed-route packet matching and route installation are not advertised. | 7.5.2.2-2 |
| Source Interface Type | Ignored | 3GPP interface label for measurements; Source Interface and tunnel/local address already determine the supported ingress behavior. | 7.5.2.2-2 |
| IP Multicast Addressing Info | Rejected | Multicast membership and multicast PDR selection are not implemented. | 7.5.2.2-2 |
| DNS Query Filter | Rejected | DNS/FQDN steering is not advertised. | 7.5.2.2-2 |
| MBS Session Identifier | Rejected | MBS forwarding is not implemented. | 7.5.2.2-2 |
| Area Session ID | Rejected | Location-dependent MBS forwarding is not implemented. | 7.5.2.2-2 |
| Protocol Description | Ignored | Table note 10 explicitly excludes this from matching. PDU-set/media marking requests are separately rejected in QERs. | 7.5.2.2-2 |
| DNS Response Filter | Rejected | DNS response steering/replacement is not implemented. | 7.5.2.2-2 |
| Expedited Transfer Indication | Rejected | Expedited-transfer classification is not implemented. | 7.5.2.2-2 |

## FAR

| IE | Treatment | Reason / supported subset | TS 29.244 V20.2.0 table |
|---|---|---|---|
| FAR ID | Implemented | Session-local identity. | 7.5.2.3-1, 7.5.4.3-1 |
| Apply Action | Implemented | Exactly one of FORW, DROP or BUFF; NOCP only with BUFF. Other actions are rejected. | 7.5.2.3-1, 7.5.4.3-1 |
| Forwarding Parameters | Implemented | Supported routing/tunnel subset below. | 7.5.2.3-1 |
| Duplicating Parameters | Rejected | Packet duplication is not implemented. | 7.5.2.3-1 |
| BAR ID | Implemented | Associates the session BAR with a FAR; an unknown reference rejects the transaction. | 7.5.2.3-1, 7.5.4.3-1 |
| Redundant Transmission Forwarding Parameters | Rejected | Redundant tunnel transmission is not implemented. | 7.5.2.3-1, 7.5.4.3-1 |
| MBS Multicast Parameters | Rejected | MBS multicast transmission is not implemented. | 7.5.2.3-1 |
| Add MBS Unicast Parameters | Rejected | MBS unicast replication is not implemented. | 7.5.2.3-1, 7.5.4.3-1 |
| Update Forwarding parameters | Implemented | Partial update of the supported forwarding subset. | 7.5.4.3-1 |
| Update Duplicating Parameters | Rejected | Packet duplication is not implemented. | 7.5.4.3-1 |
| Remove MBS Unicast Parameters | Rejected | MBS unicast replication is not implemented. | 7.5.4.3-1 |

## Forwarding Parameters

| IE | Treatment | Reason / supported subset | TS 29.244 V20.2.0 table |
|---|---|---|---|
| Destination Interface | Implemented | Access, Core, SGi/N6 or CP-function; actual output follows the supplied GTP-U tunnel and kernel FIB. | 7.5.2.3-2, 7.5.4.3-2 |
| Network Instance | Implemented | Admission-policy alias of the sole routing domain. | 7.5.2.3-2, 7.5.4.3-2 |
| Redirect Information | Rejected | Application redirection is not implemented. | 7.5.2.3-2, 7.5.4.3-2 |
| Outer Header Creation | Implemented | GTP-U/UDP over one IP family, with configured local endpoints. | 7.5.2.3-2, 7.5.4.3-2 |
| Transport Level Marking | Implemented | FAR DSCP, including zero, takes precedence over local mappings. Fixed mask `0xfc` (§§5.4.13 and 8.2.12). | 7.5.2.3-2, 7.5.4.3-2 |
| Extended Transport Level Marking | Rejected | PDU-set importance-based DSCP marking is not advertised. | 7.5.2.3-2, 7.5.4.3-2 |
| Transport Level Marking Indications | Rejected | Incoming-packet-dependent marking is not implemented. | 7.5.2.3-2, 7.5.4.3-2 |
| Forwarding Policy | Rejected | No named forwarding policies are configured; Cause 70 is returned. | 7.5.2.3-2, 7.5.4.3-2 |
| Metadata | Rejected | Service-function-chain metadata insertion is not implemented. | 7.5.2.3-2, 7.5.4.3-2 |
| Header Enrichment | Rejected | Header enrichment is not advertised. | 7.5.2.3-2, 7.5.4.3-2 |
| Linked Traffic Endpoint ID | Rejected | Traffic endpoint indirection is not advertised. | 7.5.2.3-2, 7.5.4.3-2 |
| Proxying | Rejected | Requested ARP/ND proxying is not implemented. | 7.5.2.3-2 |
| Destination Interface Type | Implemented | Retained for End Marker container selection and N19 suppression; 3GPP interface label; Destination Interface and the supplied tunnel/FIB determine output. No MAR or redundant forwarding is supported. | 7.5.2.3-2, 7.5.4.3-2 |
| Data Network Access Identifier | Ignored | N16a local-PSA identifier, not an N4 packet-handling instruction; no alternate routing domains or PSA-selection behavior are exposed. | 7.5.2.3-2, 7.5.4.3-2 |
| IP Address and Port Number Replacement | Rejected | Address/port replacement is not advertised. | 7.5.2.3-2, 7.5.4.3-2 |
| N6 Routing Information | Rejected | HR-SBO N6 tunnel selection is not implemented. | 7.5.2.3-2 |
| Header Handling Control Rule | Rejected | Payload header handling is not advertised. | 7.5.2.3-2, 7.5.4.3-2 |
| On-path N6 Connection Information | Rejected | Media-information proxy connections are not advertised. | 7.5.2.3-2 |
| PFCPSMReq-Flags | Implemented | DROBU at session level discards retained packets before the FAR changes and re-arms first-packet notification. SNDEM inside Update Forwarding Parameters controls ordinary and mapped N3/N9 path switches. Other session-level flags remain unsupported. | 7.5.4.1-1, 7.5.4.3-2, 8.2.31 |

## QER

Create, Update and Remove QER apply on N4 and Sxb only (Tables 7.5.2.1-1
and 7.5.4.1-1).

| IE | Treatment | Reason / supported subset | TS 29.244 V20.2.0 table |
|---|---|---|---|
| QER ID | Implemented | Session-local identity. | 7.5.2.5-1, 7.5.4.5-1 |
| QER Correlation ID | Rejected | Cross-session APN rate correlation is not implemented. | 7.5.2.5-1, 7.5.4.5-1 |
| Gate Status | Implemented | UL and DL gate enforcement. | 7.5.2.5-1, 7.5.4.5-1 |
| Maximum Bitrate | Implemented | UL and DL bitrate enforcement with a fixed 5 ms burst policy. | 7.5.2.5-1, 7.5.4.5-1 |
| Guaranteed Bitrate | Rejected | No minimum-rate reservation or scheduler is implemented. | 7.5.2.5-1, 7.5.4.5-1 |
| Packet Rate | Rejected | Packets-per-time enforcement is not implemented. | 7.5.2.5-1, 7.5.4.5-1 |
| Packet Rate Status | Rejected | Packet-rate status restoration requires an unsupported packet-rate meter. | 7.5.2.5-1 |
| DL Flow Level Marking | Rejected | Flow-level marking beyond the supported QFI/RQI and FAR DSCP is not implemented. | 7.5.2.5-1, 7.5.4.5-1 |
| QoS flow identifier | Implemented | N4 only. QFI in a 5GS PDU Session Container. | 7.5.2.5-1, 7.5.4.5-1 |
| Reflective QoS | Implemented | N4 only. RQI marking requires a QFI binding. | 7.5.2.5-1, 7.5.4.5-1 |
| Paging Policy Indicator | Rejected | QER-provisioned marking is not implemented (clause 5.36). Downlink Data Service Information separately reports the triggering packet's DSCP under table 7.5.8.2-1. | 7.5.2.5-1, 7.5.4.5-1 |
| Averaging Window | Rejected | Only the documented fixed burst policy is implemented. | 7.5.2.5-1, 7.5.4.5-1 |
| QER Control Indications | Rejected | Rate-status control/reporting is not implemented. | 7.5.2.5-1, 7.5.4.5-1 |
| QER Indications | Rejected | PDU-set/data-burst/SCONE marking is not advertised. | 7.5.2.5-1, 7.5.4.5-1 |
| PDU Set Importance for N6-unmarked PDUs | Rejected | PDU-set marking is not advertised. | 7.5.2.5-1, 7.5.4.5-1 |
| SCONE Throughput Advice | Rejected | SCONE processing is not advertised. | 7.5.2.5-1, 7.5.4.5-1 |

## URR

| IE | Treatment | Reason / supported subset | TS 29.244 V20.2.0 table |
|---|---|---|---|
| URR ID | Implemented | Session-local identity. | 7.5.2.4-1, 7.5.4.4-1 |
| Measurement Method | Implemented | Post-QoS octet volume only. | 7.5.2.4-1, 7.5.4.4-1 |
| Reporting Triggers | Implemented | Total-volume threshold and mandatory final reports; other triggers rejected. | 7.5.2.4-1, 7.5.4.4-1 |
| Measurement Period | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Volume Threshold | Implemented | Positive total threshold, re-applied after each VOLTH report; failed delivery retains usage. Separate UL/DL thresholds rejected. | 7.5.2.4-1, 7.5.4.4-1 |
| Volume Quota | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Event Threshold | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Event Quota | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Time Threshold | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Time Quota | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Quota Holding Time | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Dropped DL Traffic Threshold | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Quota Validity Time | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Monitoring Time | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Subsequent Volume Threshold | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Subsequent Time Threshold | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Subsequent Volume Quota | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Subsequent Time Quota | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Subsequent Event Threshold | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Subsequent Event Quota | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Inactivity Detection Time | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Linked URR ID | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Measurement Information | Implemented | Zero flags retain default post-QoS octet measurement; active flags rejected. | 7.5.2.4-1, 7.5.4.4-1 |
| Time Quota Mechanism | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Aggregated URRs | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| FAR ID for Quota Action | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Ethernet Inactivity Timer | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Additional Monitoring Time | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Number of Reports | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Exempted Application ID for Quota Action | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| Exempted SDF Filter for Quota Action | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |
| User Plane Inactivity Timer | Rejected | Only post-QoS octets, a total-volume threshold and final reports are measured; this IE requests additional metering, scheduling, quota or reporting behavior. | 7.5.2.4-1, 7.5.4.4-1 |

## BAR

| IE | Treatment | Reason / supported subset | TS 29.244 V20.2.0 table |
|---|---|---|---|
| BAR ID | Implemented | One session-local BAR, including ID zero; create, update, remove and Report Response updates. | 7.5.2.6-1, 7.5.4.11-1, 7.5.9.2-1 |
| Downlink Data Notification Delay | Implemented | EPC notification delay; ignored for 5GC notification timing (clauses 5.2.4.2, 5.2.2.3.1). | 7.5.2.6-1, 7.5.4.11-1, 7.5.9.2-1 |
| Suggested Buffering Packets Count | Implemented | Shared UL/DL bound for associated FARs, further bounded by local pool/session limits; zero retains notification without payload storage (clause 8.2.100). | 7.5.2.6-1, 7.5.4.11-1, 7.5.9.2-1 |
| MT-EDT Control Information | Rejected | MT-EDT, MT-SDT and extended notification policy are not implemented or advertised. | 7.5.2.6-1, 7.5.4.11-1 |
| MT-SDT Control Information | Rejected | MT-EDT, MT-SDT and extended notification policy are not implemented or advertised. | 7.5.2.6-1, 7.5.4.11-1 |
| DL Buffering Duration | Implemented | Extended DL retention and notification suppression in Create BAR during Modification, Update BAR and Report Response; ignored during Establishment (table 7.5.2.6-1). | 7.5.2.6-1, 7.5.4.11-1, 7.5.9.2-1 |
| DL Buffering Suggested Packet Count | Implemented | Shared DL-only bound during extended buffering; same message contexts as DL Buffering Duration (clause 8.2.30). | 7.5.2.6-1, 7.5.4.11-1, 7.5.9.2-1 |
| Extended DL Buffering Notification Policy | Rejected | MT-EDT, MT-SDT and extended notification policy are not implemented or advertised. | 7.5.4.11-1, 7.5.9.2-1 |

## Bounds and peer shapes

One key admits **four PDRs**, each with **five SDF filters**, **eight QFIs**,
**four QERs** and **three URRs**. A session admits 64 rules of each rule type.
These are implementation limits, not 3GPP maxima. In 5GC, uplink PDRs share the
N3 F-TEID, so four PDRs means at most four QoS flows on that key, and fewer when
a QoS flow uses several independently ordered PDRs. This UPF does not promise
all 63 possible QFI values in one session. An over-limit request is rejected
with Cause 75 and the offending PDR's Failed Rule ID; no list is truncated.

The read-only peer-source review used:

- [Open5GS 39a8c771](https://github.com/open5gs/open5gs/tree/39a8c771f6d51a91112c28d1a57615dcb239118d):
  `lib/pfcp/build.c` constructs interface-type labels and repeated SDFs;
  `lib/proto/types.h` bounds bearers per session to four and SDF flows per PDR
  to fifteen; `lib/pfcp/ogs-pfcp.h` permits sixteen total PDRs/URRs and four QERs.
  Four PDRs per key accommodates its four bearer/QoS-flow shape when each flow
  uses one uplink PDR. Five filters restore the original eUPF limit but do not
  cover its fifteen-filter maximum. The four-QER budget covers its per-session
  QER bound. Three URRs are a deliberate resource limit, not support for its
  full sixteen-URR session budget.
- [free5GC SMF fd0052a1](https://github.com/free5gc/smf/tree/fd0052a19cb8e0950b5ba17d2a94506803f7fe7b):
  `internal/pfcp/message/build_establishment.go` constructs Source Interface,
  F-TEID choice, Network Instance, UE IP, SDF, FAR, QER and optional URR/BAR
  children. Its SMF-allocated F-TEID request is tested and rejects with Cause 71. Its optional
  GBR, periodic/quota measurement and separate UL/DL thresholds
  remain explicit rejections. Eight PDI QFI alternatives and 64 session rules
  provide bounded sets rather than claiming the peer's unrestricted list sizes.

`TestForwardingEstablishmentsFromCommonSMFShapes` follows Open5GS's default
UL/DL plus cp2up/up2cp rules (`context.c:2395-2444,2785-2832`,
`npcf-handler.c:729-775`) and free5GC's CP allocation (`datapath.go:679`). The
Open5GS default BUFF|NOCP/BAR request and its forwarding variant accept the
four PDRs, including the CP-function rules.
free5GC's CP-allocated tunnel remains rejected with Cause 71. These are
synthetic requests constructed from pinned source, not live interoperability. The tests
for implemented, informative and unsupported fields are separate.

## Network Instance and assigned

There is one routing domain, using the kernel FIB of the UPF's network
namespace. Accepted Network Instance names are aliases of that domain; there is
**no tenant, DNN, slice or overlapping-address isolation** between aliases.
`allow_apn` and `deny_apn` regular expressions are admission rules. A name not
matching a configured allow expression, or matching the deny expression, is
rejected. With an empty allow expression and no matching deny expression,
previously unseen names are accepted as aliases too. An omitted name uses the
same routing domain. Forwarding Parameters use the same policy as PDI.

`assigned` means the terminal's address set, per
[RFC 6733 section 4.3.1](https://www.rfc-editor.org/rfc/rfc6733.html#section-4.3.1).
It resolves from the completed session to its IPv4 address and/or IPv6 prefix.
There is one supported IPv4 address and one supported IPv6 prefix in this set;
ambiguous multiple addresses are rejected rather than widening the filter.
Access filters reverse a downlink description's endpoints and ports. A missing
assigned address remains a rejection. Malformed optional Flow Descriptions are
absent under TS 29.244 V20.2.0 clause 7.6.8. The grammar is:

`permit out <decimal-protocol|ip|protocol-name> from <address[/mask]|any> [port[-port]] to <address[/mask]|assigned> [port[-port]]`

TS 29.212 V20.0.0 clause 5.4.2 restricts RFC 6733 section 4.3.1 encoding:
no `deny`, direction `in`, address negation, port lists or options. Source
`assigned` and destination `any` also depart from that clause. Every such
Flow Description is semantically incorrect and its SDF Filter is ignored,
logged and counted. If every filter is ignored the PDR has no SDF predicate.
Protocol names resolve to their numbers through `/etc/protocols`. An explicit
port predicate on a protocol without visible ports matches no packet; it
does not reject the request.

FTUP is always advertised. TS 29.244 V20.2.0 clause 5.5.1 requires UP F-TEID
allocation in EPC/5GC. New CP-allocated tunnels are rejected with Cause 71;
RESTI allows an available existing tunnel during restoration. Referencing an
already UP-allocated F-TEID in the same session does not allocate a new CP tunnel.

Source and Destination Interface CP-function values are supported for GTP-U
N4-u/Sx-u forwarding (TS 29.244 V20.2.0 clause 5.3.1). Local tunnel addresses
remain IPv4-only: an F-TEID CHOOSE offering both families receives V4 only;
a V6-only choice returns Cause 76. Numeric SDF protocol values cover 0-255,
with a separate `ip` wildcard. TCP, UDP and SCTP port ranges are supported;
prohibited grammar is ignored under clause 7.6.8. Ignored optional filters are logged with SEID/PDR ID and
counted by `upf_ignored_sdf_filters_total`.


## CP-function traffic directions

TS 29.244 V20.2.0 clauses 5.3.1 and 5.4.4 govern the following IPv4
GTP-U forwarding forms. Destination Interface is retained by both Create FAR
and Update FAR; an omitted update preserves it.

| Scenario | PDR source | FAR destination | QoS and usage |
|---|---|---|---|
| UE to CP (1) | Access | CP-function, GTP-U encapsulation | UL |
| CP to UE (1) | CP-function, GTP-U decapsulation | Access, GTP-U encapsulation | DL |
| CP to DN (2) | CP-function, GTP-U decapsulation | Core or SGi/N6, native output | UL |
| DN to CP (2) | Core, native input | CP-function, GTP-U encapsulation | DL |

The CP-side TEID identifies ingress; the FAR destination determines whether a
CP-originated packet is UL or DL. The same direction applies to gates, bitrate,
usage and reversal of the downlink Flow Description. A FAR update changing
that direction also reorients unchanged PDR filters. CP ingress cannot share a
TEID with another Source Interface. Ambiguous CP-to-CP or missing CP-source
forwarding destinations, and forwarding to CP without GTP-U creation, return
Cause 76 with the offending field/Failed Rule ID.

Scenarios 3 (CP buffering), 4 (CP-constructed End Markers) and 5 (Control Plane
CIoT) are outside this supported subset. Their basic IP-payload forwarding can
overlap the rows above, but full extension-header preservation, nested End
Marker semantics and CIoT procedures are not claimed. Buffering support does
not add those procedures; there is no separate scenario discriminator that makes
every overlapping ordinary FORW rule reject. UP-constructed ordinary N3/N9/EPC End Markers are supported and advertised as EMPU. The per-FAR SNDEM flag in Update Forwarding Parameters sends to the old F-TEID after rule publication and a data-plane grace period. Unchanged F-TEIDs and requests without SNDEM send nothing. N19 emits no marker. Labeled N3/N9 data-forwarding tunnels use the PDR deletion instruction or one mapped QER QFI (TS 29.281 V19.2.0 clause 7.3.2.3).

N3 and N9 accept IPv6 G-PDUs and End Markers when both local IPv6 addresses
are configured. N4-u uses the N3 endpoint. CHOOSE prefers IPv4 on a dual offer
unless Outer Header Removal selects IPv6. With IPv6 disabled a V6-only offer
returns Cause 76 (TS 29.244 V20.2.0 §8.2.3). See [transport marking](dataplane.md#transport-marking)
for DSCP precedence, ECN propagation and vendor QCI handling.

## End Marker transmission

TS 29.244 V20.2.0 clause 5.3.2, table 7.5.4.3-2 and clause 8.2.31
control UP-constructed End Markers. SNDEM applies to its enclosing updated FAR.
It is not supported as a top-level Session Modification flag. EMPU is set in
UP Function Features (table 8.2.25-1, octet 6 bit 1).

The source address is read from the local data-plane configuration, following
REST N3/N9 edits. Advertised F-TEID addresses (including Sxa S1-U/S5S8 and Sxb PA)
do not select it. It follows the old PDR ingress paths: native N6 and CP-originated
re-encapsulation use N3; ordinary GTP relay uses N9, except forwarding towards
the CP function uses N3. If a FAR served both local endpoints, a marker is sent
from each distinct source. The marker uses
destination UDP port 2152, source UDP port `49152 | (old_TEID & 16383)`,
and the old destination address/TEID
(TS 29.281 V19.2.0 clauses 4.4.2.6, 4.4.3.6 and 7.3.2).
A successful publication schedules transmission after the kernel grace period;
rejected/rolled-back changes do not send. A maximum of 1024 pending markers per
PFCP endpoint is reserved before publication. Capacity exhaustion rejects the
request with Cause 75; no path switch is committed. Fixed queue metadata fits
within the memory plan's existing 32 MiB transient allowance. UDP sends have a
100 ms deadline, with failures/cancellations counted in
`upf_gtp_end_marker_failures_total`. Shutdown cancels queued sends and returns
the reservations. Echo probes and End Marker senders use the same source-port reuse policy.

For inter-system handover, received End Markers select the PDR by ingress
interface and its QFI list, without attempting to parse an inner IP packet.
The PDR's Outer Header Removal deletion bit removes only the PDU Session
Container; forwardable extension headers and signalling IEs survive. Unknown
extensions with comprehension bits `01` use the intact kernel slow path,
as for G-PDUs, because their content must be removed before relay
(TS 29.281 V19.2.0 figure 5.2.1-2). In the reverse
direction, a QER with a QFI inserts the DL container. Markers do not apply QER
gates or rates, charge URRs, or trigger a downlink-data notification.
G-PDUs use the same container insertion/deletion instruction (TS 29.244
V20.2.0 clause 5.17.3 and table 8.2.64-2; TS 38.415 V19.2.0 clause 5.5.2.1).

Generated markers on labeled N3/N9 data-forwarding tunnels include one QFI
selected in PDR-ID and QER-binding order from the old rules. A deletion
instruction selects an EPS output without a container. A labeled
forwarding tunnel uses each referencing PDR’s first QFI-bearing QER from the old
rules, or from the rules installed by the same request if the old rules have no
QFI. A referencing PDR with no QFI in either set rejects SNDEM with Cause 67 and
Offending IE QFI. A FAR with no referencing PDR sends no marker and succeeds.
Ordinary old tunnels, including Dual Connectivity path
switches, use no container. N19 and N19mb suppress both received and generated
End Markers. REEMR reporting remains rejected (TS 29.281 V19.2.0 clause 7.3.2.3).

## Buffered packet hand-over

For each FAR, retained packets enter their selected continuation in arrival order.
A later packet cannot enter any output before every older retained packet has
been handed over. Hand-over ends when the operation carrying the packet returns:
AF_PACKET transmission, kernel-path transmission, local re-entry, or drop. The
single output worker stays on one CPU so its kernel sends use one receive
backlog. The existing rule journal publishes an internal BUFF-class release
version until retained work completes, then publishes ordinary FORW. The kernel
dual-stack FAR occupies 36 bytes (40-byte array stride). Only BUFF processing looks up its separate slot binding.

This is the fast path's output boundary. XDP_REDIRECT bypasses neighbour queues
and kernel output qdiscs, so a later redirect can appear on the wire before an
older packet passed to the kernel. Hand-over FIFO and wire FIFO are separate:
wire FIFO applies to packets using the same continuation; mixed continuations
can overtake after hand-over. DROP, DROBU, FAR/BAR removal and session deletion
cancel packets not yet handed over. A packet already handed to the kernel is
outside the UPF's control, just as on the ordinary fast path. Buffering does not
charge the original QER/URR processing a second time (TS 29.244 V20.2.0 clause
5.2.4.2).

A Session Modification Request with PFCPSMReq-Flags DROBU discards all packets
retained before that request, then applies its FAR changes. If BUFF|NOCP remains
in force, the next downlink packet starts a new notification period (TS 29.244
V20.2.0 clauses 5.2.4.3 and 8.2.31). Packets already handed over remain outside
the retained queue.

PDU Session Container insertion on relayed G-PDUs and End Markers requires the
FAR's 3GPP Interface Type to be N3 or N9 for data forwarding (TS 29.244 V20.2.0
clause 5.17.3). The UPF cannot otherwise identify an EPS-to-5GS forwarding tunnel.
Ordinary N9 and N4-u relays preserve received extension headers; their QER QFI
alone does not request insertion of a downlink container.

## Session and association procedures

| IE / procedure | Treatment | Behavior | TS 29.244 V20.2.0 source |
|---|---|---|---|
| Session-level User Plane Inactivity Timer | Implemented | Establishment and Modification; zero/null disables, updates preserve inactivity age, UPIR disarms reporting until updated. | 5.11.2, 8.2.83, 7.5.2.1-1, 7.5.4.1-1 |
| UP-initiated session release | Implemented | Local deletion precedes final USAR/TEBUR or UISR; PSDBU in the last report only when both functions negotiated EPFAR; terminal failure is counted. REST returns the CP's EPFAR negotiation state. | 5.18.2, 6.3.5.2–3, 7.5.8.1-1, 8.2.119 |
| CP Association Release and replacement Setup | Implemented | Stop forwarding for dropped sessions and wait for reader grace before replying. Retained sessions keep forwarding. A detected CP restart fences the affected sessions immediately. | 6.2.2, 6.2.6.2.2, 6.2.8.2–3 |
| Enhanced association release | Implemented | Advertised EPFAR; negotiated PARPS from either initiator, final session reports before URSS, bounded final CP Release wait and shutdown. | 5.18.1, 6.2.7.3.1, 8.2.25, 8.2.58, 8.2.120 |
| Per-PDR inactivity / UPINT | Rejected | Session activity does not provide independent PDR monitoring; UPIDP remains clear. | 5.11.3 |
| Downlink Data Service Information PPI | Implemented | All six DSCP bits of the triggering IPv4/IPv6 packet, including zero; independently optional QFI. The QER PPI feature above remains rejected. | 7.5.8.2-1 |
