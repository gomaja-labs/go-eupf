# Data-plane behaviour and validation boundaries

The accelerated path handles IP PDU sessions over IPv4 or IPv6 with UDP/GTP-U. It validates
IPv4 IHL and total length, UDP length, GTP version/PT/message length and optional
header spans before charging a PDU. GTP extension chains are bounded to sixteen
headers. Decapsulation removes the measured span, including IPv4 options.
TS 29.281 V19.2.0 clauses 5.1 and 5.2.1 define these envelopes.

## Ingress policy

The [startup settings](Configuration.md#ingress-policy) bind role masks to
kernel interface indices. With no role map every interface retains all three
roles. With explicit roles, UDP/2152 to the local N3 or N9 address requires
the matching tunnel role. This includes Echo and unknown TEIDs. A mismatch
drops before tunnel processing or N6 lookup. Only interfaces with `n6` run
native downlink classification. Other native traffic follows the host path.
A missing index in an explicit map grants no roles.

When a FAR creates a tunnel to a local address, XDP preserves the original
ingress index. A per-CPU flag grants N3 and N9 roles for that re-entry only.
The entry program consumes the flag, and a failed tail call clears it.
External packets cannot obtain these roles by copying the outer addresses.

After PDR selection, terminating Access tunnels check the UE source on both
the fast and filtered paths (RFC 2827 §3, RFC 3704 §2.1). Core tunnels,
CP injection and GTP-U relays skip that check. The selected PDI's own UE
address or prefix takes precedence. This lets one F-TEID branch by source
prefix to different anchors (TS 23.501 V20.4.0 §5.6.4.3). A PDI without a
UE address uses the session's exact IPv4 address and IPv6 prefix. Multiple
addresses in one family are ambiguous for a terminating tunnel without its
own address or for an explicit `assigned` filter. PFCP rejects those rules.

A single-stack assignment excludes the other family. With no assignment,
ordinary sources are unrestricted. IPv6 sources `::` and `fe80::/10` pass
the source check only for destinations in `fe80::/10` or `ff02::/16`.
This permits on-link Router Solicitation and Neighbor Discovery before
allocation (RFC 4291 §§2.5.2, 2.5.6, 2.7, RFC 7346 §2, RFC 4861 §§4.1,
4.3 and RFC 4862 §5.4.2). Other destinations, including global N6 addresses,
cause a source-mismatch drop even before allocation. Explicit PDI predicates
and routing checks still apply.

After decapsulation the destination is checked against separate IPv4 and IPv6
longest-prefix maps before routing. This includes inner GTP-U sent toward a
protected tunnel network. The local IPv4 echo responder remains available.
A buffered packet retains its source verdict from admission. The release FAR
determines whether to relay it or enforce that verdict and the same protected
prefixes as live forwarding. See [drop counters](metrics.md#ingress-policy-drops).

## Packet processing

An unknown extension requiring comprehension by the recipient generates a
Supported Extension Headers Notification, with no subscriber-volume charge.
Endpoint-only comprehension requirements do not prevent an intermediate N9
UPF from forwarding the extension. Unknown extensions that an intermediate
node must remove currently take the intact kernel slow path. Extension-chain
rewriting for this last case is not implemented.

Native IPv4 fragments retain their kernel path. IPv6 classification on N6
and inside GTP-U walks up to eight Hop-by-Hop, Routing, Destination Options,
Fragment and Authentication headers to find the final Next Header (RFC 8200
section 4, as updated by RFC 9673; Errata 5256 uses the common extension-header
length definition). ESP is an encrypted terminal protocol with no visible ports.
Incomplete headers, invalid lengths and chains exceeding eight extensions drop
before any PDR is selected. They cannot bypass a higher-precedence rule by
appearing to have no ports. Transit Hop-by-Hop options are not processed, as
permitted by RFC 9673; extension contents remain unchanged.

Non-first IPv6 fragments retain the final protocol only when the Fragment
header identifies it directly. They never match an explicit port constraint,
even `0-65535` (RFC 6733 section 4.3.1). A fragment whose next extension cannot
be located drops. Offset-one fragments drop under that same section. Atomic
and first fragments can match ports when their complete transport header is
present. Outer tunnel fragments follow the separate rules below.

### Outer GTP-U fragments and MTU

TS 29.281 V19.2.0 §4.2.5 requires the receiving tunnel endpoint to
reassemble before extracting the T-PDU. Once continuation output is ready,
XDP copies IPv4 and IPv6 fragment candidates to a dedicated 1 MiB ring only
for a configured local N3 or N9 destination on a matching ingress role.
After copying a recognizable UDP/2152 G-PDU first fragment, XDP sets the
host copy's UDP Length to 1 and returns `XDP_PASS`. Later fragments pass
unchanged. Linux can complete the set in either arrival order and free the
queue. UDP then discards the datagram before port lookup because the length
is below eight octets (RFC 768, Length, updated by RFC 9868 §7). This
increments `UdpInErrors` or `Udp6InErrors` without sending Port Unreachable.
Incomplete sets still time out and fragment zero remains available for
ICMP Time Exceeded (RFC 1122 §3.3.2, RFC 8200 §4.5).

Other ports and control messages retain host delivery. A fragment on a
mismatched role cannot contribute to a tunnel. An IPv6 atomic fragment
follows the ordinary classifier independently of pending fragments
(RFC 6946 §4).

The AF_PACKET worker keys a datagram by ingress index, family, source,
destination and identification. IPv4 admits only UDP. The IPv6 walker
retains the headers before Fragment and repairs the preceding Next Header
using fragment zero. Offsets include the extensions after Fragment
(RFC 8200 §§4.5, 4.8, verified errata 5945 and 5256). IPv4 uses the first
fragment's IHL and recomputes its header checksum (RFC 791 §§3.1–3.2,
verified erratum 6356). MF or a nonzero offset identifies an IPv4 fragment
even when DF is set (RFC 6864 §4). The reserved flag must be clear.

* Each CPU can queue 2,048 fragment records and 2,048 output records per
  second. The worker examines at most 4,096 fragments per second. A full
  ring refuses new work.
* The table holds at most 256 keys and 64 fragments per key. Deadlines run
  from the first arrival for 15 seconds on IPv4 and 60 seconds on IPv6.
  When all slots are occupied, a new key replaces an expired entry if
  available, otherwise the entry with the earliest first arrival.
  A bitmap records coverage in eight-octet blocks (RFC 815 §2).
* A first fragment must contain the complete UDP header. A non-final payload
  must be a nonzero multiple of eight. Overlaps, duplicates, inconsistent
  ends and over-limit sets invalidate the key until expiry or eviction
  (RFC 1858 §3, RFC 3128 §3, RFC 7112 §5 and RFC 5722 §4, erratum 3089).
  CE on any fragment survives assembly. Mixed non-ECN and ECN fragments
  are discarded (RFC 3168 §5.3).
* The reassembled Ethernet frame must fit 3,328 bytes, including IP, UDP,
  GTP-U and extension headers. This leaves space in the single-page XDP
  test-run buffer. Configure the inner MTU accordingly. The existing
  2,048-byte BAR admission limit still applies to packets selected for BUFF.

A complete UDP/2152 G-PDU enters the private XDP entrypoint with its
original ingress index and no local role override. The live PDR, source
check, FAR, QER, URR, protected prefixes and traffic-class rules apply in
their usual order. An interrupted submission cannot charge the packet
twice. The worker transmits the rendered frame or uses the existing kernel
continuation for an inner routing fallback. See TS 29.244 V20.2.0 §§5.2.1,
5.2.4.2, 5.4.4 and 5.4.13.

For fresh downlink encapsulation and N9 relays, a FIB result of
`FRAG_NEEDED` or `NO_NEIGH` hands the finished UDP datagram to the worker.
On `FRAG_NEEDED`, XDP repeats the lookup without the length check to get
the egress interface. If the second lookup cannot select an interface,
XDP drops the packet. Live frames up to 9,216 bytes use the ring. Buffered
release sends synchronously, retries temporary resource shortages in order
and discards only the affected packet on a permanent tunnel send error.

The raw socket binds to the FIB-selected interface with `SO_BINDTOIFINDEX`
so an ingress policy rule can steer tunnels independently of the default
route. It binds the tunnel source, preserves the UDP ports and marking,
and decrements the outer TTL or Hop Limit once. Values of zero or one
stop forwarding (RFC 1812 §5.3.1, RFC 8200 §3). Linux handles the route
MTU, ARP and neighbour discovery on that interface. The source must be
assigned in the UPF namespace for fragmentation. For
`NO_NEIGH` with a routed, unassigned source, the existing kernel
continuation preserves the original ingress and reverse path check.
A successful send can still be lost if neighbour resolution ultimately fails.

The sender permits outer fragmentation for every T-PDU, including IPv4
with DF set and IPv6 (TS 29.281 V19.2.0 §4.2.4). Linux supplies fragment
IDs and offsets for outer IPv4 or IPv6 (RFC 791 §3.2, RFC 6864 §4,
RFC 8200 §4.5). The inner packet retains its DF bit and length. The
tunnel can carry the IPv6 minimum of 1,280 bytes even when encapsulation
crosses the link MTU. Consequently this policy sends no synthetic inner
Fragmentation Needed or Packet Too Big and advertises no reduced inner
MTU (RFC 1191 §4, RFC 4443 §3.2, RFC 8200 §5 and RFC 8201 §4).

For non-atomic IPv4 output, sources must rate-limit to avoid reusing a
16-bit ID for the same source, destination and protocol within one maximum
datagram lifetime (RFC 6864 §§4.3, 5.2). At most 65,536 distinct IDs are
available per tuple in that interval, across all TEIDs and UDP ports.
The lifetime has no single fixed value. Linux ID allocation and the
per-CPU queue limits alone do not guarantee uniqueness. Size or limit
aggregate traffic per tuple accordingly. See [tunnel counters](metrics.md#policing-and-tunnel-output).

### GTP-U control messages

A valid GTP Echo Request with S=1 receives a fresh Echo Response containing its
sequence number and mandatory Recovery=0, independent of request IEs and
Ethernet padding (TS 29.281 V19.2.0 clauses 7.2.2 and 8.2). Unknown nonzero
TEIDs receive Error Indication with the triggering TEID and destination address
after the startup `restoration_period`; suppressed indications are counted in
`upf_gtp_error_indications_suppressed_total` (TS 23.527 V20.0.0 clause 4.3.2);
zero TEIDs are silently discarded (clause 7.3.1). Diagnostic replies target UDP
2152; Echo Response returns to the request source port (clauses 4.4.2.2, 4.4.2.4
and 4.4.2.5). Error Indications and IPv4 Supported Extension Headers
Notifications share two limits across all CPUs. A 4,096-entry LRU hash enforces
at least 10 ms between replies to the same outer source, keyed by IP family
and full address. A separate global budget allows a burst of 100 replies and
refills at 1,000 replies per second across IPv4 and IPv6. Eviction resets
only the per-source deadline. Echo Responses are exempt from both limits.

Received End Markers for unknown contexts are consumed. An intermediate UPF
selects a known End Marker by ingress interface and, when present, QFI. A
forwarding FAR relays it immediately. A buffering FAR queues it in order,
subject to the usual buffer limits. On release the renderer uses the saved
binding and the release FAR without reclassifying the marker. Neither path
applies QER gates or rates, charges URRs, or triggers a downlink data
notification for the marker. A terminal UPF consumes it (clause 7.3.2).
Ordinary End Markers on control-plane tunnel switches are generated after the
rule grace period. See [transmission limits](rule-capabilities.md#end-marker-transmission).
A container-less ordinary marker uses the first PDR matching the ingress
interface, even when the PDRs have QFI lists; a present unmatched QFI is dropped.
Each forwarded marker produces one frame (TS 29.281 V19.2.0 clauses 5.2.2.7
and 7.3.2.1; TS 29.244 V20.2.0 clause 5.17.3).
Inter-system forwarding adds the PDR QER's QFI or removes the PDU Session
Container as the PDR requests (TS 29.244 V20.2.0 clause 5.17.3). N19 and N19mb
suppress markers. Propagation of received Error Indications to the control
plane remains required integration work.

URR counters and QER rates use the validated IP PDU length, including its IP
header and excluding GTP optional headers, outer IP/UDP headers, Ethernet and
padding. Volume is counted after QER gate and bitrate enforcement (TS 29.244
V20.2.0 clause 5.2.2.2.1). Kernel increments are atomic across CPUs. Updating a
URR configuration preserves live counters. Session transactions serialize control-plane journals without touching a shared
packet-admission counter. Dependencies are written before a PDR's complete
replacement bucket is published; obsolete keys are removed afterwards. TEID and
IPv4 hash entries contain one aligned array-slot index, updated in place with
BPF_F_LOCK. XDP loads it once and checks the array bucket's key and map kind.
A recycled hash element triggers one retry; a remaining mismatch is unmatched
and never generates an Error Indication (TS 29.281 V19.2.0 clause 7.3.1).
Bucket slots stay reserved until the batched grace completes, including rollback.
Each IPv6 LPM trie node publishes a four-byte slot index under kernel RCU.
Exact control-plane lookups check the bucket's prefix length to distinguish
a covering prefix. The shared array reserves three times the configured
per-map PDR capacity, up to 256 replacement slots and slot zero.

Association Release, Setup without retention and CP restart stop forwarding
by clearing each dropped session's mapped bucket counts atomically
(TS 29.244 V20.2.0 §§6.2.6.2.2 and 6.2.8.2–3). A known key with zero entries
drops on both live and buffered paths. The journal keeps the entries for
deletion and rollback while the count stays zero. Retained sessions keep
their existing slots. Before sending a Release or replacement Setup response,
the UPF waits for reader grace and in-flight buffered sends, then drains
output already queued to the userspace tunnel worker. Later arrivals cannot
extend the drain. Packets already in host or NIC queues, including packets
awaiting neighbour resolution, are outside the UPF process and may arrive later.

FAR/QER updates reserve and write fresh configuration slots, then rebind all
referencing PDRs, including unchanged PDRs and generated-reply bindings. Old
versions remain reserved until the batched kernel RCU grace period completes
(TS 29.244 V20.2.0 clauses 5.2.3 and 6.3.3.3). A packet therefore reads one
complete old or new configuration. QER versions share atomic policer timestamps
in the initial QER slot: the anchor remains reserved across configuration
updates and is released only after logical QER removal and its final grace.
No userspace snapshot copies live metering state. The current rate applies to
the continuing virtual-time credit (clause 5.4.4); an update does not reset credit.
URR configuration is control-plane-only, so Update URR never overwrites live
counter slots and cannot tear their configuration.
URR detachment waits for old invocations before reading final usage and clearing
its slot. A dummy map-in-map update invokes the kernel's BPF synchronization;
there are no packet-path instructions for this synchronization. Native and
generic XDP, test runs and tail calls remain inside the kernel RCU reader.
Local-tunnel recursion and Router Advertisement continuation use tail calls.
Failed rollback restoration and reclamation retry with bounded exponential
backoff for three seconds. Affected slots remain reserved. Exhaustion notifies
the supervisor and exits non-zero; restored rollback state reopens admission.

PFCP responses wait asynchronously only when they need final URR usage. Removed
URRs are reported in the Modification Response (TS 29.244 V20.2.0 clause
5.2.2.3.1); Deletion includes every final URR report without depending on ARDR.
No connection or journal lock crosses that wait. Work queued before a grace
period starts shares that period; detachment arriving during a period uses the
next batch. Unrelated requests continue and retransmissions of a waiting request
are not executed again. FAR/QER slots, retired counter slots, lookup keys, TEIDs
and UE leases remain unavailable for reuse until reclamation completes.

Every bound QER applies in received binding order, up to four per PDR
(TS 29.244 V20.2.0 clause 5.4.4). Each gate and bitrate is enforced; a later
rejection may already have consumed an earlier QER's reservation. The first
standard QFI in binding order supplies QFI/RQI, including QFI zero. RQI
requires a standard QFI. Huawei enterprise 2011 IE 32785 supplies an eight-bit
QCI for local DSCP selection only. It cannot enable 5GS or add a PDU Session
Container (TS 29.281 V19.2.0 §5.2.2.7). The parser reads QFI only from
DL and UL PDU Session Information, types 0 and 1 (TS 38.415 V19.2.0
§§5.5.3.1 and 5.5.3.3).

### Transport marking

The FAR controls the six DSCP bits, including explicit zero. Its Transport
Level Marking mask must be `0xfc` (TS 29.244 V20.2.0 §§5.4.13 and 8.2.12).
Live forwarding and buffered release use the same rules for both IP families.

| Path | DSCP when the FAR omits marking | ECN |
|---|---|---|
| New tunnel | First configured QFI or QCI mapping in binding order, including zero, otherwise zero | Not-ECT unless the peer is in `gtp_ecn_peers`, then copy inner ECN ([RFC 9601 §4](https://www.rfc-editor.org/rfc/rfc9601.html#section-4)) |
| Decapsulation to N6 | Keep inner DSCP | Apply [RFC 6040 §4.2, Figure 4](https://www.rfc-editor.org/rfc/rfc6040.html#section-4.2) |
| Relay or forwarded End Marker | Keep outer DSCP | Keep outer ECN |

On decapsulation, outer CE upgrades either ECT codepoint to CE. CE over
Not-ECT drops the packet and increments both the XDP drop count and
`upf_ecn_invalid_ce_drops_total`. Outer ECT(1) upgrades inner ECT(0) to
ECT(1). The other combinations preserve the inner value. An originated
End Marker uses the old tunnel's FAR marking, defaulting to zero, and Not-ECT.

The QER policer uses ceiling transmission time in nanoseconds, a shared atomic
reservation and a 5 ms burst window. A PDU larger than that window is admitted
once and pays its complete transmission interval. Rate zero means unlimited.
Contention is retried four times, then fails closed. This policy bounds rate;
it does not guarantee fairness or minimum throughput under contention.

XDP decrements the routed IPv4 TTL or IPv6 Hop Limit once on a successful
FIB redirect. Downlink forwarding also decrements the inner lifetime before
encapsulation. Locally generated inner packets retain their original lifetime.
The kernel handles inner MTU and neighbour failures. For new tunnels and
N9 relays, [local output](#outer-gtp-u-fragments-and-mtu) applies the same
outer decrement and rejects exhausted hop limits (RFC 1812 §5.3.1 and
RFC 8200 §§3, 5). Kernel ICMP delivery requires
appropriate routes and tunnel configuration. IPv6 Traffic Class rewrites preserve
the complete Flow Label. IPv4 address rewrites checksum the complete IHL span.

Router Solicitations are checked for Hop Limit, code, checksum, length and option
validity (RFC 4861 section 6.1.1). The bounded responder handles ICMP payloads up
to 256 bytes; larger solicitations go to the kernel. Advertisements use the
solicitor's address, or ff02::1 for an unspecified source, with link-local source
and Hop Limit 255 (sections 4.2 and 6.2.6). Router Lifetime 64800 is permitted by
RFC 8319 section 4. The control plane binds each uplink PDR to the session's
highest-precedence IPv6 downlink PDR, using the lowest PDR ID to break ties.
Generated replies use that FAR and QER list, including link-local and multicast
destinations. Without a downlink binding the reply is dropped. Generated router
control traffic does not increment user-plane URRs.

Each local TEID or N6 UE IPv4/IPv6 prefix maps to one session and an ordered list
of independently replaceable PDRs (TS 29.244 V20.2.0 clauses 5.2.1, 5.2.1A and
8.2.11). Lower numeric Precedence wins; PDR ID breaks equal precedence. Source
Interface, UE address constraint, QFI and SDF tuple constraints are conjunctive.
Repeated SDF filters and repeated QFIs are alternatives within their own field.
Access PDRs reverse the CP description's addresses and ports (clause 5.2.1A.2A).
`assigned` resolves against the session's IPv4 address and/or IPv6 prefix.
An unavailable address family never widens the match. Flow Descriptions use
TS 29.212 V20.0.0 clause 5.4.2: `permit out`, decimal protocol (0-255) or
`ip`, source address/prefix or `any`, destination address/prefix or `assigned`,
and optional single ports or ranges. Names resolve to protocol numbers through
`/etc/protocols` (RFC 6733 section 4.3.1). Options, `deny`, direction `in`,
negation, lists, unknown protocol names and other departures are semantically
incorrect. Their optional SDF Filter is logged and ignored under TS 29.244
V20.2.0 clause 7.6.8; each increments `upf_ignored_sdf_filters_total` with
session/PDR context in the log. If all are ignored the PDR is unfiltered.
Explicit ports require actual TCP, UDP or SCTP ports in the packet; a port
predicate on another protocol matches no packet.
A known key with no matching PDR drops. Unowned N6 destinations, non-IP traffic,
and explicitly documented kernel slow paths retain XDP_PASS; an unknown GTP
TEID follows the Error Indication procedure above. IPv6 prefixes use an LPM
trie. Overlapping prefixes owned by different sessions are rejected. Distinct
overlapping prefixes within one session are currently rejected as unsupported,
since a longest-prefix lookup cannot preserve precedence across both lists.
Identical prefixes can hold the ordinary independent PDR list.

Fixed bounds are four PDRs per key, five SDF filters, eight QFIs, four QERs and
three URRs per PDR, and 64 rules of each type per session.
Ownership, key/prefix intersections and key capacity are checked against the
final draft before slot reservation or map writes. Map capacities are
configured separately and array slot zero is reserved. Capacity failures return
No resources available; unsupported standard rule fields return Service not
supported, with Failed Rule ID and Offending IE where applicable. No list is
silently truncated. Diagnostic PDR GETs return a session ID and ordered rules;
direct REST map PUT routes are absent. Session displays show logical per-session
rule IDs, keeping internal array slots separate.

The URR subset measures volume after QoS, requires a positive total-volume
threshold for VOLTH, and sends final reports on URR removal/session deletion. Duration,
event, packet, quota, periodic, linked, application and other unimplemented
measurement controls are rejected. Below-threshold octets remain unreported
until a report is triggered. A VOLTH report starts another window with
the same threshold. Delivery failure restores the unreported octets
(TS 29.244 V20.2.0 §§5.2.2.3.1 and 6.3.5.2). Removing the last PDR association reports non-null usage and retains a reset
URR. Reattaching a PDR resumes measurement from zero. Sequence numbers start
at zero independently for each URR. Reports
include total, uplink and downlink octets; packet timestamps are omitted because
they are not measured. End Marker emission (EMPU) and the supported buffering
subset (DDND, DLBD, DBDM and UDBC) are advertised; see [rule capabilities](rule-capabilities.md).
Application detection, IPv6 outer tunnels and IPv6 UE address allocation are
not advertised.
Explicit IPv6 prefix ownership includes uplink-only PDIs. Both concurrently
chosen resources appear in Created PDR; allocations through Update PDR use
Updated PDR.

PFCP mutations validate into a private session and resource view, reserve every
new slot, write dependencies, publish final PDR buckets, detach obsolete
references, and retire unreachable slots. The journal records actual map
publications. Rollback restores previous bindings and detached counter values,
then retires newly allocated slots after old invocations return. New FAR/QER
configurations are initialized exactly once in fresh reserved slots. Undo never
overwrites a version that a packet may still hold; rollback clears all new
versions after the grace and before releasing any of their IDs. A cleanup retry
therefore cannot clear a reused ID. Failed allocations are quarantined until
that retirement, avoiding late callbacks freeing a reused slot. Live URR configuration updates preserve counters throughout.
The existing PFCP state lock serializes session mutations,
association cleanup and snapshots; diagnostic map readers also exclude the
journal. Local SEIDs are allocated by the shared resource manager across N4/Sxa/Sxb
and never wrap. A shared reservation lock serializes reservation journals
across these endpoints, after the connection state lock and before the map
journal lock. Local SEIDs are UPF-wide. TEIDs and UE IP leases use that same local
identity, including explicit reservations, shared CHOOSE IDs and last-reference
release. Pools are limited to 1,048,576 entries; UE allocation is IPv4 only.
Each request records only its own reservations and active references. Indexed
FIFO free pools, per-session ownership lists and IPv6 prefix tries avoid pool
scans. Lease generations prevent a late reclamation callback from freeing a
new reservation. Rule-plan preflight and detachment use a published-key index
and touch only the requesting session keys. The same journal owns immutable
slices of published PDR entries in Go, one per live key, restored together with
kernel bindings on rollback. Drafts copy those slices before editing. Buckets
with packet-mutated notification flags are read from the kernel when preparing
their undo image; other configurations need no large bucket read. These unpinned
maps start empty and have no independent writers; diagnostics still read the
kernel map. Unchanged PDR buckets are not
republished.

Session Establishment Recovery Time Stamps are associated with CP F-SEID IP,
compared with previous values, and stale requests are discarded (TS 23.007
V19.2.0 clause 19A). A newer timestamp removes that entity's existing sessions
through the same journal. Cleanup failure retains ownership for retry. Setup
timestamps remain ignored. Recovery history is bounded to 1024 entities per
association; a new entity beyond the bound is rejected. RESTI accepts available
explicit resources return restoration failure Cause 86 only when no session could use them, such as a local F-TEID address unavailable on the requested interface (TS 23.527 V20.0.0 clause 4.3.2 NOTE). CP-provisioned UE IPv4 addresses follow the same acceptance rules as new sessions, independently of the automatic UPF pool; an occupied resource returns Cause 73 with its Failed PDR ID, and session capacity always returns Cause 75
(TS 29.244 V20.2.0 Table 7.5.2.1-1 note 4). Other unimplemented restoration or
charging flags are rejected. Native N6 PDIs support Core ingress and destination UE-IP lookup. Native
source-address lookup, Access ingress without F-TEID, and forwarding without a
return tunnel are rejected. GTP forwarding requires an Outer Header Removal IE.
Core-side GTP ingress requires distinct N3 and N9 addresses or a dedicated
N9 role without N3. A shared address on a combined link selects Access. Only IPv4/UDP/GTP-U outer creation is
supported. Spare bits are ignored; named unsupported controls are rejected.

EPC and 5GC always advertise FTUP and allocate F-TEIDs in the UP function
(clause 5.5.1). A new CP-allocated F-TEID receives Cause 71 unless RESTI permits
restoration. There is no FTUP configuration mode.

Network Instance names admitted by `allow_apn` and `deny_apn` are aliases of the same
kernel routing domain. A name denied by the configured admission policy is rejected with Cause 73,
Failed Rule ID and Offending IE 22. Empty allow and deny policies admit any name. No network-instance isolation is provided. See the
[IE capability and bound audit](rule-capabilities.md).

Map capacities are configured before Load. Live resizing returns an error
without changing handles, instructions or data. All map buffers use bpf2go
value types and typed map calls so the library checks their size; REST DTOs are
converted explicitly. Notification delivery uses a bounded queue and drops events
when the receiver is slow; it does not block packet-reader shutdown. Forwarding
consults the kernel FIB for every packet, so route, neighbour and MTU changes
take effect immediately.

Tests enter private network and mount namespaces and create their own permanent
neighbors. Run them inside the privileged development image with iproute2,
unshare and the required BPF privileges. The program-load tests exercise the running kernel;
the minimum also has a separate KVM boot and packet-test script. See
[minimum-kernel validation](minimum-kernel.md) for inputs and commands. An
individual host-kernel run does not establish minimum-kernel support.

Packets on a CP-function local TEID use the CP-side ingress context (TS 29.244
V20.2.0 clause 5.3.1). CP-originated downlink uses DL gates/rates/accounting and
is re-encapsulated with the destination tunnel's QFI. UP-to-CP FARs use ordinary
GTP-U forwarding. N3 and N9 support IPv4 and optionally IPv6 for G-PDUs
and End Markers. Configure both local IPv6 addresses to enable IPv6 outer
headers. A dual-family CHOOSE offer selects IPv4 unless Outer Header Removal
specifies IPv6. Generated Error Indications use the triggering outer IP
family and include the corresponding local address (TS 29.281 V19.2.0 §7.3.1).
GTP-U path management remains IPv4-only. Inner IPv4 and IPv6 are independent of the tunnel family.

CP-function packets use the Source Interface and retained FAR Destination
Interface to choose UL versus DL, consistently for QoS, usage and SDF endpoint
orientation (TS 29.244 V20.2.0 clause 5.4.4). UE-to-CP and CP-to-DN are UL;
CP-to-UE and DN-to-CP are DL. N4-u shares the configured N3 endpoint.
See `rule-capabilities.md` for the clause 5.3.1 scenario matrix and limits.

Outgoing GTP-U tunnels use UDP destination port 2152 and a stable dynamic source
port `49152 | (TEID & 16383)`, for native encapsulation and GTP relay. Generated
End Markers use that same old-tunnel source port. This provides per-tunnel
transport load distribution without retaining arbitrary ingress source ports
(TS 29.281 V19.2.0 clauses 4.4.2.0 and 4.4.2.6). Echo and diagnostic reply
port handling is unchanged.

## Buffered packet hand-over

During background verification, a BUFF request immediately receives PFCP
Cause 75. Retry with a new sequence number once forwarding is ready.

A BUFF-to-FORW transition retains a BUFF-class release version while packets are
pending. Every retained packet of a FAR is handed to its continuation in arrival
order before a later packet of that FAR can enter any output. Hand-over completes
when the carrying operation returns: an AF_PACKET send, a kernel-path send, local
re-entry, or drop. One output worker is pinned to one CPU, keeping successive
kernel-path sends on the same receive backlog. Once retained work completes,
the rule journal publishes ordinary FORW and reclaims the release version after
producer grace. Plain FORW uses the 36-byte dual-stack FAR (40-byte array stride) and performs no buffering
identity or guard lookup.

Hand-over order does not imply wire order between different continuations. A
packet passed to Linux can wait for neighbour resolution or an output qdisc;
XDP_REDIRECT bypasses those queues, allowing a later redirected packet to appear
first. This is also ordinary forwarding behavior. Packets taking one continuation
retain FIFO hand-over; attached-XDP tests check wire FIFO within one continuation
and exactly-once delivery across mixed continuations. DROP, DROBU, FAR or BAR
removal and deletion cancel only packets not yet handed over. Once the kernel has
accepted a packet, its later transmission or drop is outside the UPF's control.
The resumed first leg retains its prior policing and accounting, as required by
TS 29.244 V20.2.0 clause 5.2.4.2.

Session-level PFCPSMReq-Flags DROBU is accepted in Session Modification Requests:
it discards every packet still retained for the session before applying the
request's FAR changes. BUFF|NOCP afterwards starts a fresh first-packet report
period (TS 29.244 V20.2.0 clauses 5.2.4.3 and 8.2.31).

PDU Session Container insertion on relayed G-PDUs and End Markers requires the
FAR's 3GPP Interface Type to be N3 or N9 for data forwarding (TS 29.244 V20.2.0
clause 5.17.3). The UPF cannot otherwise identify an EPS-to-5GS forwarding tunnel.
Ordinary N9 and N4-u relays preserve received extension headers; their QER QFI
alone does not request insertion of a downlink container.
