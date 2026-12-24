# PFCP transport and peer liveness

PFCP uses TS 29.244 V20.2.0. Each connection serializes association and session
changes; REST and metrics readers take consistent snapshots. Heartbeat maintenance
and retransmissions share the receive loop, with no goroutine per association.
Each endpoint keeps originated requests in a sequence-number index and
in a min-heap by retransmission deadline. Checking an idle queue takes constant
time. Insertion, rescheduling and removal each take logarithmic time.

Every five seconds, polling snapshots up to 64 threshold-enabled URRs at a time
and reads `urr_map` outside the PFCP state lock. Before admitting a report the
poller rechecks the association, committed session revision, rule lifetime,
counter slot and report sequence. Failed reads of current rules increment
`upf_pfcp_urr_read_failures_total`. Reports include Usage Report Trigger
(TS 29.244 V20.2.0 Tables 7.5.5.2-1, 7.5.7.2-1 and 7.5.8.3-1).

The following startup options use the listed YAML key. The environment name is
`UPF_` followed by the uppercase key, and the CLI flag replaces underscores with
hyphens. Startup policy options in the table require a configuration file update and restart; REST does not edit them. The existing timer API can
change `heartbeat_timeout` and `association_setup_timeout` while running.

| Key | Default | Meaning |
| --- | --- | --- |
| `pfcp_peer_allow_list` | `[]` | Source IP addresses or CIDR networks admitted before decoding any PFCP datagram. An empty list is accepted by default only when every enabled listener is on loopback. |
| `pfcp_peers` | `[]` | Optional Node ID to source IP/CIDR bindings. Every Node ID must be listed when the list is nonempty. The pre-decode allow-list still applies. |
| `pfcp_allow_any_peer` | `false` | Permit an empty list on wildcard or non-loopback N4, Sxa and Sxb listeners. This admits every source, including unknown heartbeat peers. A nonempty list still applies. |
| `pfcp_request_timeout` | `5` | T1 in seconds for originated requests other than heartbeat. Range 1–3600; zero selects 5. |
| `pfcp_request_retries` | `3` | N1 retransmissions after the initial request, 0–100. Zero sends once. |
| `pfcp_response_retention` | `60` | Duplicate request response cache lifetime in seconds, 20–86400. Zero selects 60. Must cover the configured local retry windows; align it with the peer's maximum retransmission window too. |
| `pfcp_max_originated_requests` | `4096` | Outstanding originated requests per connection, 1–65536; zero selects 4096. |
| `pfcp_max_replay_entries` | `131072` | Retained request outcomes across the process, 1–1048576; zero selects 131072. |
| `pfcp_replay_memory_mib` | `128` | Replay accounting budget across the process in MiB, 16–1024; zero selects 128. |
| `pfcp_max_associations` | `1024` | Maximum simultaneous associations per connection. At most 65536; zero selects 1024. Existing Node IDs may replace their association at this limit. |
| `heartbeat_failure_grace` | `0` | Extra unreachable seconds after exhausting heartbeat retransmissions, at most 86400. During this interval sessions remain installed and probes continue. Zero deletes the failed peer and its sessions after the retry budget. A valid heartbeat clears the failure period. |
| `restoration_period` | `60` | Seconds after a UPF start reserved for session restoration, 0–86400. Automatic UE IPv4 allocation waits; unknown-tunnel GTP-U Error Indications are suppressed. Zero disables both holds. |

Existing `heartbeat_timeout` is the heartbeat T1 in seconds (zero disables
originated probes), `heartbeat_retries` is N1, and `heartbeat_interval` is the
interval between probes, with no overlapping probe for a peer. Timeout and
interval values are at most 3600 seconds and retries at most 100. An interval
of zero selects five seconds.

For example:

```yaml
pfcp_peer_allow_list: [192.0.2.0/24, '2001:db8::/32']
pfcp_peers:
  - node_id: smf.example
    addresses: [192.0.2.10, '2001:db8:1::/48']
pfcp_request_timeout: 5
pfcp_request_retries: 3
pfcp_response_retention: 60
pfcp_max_originated_requests: 4096
pfcp_max_replay_entries: 131072
pfcp_replay_memory_mib: 128
pfcp_max_associations: 1024
heartbeat_timeout: 5
heartbeat_retries: 3
heartbeat_interval: 5
heartbeat_failure_grace: 30
```

TS 29.244 clause 6.4 requires identical retransmissions and endpoint/sequence
matching. Originated sequence numbers are unique across the local endpoint
while outstanding. A duplicate request replays the encoded outcome without
repeating session operations. The entire configured `pfcp_response_retention`
protects an outcome; there is no shorter eviction window. Duplicates receive no reply while
final usage or an association forwarding fence is pending.
Its state change has already committed, so a later request sees the changed
session. Responses can leave in sequence-independent order.

Session Establishment and Modification commit when `publishPDRs()` returns
successfully (TS 29.244 V20.2.0 §§6.3.2.3 and 6.3.3.3). The UPF reserves
resources, stages buffer and rule changes, and encodes the complete success
response before publication. A rejected request leaves the previous session
and counters in place. After publication the UPF can send success or remain
silent. It cannot reject a change that the datapath has already applied.

Final usage reports reserve fixed-width volume fields in the encoded reply.
After the RCU grace period, the UPF reads the detached URR counters directly
from the mapped array and fills those fields. If the barrier exhausts its
retries, the replay entry stays in progress, duplicates receive no reply,
and the supervisor shuts down the UPF. The CP can detect the restart from
the next Heartbeat Recovery Time Stamp (TS 29.244 V20.2.0 §§6.2.2, 7.4.2
and 8.2.65).

Every reply uses the socket generation that received the datagram, including
framing errors, unsupported versions and replays. The send path obtains the
socket descriptor before taking the state lock. It checks the generation and,
for cached responses, the original association and replay entry immediately
before one nonblocking UDP send. Cleanup invalidates replies before the first
session batch. A retained session cannot carry a reply to a new association.
Deferred Modification replies track the CP entity committed by the request.
Deleting the session during the grace period still allows the UPF to send the
final usage report and replay the identical Modification reply. Both Modification
and Deletion replies remain replayable after session removal (TS 29.244 §6.4).

The replay entry holds per-URR volumes until the first successful UDP send.
After a failed send a duplicate can still deliver the response. If the entry
expires or is invalidated before any send succeeds, the UPF counts the known
octets once in `upf_pfcp_undelivered_usage_octets_total`. Each detached URR
starts with its carried usage. A successful counter read adds its final delta.
When collection fails, `upf_pfcp_final_usage_unavailable_total` counts URRs with
an unknown delta and the known carried volumes still count toward lost usage.

N4, Sxa and Sxb share process-wide bounds for replay entries and memory.
A completed response costs its encoded length, the peer and entity strings,
640 bytes of metadata and 24 bytes per allocated URR accounting slot. The
charge lasts until removal even if a successful send frees the slots earlier.
A pending response reserves 65,535 bytes for encoding, 512 for addresses,
640 for metadata and space for 1,024 slots. These figures exclude transient
IE trees, decoding and Go allocator overhead. The originated queue has its own entry bound and a separate
16 MiB encoded-payload ceiling. Unassociated sources allocate no replay entries;
a successful initial Setup is charged to the learned Node ID.

New cacheable work reserves global capacity before execution. Fair shares use
the associations currently holding entries: entry bound / holders and memory
bound / holders, with a new entrant included. A peer already at either share
waits for expiry; a peer below both shares uses available global space. No
unexpired outcome is evicted. A peer arriving at a full cache must therefore
wait for expiry even when the current holders exceed its eventual share. A
single admitted response can exceed its byte share, after which further new
work is deferred. Heartbeat and Association Release always bypass replay
capacity. A closing association stores its pending Release separately so a full
cache cannot block the procedure or let a retry bypass the fence.
`upf_pfcp_replay_capacity_drops_total` counts capacity deferrals.

Capacity planning uses `rate * retention` entries and
`entries * (encoded response bytes + peer/entity bytes + 640 + 24 * URR slots)` bytes,
plus one maximum-response reservation. At 2000 small cacheable requests/second
and 60 seconds, 120000 outcomes fit the default 131072 entries and 128 MiB.
A Linux/amd64 Go 1.27.4 heap probe retaining 120000 80-byte replies measured
54.5 MB with one association and 55.4 MB with 1024 associations, against 89.4 MB charged by the cache.
Large replies consume the memory bound sooner. Reproduce the heap measurement
with `EUPF_REPLAY_HEAP=/tmp/replay.heap go test ./cmd/core -run
TestReplayOutcomeHeapProfile -count=1 -v`. The budgets do not multiply when Sxa/Sxb are enabled. The chart uses a 512 MiB memory limit and one CPU, with a 500m CPU request. The startup memory floor is `2 * replay budget + B + 32 KiB * max_sessions + 3 * (16 MiB + R) originated payloads and retained usage + 32 MiB transient headroom + H + K + W`, with `B = max(64 MiB, observed loaded cgroup charge + growing-map reserve)`. `R = max(16 MiB, 2048 * (urr_map_size + 128))` bytes reserves detached final usage per endpoint. Empty kernel metadata maps and the fixed ring contribute to `B`; their later growth is reserved separately in `K`. `max_sessions` is a process-wide admission limit shared by N4, Sxa and Sxb. Active contexts, empty contexts after rule removal, and invalidated contexts awaiting cleanup count toward it. Each slot remains reserved until both the transaction and deferred rule reclamation succeed; a failed deletion retains its slot, while a safely rolled-back establishment returns it. At the limit every new establishment receives Cause 75. A RESTI resource held by another live or retiring session returns Cause 73 with the Failed PDR ID; Cause 86 is reserved for addresses unavailable to every session. The per-session reserve rounds the measured live state to 16 KiB and reserves it twice for GC and replacement. A Linux/amd64 Go 1.27.4 synthetic Open5GS-shaped fixture (four PDRs, three FARs, two QERs and two URRs per session, each with a CP-provisioned 24-hour inactivity timer) retained 12,660 bytes/session at 8,192 sessions with real eBPF maps and their Go publication mirrors, including the URR measurement-window timestamps and excluding replay outcomes. This measurement uses two explicit garbage collections with replay outcomes cleared. These are retained Go-heap observations, not process RSS, compiler memory, or a packet-buffer budget. Different rule populations and forwarding load need separate sizing.

An association may exceed its equal share while more than `ceil(max_sessions / 8)`
slots are free. The last eighth is reserved for peers using fewer than
`ceil(max_sessions / associated peers)` slots. With 1,024 slots and 1,024 peers,
one peer can take 896 slots and 128 other peers can each take one. A sole
association can use the full limit. Retained Setup preserves usage, and retiring
contexts still count. Changes to the peer count affect future admissions without
evicting existing sessions. Both the reserve and the process limit return
Cause 75 (TS 29.244 V20.2.0 Table 8.2.1-1).

The chart selects 96 MiB replay, 4096 packet slots and a four-packet per-session ceiling. Its minimum floor is 484.96875 MiB before a larger measured baseline raises it. Let `P = buffer_packets`, `N = max_sessions`, `F = far_map_size` (derived as `2*N`), and `U = urr_map_size` (derived as `2*N`). Let `V = F + min(F, 128)` and `J = U + min(U, 128)` count the nonzero physical FAR and URR versions, including replacement headroom. All terms below are bytes:

- `H = 2*131072 + P*(2048 + 2*160) + 2*1024*N + 2*320*(2*V) + 2*4608*V`: fixed runtime, payloads/descriptors, session metadata, current/retiring FAR lifetimes, and pending notification identities, with replacement/GC headroom.
- `K = 11 MiB + 320*N + 1152*(2*V) + 4608*P`: growth of session anchors/wakeups, current/retiring FAR metadata, and cached rendered packets in the kernel. This is outside the Go soft limit.
- `W = 768*J`: additional measurement-window storage and replacement/GC headroom for URRs.

At chart defaults `H = 33.28125 MiB`, `K = 34.09375 MiB`, and `W = 1.59375 MiB`. Packet credit does not limit metadata admission; changing `buffer_per_session` leaves these metadata reserves unchanged. A Linux/amd64 Go 1.27.4 retained-heap profile with sampling rate 1 at 4096 items measured 148 bytes per packet descriptor/free index, about 894 bytes per one-FAR owner, 284 bytes per FAR in one many-FAR owner, and 4555 bytes per FAR holding all 65 notification identities. The prepared one-packet profile added 122,008 in-use bytes including probe overhead, its payload/descriptor and the deferred control, admission and rendering collections (the net MemStats retained-heap increase was 79,056 bytes); the fixed runtime term rounds this complete small shape to 128 KiB and doubles it for replacement/GC. Private initialization measured 2,269,184–2,297,856 kernel bytes at one packet, 2,248,704 at 4096 and 3,252,224 at 65536. `K` reserves 3 MiB for the programs/conduit and 8 MiB for the 65,536-entry generic-ingress authorization hash; empty result-hash bucket growth (about 16 bytes/slot) fits the existing per-packet rounding from 4103 to 4608. An 8192-map comparison of the current URR model against the same model without its two timestamps measured 384 additional bytes per one-URR map; dense maps amortize that overhead. These are named-toolchain heap observations, not RSS or universal resource bounds.

Session anchors contain 56 value bytes, FAR-slot bindings 24 bytes, FAR lifetime/notification values 792 bytes, and wakeups four bytes. The Linux 6.18 map-only probe created all eleven `buffer_*` maps in the initial collection, then populated every hash to capacity. Creation charged 5,632,000 kernel bytes at 1,024 sessions and 20,078,592 at 65,535; population added 11,829,248 and 307,212,288 bytes. Anchor/wakeup growth was 229,376 and 15,777,792 bytes, below `320*N`; lifetime/binding growth was 4,734,976 and 284,618,752 bytes, below `1152*(2*V)`. The separate 65,536-entry generic-ingress authorization hash added 6,864,896 and 6,815,744 bytes when populated. Its 8 MiB reserve rounds to 128 bytes per slot. These measured shapes fit the rounded `K` terms. Empty maps enter the loaded baseline; `MapInfo.Memlock` remains metadata. The activity array reserves eight bytes per maximum session plus slot zero in that baseline.

The separate rendered-result map has 32-byte keys and 2144-byte values. Its earlier 4096-entry fill increased kernel charge by 16,805,888 bytes (4103 per packet); `K` reserves 4608 per packet. After the API listener becomes ready, background initialization prepares the metadata controller and BUFF-capable entrypoint, native processing, ring admission, private rendering/TC programs, output sockets and veth. Their deferred fixed charge remains explicitly reserved in `K`. Interface edits and installation share a mutex; failed installation restores earlier links. Admission and rendering share the primary configuration map, so REST address changes reach every continuation.

The chart validation fixture uses UID 1000 and the chart capabilities, 512 MiB and one CPU, 1,024 monitored sessions, 96 MiB replay and 4,096 packet slots. It observes occupancy for at least 125 seconds while accepting 250,000 FAR modifications across N4/Sxa/Sxb at nominal 2,000/s, expiring and refilling packets across four retention periods. Retained results identify the exact image, source, cgroup peak, occupancy samples and exits. This fixed workload does not establish a universal resource bound.

The earlier fixture used 128 MiB replay and excluded packet buffers and their new kernel maps. In that measured process, loaded charge was 54,755,328 bytes and the growing-map reserve was 24,117,248 bytes (23 MiB), yielding a 464,748,544-byte requirement (443.2 MiB) and a 424,443,904-byte Go soft limit (404.8 MiB). The process resolves its own cgroup through `/proc/self/cgroup` and `/proc/self/mountinfo`, uses the smallest visible ancestor hard limit, reads its own cgroup's charge (or the nearest charging ancestor when the controller is disabled below it), and logs the resolved path, charge source and limiting file. This works with private and host cgroup namespaces; no visible hard limit leaves refusal and automatic Go soft-limit selection disabled. A smaller `GOMEMLIMIT` is honored only if it fits replay, session, buffer, URR-window and originated reserves. Go's soft limit does not include BPF kernel memory.

For `M = pdr_map_size`, the PDR bucket array has `3*M + min(3*M, 256) + 1`
slots. TEID, IPv4 and IPv6 maps can each own M live keys. A serialized
transaction can replace up to 128 buckets for 64 dual-stack PDRs. A second
batch of up to 128 can await reader grace. Further batches wait for capacity.
Slot zero stays unused.

Chart defaults allocate 6,401 slots and standalone defaults allocate 393,467.
Each bucket occupies 3,808 bytes. A four-byte IPv6 slot index replaces the
inline trie value. The startup calculation reserves 4,096 bytes per configured
key across the three growing maps (8 MiB at chart capacity), in addition to
the measured charge for the arrays and other loaded objects.

PDR, FAR, QER and URR slot allocation share a deadline one second after a transaction's first capacity shortage. The minimum kernel's non-expedited grace period can exceed 100 ms while making progress. Waiting uses one shared grace completion, including after callers time out; stalled readers cannot retain one barrier per rejected request. Exhaustion returns No resources available, Cause 75 (TS 29.244 V20.2.0 table 8.2.1-1), because safe publication capacity is temporarily unavailable. A recovery I/O failure remains a dataplane failure. The deadline bounds capacity waiting; scheduling, other transaction work and lock acquisition can add response delay.

The configured FAR/QER/URR limits bound committed live rules; physical slots
also include bounded replacement/retirement headroom and slot zero. QER versions
retain stable policer anchors until every referring version has passed grace.
URR configuration remains in user space while final packet counters retain their
identifiers through grace. The `buffer_states` map holds twice the
physical FAR array capacity, including reserved slot zero, allowing canceled or
draining cycles to retain packets and notification state beyond rule grace. Its admission backpressure
remains independent of packet credits. Buffer anchors and activity slots are
bounded by process-wide session admission, including retiring contexts and
pending sampler pins. See the rule-capacity formulas below.

Expiry and association invalidation unlink entries from both indexes in O(1)
per removed outcome. Every address of one peer Node ID on the same local connection uses the same share. Associations on different local N4/Sxa/Sxb endpoints have distinct shares, even for the same peer Node ID; all shares consume the single process budget.

Bundling requires both UP and CP BUNDL bits from that association's own Setup
or Update exchange, including UP-initiated Sxa/Sxb (TS 29.244 V20.2.0 clause
6.5). Every valid session message in a negotiated bundle is processed as if it
arrived alone, subject to the same replay admission. Each UDP datagram can
contain up to 256 frames and 8,192 IEs across all frames, including grouped
children. Groups may nest up to eight levels deep. Exceeding any limit drops
the entire datagram before dispatch, including any valid prefix. Admission
retains the peer association across a bundle, including deletion of its last
session; replay entries retain that identity for later retransmissions from an
additional CP address. Unassociated or
unnegotiated bundled frames are discarded. Node messages in a bundle are not
processed: the codec reports invalid bundle framing, which is logged with the
peer and frame position. Each PFCP connection logs at most one parse warning
per second and counts every affected datagram in
`upf_pfcp_datagram_parse_errors_total`. No frame boundary is invented after
invalid framing.

On receipt, unrecognized Cause values 4–63 have the same meaning as Cause 1.
Unrecognized rejection codes map to Cause 64 (TS 29.244 V20.2.0 Table 8.2.1-1,
notes 1 and 2). Media Distribution Control Information is unsupported in
Session Establishment and Modification requests.

TS 23.527 V20.0.0 clauses 4.2, 4.4.2.1 and 4.4.3.1 require ignoring Association
Setup recovery timestamps, detecting restarts from heartbeat timestamps, and
deleting affected sessions after restart or the configured unreachable period.
TS 23.007 V19.2.0 clause 19A distinguishes an increased timestamp (restart) from
a smaller reordered timestamp (discard). An indefinite keep-sessions-on-failure
mode would conflict with these requirements for a UPF without SMF-set support.
A CP-initiated Association Setup Request with an existing Node ID replaces the association; only
sessions requested by the PFCP Session Retention Information IE survive
(TS 29.244 clause 6.2.6.2.2 and Table 7.4.4.1-2). A UP-initiated Setup Response
for an established Node ID retains that association and its sessions (clause
6.2.6.3). Configured connectors remember the Node ID learned from the response
and stop Setup attempts while that identity remains associated.

A local clock-skew check rejects Recovery Time Stamps more than one hour ahead
of the UPF on Setup, Release and session establishment. Establishment can omit
the IE. An implausible heartbeat request still gets a response without changing
recovery state. Keep peer clocks synchronized. Setup timestamps never advance
the restart history.

Recovery history is keyed by CP entity address (TS 23.007 §19A). When a
retained FQDN association moves from A to B, only B's own retained timestamp
can be its baseline. Without one, the first valid observation establishes it.
Both addresses of a dual-stack CP F-SEID pass the stale timestamp check before
either is updated. A valid endpoint heartbeat clears the failure grace timer
even when idle history is full. Stale or implausibly future timestamps cannot
clear it.

Association endpoints and live session addresses remain protected for their
entire lifetime. Each association can additionally remember 1,024 idle
addresses. An address becomes idle when its last reference disappears.
Idle history expires after `pfcp_response_retention` seconds since the last
observation or final reference removal. Under churn the oldest idle record can
be evicted sooner. A later observation of a forgotten address starts a fresh
baseline. This eviction policy applies only to recovery history.

PFCP receives use a 65535-byte buffer so reassembled UDP datagrams larger than a
link MTU are not truncated. Unknown message types and unmatched responses are
discarded (clauses 7.6.4 and 7.6.5). Valid heartbeats from admitted, unknown peers
are answered without allocating an association (clause 6.2.2.2).

Monitor `upf_pfcp_retransmissions`, `upf_pfcp_request_timeouts` and
`upf_pfcp_association_prunes` alongside session counts. Set the retry budget and
grace period for the deployment's tolerated disruption, and reserve processing
capacity for PFCP while forwarding traffic. A delayed receive loop sends each
configured retry before declaring failure; it does not consume the entire
budget merely because several timer intervals elapsed during local overload.

## Peer identity and routing

The UPF applies `pfcp_peer_allow_list` to the datagram before decoding. It then
checks the source IP against the Node ID for Setup, Update, Release and session
establishment. Modification and Deletion use the local SEID's owner. An explicit
Node ID on Modification must identify that owner. Mismatches get Cause 64 before
replay admission or state changes.

With an empty `pfcp_peers` list, an IP Node ID must match the source IP
(TS 29.244 V20.2.0 §5.8.1). An FQDN may change source. A warning records
`node_id`, `previous_source` and `source`. Use a nonempty list for peers behind
NAT or to restrict FQDN mobility. Include each Node ID once and supply at least
one source IP or CIDR. Use `[]` or omit the option to disable bindings.
An explicit `null` is invalid. The parser normalizes IPv4-mapped addresses
before rejecting unspecified or multicast Node IDs. Two addresses in the same
binding cannot denote the same masked prefix. Unknown nodes are denied. Hostnames are case-insensitive,
without a trailing dot. Send IP literals using an IP Node ID type (§8.2.38).
Use a JSON array for the environment and flag forms, for example

```sh
export UPF_PFCP_PEERS='[{"node_id":"smf.example","addresses":["192.0.2.10","2001:db8:1::/48"]}]'
```

Listeners accept literal IPs, the wildcard host or `localhost` (127.0.0.1) and
a numeric UDP port. Only remote connector preparation resolves DNS names.
Responses go back to the request's source IP and port (§4.2.2). Update,
Release and Heartbeat responses must come from the expected transaction
endpoint and pass the associated Node ID's source policy. An explicit Node ID
must match that association. A mismatch leaves the transaction outstanding.

Node procedures use UDP port 8805 at the IP Node ID or, for an FQDN, the
source IP of the accepted Setup. A new Setup can move this node endpoint.
Session reports use UDP port 8805 at the committed CP F-SEID address compatible
with the local socket (TS 29.244 §§4.3.2 and 5.8.1 Note 4). This applies to
usage, application detection, inactivity, downlink data and local release.
The UPF uses IP literals throughout. If no compatible address exists, report
admission fails.

A retained session with an unchanged report endpoint keeps its pending
transaction and retry budget even when the node endpoint moves. If a
transfer to a superseded CP F-SEID fails, a new procedure uses the original
report contents, the current remote SEID and a fresh sequence number. Both CP F-SEID addresses
participate in ownership, handover and recovery tracking.
The local UP SEID disambiguates sessions with the same remote SEID (§§5.6.2
and 5.22.2). The address index retains each address through its final reference.

The CLI retains every configuration field returned by `GET /config` in `eupf show`
and backup archives. Archives use the server's YAML key names. Restore checks all
startup-only fields before any runtime edit: if any differ, it lists their keys
and returns an error requiring a configuration file update and restart. It never
reports a successful restore while discarding a changed transport policy.


The association setup timer uses `association_setup_timeout` at startup and after
REST edits (range 1–1048576 seconds). An existing unreadable or malformed config
file fails startup; an explicitly selected missing `--config` or `--pcc-config`
file also fails. Only an absent implicit default file uses defaults.

SIGTERM and SIGINT latch process-wide Setup refusal on every PFCP endpoint,
including idle endpoints while a REST release waiter runs. New Setup receives
Cause 75, No resources available (table 7.4.4.2-1 and clause 8.2.1). Pending
UP-initiated Setups complete as canceled and no new ones are admitted. Final
usage responses waiting at socket Close are canceled; shutdown never waits on
those goroutines while holding the connection lock.

Shutdown and POST `/pfcp_associations/release` send an Association Update with
the release indication and Graceful Release Period (clauses 6.2.7.3.1 and
6.2.8). The period is `T1 * (N1 + 1)`, rounded up to two-second units and limited
to 2–8 seconds. Identical retransmissions advertise that same full period.
The local deadline grants the full period from an accepted Update Response,
or from the last transmission when no accepted response arrives. It never
expires earlier than that grant. Admission failures are retried within a
bounded delivery window. Heartbeat failure cannot shorten release. Established
sessions accept CP changes until cleanup starts.

A REST release selects only the associations present at initiation. Setup is
refused while that connection drains; once those associations leave, management
release permits new associations again. New associations do not extend its
waiter. Requests accepted during a release coalesce into one additional pass
with fresh membership. Signals and terminal failures cancel admission,
capture, transmission and the management wait. An interrupted first send
stays with the original transaction for delivery. Shutdown joins the worker
before initiating a final release. A management wait
timeout is logged and does not terminate the UPF.

The UPF accepts an admitted CP Association Release, including an unknown
Node ID (TS 29.244 V20.2.0 §§6.2.8.2–3). For an existing association, the UPF
stops admission, retires the sessions and atomically zeros the entry count in
every affected TEID, IPv4 and IPv6 bucket under the PFCP state lock. Local
SEIDs are unique across endpoints. All PDRs sharing a key belong to one
session, and admission rejects overlapping prefixes from other sessions.

Before sending the Release Response, the UPF waits for one kernel RCU grace
period covering the whole set and for any admitted buffered sends to finish.
It then drains output already queued to the userspace tunnel worker, even if
the last session was deleted just before Release. The worker counts the bytes
already queued so traffic from other sessions cannot prolong the wait. The
state lock stays free throughout. Packets already handed to host or NIC queues,
including those awaiting neighbour resolution, are outside the UPF process
and may arrive later. Retransmissions
during the wait receive no reply. On terminal grace failure the transaction
stays pending, the UPF sends neither success nor rejection and the supervisor
stops the process with ownership and slots still reserved.

After grace, receive-loop maintenance deletes up to 64 sessions per batch,
releasing the state lock between batches. Session visibility in
`GET /api/v1/pfcp_sessions` tracks cleanup and can outlast forwarding.
Successful progress has no cleanup time limit.
Each session that actually fails deletion starts its own three-second retry window, with
100, 200, 400 and then at most 500 ms backoff. Retired-map reclamation and failed
rollback use the same bounded recovery policy. A successful deletion clears that session's failure history; a transient error cannot give healthy remaining sessions a deadline. Affected IDs stay reserved.
Exhaustion logs affected sessions and exits non-zero through the supervisor;
it never silently leaves admission poisoned indefinitely.

`TestReleaseForwardingFenceWire` populates 10,000 sessions, retains them across
Setup and sends four sweeps of TEID, IPv4 and IPv6 probes. In the privileged
Linux development container, run `go test -exec 'sudo env EUPF_FENCE_PCAP=/tmp/fence.pcap' -count=1 -run '^TestReleaseForwardingFenceWire$' ./cmd/core`
to keep the capture. In TShark, read `frame.time_epoch` for
`pfcp.msg_type == 10 && pfcp.cause == 1`. All 10,000 distinct egress tunnels
matching `gtp && ip.dst == 198.18.1.2` must appear before that timestamp.
None may appear at or after it. The test also checks that probes for every
session reached the input after the response and that the capture lost no packets.

During process shutdown, an already released association, or an expired release
period, requires no per-session map deletion: the UPF closes its bpf_link XDP
attachments and map descriptors. All maps are unpinned, and no BPF filesystem
mount is needed. Startup creates fresh maps. No persistent session restoration
is provided. The process deadline is the delivery window,
full graceful period and four seconds for HTTP shutdown/scheduling: 32 seconds
with default T1=5, N1=3. The chart uses 40 seconds. Raise the chart's
`terminationGracePeriodSeconds` above the derived process deadline when changing
transport retries/timeouts. Once shutdown begins, mutations return HTTP 503. The API stays readable
during the CP grace period.
The API and metrics listeners then drain concurrently for at most three seconds,
within the remaining process budget. The last 500 ms are reserved for forced
connection closure and deferred cleanup. Both routers must finish accessing
resources before PFCP connections, dataplane links and maps close.

Every originated procedure has one terminal completion: accepted, rejected,
invalid, timed out, or canceled. Changing heartbeat timeout cancels every old
probe through that completion path. A failed Setup backs off for a setup
interval. A Session Report accepted by the CP marks its information delivered
(clause 6.3.5.2). Cause 65 queues local deletion only while the addressed CP F-SEID (SEID and IP) remains current. A failed transfer to a superseded CP F-SEID is immediately re-originated with the same report information, the current CP F-SEID and a new sequence number (table 7.5.4.1-1; clauses 6.3.5.3 and 6.4). The address is rechecked before queued local deletion. Other failures and timeouts are logged and counted in
`upf_pfcp_report_failures_total`. Admitted usage from a failed transfer is added
to the live URR's next report, including a later termination report.

A retained URR carries its generation across counter-slot swaps; only Remove/Create URR ends that identity. If the session or that URR generation has already been removed or
replaced when failure arrives, those reported octets cannot be merged into a
new rule. They are logged and counted in
`upf_pfcp_undelivered_usage_octets_total`. A timeout cannot establish whether the
CP processed a report whose responses were lost; retrying its information in a
new report can therefore duplicate usage in that case. Association Update
completion never substitutes for the CP Release procedure.

Setup replaces the association regardless of its Recovery Time Stamp
(TS 29.244 V20.2.0 §6.2.6.2.2). The UPF moves sessions selected by PFCP
Session Retention Information to the new association without touching their
buckets. PSREI confirms retention. An unchanged timestamp alone does not
request retention. The UPF fences only the dropped sessions and defers the
Setup Response until the same reader grace, buffered sends and userspace
tunnel output drain as for Release have completed.
A detected CP restart immediately fences the affected entity's sessions.
Heartbeat processing continues while grace runs. Later Setup and Release
inherit any outstanding barrier. Maintenance reclaims detached sessions in
batches of 64 after grace.

Requests for an invalidated local SEID receive Cause 65 while its detached context awaits cleanup. New establishments use the current association immediately; identifiers still held for reclamation can produce No resources available, or the restoration resource-unavailable cause for an explicit RESTI reservation. `upf_pfcp_cleanup_sessions` counts detached contexts still awaiting deletion.

`restoration_period` (default 60 seconds, range 0–86400) is the time after a UPF start reserved for the SMF to restore its sessions. Set it with `UPF_RESTORATION_PERIOD` or `--restoration-period`. Only automatic UE IPv4 allocation (`feature_ueip`) waits for this period; such requests receive Cause 75 while explicit RESTI reservations remain available. Zero disables this hold and permits immediate reuse of an unrestored predecessor UE IPv4 address. During this same period, the data plane silently discards G-PDUs for unknown nonzero TEIDs instead of sending GTP-U Error Indication, and counts them in `upf_gtp_error_indications_suppressed_total` (TS 23.527 V20.0.0 clause 4.3.2; TS 23.007 V19.2.0 clauses 16.1A.4 and 17.1b.1). The guard starts before XDP attachment and uses the kernel monotonic clock. It expires automatically, does not suppress Echo Responses or consume the diagnostic rate budget, and has no lookup on known-tunnel forwarding. Zero disables both restoration holds. The 60-second default is an initial deployment value: size it to exceed restart detection, association establishment and the deployment's complete proactive restoration time (TS 23.527 clause 4.3.4 NOTE 2; TS 23.007 clause 16.1A.4 NOTE 3).

Local UP SEIDs share one allocator across N4, Sxa and Sxb (TS 29.244 §§5.6.2,
8.2.37 and 8.2.65). The high 32 bits hold the UPF recovery time in Unix seconds
modulo 2^32, with zero mapped to one. The low word runs from 2 through
4,294,967,295. Exhaustion returns Cause 75 without wrapping. An old SEID from
a different epoch receives Cause 65 on an established association. Startup
crosses a second boundary before sampling the timestamp, adding up to one
second for fast restarts.

**Restart limitation.** This implementation derives the local Recovery Time
Stamp from the wall clock and does not persist it. It therefore falls short
of the non-volatile local timestamp requirement in TS 23.007 V19.2.0 §19A.
Clock rollback, overlapping instances and repeated 32-bit timestamps can reuse
an epoch and its SEIDs. Run only one instance per identity and ensure its clock
has advanced beyond the previous start before restarting. The one-second wait
alone cannot guarantee uniqueness. REST clients can use the [decimal SEID
fields](api.md#pfcp-session-identifiers) to preserve all 64 bits.

Automatic TEIDs are available immediately, including on the first start. For a fixed `teid_pool` size n, b = ceil(log2(n + 1)), P = 2^(32-b) - 1 seconds, and the TEID is ((1 + (Recovery Time Stamp in Unix seconds mod P)) << b) + index, with index 1..n. Generation zero is excluded so an upgrade cannot allocate the previous release's TEIDs 1..n. The same timestamp is advertised in Setup and Heartbeat on every endpoint. Two instances with the same pool size can allocate the same automatic TEID only when their integer start seconds differ by an exact multiple of P: 65,535 seconds (18 h 12 min 15 s) for the default 65,535-entry pool, or 2,047 seconds (34 min 7 s) for the maximum 1,048,576-entry pool. This includes two starts in one second. A backward or forward clock step obeys the same modulo rule; a repeated timestamp or exact-period step can reuse a generation. This is not a persistent uniqueness guarantee, and changing pool size changes the bit partition. Explicit RESTI can reserve a predecessor TEID of any generation immediately; a TEID held by another live or retiring session returns Cause 73 with its Failed PDR ID. At session capacity every establishment returns Cause 75. Cause 86 applies only to resources no session could use, such as a restored local F-TEID address unavailable on its requested interface (TS 23.527 V20.0.0 clause 4.3.2 NOTE). A CP-provisioned UE IPv4 address has the same acceptance rules during restoration and new admission; the UPF pool bounds only automatic allocation. Only explicit reservations in the current automatic range consume free-chain indices. Within an instance, freed indices retain FIFO reuse; allocating or reserving a pool index never scans the pool. TS 23.527 V20.0.0 clause 4.3.2; TS 23.007 V19.2.0 clauses 16.1b.1/17.1b.1.

`upf_pfcp_final_usage_wait_seconds{message_type=...}` measures the time from commit to the final usage completion signal. It excludes pre-commit encoding and socket transmission.

The synthetic 125-second container run accepted 250,000 requests at approximately 2,000/s across all three endpoints under 512 MiB / one CPU, with 60-second retention. It recorded no OOM kill, a 194,654,208-byte peak cgroup charge, a 163,385,344-byte sampled peak process RSS, and approximately 0.43 CPU cores charged to the cgroup. These are separate measurements, not quantities to add together. The fixture uses the chart's 1,024-session map capacities and 1,024 live sessions; other session/rule populations and forwarding load require separate sizing.


### Packet buffering runtime

One application reader consumes a bounded fixed-slot ring shared by N4, Sxa and Sxb. BAR and BUFF/NOCP admission allocate metadata independently of packet storage. XDP takes global and per-session credit only when a packet arrives. A separate durable wakeup and first-packet observation survives every storage limit and ring overflow. Session anchors share packet credit across FARs and QoS flows. BAR-associated FARs additionally share their suggested total and downlink-only bounds. Producer preparation, successful copies, ordered completion and stale-cookie rejection are tracked separately. Buffers are held in admission sequence per FAR.

A successful send is recorded before kernel acknowledgement; an acknowledgement retry does not repeat transmission. Rule mutation waits for an active renderer/send operation, and canceled lifetimes retain their reservation until producer grace, consumed/completed records, I/O completion and a successful terminal transaction result. Grace callbacks signal completion without waiting for ring consumption. Completed drain guards are removed through fresh FAR publication and another grace period.

The renderer uses BPF test-run and the AF_PACKET sender uses `PACKET_QDISC_BYPASS`.
The kernel-backed eBPF tests passed on Linux 5.15.0-25 (amd64) and 7.0.14
(arm64), including comparisons of live and buffered IPv4 and IPv6 payloads
in both tunnel families. The two probes that compile C ran only in the
development container. On Linux 6.18, testing covered program loading,
IPv6 container insertion and deletion, and live and buffered relay of
G-PDUs and End Markers with logging off and on. The programs loaded on
6.18.12 and 6.18.15 with a verifier warning and on 6.18.71 without it.
The application sender was also checked with a receiver capture.

Local-tunnel and kernel continuations resume the ordinary forwarding helpers. Outer Header Creation supports GTP-U over IPv4 and configured IPv6 endpoints. See [transport marking](dataplane.md#transport-marking) for release behavior. BUFF, NOCP and BAR are accepted; DDND, DLBD, UDBC and DBDM are advertised. Downlink Data Service Information includes the six-bit DSCP of the IPv4 or IPv6 packet that triggered the notification, including DSCP zero, independently of QFI availability (TS 29.244 V20.2.0 table 7.5.8.2-1). BUCP, DDDS and EDBNC are not implemented. The QER Paging Policy Indicator remains rejected. See [configuration](Configuration.md#packet-storage-settings) for limits.

Buffered output resumes the same forwarding helpers as ordinary XDP. A private
program build captures the final action without adding instructions to ordinary
FORW. Redirect and same-device TX use an AF_PACKET socket on the resolved device.
Kernel PASS uses a private veth and a TC ingress redirect to the original ingress,
preserving kernel routing, neighbour resolution, TTL, MTU and ICMP handling.
In generic XDP mode this ingress redirect runs XDP again on Linux 5.15 and 6.18.
The sender inspects the link's actual attachment mode and wraps the complete
rendered frame in a private Ethernet envelope (Local Experimental EtherType 1,
0x88b5), a magic value, the original ingress ifindex and a 64-bit process token
drawn from crypto/rand. A one-entry, frozen BPF map holds the token. The buffering
entrypoint authenticates the token, magic and ingress before any padding,
classification or traffic counting, removes the envelope and returns XDP_PASS.
Only an authenticated envelope on a configured generic-mode link is consumed. Other 88-B5 frames take the base action. Frames with the private magic but an invalid token, ingress, length or attachment mode increment the rejected-continuation counter and take the base action. Driver mode removes its existing cursor at TC. Both paths
preserve the rendered frame, ingress device, protocol and packet type.
Local tunnels re-enter the private XDP dispatcher; echo and router
control use its existing continuations. A continuation whose ingress interface has disappeared is discarded once and counted as `ingress_removed` in `upf_buffer_discarded_packets_total`; it is never retried as an output failure. DROP and ABORTED consume the retained
packet. Outer GTP-U remains IPv4; both IPv4 and IPv6 inner packets are supported.
A bounded per-packet kernel result cache prevents repeated test-run syscalls or
send retries from repeating QER/URR processing on later local legs. Successful
completion removes that cache entry with the packet's idempotent acknowledgement.
The runtime requires NET_RAW in addition to its existing BPF and network
administration capabilities. The kernel needs veth, clsact and cls_bpf support. Link ownership is registered before creation, so shutdown can remove an initialization in progress without waiting for program verification. Each private veth name consists of `eub` or `eup` followed by the same twelve lowercase hexadecimal digits identifying an abstract Unix owner socket in the same network namespace. The socket is bound before creation. Startup claims that socket before removing a stale pair; live owners and links outside this naming rule are preserved.

Packet order is defined at hand-over: per FAR, every older retained packet is
handed to its continuation before a later packet can enter any output. The carrying
operation returns at hand-over. The output worker stays on one CPU to keep its
kernel-path sends on one receive backlog. Kernel queue admission is the boundary;
subsequent neighbour or qdisc delays can let a later XDP redirect overtake that
packet on the wire, as they can on the ordinary fast path. Cancellation applies
only before hand-over. See [data-plane ordering](dataplane.md#buffered-packet-hand-over).

After the API listener is ready, a background loader prepares and installs buffering
control, admission, rendering, TC/veth and output sockets. Readiness does not wait
for it. PFCP samples readiness before taking the state lock. During startup,
an Establishment or Modification requesting BUFF receives Cause 75 (No
resources available, TS 29.244 V20.2.0 Table 8.2.1-1) immediately. Other PFCP
traffic continues. Retry with a new sequence number after initialization,
since the original sequence replays the rejection. Initialization failure is final
for the process: it is logged at error level and every later BUFF admission returns
Cause 77 (System failure), before publishing buffering state. BAR-only metadata
remains usable when its controller loaded successfully but forwarding failed.

The loader owns duplicate program and map descriptors. Shutdown cancels admission
waits and closes live resources without waiting for an in-flight verifier; a result
that finishes after cancellation is discarded without installation. The ordinary
entry retains the base forwarding path; buffering's parser, policing and storage
work uses a separately verified frame.

Buffering metrics are `upf_buffer_retained_packets` (gauge, including admitted
ring records until acknowledgement) and `upf_buffer_discarded_packets_total`
(counter with `reason` equal to `overflow`, `expiry` or `cancellation`). Overflow
covers storage admission failures, including frame/ring/credit bounds. Expiry
covers retained packets whose retention window ends. Cancellation covers
superseded admission cookies and retained packets discarded by DROP, DROBU,
rule removal, session/association cleanup, shutdown or a dropping continuation.
A successful hand-over remains a send if its acknowledgement is retried after
cancellation. Counters advance once; the gauge is sampled every 20 ms. At final
lifetime reclamation a debug log records its overflow, expiry and cancellation
totals. Labels never contain session, peer or subscriber identifiers.

### Local session release

Authenticated management DELETE `/api/v1/pfcp_sessions?id=<UP-SEID>` (or the existing subscriber selector) uses TS 29.244 V20.2.0 clause 5.18.2. A successful response contains `seid` and `epfar`; the latter identifies whether the association negotiated Enhanced PFCP Association Release. The UPF first commits the deletion transaction, stops forwarding and detaches the session from active lookup. It collects final counters after producer grace. Resource IDs and admission return only through successful reclamation. A failed deletion retains ownership and returns HTTP 503.

Non-zero final usage is reported with USAR and TEBUR; a session with no non-zero usage uses UISR. The last request carries PSDBU only when both functions negotiated EPFAR (TS 29.244 V20.2.0 table 7.5.8.1-1 and clause 6.3.5.2). An EPFAR CP treats that as deletion (clause 6.3.5.3). Final USAR/TEBUR or UISR reports are sent to every CP. Other CPs can learn that the local context no longer exists from Cause 65 on their next session request. The UPF does not wait for a Session Deletion Request. Crossing Modification or Deletion requests find no live session. The remaining delivery context is kept only through the terminal outcome of the last report: acceptance, rejection, invalid response, exhausted N1, or cancellation by association replacement/restart/release or shutdown. Failed or unacknowledged octets are logged and counted in `upf_pfcp_undelivered_usage_octets_total`.

Already admitted usage retains its original transaction until completion. Accepted earlier windows are excluded from the final report; explicitly rejected windows are merged only into the same URR lifetime. A timeout or invalid response cannot establish whether the CP processed the earlier window. During a crossing local release its unacknowledged octets are counted and logged, and are not issued again with a new UR-SEQN. Retransmissions of the original transaction retain identical bytes. Prior failure debt already restored into a live URR follows the existing ordinary-report policy described above.

Each endpoint retains at most 128 local-release contexts, additionally bounded by its originated-request count and an accounting ceiling `R = max(16 MiB, 2048 * (urr_map_size + 128))` bytes. A single session owning every configured URR fits this ceiling; smaller configurations keep the 16 MiB floor. Admission reserves 2 KiB plus 2 KiB per URR before deletion. Each session has at most one final report outstanding, with a 16,000-octet message budget. Report-context admission pressure leaves the live session intact for retry. The memory plan reserves these contexts independently of originated request payloads on N4, Sxa and Sxb. Current-CP context-not-found cleanup uses this same local-release transaction. Unrecoverable rule-journal failures still require process restart; a poisoned data plane cannot safely commit a new per-session deletion.

Enhanced PFCP Association Release is advertised as EPFAR (TS 29.244 V20.2.0 clauses 5.18.1 and 6.2.7.3.1). It is used only when the CP also advertises EPFAR. A CP's PARPS is acknowledged and stops new session admission. A local association release first sends PARPS. After its terminal response outcome, local policy proceeds with preparation even if the CP rejected it or exhausted N1; it never waits indefinitely for that request. Each session then uses the same local deletion and final-report procedure described above. URSS is sent only after all session reports reach terminal outcomes, including accounted delivery failures. The CP's Association Release Request completes the procedure; otherwise the existing T1/N1 window plus the exactly encoded release period bounds the final wait. Heartbeat failure cannot bypass preparation.

An early CP Association Release uses the same forwarding fence before the response. Reports that can no longer be delivered are canceled and their outstanding octets counted. Shutdown uses one overall T1/N1-plus-release-period bound for each enhanced association. If safe deletion has not finished by that deadline, shutdown reports failure and retains unreclaimed ownership. Non-EPFAR shutdown keeps the existing asynchronous local deletion without inventing an enhanced exchange with that CP.

`inactivity_release_timeout` is a startup setting in seconds: 0 disables local inactivity release (the default), and 1–86400 enables it. Configure it in the configuration file, with `--inactivity-release-timeout`, or through `UPF_INACTIVITY_RELEASE_TIMEOUT`; the CLI schema and Helm values expose the same setting. This is local release policy under clause 5.18.2. It is independent of the CP's session-level User Plane Inactivity Timer, which requests a UPIR report under clause 5.11.2 and leaves the session forwarding.

Both timers observe one separately allocated session activity bit. A matching received user packet sets it before FAR action or QoS, including a packet subsequently dropped. PFCP, unmatched packets, GTP control messages and authenticated buffered continuations do not refresh it. The immutable PDR image holds only the activity slot. The packet path reads the aligned eight-byte slot and stores one only when it was clear; it performs no atomic increment. The poll clears only an observed set bit, then timestamps that positive observation. An empty observation uses the time before its read, so a packet arriving during a delayed empty read cannot be overtaken by expiry. A delayed packet store can therefore extend monitoring but cannot erase newer activity with an older generation. The deletion/rollback journal returns the slot only after its referring rule images pass reclamation; a new lifetime starts clear. The mmapable array reserves eight bytes for each maximum session plus slot zero, which disables monitoring. It shares the configured process-wide session capacity across PFCP endpoints.

Each session uses observation interval `I = min(5 seconds, max(100 ms, T / 40))`, where T is the smaller nonzero local or most recently provisioned CP timer. A deadline heap visits only due sessions on a 100 ms worker tick. Two observations can contribute rounding, so algorithmic expiry delay is at most `2I + 100 ms`: 5% of the timer with a 200 ms floor and ten-second ceiling, before the worker tick and scheduler/I/O/processing/capacity delays. Expiry never advances before the inactivity period. Each batch snapshots at most 64 sessions, reads their activity outside the PFCP state lock, then checks their current lifetimes and timers under the lock. Sampler pins retain both the activity slot and session admission through any overlapping deletion and rule grace. Only one observation of a session may be pending, so an empty read cannot overtake an unapplied positive observation. Requests provisioning a timer trigger an immediate observation of that session; FAR-only changes rely on the background sweep; due observations run in the background. Disabled monitoring bypasses the sampling lock. Observed activity rounds its time upwards to the sampling instant, so detection can be late by that granularity and processing delay; it does not expire a session early. An incorrect optional timer in Session Establishment is discarded while the remaining rules are processed; an incorrect conditional timer update rejects Modification without changing live state (clause 7.6.8). A successful timer update is checked immediately after dispatch, using the latest activity bit. Reducing a timer below the elapsed inactivity sends UPIR immediately; increasing it preserves the age; zero or a null-length timer disables reporting. A sent UPIR disarms reporting until the CP updates the timer. Sampling retains the last activity at the most recently configured cadence for a later update and for local policy. A zero CP timer with no local policy stops scheduled observations. An observation that began before timer reprovisioning cannot expire that newly provisioned timer; a fresh observation checks activity received before the update. If both timers expire together, local release takes precedence and sends the terminal report. A failed modification leaves the live timer and activity binding unchanged. An activity-read or clear failure is a dataplane failure reported to the supervisor, never evidence of inactivity. Per-PDR UPINT remains rejected and UPIDP is not advertised (clause 5.11.3).

A detached release context retains its CP entity address reference until its terminal outcome. A CP entity restart invalidates delivery even while final counter grace is pending; Setup replacement and association release do the same. Reclamation still collects the final counters, then records unsent octets without sending them to the retired context. Crossing session requests from an additional admitted CP address resolve the detached SEID and receive Cause 65 with zero response SEID. Late or repeated responses to canceled reports do not restore their context or count usage again.

At standalone defaults (65,535 sessions, 128 MiB replay and 4,096 packet slots),
the growing PDR maps reserve 536,862,720 bytes. The earlier inline IPv6 layout
measured a 1,053,753,344-byte loaded charge with a 1,543,480,320-byte growth
reserve. The bucket array now accounts for more of the loaded charge. Provision
8 GiB and check the actual startup budget against the visible limit. The sizing
fixture checks readiness and refusal of 512 MiB without exercising 65,535 live
forwarding sessions.

The configured FAR, QER and URR sizes bound committed live rules; slot zero and
replacement headroom are additional physical slots. For live capacity L and
M = 64 rules per type per session, H = min(L, 2M): one serialized journal can
stage at most M replacement versions while another batch is retiring. FAR and
URR arrays contain L + H + 1 slots. QER contains 2L + H + 1, because each live
QER can retain its stable initial policer anchor alongside its current
configuration. Committed live-ID accounting prevents new rules from consuming
this reserve. Later retired batches wait for reclamation within the existing
one-second transaction capacity budget; exhaustion returns Cause 75 (TS 29.244
V20.2.0 table 8.2.1-1). Buffer bindings use the physical FAR capacity; buffer
states use twice that capacity for overlapping lifetimes. At the chart sizes,
FAR/QER/URR each use 2,177 physical slots; standalone defaults each use 131,199.


The journal initializes complete PDR buckets and fresh FAR configurations through
owned shared mappings of the arrays. A new slot remains unreachable during the
copy. Locked hash descriptors and RCU-replaced IPv6 trie nodes publish the
completed bucket. Old slots remain
reserved until their kernel readers finish. Mapping ownership ends explicitly
on loader close. Retirements arriving together are coalesced for one millisecond
before the kernel barrier, within the existing one-second capacity-wait budget.
The Go publication mirror reuses detached slices only after successful commit;
its cache holds at most 128 slices. Kernel slots keep their separate reader grace.

With the same current map layouts, adding FAR/QER/URR replacement headroom
increased full-map kernel charge by 475,136 bytes at chart size and 9,773,056
bytes at standalone size. The physical QER capacity also retains the original
policer anchors. These are isolated cgroup deltas for synthetic map populations;
runtime mappings and their page tables are included in the loaded process baseline.
