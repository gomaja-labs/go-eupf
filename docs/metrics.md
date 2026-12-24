# eUPF metrics

Scrape `http://127.0.0.1:9090/metrics` from the same network namespace by default.
The metrics listener has no authentication. To allow a remote scraper, set
`metrics_address`, `UPF_METRICS_ADDRESS` or `--maddr` to a reachable address and
restrict network access to the scraper. Binding outside loopback logs a warning.
The wildcard value `:9090` listens on all interfaces.

## PFCP message metrics

`upf_pfcp_session_outcomes_total` counts each original Establishment, Modification
or Deletion response once by final cause. For a failure rate, exclude `cause_code="RequestAccepted"`
from the numerator. Cached replays contribute no additional outcome or processing time.

Metric Name         | Description                                                | Labels
------------------- | ---------------------------------------------------------- | ----------------------------
upf_pfcp_rx         | The total number of received PFCP messages                 | `message_name`
upf_pfcp_tx         | The total number of transmitted PFCP messages              | `message_name`
upf_pfcp_session_outcomes_total | Accepted and rejected PFCP session requests by final cause | `message_name`, `cause_code`
upf_pfcp_datagram_parse_errors_total | Datagrams with parse errors, counted once even when several frames fail | `reason` (`budget` or `malformed`)
upf_pfcp_discarded_ies_total | Semantically incorrect optional request IEs discarded under TS 29.244 V20.2.0 §7.6.8 | `ie_type` (decimal)
upf_pfcp_inapplicable_ies_total | Request IEs discarded because they do not apply to the receiving reference point (§7.6.9) | `ie_type` (decimal)
upf_pfcp_rx_duration_seconds | Processing time through response preparation, observed once at send including deferred final usage (summary) | `message_type`
upf_pfcp_final_usage_wait_seconds | Time waiting for final usage counters after rule retirement (histogram). This time is included in processing duration. | `message_type`
upf_pfcp_urr_read_failures_total | Failed polling reads of still-active volume threshold counters. A failed read leaves the measurement window open. | None
upf_pcap_drops_total | Packets skipped when the 1,024-packet capture queue is full. PFCP processing continues while the disk writer catches up. | None

Both IE counters count each discarded occurrence. Each warning reports the
count for one IE type in the request. Replaying a cached response leaves the
counters unchanged. A malformed SDF Filter also increments
`upf_ignored_sdf_filters_total` when the filter applies to the interface.

## XDP Action metrics

This set of metrics are used to count the number of packets with different outcomes, such as the total number of aborted, dropped, passed, transmitted, and redirected packets.

Metric Name      | Description
---------------- | ---------------------------------------
upf_xdp_aborted  | The total number of aborted packets
upf_xdp_drop     | The total number of dropped packets
upf_xdp_pass     | The total number of passed packets
upf_xdp_tx       | The total number of transmitted packets
upf_xdp_redirect | The total number of redirected packets

## Ingress policy drops

These counters have no labels. The REST `route_stats` response exposes the
same per-reason counts. A buffered packet is counted when the release action
terminates the tunnel. A GTP-U relay skips the two inner IP checks.

| Prometheus counter | REST field | Reason |
| --- | --- | --- |
| `upf_spoofed_source_drops_total` | `spoofed_source_drops` | Access source outside the selected PDR's assignment, a family mismatch, or an unspecified or link-local IPv6 source sent outside the allowed link scope |
| `upf_protected_prefix_drops_total` | `protected_prefix_drops` | Decapsulated destination in a protected IPv4 or IPv6 network |
| `upf_interface_role_drops_total` | `interface_role_drops` | Local GTP-U on an interface without the corresponding tunnel role |

## Policing and tunnel output

The first four counters are sums across CPUs, also available at
`GET /route_stats`. Each counts one outcome per event, independent of how
many IP fragments the kernel eventually sends.

| Prometheus counter | REST field | Counted event |
| --- | --- | --- |
| `upf_policer_rate_drops_total` | `policer_rate_drops` | A QER has insufficient credit for this packet. |
| `upf_policer_contention_drops_total` | `policer_contention_drops` | All four attempts to update an otherwise eligible credit window lost a compare-and-swap race. |
| `upf_tunnel_slow_path_total` | `tunnel_slow_path` | A live downlink encapsulation or N9 relay entered the output queue on `FRAG_NEEDED` or `NO_NEIGH`. |
| `upf_tunnel_queue_drops_total` | `tunnel_queue_drops` | A producer hit its rate or frame limit, failed to copy, or found the shared ring full. |
| `upf_tunnel_worker_errors_total` | — | A userspace queue read, render or send failed. |
| `upf_tunnel_fragment_evictions_total` | — | A new key displaced the oldest incomplete outer datagram in a full reassembly table. Expired entries do not count. |

A closed gate increments neither policer counter. A credit failure on a
retry counts once as a rate drop. The shared five-millisecond budget and
the four-attempt limit are unchanged (TS 29.244 V20.2.0 §§5.4.4, 8.2.8).

XDP actions describe what happened to the original frame. Mirrored outer
fragments return `XDP_PASS`. After copying an identifiable G-PDU head, XDP
sets its host-side UDP Length to 1. Linux counts the completed host copy
in `UdpInErrors` or `Udp6InErrors` even when the worker delivers the G-PDU.
Queueing live tunnel output returns `XDP_DROP`. Reassembled packets traverse
the classifier once and contribute their own actions. Fragment expiry,
overlap and eviction happen after enqueue and are outside the queue counter.
Buffered release sends synchronously and bypasses the live output queue.

The [MTU policy](dataplane.md#outer-gtp-u-fragments-and-mtu) allows the
tunnel source to fragment either outer IP family, irrespective of inner DF.
A queued datagram can wait for ARP or IPv6 neighbour discovery. No inner
ICMP MTU error is synthesized. The handoff count measures acceptance by the
queue and cannot establish delivery or neighbour reachability.

## Packet metrics

Various packet counters with `packet_type` label.

Metric Name                | Description
-------------------------- | ----------------------------------------------------------------------
upf_rx `arp`               | The total number of received ARP packets
upf_rx `icmp`              | The total number of received ICMP packets
upf_rx `icmp6`             | The total number of received ICMPv6 packets
upf_rx `ip4`               | The total number of received IPv4 packets
upf_rx `ip6`               | The total number of received IPv6 packets
upf_rx `tcp`               | The total number of received TCP packets
upf_rx `udp`               | The total number of received UDP packets
upf_rx `other`             | The total number of received other packets
`upf_ecn_invalid_ce_drops_total` | Packets dropped on decapsulation with outer CE and inner Not-ECT (RFC 6040 §4.2). Included in XDP drops.
upf_rx `gtp-echo`          | The total number of received GTP echo packets
upf_rx `gtp-pdu`           | The total number of received GTP PDU packets
upf_rx `gtp-other`         | The total number of received GTP other packets
upf_rx `gtp-unexp`         | The total number of received GTP error packets
upf_route `ip4-ok`         | The total number of IPv4 packets successfully routed
upf_route `ip4-error-drop` | The total number of IPv4 packets dropped due to routing errors
upf_route `ip4-error-pass` | The total number of IPv4 packets passed to stack due to routing errors
upf_route `ip6-ok`         | The total number of IPv6 packets successfully routed
upf_route `ip6-error-drop` | The total number of IPv6 packets dropped due to routing errors
upf_route `ip6-error-pass` | The total number of IPv6 packets passed to stack due to routing errors

## PFCP Session metrics

Metric Name                 | Description                                            | Labels
--------------------------- | ------------------------------------------------------ | ---------
upf_pfcp_sessions           | Number of currently established sessions               | -
upf_pfcp_associations_total | The total number of currently established associations | -

Packet and route counters add only the increase since the preceding scrape; concurrent scrapes share one snapshot. An observed counter decrease is treated as a reset. Association metrics expose aggregate counts only, so peer-controlled Node IDs do not create metric labels.

`upf_pfcp_retransmissions` counts retry attempts and `upf_pfcp_request_timeouts`
counts exhausted budgets, each with the finite `message_name` label.
`upf_pfcp_association_prunes` counts association removals after the unreachable
period, including any configured grace. These counters do not use peer labels.
