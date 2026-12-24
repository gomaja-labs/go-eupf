// SPDX-License-Identifier: Apache-2.0
#pragma once

// A private queue, independent of BAR capacity and the PFCP reader. Only
// publish the switch after both the renderer and packet output are ready.
__u32 tunnel_worker_enabled;
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} tunnel_events SEC(".maps");

enum tunnel_event { OUTER_FRAGMENT, TUNNEL_FRAGMENT, TUNNEL_NEIGHBOUR };
struct tunnel_budget {
    __u64 second;
    __u32 count;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, struct tunnel_budget);
} tunnel_budgets SEC(".maps");

struct tunnel_record {
    __u32 ingress, kind, length;
    __u32 egress;
    __u8 frame[9216];
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tunnel_record);
} tunnel_scratch SEC(".maps");

// Bound work before copying. The consumer sees exactly the initialized bytes.
// Separate producer budgets keep incomplete uplinks off the output budget.
__noinline int queue_tunnel(struct xdp_md *xdp, __u32 kind, __u32 egress) {
    __u32 zero = 0;
    struct route_stat *stats = bpf_map_lookup_elem(&upf_route_stat, &zero);
    __u32 output = kind != OUTER_FRAGMENT;
    struct tunnel_budget *budget = bpf_map_lookup_elem(&tunnel_budgets, &output);
    if (!stats || !budget) return XDP_DROP;
    __u64 second = bpf_ktime_get_ns() / 1000000000;
    if (budget->second != second) {
        budget->second = second;
        budget->count = 0;
    }
    if (budget->count >= 2048) goto failed;
    budget->count++;
    struct tunnel_record *record = bpf_map_lookup_elem(&tunnel_scratch, &zero);
    __u64 length = (__u64)xdp->data_end - xdp->data;
    if (!record || length < ETH_HLEN || length > sizeof(record->frame)) goto failed;
    record->ingress = xdp->ingress_ifindex;
    record->kind = kind;
    record->length = length;
    record->egress = egress;
    if (bpf_probe_read_kernel(record->frame, length, (void *)(long)xdp->data) ||
        bpf_ringbuf_output(&tunnel_events, record, length + __builtin_offsetof(struct tunnel_record, frame), 0)) goto failed;
    if (output) stats->tunnel_slow_path++;
    return XDP_DROP;
failed:
    stats->tunnel_queue_drops++;
    return XDP_DROP;
}

// TS 29.281 V19.2.0 §4.2.4. The tunnel sender must perform local IP
// output. Injecting its own source into IP forwarding loses the datagram.
static __always_inline int tunnel_output(struct packet_context *packet, struct bpf_fib_lookup *fib, int rc) {
    __u32 kind = rc == BPF_FIB_LKUP_RET_NO_NEIGH ? TUNNEL_NEIGHBOUR : TUNNEL_FRAGMENT;
    if (rc == BPF_FIB_LKUP_RET_FRAG_NEEDED) {
        // The MTU check precedes egress selection and overwrites tot_len.
        // Repeat the ingress policy lookup without the length constraint.
        fib->tot_len = 0;
        rc = bpf_fib_lookup(packet->xdp_ctx, fib, sizeof(*fib), 0);
        if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH)
            return XDP_DROP;
    }
#ifdef BUFFER_CONTINUATION
    // Release stays synchronous with the buffer owner, including retries.
    struct buffer_render_result *result = buffer_current_result();
    if (!result) return XDP_ABORTED;
    result->tunnel_output = kind;
    result->ifindex = fib->ifindex;
    return XDP_PASS;
#else
    return queue_tunnel(packet->xdp_ctx, kind, fib->ifindex);
#endif
}
