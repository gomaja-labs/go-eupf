// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors
#pragma once

// Prefix lengths are native endian. The address bytes follow in wire order.
struct ipv4_prefix_key {
    __u32 prefix_length;
    __be32 address;
};
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 4096);
    __type(key, struct ipv4_prefix_key);
    __type(value, __u8);
} protected_ip4 SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 4096);
    __type(key, struct ipv6_pdr_key);
    __type(value, __u8);
} protected_ip6 SEC(".maps");

#define ROLE_N3 1
#define ROLE_N6 2
#define ROLE_N9 4
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} interface_roles SEC(".maps");

// A tunnel sent to a local address re-enters slot 0 with the original ingress.
// Set only just before that tail call, on the same CPU, and consumed on entry.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} local_reentry SEC(".maps");

static __always_inline void mark_local_reentry(__u8 value) {
    __u32 key = 0;
    __u8 *flag = bpf_map_lookup_elem(&local_reentry, &key);
    if (flag) *flag = value;
}

static __always_inline __u8 take_local_reentry(void) {
    __u32 key = 0;
    __u8 *flag = bpf_map_lookup_elem(&local_reentry, &key);
    if (!flag) return 0;
    __u8 value = *flag;
    *flag = 0;
    return value;
}

static __always_inline int ingress_roles(const struct packet_context *ctx) {
    if (!global_config.roles_configured) return ROLE_N3 | ROLE_N6 | ROLE_N9;
    if (ctx->local_reentry) return ROLE_N3 | ROLE_N9;
    __u32 index = ctx->xdp_ctx->ingress_ifindex;
    const __u8 *mask = bpf_map_lookup_elem(&interface_roles, &index);
    return mask ? *mask : 0;
}

enum ingress_drop_reason { SPOOFED_SOURCE, PROTECTED_PREFIX, INTERFACE_ROLE };

static __always_inline int ingress_drop(enum ingress_drop_reason reason) {
    __u32 key = 0;
    struct route_stat *stats = bpf_map_lookup_elem(&upf_route_stat, &key);
    if (stats) {
        if (reason == SPOOFED_SOURCE) stats->spoofed_source_drops++;
        if (reason == PROTECTED_PREFIX) stats->protected_prefix_drops++;
        if (reason == INTERFACE_ROLE) stats->interface_role_drops++;
    }
    return XDP_DROP;
}

// Keep LPM keys outside the forwarding frame on Linux 5.15. Only the
// existing local IPv4 echo responder can consume a protected destination.
static __noinline int protected_destination(struct packet_context *ctx) {
    if (ctx->ip4) {
        struct ipv4_prefix_key key = {.prefix_length=32, .address=ctx->ip4->daddr};
        return bpf_map_lookup_elem(&protected_ip4, &key) != 0;
    }
    if (!ctx->ip6) return 1;
    struct ipv6_pdr_key key = {.prefix_length=128};
    __builtin_memcpy(key.address, &ctx->ip6->daddr, 16);
    return bpf_map_lookup_elem(&protected_ip6, &key) != 0;
}

// BCP 38 (RFC 2827 §3) and BCP 84 (RFC 3704 §2.1). Test the selected PDR, including
// the single-entry fast path. Without any assignment there is no allowlist.
// The packet cursor still points at the T-PDU. A relay may have no IP payload.
static __noinline int source_mismatch(struct packet_context *ctx, const struct pdr_entry *entry) {
    int assigned = entry->assigned_ip4_present || entry->assigned_ip6_present;
    const struct iphdr *v4 = (const void *)ctx->data;
    if ((const char *)(v4 + 1) > ctx->data_end) return assigned;
    if (v4->version == 4) return assigned && !match_assigned(entry, 1, v4->saddr);
    const struct ipv6hdr *v6 = (const void *)ctx->data;
    if ((const char *)(v6 + 1) > ctx->data_end || v6->version != 6) return assigned;
    __u128 src;
    __builtin_memcpy(&src, &v6->saddr, 16);
    // RFC 4291 §§2.5.2, 2.5.6, 2.7 and RFC 7346 §2. Keep these sources
    // on-link even without an assignment. Allow RS and ND before allocation
    // (RFC 4861 §§4.1, 4.3 and RFC 4862 §5.4.2). PDI predicates still apply.
    if (!src || (bpf_ntohs(v6->saddr.s6_addr16[0]) & 0xffc0) == 0xfe80) {
        __u16 dst = bpf_ntohs(v6->daddr.s6_addr16[0]);
        return (dst & 0xffc0) != 0xfe80 && dst != 0xff02;
    }
    return assigned && !match_assigned(entry, 2, src);
}
