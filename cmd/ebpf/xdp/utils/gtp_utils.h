// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
#pragma once

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <linux/icmp.h>

#include "xdp/utils/gtpu.h"
#include "xdp/utils/packet_context.h"
#include "xdp/utils/trace.h"

// Keep one 10 ms deadline per outer source across CPUs. Echo is exempt.
struct gtp_peer {
    __u8 family;
    __u8 address[16];
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct gtp_peer);
    __type(value, __u64);
    __uint(max_entries, 4096);
} gtp_error_budget SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} gtp_error_total SEC(".maps");

// Varied source addresses each bring a fresh deadline and can evict others from the LRU.
// Bound aggregate replies to 1,000 per second after a burst of 100.
static __always_inline int allow_gtp_total(__u64 now) {
    __u32 key = 0;
    __u64 *next = bpf_map_lookup_elem(&gtp_error_total, &key);
    if (!next) return 0;
    __u64 before = *next;
    __u64 start = before > now ? before : now;
    return start - now < 100000000ULL &&
        __sync_val_compare_and_swap(next, before, start + 1000000ULL) == before;
}

static __always_inline int allow_gtp_error(const struct gtp_peer *key) {
    __u64 now = bpf_ktime_get_ns();
    __u64 deadline = now + 10000000ULL;
    __u64 *next = bpf_map_lookup_elem(&gtp_error_budget, key);
    // Only the first CPU to insert may respond on a cold bucket.
    if (!next)
        return bpf_map_update_elem(&gtp_error_budget, key, &deadline, BPF_NOEXIST) == 0 &&
            allow_gtp_total(now);
    __u64 before = *next;
    return before <= now && __sync_val_compare_and_swap(next, before, deadline) == before &&
        allow_gtp_total(now);
}

// Keep packet pointers local to the verifier frame. The caller reconstructs
// the payload cursor from the checked length after the extension walk.
struct gtp_metadata {
    __u32 gtp_header_length;
    __u32 tpdu_length;
    __u8 qfi;
    __u8 qfi_present;
    __u8 psc_present;
    __u8 unknown_extensions;
};

// TS 29.281 V19.2.0 clauses 5.1 and 5.2.1.
__noinline int inspect_gtp(struct xdp_md *xdp, __u32 offset, struct gtp_metadata *result) {
    if (!result || offset > 32767) return -1;
    char *data = (void *)(long)xdp->data;
    const char *data_end = (void *)(long)xdp->data_end;
    __u64 bounded = offset;
    asm volatile("" : "+r"(bounded));
    bounded &= 0x7fff;
    if (bounded > ETH_HLEN + 16424) return -1;
    struct udphdr *udp = (void *)(data + bounded);
    struct gtpuhdr *gtp = (void *)(udp+1);
    if ((const char *)(gtp+1) > data_end) return -1;
    __u32 length = bounded_wire_length(gtp->message_length);
    __u32 udp_length = bounded_wire_length(udp->len);
    if (gtp->version != 1 || !gtp->pt || udp_length != length + 16 ||
        (const char *)(gtp + 1) + length > data_end)
        return -1;
    const char *end = (const char *)(gtp + 1) + length;
    char *cursor = (char *)(gtp + 1);
    __u8 next = 0;
    if (gtp->e || gtp->s || gtp->pn) {
        struct gtp_hdr_ext *opt = (void *)cursor;
        if ((const char *)(opt + 1) > data_end || (const char *)(opt + 1) > end)
            return -1;
        if (gtp->e) next = opt->next_ext;
        cursor += sizeof(*opt);
    }
    // Bound work on hostile chains; longer chains use the control/error path.
    for (int i = 0; i < 16 && next; i++) {
        if (cursor + 4 > data_end || cursor + 4 > end) return -1;
        __u64 span = (__u8)*cursor * 4;
        if (!span) return -1;
        char *after = cursor + span;
        asm volatile("" : "+r"(after));
        if (after > data_end || after > end) return -1;
        if (next == GTPU_EXT_TYPE_PDU_SESSION_CONTAINER) {
            result->psc_present = 1;
            // TS 38.415 V19.2.0 §§5.5.3.1, 5.5.3.3. Only DL and UL
            // session information define a QFI. Skip reserved formats.
            if (((__u8)cursor[1] >> 4) <= PDU_SESSION_CONTAINER_PDU_TYPE_UL_PSU) {
                result->qfi = cursor[2] & 0x3f;
                result->qfi_present = 1;
            }
        } else if (next & 0x80) {
            // TS 29.281 V19.2.0 figure 5.2.1-2: bits 10 require
            // comprehension only at an endpoint; bits 11 at every node.
            result->unknown_extensions |= (next & 0x40) ? 2 : 1;
        } else if (next & 0x40) {
            result->unknown_extensions |= 4;
        }
        next = (__u8)*(after - 1);
        cursor = after;
    }
    if (next) return -1;
    result->gtp_header_length = cursor - (char *)gtp;
    result->tpdu_length = end - cursor;
    if (gtp->message_type == GTPU_G_PDU) {
        // Only IP PDU sessions are supported. Validate the entire T-PDU before
        // policy or accounting; optional GTP words are never subscriber bytes.
        struct packet_context inner = { .data=cursor, .data_end=data_end, .xdp_ctx=xdp };
        if (cursor + 1 > data_end || cursor + 1 > end) return -1;
        __u8 version = (__u8)*cursor >> 4;
        if (version == 4) {
            struct iphdr *ip=(void *)cursor;
            if ((const char *)(ip+1)>data_end || (const char *)(ip+1)>end) return -1;
            // Inner IPv4 fragmentation is outside outer tunnel reassembly.
            if (ip->frag_off & bpf_htons(0x3fff)) return -3;
            if (parse_ip4(&inner) < 0 || inner.ip_end != end) return -1;
            if (parse_l4(ip->protocol,&inner)<0) return -1;
        } else if (version == 6) {
            int protocol=parse_ip6(&inner);
            if (protocol < 0 || inner.ip_end != end) return -1;
            if (parse_l4(protocol,&inner)<0) return -1;
        } else return -1;
    }
    return gtp->message_type;
}

static __noinline int parse_gtp(struct packet_context *ctx) {
    struct gtpuhdr *gtp = (void *)ctx->data;
    if ((const char *)(gtp+1) > ctx->data_end || !ctx->udp) return -1;
    __u32 offset = (char *)ctx->udp - (char *)ctx->eth;
    if (ctx->ip6 && (!ctx->udp->check || gtp_udp6_checksum(ctx->xdp_ctx, offset) != 0)) return -1;
    struct gtp_metadata result = {};
    int type = inspect_gtp(ctx->xdp_ctx, offset, &result);
    if (type < 0) return type;
    __u64 length = result.gtp_header_length;
    asm volatile("" : "+r"(length));
    length &= 0x7fff;
    if (length < sizeof(*gtp) || length > 16332 || ctx->data+length > ctx->data_end) return -1;
    ctx->gtp = gtp;
    ctx->data += length;
    ctx->gtp_header_length = length;
    ctx->tpdu_length = result.tpdu_length & 0xffff;
    ctx->qfi = result.qfi;
    ctx->qfi_present = result.qfi_present;
    ctx->psc_present = result.psc_present;
    ctx->unknown_extensions = result.unknown_extensions;
    return type;
}

// TS 29.281 V19.2.0 clauses 7.2.2, 7.2.3, 7.3.1 and 8.2-8.5:
// construct mandatory control IEs independently of request data and padding.
static __noinline enum xdp_action reply_gtp_control(struct packet_context *ctx, __u8 type) {
    if (!ctx->ip4 || !ctx->udp || !ctx->gtp) return XDP_ABORTED;
    __u32 ihl=ctx->ip4->ihl*4;
    __u32 original_teid=ctx->gtp->teid;
    __u32 original_destination=ctx->ip4->daddr;
    __u16 sequence=0;
    if (type==GTPU_ECHO_RESPONSE) {
        struct gtp_hdr_ext *request_opt=(void *)(ctx->gtp+1);
        if (!ctx->gtp->s || (const char *)(request_opt+1)>ctx->data_end) return XDP_DROP;
        sequence=request_opt->sqn;
    } else {
        struct gtp_peer peer = {.family = 4};
        __builtin_memcpy(peer.address, &ctx->ip4->saddr, 4);
        if (!allow_gtp_error(&peer)) return XDP_DROP;
    }
    __u32 size=14;
    if (type==GTPU_ERROR_INDICATION) size=24;
    else if (type==GTPU_SUPPORTED_EXTENSION_HEADERS_NOTIFICATION) size=16;
    __s32 target=sizeof(struct ethhdr)+ihl+sizeof(struct udphdr)+size;
    __s32 current=(void *)(long)ctx->xdp_ctx->data_end-(void *)(long)ctx->xdp_ctx->data;
    asm volatile("" : "+r"(current));
    if (bpf_xdp_adjust_tail(ctx->xdp_ctx,target-current)) return XDP_ABORTED;
    char *data=(void *)(long)ctx->xdp_ctx->data;
    const char *end=(void *)(long)ctx->xdp_ctx->data_end;
    struct ethhdr *eth=(void *)data;
    struct iphdr *ip=(void *)(eth+1);
    if ((const char *)(ip+1)>end || ihl<20 || ihl>60) return XDP_ABORTED;
    struct udphdr *udp=(void *)ip+ihl;
    if ((const char *)(udp+1)>end) return XDP_ABORTED;
    struct gtpuhdr *gtp=(void *)(udp+1);
    if ((const char *)gtp+14>end) return XDP_ABORTED;
    swap_mac(eth);swap_ip(ip);swap_port(udp);
    // TS 29.281 V19.2.0 clauses 4.4.2.2, 4.4.2.4 and 4.4.2.5:
    // only Echo Response returns to the request's source port. Diagnostic
    // indications target the registered GTP-U port even for an ephemeral sender.
    if (type != GTPU_ECHO_RESPONSE) udp->dest=bpf_htons(GTP_UDP_PORT);
    ip->ttl=64;ip->tot_len=bpf_htons(ihl+sizeof(*udp)+size);
    ip->check=0;ip->check=ipv4_header_checksum(ip,end);
    udp->len=bpf_htons(sizeof(*udp)+size);
    *(__u8 *)gtp=0x32;
    gtp->message_type=type;gtp->message_length=bpf_htons(size-8);gtp->teid=0;
    struct gtp_hdr_ext *opt=(void *)(gtp+1);
    opt->sqn=sequence;opt->npdu=0;opt->next_ext=0;
    __u8 *ie=(void *)(opt+1);
    if (type==GTPU_ERROR_INDICATION) {
        if ((const char *)gtp+24>end) return XDP_ABORTED;
        ie[0]=16;
        __builtin_memcpy(ie+1,&original_teid,4);
        ie[5]=133;ie[6]=0;ie[7]=4;
        __builtin_memcpy(ie+8,&original_destination,4);
    } else if (type==GTPU_SUPPORTED_EXTENSION_HEADERS_NOTIFICATION) {
        if ((const char *)gtp+16>end) return XDP_ABORTED;
        ie[0]=141;ie[1]=0;ie[2]=1;ie[3]=GTPU_EXT_TYPE_PDU_SESSION_CONTAINER;
    } else { ie[0]=14;ie[1]=0; }
    context_set_ip4(ctx,data,end,eth,ip,udp,gtp);
    return XDP_TX;
}

// TS 29.281 V19.2.0 §§4.4.2.4, 7.3.1 and 8.5. Emit a fresh header
// without copying extension headers or padding from the triggering G-PDU.
static __noinline enum xdp_action reply_gtp_error6(struct packet_context *ctx) {
    if (!ctx->ip6 || !ctx->gtp) return XDP_DROP;
    struct gtp_peer peer = {.family = 6};
    __builtin_memcpy(peer.address, &ctx->ip6->saddr, 16);
    if (!allow_gtp_error(&peer)) return XDP_DROP;
    __u32 teid = ctx->gtp->teid;
    struct xdp_md *xdp = ctx->xdp_ctx;
    const int size = ETH_HLEN + sizeof(struct ipv6hdr) + sizeof(struct udphdr) + 36;
    __s32 current = xdp->data_end - xdp->data;
    if (bpf_xdp_adjust_tail(xdp, size - current)) return XDP_ABORTED;
    char *data = (void *)(long)xdp->data;
    const char *end = (void *)(long)xdp->data_end;
    if (data + size > end) return XDP_ABORTED;
    struct ethhdr *eth = (void *)data;
    struct ipv6hdr *ip = (void *)(eth + 1);
    struct udphdr *udp = (void *)(ip + 1);
    __u8 *gtp = (void *)(udp + 1);
    swap_mac(eth);
    ip->saddr = ip->daddr;
    __builtin_memcpy(&ip->daddr, peer.address, 16);
    *(__be32 *)ip = bpf_htonl(6U << 28);
    ip->hop_limit = 64;
    ip->nexthdr = IPPROTO_UDP;
    ip->payload_len = bpf_htons(sizeof(*udp) + 36);
    udp->len = ip->payload_len;
    udp->source = udp->dest = bpf_htons(GTP_UDP_PORT);
    udp->check = 0;
    __builtin_memset(gtp, 0, 36);
    gtp[0] = 0x32;
    gtp[1] = GTPU_ERROR_INDICATION;
    gtp[3] = 28;
    gtp[12] = 16;
    __builtin_memcpy(gtp + 13, &teid, 4);
    gtp[17] = 133;
    gtp[19] = 16;
    __builtin_memcpy(gtp + 20, &ip->saddr, 16);
    // RFC 8200 §8.1 requires a nonzero UDP checksum.
    int sum = gtp_udp6_checksum(xdp, ETH_HLEN + sizeof(*ip));
    if (sum < 0) return XDP_ABORTED;
    udp->check = sum ? sum : 0xffff;
    context_set_ip4(ctx, data, end, eth, 0, udp, (void *)gtp);
    ctx->ip6 = ip;
    return XDP_TX;
}

static __always_inline int guess_eth_protocol(const char *data) {
    const __u8 ip_version = (*(const __u8 *)data) >> 4;
    switch (ip_version) {
        case 6: {
            return ETH_P_IPV6_BE;
        }
        case 4: {
            return ETH_P_IP_BE;
        }
        default:
            /* do nothing with non-ip packets */
            upf_printk("upf: can't process non-IP packet: %d", ip_version);
            return -1;
    }
}

static __always_inline long remove_gtp_header(struct packet_context *ctx) {
    if (!ctx->gtp) {
        upf_printk("upf: remove_gtp_header: not a gtp packet");
        return -1;
    }

    __u64 gtp_encap_size = ctx->data - (char *)(ctx->eth+1);
    asm volatile("" : "+r"(gtp_encap_size));
    if (gtp_encap_size < 36 || gtp_encap_size > 32767) return -1;

    char *data = (char *)(long)ctx->xdp_ctx->data;
    const char *data_end = (const char *)(long)ctx->xdp_ctx->data_end;
    struct ethhdr *eth = (struct ethhdr *)data;
    if ((const char *)(eth + 1) > data_end) {
        upf_printk("upf: remove_gtp_header: can't parse eth");
        return -1;
    }

    data += gtp_encap_size;
    struct ethhdr *new_eth = (struct ethhdr *)data;
    if ((const char *)(new_eth + 1) > data_end) {
        upf_printk("upf: remove_gtp_header: can't set new eth");
        return -1;
    }

    data += sizeof(*new_eth);
    if (data + 1 > data_end)
        return -1;

    const int eth_proto = guess_eth_protocol(data);

    if (eth_proto == -1)
        return -1;

    __builtin_memcpy(new_eth, eth, sizeof(*new_eth));

    new_eth->h_proto = eth_proto;

    long result = bpf_xdp_adjust_head(ctx->xdp_ctx, gtp_encap_size);
    if (result)
        return result;

    /* Update packet pointers */
    data = (char *)(long)ctx->xdp_ctx->data;
    data_end = (const char *)(long)ctx->xdp_ctx->data_end;
    ctx->decapsulated = 1;
    return context_reinit(ctx, data, data_end);
}

static __always_inline void fill_ip_header(struct iphdr *ip, int saddr, int daddr, __u8 tos, int tot_len) {
    ip->version = 4;
    ip->ihl = 5; /* No options */
    ip->tos = tos;
    ip->tot_len = bpf_htons(tot_len);
    ip->id = 0;            /* No fragmentation */
    ip->frag_off = 0x0040; /* Don't fragment; Fragment offset = 0 */
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->check = 0;
    ip->saddr = saddr;
    ip->daddr = daddr;
}

static __always_inline void fill_udp_header(struct udphdr *udp, int port, int len) {
    udp->source = bpf_htons(port);
    udp->dest = udp->source;
    udp->len = bpf_htons(len);
    udp->check = 0;
}

// TS 29.281 V19.2.0 clauses 4.4.2.0 and 4.4.2.6: select a stable
// dynamic source port per outgoing tunnel, including generated End Markers.
static __always_inline __u16 gtp_tunnel_source_port(__u32 teid) {
    return bpf_htons(49152U | (teid & 0x3fffU));
}

static __always_inline void fill_gtp_header(struct gtpuhdr *gtp, int extention, int teid, int len) {
    *(__u8 *)gtp = GTP_FLAGS;
    gtp->e = extention;
    gtp->message_type = GTPU_G_PDU;
    gtp->message_length = bpf_htons(len);
    gtp->teid = bpf_htonl(teid);
}

static __always_inline void fill_gtp_ext_header(struct gtp_hdr_ext *gtp_ext) {
    gtp_ext->sqn = 0;
    gtp_ext->npdu = 0;
    gtp_ext->next_ext = GTPU_EXT_TYPE_PDU_SESSION_CONTAINER;
}

static __always_inline void fill_gtp_ext_header_psc(struct gtp_hdr_ext_pdu_session_container *gtp_ext, int qfi, int pdu_type) {
    gtp_ext->length = 1;
    gtp_ext->pdu_type = pdu_type;
    gtp_ext->spare1 = 0;
    gtp_ext->spare2 = 0;
    gtp_ext->rqi = (qfi >> 6) & 1;
    gtp_ext->qfi = qfi & 0x3f;
    gtp_ext->next_ext = 0;
}

#define OHC_GTP_IP (OHC_GTP_U_UDP_IPv4 | OHC_GTP_U_UDP_IPv6)

// Allocate a new IP header and optionally UDP/GTP. On a relay between
// address families the UDP datagram stays in place, including its options.
static __always_inline int prepare_tunnel_header(struct packet_context *ctx, int ipv6,
                                                int shift, __u32 udp_len, __u8 ttl) {
    if (udp_len > 65535 || (!ipv6 && udp_len > 65515)) return -1;
    struct ethhdr original = *ctx->eth;
    if (bpf_xdp_adjust_head(ctx->xdp_ctx, shift)) return -1;
    char *data = (void *)(long)ctx->xdp_ctx->data;
    const char *end = (void *)(long)ctx->xdp_ctx->data_end;
    struct ethhdr *eth = (void *)data;
    if ((const char *)(eth+1) > end) return -1;
    *eth = original;
    eth->h_proto = ipv6 ? bpf_htons(ETH_P_IPV6) : bpf_htons(ETH_P_IP);
    struct udphdr *udp;
    ctx->ip4 = 0;
    ctx->ip6 = 0;
    if (ipv6) {
        struct ipv6hdr *ip = (void *)(eth+1);
        if ((const char *)(ip+1) > end) return -1;
        __builtin_memset(ip, 0, sizeof(*ip));
        ip->version = 6;
        ip->hop_limit = ttl;
        ip->nexthdr = IPPROTO_UDP;
        ip->payload_len = bpf_htons(udp_len);
        ctx->ip6 = ip;
        udp = (void *)(ip+1);
    } else {
        struct iphdr *ip = (void *)(eth+1);
        if ((const char *)(ip+1) > end) return -1;
        fill_ip_header(ip, 0, 0, 0, udp_len + sizeof(*ip));
        ip->ttl = ttl;
        ctx->ip4 = ip;
        udp = (void *)(ip+1);
    }
    struct gtpuhdr *gtp = (void *)(udp+1);
    if ((const char *)(gtp+1) > end) return -1;
    ctx->data = data;
    ctx->data_end = end;
    ctx->eth = eth;
    ctx->udp = udp;
    ctx->gtp = gtp;
    return 0;
}

// Check IPv4 options in a separate verifier frame. The outer header
// always starts after the Ethernet header, including after a head shift.
__noinline int tunnel_ipv4_checksum(struct xdp_md *xdp) {
    struct iphdr *ip = (void *)((long)xdp->data + ETH_HLEN);
    const char *end = (void *)(long)xdp->data_end;
    if ((const char *)(ip+1) > end) return -1;
    return ipv4_header_checksum(ip, end);
}

// Complete both new and relayed headers after any GTP extension changes.
static __always_inline int update_gtp_tunnel(struct packet_context *ctx, const struct far_info *far,
                                            __u8 traffic_class, int n3) {
    ctx->gtp->teid = bpf_htonl(far->teid);
    ctx->udp->source = gtp_tunnel_source_port(far->teid);
    ctx->udp->check = 0;
    ctx->decapsulated = 0;
    if (ctx->ip4) {
        ctx->ip4->saddr = n3 ? global_config.n3_ipv4_address : global_config.n9_ipv4_address;
        ctx->ip4->daddr = far->remoteip;
        ctx->ip4->tos = traffic_class;
        ctx->ip4->check = 0;
        ctx->ip4->check = tunnel_ipv4_checksum(ctx->xdp_ctx);
    } else {
        if (!ctx->ip6) return -1;
        const __u8 *src = n3 ? global_config.n3_ipv6_address : global_config.n9_ipv6_address;
        __builtin_memcpy(&ctx->ip6->saddr, src, 16);
        __builtin_memcpy(&ctx->ip6->daddr, far->remoteip6, 16);
        update_tos_ipv6(ctx->ip6, traffic_class);
        int sum = gtp_udp6_checksum(ctx->xdp_ctx, (char *)ctx->udp-(char *)ctx->eth);
        if (sum < 0) return -1;
        ctx->udp->check = sum ? sum : 0xffff;
    }
    return 0;
}

static __always_inline int add_gtp_headers(struct packet_context *ctx, const struct far_info *far, __u16 marking) {
    if (!(far->outer_header_creation & OHC_GTP_IP)) return -1;
    __u8 tc = tunnel_class(far, ENCAPSULATE, marking, packet_class(ctx), 0);
    int ipv6 = far->outer_header_creation == OHC_GTP_U_UDP_IPv6;
    int ext = ctx->nr_flag && (marking & MARK_QFI_PRESENT);
    __u32 inner;
    if (ctx->ip4) inner = bounded_wire_length(ctx->ip4->tot_len);
    else if (ctx->ip6) inner = bounded_wire_length(ctx->ip6->payload_len) + sizeof(struct ipv6hdr);
    else return -1;
    __u32 extra = ext ? sizeof(struct gtp_hdr_ext) + sizeof(struct gtp_hdr_ext_pdu_session_container) : 0;
    __u32 headers = sizeof(struct udphdr) + sizeof(struct gtpuhdr) + extra;
    int shift = headers + (ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr));
    if (prepare_tunnel_header(ctx, ipv6, -shift, inner + headers, 64)) return -1;
    fill_udp_header(ctx->udp, GTP_UDP_PORT, inner + headers);
    fill_gtp_header(ctx->gtp, ext, far->teid, inner + extra);
    if (ext) {
        struct gtp_hdr_ext *opt = (void *)(ctx->gtp+1);
        struct gtp_hdr_ext_pdu_session_container *psc = (void *)(opt+1);
        if ((const char *)(psc+1) > ctx->data_end) return -1;
        fill_gtp_ext_header(opt);
        fill_gtp_ext_header_psc(psc, marking & 0x7f, PDU_SESSION_CONTAINER_PDU_TYPE_DL_PSU);
    }
    return update_gtp_tunnel(ctx, far, tc, 1);
}
