// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
#pragma once

#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/types.h>

#ifndef __packed
# define __packed		__attribute__((packed))
#endif

/* The IPv6 pseudo-header */
struct ipv6_pseudo_header {
    union {
        struct header {
            struct in6_addr src_ip;
            struct in6_addr dst_ip;
            __be32 length;
            __u8 zero[3];
            __u8 next_header;
        } __packed fields;
        __u16 words[20];
    };
};

static __always_inline __u16 csum_fold_helper(__u64 csum) {
	#pragma unroll
    for (int i = 0; i < 4; i++) {
            csum = (csum & 0xffff) + (csum >> 16);
    }

    return ~csum;
}

static __always_inline __u64 ipv4_csum(void *data_start, __u32 data_size) {
    __u64 csum = bpf_csum_diff(0, 0, data_start, data_size, 0);
    return csum_fold_helper(csum);
}

static __always_inline __u64 icmp6_csum(struct ipv6hdr *ip6, __u8 icmp6_code, __u8 icmp6_type, void *data_start, __u32 data_size) {
    /* Calculate the unfolded checksum of the ICMPv6 sample */
	__u64 csum = bpf_csum_diff(0, 0, data_start, data_size, 0);

	/* Fill pseudo header */
    struct ipv6_pseudo_header pseudo_header = {0};
	__builtin_memcpy(&pseudo_header.fields.src_ip, &ip6->saddr, sizeof(struct in6_addr));
	__builtin_memcpy(&pseudo_header.fields.dst_ip, &ip6->daddr, sizeof(struct in6_addr));
	pseudo_header.fields.length = bpf_htonl(data_size);
	pseudo_header.fields.next_header = IPPROTO_ICMPV6;

	#pragma unroll
	for (int i = 0; i < (int)(sizeof(pseudo_header.words) / sizeof(__u16)); i++)
		csum += pseudo_header.words[i];

    return csum_fold_helper(csum);
}

static __always_inline void ipv4_csum_replace(__u16 *sum, __u16 old, __u16 new)
{
	__u16 csum = ~*sum;
	csum += ~old;
	csum += csum < (__u16)~old;
	csum += new;
	csum += csum < (__u16)new;
	*sum = ~csum;
}

// RFC 791 section 3.1 and RFC 1071 section 1: include every IHL word.
static __always_inline __u16 ipv4_header_checksum(struct iphdr *ip, const char *end) {
    __u32 sum = 0;
    __u32 length = ip->ihl * 4;
    for (int i=0; i<30; i++) {
        if (i * 2 >= length) break;
        __u16 *word = (void *)ip + i * 2;
        if ((const char *)(word+1) > end) return 0;
        sum += *word;
    }
    return csum_fold_helper(sum);
}

// RFC 8200 §8.1. IPv6 UDP covers both addresses, UDP length, protocol
// and the whole UDP datagram. Bounded chunks work with the 5.15 helper's
// scratch limit. A trailing partial word is zero-padded only for the sum.
// Verify the full chunks independently of the final partial chunk.
__noinline int udp6_chunks(struct xdp_md *xdp, __u32 offset, __u32 chunks) {
    char *data = (void *)(long)xdp->data;
    const char *end = (void *)(long)xdp->data_end;
    data += offset & 0x7fff;
    __u64 sum = 0;
    for (int i=0; i<127; i++) {
        if (i >= chunks) break;
        if (data+256 > end) return -1;
        sum += bpf_csum_diff(0, 0, (void *)data, 256, 0);
        data += 256;
    }
    return (__u16)~csum_fold_helper(sum);
}

__noinline int gtp_udp6_checksum(struct xdp_md *xdp, __u32 offset) {
    char *base = (void *)(long)xdp->data;
    const char *end = (void *)(long)xdp->data_end;
    struct ipv6hdr *ip = (void *)(base + ETH_HLEN);
    if ((const char *)(ip+1) > end || offset < ETH_HLEN+40 || offset > 32767) return -1;
    __u64 bounded = offset;
    asm volatile("" : "+r"(bounded));
    struct udphdr *udp = (void *)(base + (bounded & 0x7fff));
    if ((const char *)(udp+1) > end) return -1;
    __u64 length = bpf_ntohs(udp->len);
    // Linux 5.15 needs an explicit unsigned bound after BPF_END.
    asm volatile("" : "+r"(length));
    length &= 0xffff;
    if (length < sizeof(*udp) || (char *)udp+length > end) return -1;
    __u64 sum = bpf_csum_diff(0, 0, (void *)&ip->saddr, 32, 0);
    sum += (__u32)udp->len + bpf_htons(IPPROTO_UDP);
    if (length >= 256) {
        int chunks = udp6_chunks(xdp, offset, length >> 8);
        if (chunks < 0) return -1;
        sum += chunks;
    }
    __u64 cursor = offset + (length & 0xff00);
    if (cursor > 32767) return -1;
    asm volatile("" : "+r"(cursor));
    char *data = base + (cursor & 0x7fff);
    #pragma unroll
    for (int n=128; n>=4; n>>=1) {
        if (length & n) {
            if (data+n > end) return -1;
            sum += bpf_csum_diff(0, 0, (void *)data, n, 0);
            data += n;
        }
    }
    __u32 tail = 0;
    for (int i=0; i<3; i++) {
        if (i >= (length & 3)) break;
        if (data+i+1 > end) return -1;
        ((__u8 *)&tail)[i] = data[i];
    }
    return csum_fold_helper(sum + tail);
}
