// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
#pragma once

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include "xdp/utils/gtpu.h"

/* Header cursor to keep track of current parsing position */
struct pdr;
struct packet_context {
    const struct pdr *return_pdr;
    __u8 return_nr_flag;
    __u8 pdr_matched_key;
    __u8 continuation; // existing dispatcher: 0 local, 2 processing, 3 admission
    __u8 buffer_deferred;
    __u32 pdr_id; // uses the existing pointer-alignment padding
    char *data;
    const char *data_end;
    struct upf_counters *counters;
    struct n3_n6_counters *n3_n6_counter;
    struct xdp_md *xdp_ctx;
    struct ethhdr *eth;
    struct iphdr *ip4;
    struct ipv6hdr *ip6;
    struct udphdr *udp;
    struct tcphdr *tcp;
    struct gtpuhdr *gtp;
    const char *ip_end;
    __u16 gtp_header_length;
    __u8 psc_present;
    __u8 source_mismatch;
    __u32 tpdu_length;
    __u8 qfi;
    __u8 qfi_present;
    __u8 unknown_extensions;
    __u8 trace;
    __u8 locally_generated;
    __u8 source_interface;
    __u8 nr_flag;
    __u8 decapsulated;
    __u16 source_port;
    __u16 destination_port;
    __u8 ports_present;
    __u8 ip_protocol;
    __u8 fragmented;
    __u8 nonfirst_fragment;
    __u8 local_reentry;
    __u8 encapsulated;
};
