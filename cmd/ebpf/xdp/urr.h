// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
#pragma once

#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>

#include "xdp/utils/trace.h"
#include "xdp/sizing.h"

struct urr_info {
    __u64 ul;
    __u64 dl;
};

/* Shared with Go. XDP adds to each aligned counter independently. */
_Static_assert(sizeof(struct urr_info) == 16 && __alignof__(struct urr_info) == 8,
               "URR counter ABI");
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __type(key, __u32);
    __type(value, struct urr_info);
    __uint(max_entries, URR_MAP_SIZE);
} urr_map SEC(".maps");


static __always_inline void update_urr(__u32 urr_id, __u64 uplink_bytes, __u64 downlink_bytes)
{
    if(urr_id == 0) // URRID = 0 means URRID is not set
        return;

    struct urr_info *urr = bpf_map_lookup_elem(&urr_map, &urr_id);  
    if (urr) {
        __sync_fetch_and_add(&urr->ul, uplink_bytes);
        __sync_fetch_and_add(&urr->dl, downlink_bytes);
        upf_printk("upf: urr:%u uplink:%u downlink:%u", urr_id, urr->ul, urr->dl);    
    }
}
