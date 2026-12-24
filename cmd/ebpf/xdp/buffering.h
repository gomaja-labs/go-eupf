// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors
#pragma once

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define BUFFER_FRAME_SIZE 2048
#define BUFFER_DIRECT 8
// Internal action bit; the PFCP validator never accepts it from the peer.
#define FAR_BUFFER_RELEASE 0x80
#define BUFFER_HOLD 1
#define BUFFER_DRAIN 2
#define BUFFER_FORWARD 3
#define BUFFER_DISCARD 4

// Immutable slot identity retires with its FAR version after producer grace.
struct buffer_binding { __u64 session_id,cookie; __u32 lane,reserved; };
struct {
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(map_flags,BPF_F_NO_PREALLOC|BPF_F_RDONLY_PROG);
    __uint(max_entries,FAR_MAP_SIZE);
    __type(key,__u32);
    __type(value,struct buffer_binding);
} buffer_bindings SEC(".maps");

// return_pdr already identifies the selected entry on the base path. Resolve
// its ID only after entering BUFF; generated router replies carry a scalar ID.
static __always_inline __u32 buffer_pdr_id(struct packet_context *ctx) {
    if (ctx->buffer_deferred || (ctx->locally_generated && ctx->ip6)) return ctx->pdr_id;
    if (!ctx->return_pdr) return ~0U;
    const struct pdr_entry *entry=(void *)((const char *)ctx->return_pdr-__builtin_offsetof(struct pdr_entry,return_pdr));
    return entry->pdr_id;
}

struct buffer_far {
    __u64 cookie;
    __u64 produced;
    __u64 completed;
    __u32 mode;
    __u32 ready;
    __u32 preparing;
    __u32 reserved;
    __u32 uses_bar;
    __u32 downlink;
    __u64 notices;
    __u32 absent_notice;
    __u32 absent_seen;
    __u64 seen;
    __u64 notice_time[65];
    __u16 notice_pdr[65];
    __u8 notice_dscp[65];
    __u8 reserved_pdr[5];
};

static __always_inline void buffer_maybe_forward(struct buffer_far *far) {
    if (far->mode==BUFFER_DRAIN && far->ready && !far->preparing && far->produced==far->completed)
        far->mode=BUFFER_FORWARD;
}

// One lock shares the BAR packet bound across all FARs/QoS flows of a session.
// TS 29.244 V20.2.0 clauses 5.2.4.1 and 8.2.30.
struct buffer_anchor {
    struct bpf_spin_lock lock;
    __u32 outstanding;
    __u32 limit;
    __u32 bar_outstanding;
    __u32 bar_limit;
    __u32 bar_dl_outstanding;
    __u32 bar_dl_limit;
    __u32 reserved;
    __u64 bar_until_ns;
    __u64 overflow;
    __u64 canceled;
};
struct buffer_key { __u64 session_id; __u32 lane; __u32 reserved; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 2048);
    __type(key, struct buffer_key);
    __type(value, struct buffer_far);
} buffer_states SEC(".maps");
// Durable wakeups are distinct from the lossy payload ring. Userspace deletes
// a wakeup before consuming the session's pending notices, so a racing producer
// either joins that consumption or leaves another wakeup behind.
struct {
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(map_flags,BPF_F_NO_PREALLOC);
    __uint(max_entries,65535);
    __type(key,__u64);
    __type(value,__u32);
} buffer_notice_ready SEC(".maps");
struct buffer_pool {
    struct bpf_spin_lock lock;
    __u32 outstanding;
    __u32 limit;
    __u32 reserved;
    __u64 dropped;
    __u64 canceled;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct buffer_pool);
} buffer_pool SEC(".maps");
// Storage failures are overflow; a superseded cookie/mode is cancellation.
// Count an admission failure once, outside the anchor's critical section.
static __always_inline void buffer_count_drop(struct buffer_pool *pool, struct buffer_anchor *anchor, int canceled) {
    bpf_spin_lock(&pool->lock);
    pool->dropped++;
    if (canceled) pool->canceled++;
    bpf_spin_unlock(&pool->lock);
    if (canceled) __sync_fetch_and_add(&anchor->canceled,1);
    else __sync_fetch_and_add(&anchor->overflow,1);
}
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65535);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, struct buffer_anchor);
} buffer_anchors SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} buffer_events SEC(".maps");

struct buffer_record {
    __u64 session_id;
    __u64 cookie;
    __u64 sequence;
    __u64 received_ns;
    __u32 lane;
    __u32 pdr_id;
    __u32 length;
    __u32 ingress_ifindex;
    __u16 marking;
    __u8 kind;
    __u8 nr;
    __u8 source_interface;
    __u8 outer_removal;
    __u8 outer_removal_present;
    __u8 extension_deletion;
    __u8 qfi;
    __u8 qfi_present;
    __u8 ppi;
    __u8 notify;
    __u8 downlink, source_mismatch, reserved[2];
    __u8 packet[BUFFER_FRAME_SIZE];
};

// Shared with parseBufferRecord and bufferRenderInput.
_Static_assert(__builtin_offsetof(struct buffer_record, downlink) == 60, "buffer direction offset");
_Static_assert(__builtin_offsetof(struct buffer_record, source_mismatch) == 61, "source verdict offset");
_Static_assert(__builtin_offsetof(struct buffer_record, packet) == 64, "buffer frame offset");

struct buffer_command {
    __u64 session_id,cookie,sequence;
    __u32 lane,operation,mode,ready,limit,outstanding;
    __u64 produced,completed;
    __u32 bar_limit,bar_dl_limit,bar_outstanding,bar_dl_outstanding,uses_bar,downlink;
    __u64 bar_until_ns;
};

// Used only by a notification-period journal reset/undo. Counters and packet
// ownership remain in the original lane. TS 29.244 V20.2.0 clause 5.2.3.1.
struct buffer_notice_snapshot {
    __u64 seen,pending;
    __u32 absent_seen,absent_pending;
    __u64 times[65];
    __u16 pdrs[65];
    __u8 dscp[65];
    __u8 reserved[5];
};

static __always_inline void buffer_expire_bar(struct buffer_anchor *anchor, __u64 now) {
    if (anchor->bar_until_ns && now>=anchor->bar_until_ns) {
        anchor->bar_until_ns=0;
        anchor->bar_dl_limit=anchor->limit;
    }
}

// Private test-run control entry; never placed in the attached program array.
#if defined(BUFFER_ADMISSION) || defined(BUFFER_CONTINUATION)
SEC("xdp/upf_buffer_control")
int upf_buffer_control_func(struct xdp_md *ctx) {
    struct buffer_command *command=(void *)(long)ctx->data;
    if ((void *)(command+1)>(void *)(long)ctx->data_end) return XDP_ABORTED;
    __u64 id=command->session_id,cookie=command->cookie,sequence=command->sequence,lane=command->lane;
    __u32 operation=command->operation,mode=command->mode,ready=command->ready,limit=command->limit;
    __u32 bar_limit=command->bar_limit,dl_limit=command->bar_dl_limit;
    __u32 uses_bar=command->uses_bar,downlink=command->downlink;
    __u64 until=command->bar_until_ns;
    if (operation>11 || mode>BUFFER_DISCARD || ready>1 || uses_bar>1 || downlink>1) return XDP_ABORTED;
    struct buffer_notice_snapshot *saved=(void *)(command+1);
    struct buffer_anchor *anchor=bpf_map_lookup_elem(&buffer_anchors,&id);
    struct buffer_key state_key={.session_id=id,.lane=lane};
    struct buffer_far *far=bpf_map_lookup_elem(&buffer_states,&state_key);
    __u32 zero=0;
    struct buffer_pool *pool=bpf_map_lookup_elem(&buffer_pool,&zero);
    if (!anchor || !far || !pool) return XDP_ABORTED;
    int release=0;
    __u64 notice_time=0;
    __u32 notice_pdr=0,notice_index=65,notice_dscp=0;
    __u64 now=bpf_ktime_get_ns();
    int action=XDP_ABORTED;
    bpf_spin_lock(&anchor->lock);
    buffer_expire_bar(anchor,now);
    if (operation==5 && cookie && !far->cookie && mode==BUFFER_HOLD) {
        far->cookie=cookie;far->mode=mode;far->ready=0;
        far->produced=far->completed=0;far->preparing=0;
        far->uses_bar=uses_bar;far->downlink=0;
        action=XDP_DROP;
    } else if (cookie && far->cookie==cookie) {
        if (!operation) {
            if (sequence<=far->completed) action=XDP_DROP;
            else if (sequence==far->completed+1 && sequence<=far->produced && anchor->outstanding &&
                (!downlink || far->downlink) && (!far->uses_bar || (anchor->bar_outstanding && (!downlink || anchor->bar_dl_outstanding)))) {
                far->completed=sequence;anchor->outstanding--;
                if (downlink) far->downlink--;
                if (far->uses_bar) { anchor->bar_outstanding--;if (downlink) anchor->bar_dl_outstanding--; }
                release=1;action=XDP_DROP;
            }
        } else if (operation==1 && (mode==BUFFER_DISCARD ||
            (mode==BUFFER_HOLD && far->mode>=BUFFER_HOLD && far->mode<=BUFFER_FORWARD) ||
            (mode==BUFFER_DRAIN && (far->mode==BUFFER_HOLD || far->mode==BUFFER_DRAIN ||
                (far->mode==BUFFER_FORWARD && ready && far->produced==far->completed))))) {
            far->mode=mode;far->ready=ready;action=XDP_DROP;
        } else if (operation==2) {
            anchor->limit=limit;anchor->bar_limit=bar_limit;anchor->bar_dl_limit=dl_limit;anchor->bar_until_ns=until;
            action=XDP_DROP;
        } else if (operation==3) action=XDP_DROP;
        // Rollback restores controls, never producer/consumer counters.
        else if (operation==4 && mode>=BUFFER_HOLD) {
            far->mode=mode;far->ready=ready;action=XDP_DROP;
        } else if (operation==6 && !far->preparing && !far->downlink && far->produced==far->completed &&
            (far->mode==BUFFER_DISCARD || far->mode==BUFFER_FORWARD)) {
            far->cookie=far->produced=far->completed=0;
            far->mode=far->ready=far->uses_bar=0;
            action=XDP_DROP;
        } else if (operation==7) {
            __u64 count=far->produced-far->completed;
            if (count<=~0U) {
                if (uses_bar && !far->uses_bar) { anchor->bar_outstanding+=count;anchor->bar_dl_outstanding+=far->downlink; }
                else if (!uses_bar && far->uses_bar) { anchor->bar_outstanding-=count;anchor->bar_dl_outstanding-=far->downlink; }
                far->uses_bar=uses_bar;action=XDP_DROP;
            }
        }
        else if (operation==8) {
            if (far->notices) {
#pragma clang loop unroll(disable)
                for (__u32 i=0;i<64;i++) if (far->notices & (1ULL<<i)) { notice_index=i;break; }
            } else if (far->absent_notice) notice_index=64;
            if (notice_index<65) {
                notice_time=far->notice_time[notice_index];
                notice_pdr=far->notice_pdr[notice_index];
                notice_dscp=far->notice_dscp[notice_index];
                if (notice_index<64) far->notices &= ~(1ULL<<notice_index);
                else far->absent_notice=0;
            }
            action=XDP_DROP;
        } else if (operation==9 && sequence<=65) {
            if (sequence<64) { far->notices &= ~(1ULL<<sequence);far->seen &= ~(1ULL<<sequence); }
            else if (sequence==64) { far->absent_notice=far->absent_seen=0; }
            else { far->notices=far->seen=0;far->absent_notice=far->absent_seen=0; }
            action=XDP_DROP;
        } else if (operation==10) {
            // Keep each extended-command check beside its accesses: the
            // minimum 5.15 verifier cannot preserve a conditional range
            // through the shared command dispatch and spin-lock helper.
            if ((void *)(saved+1)<=(void *)(long)ctx->data_end) {
                saved->seen=far->seen;saved->pending=far->notices;
                saved->absent_seen=far->absent_seen;saved->absent_pending=far->absent_notice;
#pragma clang loop unroll(disable)
                for (int i=0;i<65;i++) { saved->times[i]=far->notice_time[i];saved->pdrs[i]=far->notice_pdr[i];saved->dscp[i]=far->notice_dscp[i]; }
                far->notices=far->seen=0;far->absent_notice=far->absent_seen=0;
                action=XDP_DROP;
            }
        } else if (operation==11) {
            if ((void *)(saved+1)<=(void *)(long)ctx->data_end) {
                // Preserve observations that arrived during a rejected instruction.
                // Already-notified old flows keep their old notification status;
                // an unread old notice keeps its original first packet/time.
                far->notices=(far->notices & ~saved->seen) | saved->pending;
                far->seen |= saved->seen;
                if (saved->absent_seen) far->absent_notice=saved->absent_pending;
                far->absent_seen |= saved->absent_seen;
#pragma clang loop unroll(disable)
                for (int i=0;i<65;i++) {
                    if ((i<64 && (saved->pending & (1ULL<<i))) || (i==64 && saved->absent_pending)) {
                        far->notice_time[i]=saved->times[i];far->notice_pdr[i]=saved->pdrs[i];far->notice_dscp[i]=saved->dscp[i];
                    }
                }
                action=XDP_DROP;
            }
        }
        buffer_expire_bar(anchor,now);
        buffer_maybe_forward(far);
        command->sequence=far->preparing;command->mode=far->mode;command->ready=far->ready;
        command->outstanding=anchor->outstanding;command->limit=anchor->limit;
        command->produced=far->produced;command->completed=far->completed;
        command->bar_limit=anchor->bar_limit;command->bar_dl_limit=anchor->bar_dl_limit;
        command->bar_outstanding=anchor->bar_outstanding;command->bar_dl_outstanding=anchor->bar_dl_outstanding;
        command->uses_bar=far->uses_bar;command->downlink=far->downlink;command->bar_until_ns=anchor->bar_until_ns;
    }
    if (operation==8) {
        command->sequence=notice_index<65 ? notice_index+1 : 0;
        command->produced=notice_time;
        command->limit=notice_pdr;
        command->ready=notice_dscp;
    }
    bpf_spin_unlock(&anchor->lock);
    if (release) {
        bpf_spin_lock(&pool->lock);
        if (pool->outstanding) pool->outstanding--;
        bpf_spin_unlock(&pool->lock);
    }
    return action;
}
#endif

// Only BUFF resolves/copies this private request. No packet or map pointer
// crosses the tail-call boundary; the original RCU reader pins rule versions.
struct buffer_request {
    struct pdr pdr,return_pdr;
    __u32 pdr_id;
    __u8 kind,nr,trace,source_interface,locally_generated,return_nr,source_mismatch,reserved;
};
struct {
    __uint(type,BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries,1);
    __type(key,__u32);
    __type(value,struct buffer_request);
} buffer_request SEC(".maps");

// Scalar continuation state is per CPU. An XDP invocation remains on its CPU
// through the tail call; packet/map pointers never cross this boundary.
struct buffer_pending {
    __u64 session_id;
    __u64 cookie;
    __u64 received_ns;
    __u32 lane;
    __u32 pdr_id;
    __u32 ingress_ifindex;
    __u32 dscp;
    __u16 marking;
    __u8 kind;
    __u8 nr;
    __u8 source_interface;
    __u8 outer_removal;
    __u8 outer_removal_present;
    __u8 extension_deletion;
    __u8 qfi;
    __u8 qfi_present;
    __u8 notify;
    __u8 downlink;
    __u8 source_mismatch;
};
struct {
    __uint(type,BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries,1);
    __type(key,__u32);
    __type(value,struct buffer_pending);
} buffer_pending_packet SEC(".maps");
#define UPF_BUFFER_PACKET 13

#if defined(BUFFER_ADMISSION) || defined(BUFFER_CONTINUATION)
static __noinline int buffer_admit(struct packet_context *ctx, const struct pdr *pdr, const struct far_info *far, int marking, int uplink) {
    __u32 slot=pdr->far_id;
    struct buffer_binding *binding=bpf_map_lookup_elem(&buffer_bindings,&slot);
    if (!binding) return XDP_DROP;
    __u64 id=binding->session_id,cookie=binding->cookie;
    __u64 lane=binding->lane;
    __u32 pdr_id=buffer_pdr_id(ctx);
    __u32 key=0;
    if (!id || !cookie) return XDP_DROP;
    struct buffer_anchor *anchor=bpf_map_lookup_elem(&buffer_anchors,&id);
    struct buffer_key state_key={.session_id=id,.lane=lane};
    struct buffer_far *state=bpf_map_lookup_elem(&buffer_states,&state_key);
    if (!anchor || !state) return XDP_DROP;
    struct buffer_pool *pool=bpf_map_lookup_elem(&buffer_pool,&key);
    if (!pool) return XDP_DROP;
    // TS 29.244 V20.2.0 §5.2.3.1 NOTE 4. A marker can follow queued
    // packets in order but has no inner DSCP and must never trigger NOCP.
    int notify = (far->action & FAR_NOCP) && !uplink &&
                 (!ctx->gtp || ctx->gtp->message_type != GTPU_END_MARKER);
    __u32 dscp = 0;
    if (notify) {
        __u32 offset = ctx->gtp ? ctx->data - (char *)ctx->eth : ETH_HLEN;
        if (offset > BUFFER_FRAME_SIZE) return XDP_DROP;
        asm volatile("" : "+r"(offset));
        offset &= 0xfff;
        const __u8 *ip=(void *)((long)ctx->xdp_ctx->data+offset);
        if ((const void *)(ip+2)>(const void *)(long)ctx->xdp_ctx->data_end) return XDP_DROP;
        if ((ip[0]>>4)==4) dscp=ip[1]>>2;
        else if ((ip[0]>>4)==6) dscp=((ip[0]&15)<<2)|(ip[1]>>6);
    }
    int direct=0, eligible=0, notice_ready=0, canceled=1;
    __u64 now=bpf_ktime_get_ns();
    bpf_spin_lock(&anchor->lock);
    if (state->cookie==cookie) {
        buffer_expire_bar(anchor,now);
        buffer_maybe_forward(state);
        direct=state->mode==BUFFER_FORWARD;
        canceled=state->mode!=BUFFER_HOLD && state->mode!=BUFFER_DRAIN;
        // NOCP observes arrival independently of every packet-storage bound.
        // TS 29.244 V20.2.0 clause 5.2.3.1.
        if (notify && pdr_id<=0xffff && state->mode==BUFFER_HOLD) {
            __u32 flow=64;
            if (ctx->nr_flag && ((marking&MARK_QFI_PRESENT) || ctx->qfi_present)) flow=(marking&MARK_QFI_PRESENT) ? marking&0x3f : ctx->qfi&0x3f;
            __u64 bit=1ULL<<(flow&63);
            if ((flow==64 && !state->absent_seen) || (flow<64 && !(state->seen&bit))) {
                state->notice_time[flow]=now;
                state->notice_pdr[flow]=pdr_id;
                state->notice_dscp[flow]=dscp;
                if (flow==64) state->absent_notice=state->absent_seen=1;
                else { state->notices|=bit;state->seen|=bit; }
                notice_ready=1;
            }
        }
        eligible=(state->mode==BUFFER_HOLD || state->mode==BUFFER_DRAIN) && state->preparing!=~0U && anchor->outstanding<anchor->limit &&
            (!state->uses_bar || (anchor->bar_outstanding<anchor->bar_limit && (uplink || anchor->bar_dl_outstanding<anchor->bar_dl_limit)));
        if (eligible) state->preparing++;
    }
    bpf_spin_unlock(&anchor->lock);
    if (notice_ready) { __u32 ready=1;bpf_map_update_elem(&buffer_notice_ready,&id,&ready,BPF_ANY); }
    if (direct) return BUFFER_DIRECT;
    if (!eligible) { buffer_count_drop(pool,anchor,canceled); return XDP_DROP; }
    struct buffer_pending *pending=bpf_map_lookup_elem(&buffer_pending_packet,&key);
    if (!pending) {
        bpf_spin_lock(&anchor->lock);
        if (state->cookie==cookie && state->preparing) { state->preparing--; buffer_maybe_forward(state); }
        bpf_spin_unlock(&anchor->lock);
        buffer_count_drop(pool,anchor,0);
        return XDP_DROP;
    }
    pending->session_id=id;
    pending->cookie=cookie;
    pending->received_ns=now;
    pending->downlink=!uplink;
    pending->lane=lane;
    pending->pdr_id=pdr_id;
    pending->ingress_ifindex=ctx->xdp_ctx->ingress_ifindex;
    pending->marking=marking;
    pending->kind=ctx->gtp ? 3 : ctx->ip6 ? 2 : 1;
    pending->nr=ctx->nr_flag;
    pending->source_interface=ctx->source_interface;
    pending->source_mismatch=ctx->source_mismatch;
    pending->outer_removal=pdr->outer_header_removal;
    pending->outer_removal_present=pdr->outer_header_removal_present;
    pending->extension_deletion=pdr->gtp_extension_header_deletion;
    pending->qfi=(marking&MARK_QFI_PRESENT) ? marking&0x3f : ctx->qfi;
    pending->qfi_present=(marking&MARK_QFI_PRESENT) || ctx->qfi_present;
    pending->notify=notify;
    pending->dscp=dscp;
    return UPF_BUFFER_PACKET;
}

static __always_inline void buffer_prepare_failed(struct buffer_anchor *anchor, struct buffer_far *far, __u64 cookie) {
    bpf_spin_lock(&anchor->lock);
    if (far->cookie==cookie && far->preparing) {
        far->preparing--;
        buffer_maybe_forward(far);
    }
    bpf_spin_unlock(&anchor->lock);
}

// Fixed slots are copied before sequence assignment. Reservation/copy failures
// cannot strand a sequence. No helper runs while the admission lock is held.
// TS 29.244 V20.2.0 clauses 5.2.3.1 and 5.2.4.2.
SEC("xdp/upf_buffer_admission")
int upf_buffer_admission_func(struct xdp_md *ctx) {
    __u32 key=0;
    struct upf_statistic *statistic=bpf_map_lookup_elem(&upf_ext_stat,&key);
    if (statistic) statistic->xdp_actions[XDP_DROP]++;
    struct buffer_pending *pending=bpf_map_lookup_elem(&buffer_pending_packet,&key);
    if (!pending) return XDP_DROP;
    __u64 id=pending->session_id, cookie=pending->cookie;
    __u64 lane=pending->lane;
    if (!id || !cookie) return XDP_DROP;
    struct buffer_anchor *anchor=bpf_map_lookup_elem(&buffer_anchors,&id);
    struct buffer_key state_key={.session_id=id,.lane=lane};
    struct buffer_far *state=bpf_map_lookup_elem(&buffer_states,&state_key);
    struct buffer_pool *pool=bpf_map_lookup_elem(&buffer_pool,&key);
    if (!anchor || !state || !pool) return XDP_DROP;
    __u64 raw_length=(__u64)ctx->data_end-ctx->data;
    if (raw_length<14 || raw_length>BUFFER_FRAME_SIZE) { buffer_count_drop(pool,anchor,0);buffer_prepare_failed(anchor,state,cookie); return XDP_DROP; }
    __u32 length=raw_length;
    asm volatile("" : "+r"(length));
    length &= 0xfff;
    if (length<14 || length>BUFFER_FRAME_SIZE) { buffer_count_drop(pool,anchor,0);buffer_prepare_failed(anchor,state,cookie); return XDP_DROP; }
    int credit=0;
    bpf_spin_lock(&pool->lock);
    if (pool->outstanding<pool->limit) { pool->outstanding++;credit=1; }
    bpf_spin_unlock(&pool->lock);
    if (!credit) { buffer_count_drop(pool,anchor,0);buffer_prepare_failed(anchor,state,cookie);return XDP_DROP; }
    struct buffer_record *record=bpf_ringbuf_reserve(&buffer_events,sizeof(*record),0);
    if (!record) {
        bpf_spin_lock(&pool->lock);pool->outstanding--;bpf_spin_unlock(&pool->lock);
        buffer_count_drop(pool,anchor,0);
        buffer_prepare_failed(anchor,state,cookie); return XDP_DROP;
    }
    volatile __u64 *words=(void *)record->packet;
#pragma clang loop unroll(full)
    for (int i=0;i<BUFFER_FRAME_SIZE/8;i++) words[i]=0;
    if (bpf_probe_read_kernel(record->packet,length,(void *)(long)ctx->data)) {
        bpf_ringbuf_discard(record,0);
        bpf_spin_lock(&pool->lock);pool->outstanding--;bpf_spin_unlock(&pool->lock);
        buffer_count_drop(pool,anchor,0);
        buffer_prepare_failed(anchor,state,cookie);
        return XDP_DROP;
    }
    record->session_id=id;
    record->cookie=cookie;
    record->received_ns=pending->received_ns;
    record->lane=lane;
    record->pdr_id=pending->pdr_id;
    record->length=length;
    record->ingress_ifindex=pending->ingress_ifindex;
    record->marking=pending->marking;
    record->kind=pending->kind;
    record->nr=pending->nr;
    record->source_interface=pending->source_interface;
    record->outer_removal=pending->outer_removal;
    record->outer_removal_present=pending->outer_removal_present;
    record->extension_deletion=pending->extension_deletion;
    record->qfi=pending->qfi;
    record->qfi_present=pending->qfi_present;
    record->ppi=pending->dscp;
    record->notify=pending->notify;
    record->downlink=pending->downlink;
    record->source_mismatch=pending->source_mismatch;
    __builtin_memset(record->reserved, 0, sizeof(record->reserved));
    int admitted=0,canceled=1;
    bpf_spin_lock(&anchor->lock);
    if (state->cookie==cookie && state->preparing) {
        state->preparing--;
        canceled=state->mode!=BUFFER_HOLD && state->mode!=BUFFER_DRAIN;
        buffer_expire_bar(anchor,record->received_ns);
        if ((state->mode==BUFFER_HOLD || state->mode==BUFFER_DRAIN) &&
            state->produced!=~0ULL && anchor->outstanding<anchor->limit &&
            (!state->uses_bar || (anchor->bar_outstanding<anchor->bar_limit && (!record->downlink || anchor->bar_dl_outstanding<anchor->bar_dl_limit)))) {
            record->sequence=++state->produced;
            anchor->outstanding++;
            if (record->downlink) state->downlink++;
            if (state->uses_bar) { anchor->bar_outstanding++;if (record->downlink) anchor->bar_dl_outstanding++; }
            admitted=1;
        }
        buffer_maybe_forward(state);
    }
    bpf_spin_unlock(&anchor->lock);
    if (!admitted) {
        bpf_ringbuf_discard(record,0);
        bpf_spin_lock(&pool->lock);pool->outstanding--;bpf_spin_unlock(&pool->lock);
        buffer_count_drop(pool,anchor,canceled);
        return XDP_DROP;
    }
    bpf_ringbuf_submit(record,0);
    return XDP_DROP;
}
#endif
