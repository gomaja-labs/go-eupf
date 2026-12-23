// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors
#pragma once

// Private BPF_PROG_TEST_RUN renderer. The prefix has the buffer record's scalar
// header; pdr_id carries the pinned current FAR slot on input, length carries
// the resolved interface on output, and reserved carries the forwarding action.
// TS 29.244 V20.2.0 clause 5.2.4.2: buffered packets have already undergone
// classification, QER policing and URR accounting. Native inner TTL/Hop Limit
// was also processed before admission; only the resulting outer route remains.
#ifdef BUFFER_CONTINUATION
static __noinline void buffer_restore_reply(struct packet_context *packet) {
    __u32 zero=0;
    struct buffer_render_key *key=bpf_map_lookup_elem(&buffer_current,&zero);
    struct buffer_render_result *saved=buffer_current_result();
    if (!key || !saved) return;
    int stale=0;
    struct pdr_info *current=lookup_pdr4(&pdr_map_teid_ip4,bpf_ntohl(packet->gtp->teid),0,&stale);
    if (!current || current->session_id!=key->session_id) return;
    for (int i=0;i<PDR_LIST_SIZE;i++) {
        if (i>=current->count) break;
        if (current->entries[i].pdr_id==saved->reserved) {
            packet->return_pdr=&current->entries[i].return_pdr;
            packet->return_nr_flag=current->entries[i].return_nr_flag;
            return;
        }
    }
}
#endif
// The ordinary build has no unused renderer program. Only the private build
// loads it, on first BUFF admission.
#ifdef BUFFER_CONTINUATION
SEC("xdp/upf_buffer_render")
int upf_buffer_render_func(struct xdp_md *xdp) {
    struct buffer_record *input=(void *)(long)xdp->data;
    const char *end=(void *)(long)xdp->data_end;
    if ((const char *)input+64>end) return XDP_ABORTED;
    __u32 slot=input->pdr_id;
    __u32 length=input->length;
    if (length<14 || length>BUFFER_FRAME_SIZE || (const char *)input+64+length>end) return XDP_ABORTED;
    struct far_info *far=bpf_map_lookup_elem(&far_map,&slot);
    struct buffer_binding *binding=bpf_map_lookup_elem(&buffer_bindings,&slot);
    if (!far || !(far->action&FAR_BUFFER_RELEASE) || !binding || !input->cookie ||
        binding->session_id!=input->session_id || binding->cookie!=input->cookie ||
        binding->lane!=input->lane) return XDP_ABORTED;
#ifdef BUFFER_CONTINUATION
    struct buffer_render_result *cached=buffer_current_result();
    if (!cached || __sync_val_compare_and_swap(&cached->status,0,1)!=0) return XDP_DROP;
#endif
    int marking=input->marking;
    __u32 kind=input->kind;
    __u32 removal=input->outer_removal | ((__u32)input->outer_removal_present<<8) | ((__u32)input->extension_deletion<<16);
    __u8 nr=input->nr,source=input->source_interface;
    __u32 key=0;
    struct upf_statistic *statistic=bpf_map_lookup_elem(&upf_ext_stat,&key);
    if (!statistic) { BUFFER_RETURN(xdp,XDP_ABORTED); }
    if (bpf_xdp_adjust_head(xdp,64)) { BUFFER_RETURN(xdp,XDP_ABORTED); }
    struct packet_context packet={.data=(void *)(long)xdp->data,.data_end=(void *)(long)xdp->data_end,.xdp_ctx=xdp,
        .counters=&statistic->upf_counters,.n3_n6_counter=&statistic->upf_n3_n6_counter,.nr_flag=nr,.source_interface=source};
    int protocol=parse_ethernet(&packet);
    int action=XDP_ABORTED;
    __u32 output=0;
    if (kind == 3) {
        int transport = protocol == ETH_P_IP ? parse_ip4(&packet) :
                        protocol == ETH_P_IPV6 ? parse_ip6(&packet) : -1;
        if (transport != IPPROTO_UDP || parse_udp(&packet) != GTP_UDP_PORT)
            BUFFER_RETURN(xdp,XDP_DROP);
        int type = parse_gtp(&packet);
        if (!packet.gtp) BUFFER_RETURN(xdp,XDP_DROP);
        if (type == GTPU_END_MARKER) {
            // Markers carry no T-PDU. Use the pinned release FAR and the
            // saved binding, without reclassification or charging a QER.
            if (far->end_marker_suppressed || !(far->outer_header_creation & OHC_GTP_IP) ||
                (packet.unknown_extensions & 2)) BUFFER_RETURN(xdp,XDP_DROP);
            if (packet.unknown_extensions & 4) BUFFER_RETURN(xdp,XDP_PASS);
            packet.source_interface = 0;
            marking &= ~0x40; // Signalling never carries RQI.
        } else if (type == GTPU_G_PDU) {
            buffer_restore_reply(&packet);
        } else BUFFER_RETURN(xdp,XDP_DROP);
        action = finish_gtp_forwarding(&packet,far,marking,removal,&output);
        if (action == XDP_DROP) statistic->xdp_actions[XDP_DROP]++;
    } else if ((kind == 1 && protocol == ETH_P_IP && parse_ip4(&packet) >= 0) ||
               (kind == 2 && protocol == ETH_P_IPV6 && parse_ip6(&packet) >= 0)) {
        action = send_to_gtp_tunnel(&packet,far,marking,&output);
    }
#ifdef BUFFER_CONTINUATION
    if (action==UPF_DOWNLINK_IP4 || action==UPF_DOWNLINK_IP6) {
        bpf_tail_call(xdp,&jmp_table,4);
        return buffer_result_finish(xdp,XDP_ABORTED,0);
    }
    if (action==UPF_ROUTER_SOLICITATION) {
        action=continue_router_solicitation(xdp,&packet);
        return buffer_result_finish(xdp,action,0);
    }
    if (action==UPF_LOCAL_TUNNEL) {
        bpf_tail_call(xdp,&jmp_table,packet.continuation);
        return buffer_result_finish(xdp,XDP_ABORTED,0);
    }
    if (action==UPF_BUFFER_PACKET) {
        buffer_result_admitted();
        bpf_tail_call(xdp,&jmp_table,3);
        return XDP_DROP;
    }
    return buffer_result_finish(xdp,action,output);
#else
    if (bpf_xdp_adjust_head(xdp,-64)) return XDP_ABORTED;
    struct buffer_record *result=(void *)(long)xdp->data;
    if ((char *)result+64>(char *)(long)xdp->data_end) return XDP_ABORTED;
    __builtin_memset(result,0,64);
    result->length=output;
    result->reserved=action;
    return XDP_PASS;
#endif
}

#endif
