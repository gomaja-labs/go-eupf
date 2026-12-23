// SPDX-License-Identifier: Apache-2.0
#pragma once

// The buffer record retains the first mapped DSCP independently of QFI/RQI.
// DSCP already occupies bits 7..2 of its octet, leaving bit 0 for presence.
#define MARK_DSCP_PRESENT 0x0100
#define MARK_QFI_PRESENT  0x0080

enum marking_path { ENCAPSULATE, DECAPSULATE, RELAY };

static __always_inline __u8 packet_class(const struct packet_context *ctx) {
    if (ctx->ip4) return ctx->ip4->tos;
    if (!ctx->ip6) return 0;
    return (ctx->ip6->priority << 4) | (ctx->ip6->flow_lbl[0] >> 4);
}

// TS 29.244 V20.2.0 §§5.4.13, 8.2.12. The FAR always controls DSCP when
// present. Only a new tunnel can use a local mapping, including DSCP zero.
__noinline int tunnel_class(const struct far_info *far, enum marking_path path,
                            __u16 marking, __u8 current, __u8 outer_ecn) {
    if (!far) return -1;
    __u8 dscp = current & 0xfc;
    __u8 ecn = current & 3;
    if (path == ENCAPSULATE) {
        dscp = (marking & MARK_DSCP_PRESENT) ? (marking >> 8) & 0xfc : 0;
        // RFC 9601 §4 updates RFC 6040 §4.3. Unknown egresses require
        // Not-ECT. Normal mode copies only the ECN bits (RFC 6040 §4.1).
        if (!far->ecn_capable) ecn = 0;
    } else if (path == DECAPSULATE) {
        // RFC 6040 §4.2, Figure 4. Severity is CE > ECT(1) > ECT(0).
        if (outer_ecn == 3) {
            if (!ecn) return -1;
            ecn = 3;
        } else if (outer_ecn == 1 && ecn == 2) {
            ecn = 1;
        }
    }
    if (far->dscp_present) dscp = far->dscp & 0xfc;
    return dscp | ecn;
}
