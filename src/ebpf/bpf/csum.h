/*
Checksum Helpers (derived from Version C, 404_dev traffic-control branch)

Purpose
- Provide checksum finalization helpers for IPv4 and TCP.
- Support both incremental updates and full diff recalculation.

Best Practices
- Use bpf_l3_csum_replace for IPv4 header edits (TTL/len).
- Use bpf_l4_csum_replace for scalar TCP edits when possible.
- Use bpf_csum_diff for block rewrites (options buffer).
*/

#pragma once

#include <linux/bpf.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#include <bpf/bpf_helpers.h>

#include "rose_common.h"

#ifndef ROSE_TCP_CHECK_OFF
#define ROSE_TCP_CHECK_OFF __builtin_offsetof(struct tcphdr, check)
#endif

struct rose_csum_flags {
    __u8 ipv4_changed;
    __u8 tcp_changed;
    __u8 resized;
    __u8 pseudo_len_changed;
};

static __always_inline int rose_ipv4_csum_replace(struct __sk_buff *skb,
                                          const struct rose_parse_ctx *ctx,
                                          __u32 from,
                                          __u32 to,
                                          __u32 size)
{
    __u32 csum_off = ctx->l3_off + __builtin_offsetof(struct iphdr, check);
    return bpf_l3_csum_replace(skb, csum_off, from, to, size);
}

static __always_inline int rose_tcp_csum_replace(struct __sk_buff *skb,
                                          const struct rose_parse_ctx *ctx,
                                          __u32 from,
                                          __u32 to,
                                          __u32 flags)
{
    __u32 csum_off = ctx->l4_off + ROSE_TCP_CHECK_OFF;
    return bpf_l4_csum_replace(skb, csum_off, from, to, flags);
}

static __always_inline int rose_tcp_csum_diff(struct __sk_buff *skb,
                                       const struct rose_parse_ctx *ctx,
                                       const __u8 *old_buf,
                                       __u32 old_len,
                                       const __u8 *new_buf,
                                       __u32 new_len)
{
    __s64 diff;
    __u32 i;
    int same = 1;

    /* A zero diff can mean the edit is checksum-neutral. Only a negative
     * diff indicates an error. The caller still handles length changes.
     */
    if (old_len == new_len) {
#pragma unroll
        for (i = 0; i < ROSE_MAX_TCP_OPTS_LEN; i++) {
            if (i < old_len && old_buf[i] != new_buf[i])
                same = 0;
        }
        if (same)
            return 0;
    }
    diff = bpf_csum_diff((__be32 *)old_buf, old_len,
                          (__be32 *)new_buf, new_len, 0);
    if (diff < 0)
        return -1;
    if (diff == 0)
        return 0; /* checksum-neutral change: nothing to fold in */
    return rose_tcp_csum_replace(skb, ctx, 0, diff, BPF_F_MARK_MANGLED_0);
}

static __always_inline int rose_tcp_pseudo_len_update(struct __sk_buff *skb,
                                         const struct rose_parse_ctx *ctx,
                                         __u16 old_l4_len,
                                         __u16 new_l4_len)
{
    if (old_l4_len == new_l4_len)
        return 0;
    /* Adjust the pseudo-header length contribution via
     * BPF_F_PSEUDO_HDR. Two hard-won facts (harness v4/v5 and the
     * variant experiments, 2026-12-04):
     * 1. bpf_l4_csum_replace encodes the field size in the LOW BITS
     *    of flags (unlike bpf_l3_csum_replace, which takes size as a
     *    separate argument). Passing BPF_F_PSEUDO_HDR alone means
     *    size 0 and the helper returns -EINVAL on every resized
     *    packet; the length field is 2 bytes, hence | 2.
     * 2. from/to are the length values in network byte order.
     * A bpf_csum_diff over the pseudo length word was tried instead
     * (v5): the calls succeeded but the adjustment did not survive
     * to the wire (the wire error stayed exactly the length delta),
     * because with CHECKSUM_PARTIAL in play the pseudo term lives
     * in the skb's partial-checksum state, which is exactly what
     * BPF_F_PSEUDO_HDR exists to update. */
    return rose_tcp_csum_replace(skb, ctx, bpf_htons(old_l4_len),
                                 bpf_htons(new_l4_len),
                                 BPF_F_PSEUDO_HDR | 2);
}

/* =========================
 * TODOs (Robustness)
 * =========================
 * - Track helper failures in stats map.
 */