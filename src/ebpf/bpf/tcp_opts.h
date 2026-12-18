/*
 * TCP Options Walker (rewritten from Version C during Phase 1).
 *
 * Two verifier lessons from the first load attempts (2026-12-04,
 * logged in BUILDLOG) shaped this file:
 *  1. Version C's packet-pointer variable-step loop compiled but the
 *     verifier rejected the program at the 1M-insn complexity limit.
 *  2. A stack-buffer walk with a variable index still failed:
 *     "invalid variable-offset read from stack" — on merged/unrolled
 *     paths the verifier widens the index range (observed 0..255,
 *     then 4..80) past what it will prove in-bounds.
 *
 * This version therefore contains NO variable-index memory access at
 * all. The scan is an unrolled loop over the 40 possible positions;
 * `off` (the current option start) is a plain scalar, and the body
 * acts only in the unrolled instance where pos == off, so every
 * buf[pos + k] access has a compile-time constant index. The staging
 * buffer is 64 bytes, so even the largest constant access (pos 39,
 * TS value end pos+9 = 48) is in bounds.
 */
#pragma once

#include <linux/bpf.h>
#include <linux/tcp.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "rose_common.h"

/*
 * Build an inventory of the options in buf[0..opts_len).
 * Returns ROSE_OK, or ROSE_ERR_BOUNDS on a malformed option stream.
 */
static __noinline int rose_tcp_opts_inventory(const __u8 *buf,
						   __u32 opts_len,
						   struct rose_tcp_opt_inv *inv)
{
	__u32 off = 0;
	__u32 pos;
	int done = 0;

	if (opts_len > ROSE_MAX_TCP_OPTS_LEN)
		return ROSE_ERR_BOUNDS;

	inv->opts_len = (__u8)opts_len;

#pragma unroll
	for (pos = 0; pos < ROSE_MAX_TCP_OPTS_LEN; pos++) {
		__u8 kind;
		__u8 len;

		if (done)
			continue;
		if (pos != off)
			continue;
		/* pos == off: an option starts here. */
		if (off >= opts_len) {
			done = 1;
			continue;
		}
		kind = buf[pos];
		if (kind == 0) { /* EOL */
			done = 1;
			continue;
		}
		if (kind == 1) { /* NOP */
			off += 1;
			continue;
		}
		if (off + 2 > opts_len)
			return ROSE_ERR_BOUNDS;
		len = buf[pos + 1];
		if (len < 2 || len > 40 || off + len > opts_len)
			return ROSE_ERR_BOUNDS;

		switch (kind) {
		case 2: /* MSS */
			if (len == 4) {
				inv->has_mss = 1;
				inv->mss_value = ((__u16)buf[pos + 2] << 8) |
						 buf[pos + 3];
				inv->mss_off = (__u8)off;
			} else {
				/* a known kind with a wrong length is
				 * malformed, not absent. Counting it as
				 * unknown makes the template path skip the
				 * SYN instead of rebuilding around a value
				 * it could not actually parse. */
				inv->unknown_present = 1;
			}
			break;
		case 3: /* Window Scale */
			if (len == 3) {
				inv->has_ws = 1;
				inv->ws_value = buf[pos + 2];
				inv->ws_off = (__u8)off;
			} else {
				inv->unknown_present = 1; /* A35 */
			}
			break;
		case 4: /* SACK Permitted */
			if (len == 2) {
				inv->has_sack = 1;
				inv->sack_off = (__u8)off;
			} else {
				inv->unknown_present = 1; /* A35 */
			}
			break;
		case 8: /* Timestamps */
			if (len == 10) {
				inv->has_ts = 1;
				inv->ts_val = ((__u32)buf[pos + 2] << 24) |
					      ((__u32)buf[pos + 3] << 16) |
					      ((__u32)buf[pos + 4] << 8) |
					      buf[pos + 5];
				inv->ts_ecr = ((__u32)buf[pos + 6] << 24) |
					      ((__u32)buf[pos + 7] << 16) |
					      ((__u32)buf[pos + 8] << 8) |
					      buf[pos + 9];
				inv->ts_off = (__u8)off;
			} else {
				inv->unknown_present = 1; /* A35 */
			}
			break;
		default:
			inv->unknown_present = 1;
			break;
		}

		off += len;
	}

	return ROSE_OK;
}