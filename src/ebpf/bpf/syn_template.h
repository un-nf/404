/*
 * Rose SYN option template serializer.
 *
 * Template-first rebuild (redesign plan section 6): the SYN option
 * layout is DATA, carried in the bundle as a complete ordinary option
 * sequence (kind/len skeleton with placeholder values). This function
 * copies the template and patches in the bundle's values at the
 * recorded offsets:
 *
 *   - MSS  <- bundle mss_v4 / mss_v6 (chosen by caller, passed in)
 *   - WS   <- bundle wscale
 *   - TS   <- the ORIGINAL packet's TSval/TSecr when ts_policy is
 *             ROSE_TS_KEEP and the original SYN carried a timestamp
 *             option. The stack's clock behaviour is coherent by
 *             construction; we move the option, we do not fake its
 *             value. (Adversary A3: if the original has no TS, the
 *             caller skips the rebuild entirely; placeholder TS bytes
 *             are never emitted.)
 *
 * Because the option block is rebuilt from the template as one unit,
 * the Version D bug class (an in-place patch loop walking offsets and
 * clobbering neighbouring values, which produced MSS 1280 on the wire)
 * cannot occur: there is exactly one write per value, at an offset the
 * generator recorded and the manager validated.
 *
 * Verifier note (same lesson as tcp_opts.h): the patch writes use
 * unrolled compare-and-write loops so every stack access has a
 * compile-time constant index; indexing buf[] by the runtime offset
 * from the bundle is a variable-offset stack access the verifier
 * rejects on merged paths.
 */
#pragma once

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "rose_abi.h"
#include "rose_common.h"

/* Write bytes into buf at the position equal to `off` (runtime value),
 * via an unrolled compare loop: constant-index accesses only. */
#define ROSE_PATCH_BYTES(buf, off, b0, b1, b2, b3, b4, b5, b6, b7, n)     \
	do {                                                             \
		__u32 _j;                                                \
		_Pragma("unroll")                                        \
		for (_j = 0; _j < ROSE_MAX_TCP_OPTS_LEN; _j++) {          \
			if (_j == (off)) {                               \
				if ((n) > 0) (buf)[_j + 0] = (b0);       \
				if ((n) > 1) (buf)[_j + 1] = (b1);       \
				if ((n) > 2) (buf)[_j + 2] = (b2);       \
				if ((n) > 3) (buf)[_j + 3] = (b3);       \
				if ((n) > 4) (buf)[_j + 4] = (b4);       \
				if ((n) > 5) (buf)[_j + 5] = (b5);       \
				if ((n) > 6) (buf)[_j + 6] = (b6);       \
				if ((n) > 7) (buf)[_j + 7] = (b7);       \
			}                                                \
		}                                                        \
	} while (0)

static __noinline int rose_build_syn_options(const struct rose_bundle *bundle,
						  const struct rose_tcp_opt_inv *inv,
						  __u16 mss_value,
						  __u8 *buf,
						  __u8 *out_len)
{
	__u32 len = bundle->opt_template_len;
	__u32 i;

	if (len == 0 || len > ROSE_MAX_TCP_OPTS_LEN || (len & 3) != 0)
		return ROSE_ERR_UNSUPPORTED;

#pragma unroll
	for (i = 0; i < ROSE_MAX_TCP_OPTS_LEN; i++) {
		if (i < len)
			buf[i] = bundle->opt_template[i];
	}

	if (bundle->mss_off != ROSE_OFF_NONE) {
		__u32 off = bundle->mss_off;

		if (off + 4 > len)
			return ROSE_ERR_BOUNDS;
		/* Patch the MSS VALUE bytes (kind/len already in template). */
		ROSE_PATCH_BYTES(buf, off + 2,
				 (__u8)(mss_value >> 8),
				 (__u8)(mss_value & 0xff),
				 0, 0, 0, 0, 0, 0, 2);
	}

	if (bundle->ws_off != ROSE_OFF_NONE) {
		__u32 off = bundle->ws_off;

		if (off + 3 > len)
			return ROSE_ERR_BOUNDS;
		ROSE_PATCH_BYTES(buf, off + 2, bundle->wscale,
				 0, 0, 0, 0, 0, 0, 0, 1);
	}

	if (bundle->ts_off != ROSE_OFF_NONE &&
	    (bundle->ts_policy == ROSE_TS_KEEP ||
	     bundle->ts_policy == ROSE_TS_OFFSET) && inv->has_ts) {
		__u32 off = bundle->ts_off;
		__u32 v = inv->ts_val;
		__u32 e = inv->ts_ecr;

		/* ROSE_TS_OFFSET (Phase 2): shift the observed TS
		 * clock epoch by the bundle offset. Addition is
		 * modulo 2^32, which is exactly how TS clocks wrap;
		 * the rate is untouched. The ingress pairing program
		 * subtracts the same offset from echoed TSecr values
		 * so the local stack's RTTM/PAWS arithmetic still
		 * sees its own clock. TSecr in the template is the
		 * original's (0 on a SYN) and is never offset.
		 *
		 * TS-coherence option A: the caller applies this
		 * template to a pure SYN only when the SYN's flow
		 * pin was recorded (or already existed), so a
		 * shifted SYN always belongs to a pinned flow and
		 * "no pin" still means "TSval never shifted". The
		 * one exception the caller handles: a pin-recording
		 * failure under an OFFSET bundle skips the template
		 * entirely (counted as a miss), because this shift
		 * is the one template effect that cannot be undone
		 * by the generic path's pin gate. */
		if (bundle->ts_policy == ROSE_TS_OFFSET)
			v += (__u32)bundle->ts_offset;

		if (off + 10 > len)
			return ROSE_ERR_BOUNDS;
		ROSE_PATCH_BYTES(buf, off + 2,
				 (__u8)(v >> 24), (__u8)(v >> 16),
				 (__u8)(v >> 8), (__u8)(v & 0xff),
				 (__u8)(e >> 24), (__u8)(e >> 16),
				 (__u8)(e >> 8), (__u8)(e & 0xff), 8);
	}

	*out_len = (__u8)len;
	return ROSE_OK;
}

#undef ROSE_PATCH_BYTES