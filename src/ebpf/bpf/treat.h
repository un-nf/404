/*
 * Rose packet-treatment machinery, shared by the host egress program
 * (rose_tc.bpf.c) and the gateway ingress program (rose_gw.bpf.c):
 * the bundle validity check, the SYN template rebuild (plan/commit,
 * A34), the window rewrite, the TTL/hop-limit membership rewrite
 * (rose_rewrite_ttl over a caller-resolved rose_ttl_env), and the
 * DF + IP-ID atomic pair.
 *
 * This header is the code of rose_tc.bpf.c, moved verbatim (GW-1):
 * the host program includes it at exactly the point where the block
 * used to sit, so its translation unit is unchanged in substance
 * (the refactor's proof is the identical xlated instruction stream
 * and the unchanged regression). One source for the treatment
 * machinery is the point: the gateway must not grow a second,
 * drifting copy of the checksum and template discipline.
 *
 * Callers provide: the ABI and parse types (rose_abi.h,
 * rose_common.h), a map named rose_scratch_map whose value is
 * struct rose_scratch, and counters of type struct rose_stats.
 * The TS offset machinery is NOT here: it stays with the host
 * program, because forwarded traffic has no TS pairing in GW-1
 * (gateway bundles are refused at attach unless ts_policy is
 * ROSE_TS_KEEP).
 */
#pragma once

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "rose_abi.h"
#include "rose_common.h"
#include "tcp_opts.h"
#include "csum.h"
#include "syn_template.h"

static __always_inline int rose_bundle_valid(const struct rose_bundle *bundle)
{
	return bundle->magic == ROSE_MAGIC &&
	       bundle->abi_version == ROSE_ABI_VERSION &&
	       (bundle->flags & ROSE_BUNDLE_F_VALID);
}

/* Rewrite the TCP window field on a SYN, folding the change into the TCP
 * checksum via a csum diff over the 4 bytes [doff/res, flags-low, win]
 * (TCP header bytes 12..15; the checksum field at 16..17 is NOT in the
 * diffed region). */
static __always_inline int rose_set_window(struct __sk_buff *skb,
					   const struct rose_parse_ctx *ctx,
					   __u16 new_window)
{
	__u8 old4[4];
	__u8 new4[4];
	__u16 old_window;
	__u32 word_off = ctx->l4_off + 12;
	__s64 diff;

	if (bpf_skb_load_bytes(skb, word_off, old4, sizeof(old4)) < 0)
		return -1;
	old_window = ((__u16)old4[2] << 8) | old4[3];
	if (old_window == new_window)
		return 0;

	new4[0] = old4[0];
	new4[1] = old4[1];
	new4[2] = (__u8)(new_window >> 8);
	new4[3] = (__u8)(new_window & 0xff);

	diff = bpf_csum_diff((__be32 *)old4, sizeof(old4),
			     (__be32 *)new4, sizeof(new4), 0);
	if (diff < 0)
		return -1;
	/* Adversary A22: diff == 0 here is reachable and legitimate.
	 * old != new is established above, and the other two bytes of
	 * the region are copied unchanged, so a zero diff means the
	 * window pair is ones-complement neutral: 0 <-> 65535, whose
	 * 16-bit words sum identically. The checksum then needs no
	 * update, but the window bytes must still be stored. The old
	 * code returned -1, which the caller counted as a checksum
	 * error and the rewrite never happened. */
	if (diff != 0 &&
	    rose_tcp_csum_replace(skb, ctx, 0, (__u32)diff,
				  BPF_F_MARK_MANGLED_0) < 0)
		return -1;

	{
		__u16 new_be = bpf_htons(new_window);
		__u32 win_off = ctx->l4_off +
				__builtin_offsetof(struct tcphdr, window);

		if (bpf_skb_store_bytes(skb, win_off, &new_be, sizeof(new_be),
					0) < 0)
			return -1;
	}
	return 0;
}

/* Update the TCP data-offset (doff) byte after a resize, folding the
 * byte change into the TCP checksum. Adversary finding A1: the
 * original version stored the byte without a checksum update, so every
 * length-changing rebuild emitted a bad TCP checksum (the option diff
 * covers only option bytes, the pseudo-length update only the length
 * word). The diff here covers TCP bytes 12..15 as currently on the
 * wire; only byte 12 changes. */
static __always_inline int rose_update_tcp_doff(struct __sk_buff *skb,
						const struct rose_parse_ctx *ctx,
						__u8 doff_words)
{
	__u8 old4[4];
	__u8 new4[4];
	__u32 word_off = ctx->l4_off + 12;
	__s64 diff;

	if (bpf_skb_load_bytes(skb, word_off, old4, sizeof(old4)) < 0)
		return -1;
	new4[0] = (doff_words << 4) | (old4[0] & 0x0f);
	new4[1] = old4[1];
	new4[2] = old4[2];
	new4[3] = old4[3];
	if (new4[0] == old4[0])
		return 0;

	diff = bpf_csum_diff((__be32 *)old4, sizeof(old4),
			     (__be32 *)new4, sizeof(new4), 0);
	if (diff < 0)
		return -1;
	/* diff == 0 is arithmetically unreachable for a real doff
	 * change (the byte always changes the word), but treat it as
	 * the neutral case, not an error, for consistency with A21 /
	 * store the byte, skip the replace. */
	if (diff != 0 &&
	    rose_tcp_csum_replace(skb, ctx, 0, (__u32)diff,
				  BPF_F_MARK_MANGLED_0) < 0)
		return -1;
	return bpf_skb_store_bytes(skb, word_off, &new4[0], 1, 0);
}

/* Load up to ROSE_MAX_TCP_OPTS_LEN option bytes, one byte at a time so the
 * verifier sees a constant bound per load (carried over from Version C). */
static __always_inline int rose_load_opts_bytes(struct __sk_buff *skb,
						__u32 opts_off,
						__u32 opts_len,
						__u8 *dst)
{
	if (opts_len > ROSE_MAX_TCP_OPTS_LEN)
		return -1;

#define LOAD_OPT_BYTE(idx)                                                \
	do {                                                              \
		if (opts_len > (idx)) {                                   \
			if (bpf_skb_load_bytes(skb, opts_off + (idx),     \
					       &dst[(idx)], 1) < 0)       \
				return -1;                                \
		}                                                         \
	} while (0)

	LOAD_OPT_BYTE(0); LOAD_OPT_BYTE(1); LOAD_OPT_BYTE(2);
	LOAD_OPT_BYTE(3); LOAD_OPT_BYTE(4); LOAD_OPT_BYTE(5);
	LOAD_OPT_BYTE(6); LOAD_OPT_BYTE(7); LOAD_OPT_BYTE(8);
	LOAD_OPT_BYTE(9); LOAD_OPT_BYTE(10); LOAD_OPT_BYTE(11);
	LOAD_OPT_BYTE(12); LOAD_OPT_BYTE(13); LOAD_OPT_BYTE(14);
	LOAD_OPT_BYTE(15); LOAD_OPT_BYTE(16); LOAD_OPT_BYTE(17);
	LOAD_OPT_BYTE(18); LOAD_OPT_BYTE(19); LOAD_OPT_BYTE(20);
	LOAD_OPT_BYTE(21); LOAD_OPT_BYTE(22); LOAD_OPT_BYTE(23);
	LOAD_OPT_BYTE(24); LOAD_OPT_BYTE(25); LOAD_OPT_BYTE(26);
	LOAD_OPT_BYTE(27); LOAD_OPT_BYTE(28); LOAD_OPT_BYTE(29);
	LOAD_OPT_BYTE(30); LOAD_OPT_BYTE(31); LOAD_OPT_BYTE(32);
	LOAD_OPT_BYTE(33); LOAD_OPT_BYTE(34); LOAD_OPT_BYTE(35);
	LOAD_OPT_BYTE(36); LOAD_OPT_BYTE(37); LOAD_OPT_BYTE(38);
	LOAD_OPT_BYTE(39);

#undef LOAD_OPT_BYTE
	return 0;
}

/* Evaluate (and optionally apply) the SYN template rebuild.
 *
 * Two modes (adversary A34): with commit == 0 this is a pure PLAN:
 * every applicability decision (option inventory, A3 checks, template
 * build, resize precondition) is evaluated and the function returns
 * 1 (applicable) or 0 (skip) having made NO store of any kind. The
 * entry point plans first; only an applicable plan proceeds to the
 * commit pass, so a template-skip SYN ships fully native (no bundle
 * TTL, no bundle window over the native layout). With commit == 1
 * the rebuild is performed. The evaluation is the same code in both
 * modes, so plan and apply cannot disagree about applicability; the
 * only plan-1/apply-0 divergence left is a runtime failure inside
 * the commit pass (change_tail, a store), which leaves the packet
 * untouched because the TTL and window steps run after it.
 *
 * Return convention (adversary A11): 1 = applied (or, in plan mode,
 * applicable); 0 = skipped / not applicable (template_miss), which
 * includes every PRE-mutation failure (packet untouched); -2 =
 * post-decision failure: a store or checksum update failed after the
 * rebuild was committed to (apply_errors). A post-decision failure can
 * leave a partially updated header, but every such path leaves the
 * TCP checksum inconsistent with the content, so the peer drops the
 * packet: fail-visible, never a silently wrong-but-accepted SYN.
 * Caller owns stats (stats may be NULL in plan mode; it is only
 * touched after the commit gate).
 * __noinline (a real BPF subprogram, like parse): with every helper
 * inlined into the entry point, the verifier hit the 1M-insn limit
 * (63 states/insn at the peak). Call boundaries let it prune. */
static __noinline int rose_apply_syn_template(
	struct __sk_buff *skb, struct rose_parse_ctx *ctx,
	const struct rose_bundle *bundle, struct rose_stats *stats,
	int commit)
{
	struct rose_tcp_opt_inv inv = {};
	struct rose_scratch *scratch;
	__u8 *old_opts;
	__u8 *new_opts;
	__u8 new_opts_len = 0;
	__u32 old_opts_len;
	__u32 tcp_off = ctx->l4_off;
	__u32 opts_off = tcp_off + sizeof(struct tcphdr);
	__u16 old_l4_len = ctx->l4_len;
	__u16 mss_value = ctx->ip_version == ROSE_IP_V6 ? bundle->mss_v6
							: bundle->mss_v4;
	int delta;
	int rc;
	__u32 skey = 0;

	/* Guard before deriving old_opts_len: parse proves
	 * 20 <= tcp_hdr_len <= 60, but that relation does not cross
	 * this subprogram boundary, and the subtraction alone leaves
	 * the length looking possibly-negative to the verifier
	 * ("R2 min value is negative" at the csum_diff call). */
	if (ctx->tcp_hdr_len < sizeof(struct tcphdr) ||
	    ctx->tcp_hdr_len > sizeof(struct tcphdr) + ROSE_MAX_TCP_OPTS_LEN)
		return 0;
	old_opts_len = ctx->tcp_hdr_len - sizeof(struct tcphdr);

	scratch = bpf_map_lookup_elem(&rose_scratch_map, &skey);
	if (!scratch)
		return 0;
	old_opts = scratch->old_opts;
	new_opts = scratch->new_opts;
	{
		__u32 zi;

#pragma unroll
		for (zi = 0; zi < ROSE_OPTS_BUF_LEN; zi++) {
			old_opts[zi] = 0;
			new_opts[zi] = 0;
		}
	}

	/* Load the original option bytes once, into scratch: the
	 * inventory walks that copy (the packet-pointer walker was the
	 * verifier-complexity explosion of the first load attempt),
	 * and the same buffer feeds the checksum diff below. */
	if (old_opts_len > 0 &&
	    rose_load_opts_bytes(skb, opts_off, old_opts_len, old_opts) < 0)
		return 0; /* pre-mutation: packet untouched, count as miss */

	if (rose_tcp_opts_inventory(old_opts, old_opts_len, &inv) != ROSE_OK)
		return 0; /* unparseable options: leave the SYN alone */

	/* Adversary A3: never fabricate a timestamp option. If the
	 * template carries TS but the stack did not offer one, emitting
	 * the template would put placeholder TSval/TSecr bytes (zeros
	 * from the generator) on the wire: a synthetic tell and an
	 * incoherent negotiation. Skip the rebuild instead.
	 * The reverse (template without TS, stack offered TS) is a
	 * legitimate bundle choice: no TS in the SYN means timestamps
	 * are simply not negotiated for that connection.
	 * Unknown options in the original also skip the rebuild: a
	 * template rebuild would silently drop them. */
	if (inv.unknown_present)
		return 0;
	if (bundle->ts_off != ROSE_OFF_NONE && !inv.has_ts)
		return 0;

	/* A14-F1: route-relative MSS. The original SYN's MSS is the
	 * route-derived value the stack itself computed for this
	 * destination: path MTU is a property of the route, not the
	 * host. Stamping the bundle value over a narrower route both
	 * advertises segments the path must fragment and makes the
	 * host's MSS route-invariant, which real populations are not
	 * (docs/analysis-a14-uniformity.md, F1). The advertised MSS
	 * is therefore min(bundle, native) per family; the family's
	 * bundle value was selected above, and inv.mss_value is that
	 * same family's native value from the original SYN. When the
	 * original carries no MSS there is no route signal to cap
	 * against and the bundle value stands. Same code in plan and
	 * commit modes, so the two passes cannot disagree. */
	if (inv.has_mss && inv.mss_value < mss_value)
		mss_value = inv.mss_value;

	rc = rose_build_syn_options(bundle, &inv, mss_value, new_opts,
				    &new_opts_len);
	if (rc != ROSE_OK)
		return 0;

	/* Range anchor (see the csum_diff note below): the builder is a
	 * separate subprogram, so its length validation does not narrow
	 * new_opts_len at THIS call site; every consumer below (store,
	 * diff) needs the bound stated here. */
	if (new_opts_len > ROSE_MAX_TCP_OPTS_LEN)
		return 0; /* pre-mutation range anchor failure: miss */

	delta = (int)(sizeof(struct tcphdr) + new_opts_len) -
		(int)ctx->tcp_hdr_len;
	/* Resizing is only safe on a payload-free SYN. */
	if (delta != 0 && ctx->payload_off != skb->len)
		return 0;
	/* plan mode stops here. Applicability is fully decided
	 * and nothing has been stored; the caller now knows whether
	 * the bundle applies to this SYN as a whole. */
	if (!commit)
		return 1;
	if (delta != 0) {
		/* change_tail refuses encapsulated skbs (-ENOTSUPP) and
		 * can fail under memory pressure. Any failure here fails
		 * OPEN with the packet untouched by the template path
		 * (checker F-5): the caller counts template_miss, and no
		 * half-rebuilt SYN can be emitted because no store has
		 * happened yet at this point. After a successful resize
		 * every access below re-derives its pointer from offsets
		 * (no pointer is held across the resize) and both
		 * checksums are updated before the packet leaves. */
		if (bpf_skb_change_tail(skb, skb->len + delta, 0) < 0)
			return 0;
		if (stats)
			stats->resized++;

		if (ctx->ip_version == ROSE_IP_V4) {
			__u16 old_tot = ctx->ipv4_tot_len;
			__u16 new_tot = old_tot + delta;
			__u32 old_be = bpf_htons(old_tot);
			__u32 new_be = bpf_htons(new_tot);
			__u16 new_tot_be = bpf_htons(new_tot);
			__u32 tot_off = ctx->l3_off +
				__builtin_offsetof(struct iphdr, tot_len);

			/* Store TWO bytes. The first version stored
			 * sizeof(__u32) from a widened htons value,
			 * which also zeroed the neighbouring IP ID
			 * field (harness v4 captures: resized SYNs
			 * carried id 0 and a bad IP checksum, since
			 * the csum_replace only accounted tot_len). */
			if (bpf_skb_store_bytes(skb, tot_off, &new_tot_be,
						sizeof(new_tot_be), 0) < 0)
				return -2;
			if (rose_ipv4_csum_replace(skb, ctx, old_be, new_be,
						   sizeof(__u16)) < 0)
				return -2;
			ctx->ipv4_tot_len = new_tot;
		} else if (ctx->ip_version == ROSE_IP_V6) {
			__u16 new_plen = ctx->ipv6_payload_len + delta;
			__u16 new_be = bpf_htons(new_plen);
			__u32 plen_off = ctx->l3_off +
				__builtin_offsetof(struct ipv6hdr, payload_len);

			/* Two bytes, same reason as tot_len above (the
			 * neighbours here are traffic-class/flow-label
			 * bytes). */
			if (bpf_skb_store_bytes(skb, plen_off, &new_be,
						sizeof(new_be), 0) < 0)
				return -2;
			ctx->ipv6_payload_len = new_plen;
		}
		ctx->l4_len = old_l4_len + delta;
		ctx->tcp_hdr_len += delta;
		ctx->payload_off += delta;
	}

	if (rose_update_tcp_doff(skb, ctx, ctx->tcp_hdr_len / 4) < 0)
		return -2;

	if (new_opts_len > 0 &&
	    bpf_skb_store_bytes(skb, opts_off, new_opts, new_opts_len, 0) < 0)
		return -2;

	if (old_opts_len > ROSE_MAX_TCP_OPTS_LEN)
		return -2;

	if (rose_tcp_csum_diff(skb, ctx, old_opts, old_opts_len, new_opts,
			       new_opts_len) < 0)
		return -2;

	if (delta != 0) {
		__u16 new_l4_len = old_l4_len + delta;

		if (rose_tcp_pseudo_len_update(skb, ctx, old_l4_len,
					      new_l4_len) < 0)
			return -2;
	}
	return 1;
}


/* Traceroute membership environment, resolved ONCE per packet
 * by the entry point (right after the bundle validity check,
 * where the verifier state count is low) and handed to
 * rose_rewrite_ttl as plain stack scalars. Resolving it inside
 * the rewrite, at four call sites under the SYN template path's
 * state diversity, put the program over the 1M-instruction
 * verifier limit (measured 2026-12-05); resolving it once, in
 * one place, is also the honest shape of the thing: membership
 * is a per-packet fact, not a per-call-site one. */
#define ROSE_ENV_CFG_VALID 0x01 /* a native initial was recorded */
#define ROSE_ENV_OTHER_VALID 0x02 /* the other generation's slot
				   * holds a valid bundle */
#define ROSE_ENV_MCAST 0x04 /* multicast destination (either
			     * family) */

struct rose_ttl_env {
	__u8 native_v4; /* recorded native initial TTL */
	__u8 native_v6; /* recorded native initial hop limit */
	__u8 other_v4;	/* other generation's bundle ttl_v4 */
	__u8 other_v6;	/* other generation's bundle hop_limit_v6 */
	__u8 flags;	/* ROSE_ENV_* */
	__u8 reserved[3];
};

/* TTL (IPv4) / hop limit (IPv6) rewrite, with traceroute
 * membership (design doc: the exemption form of the traceroute
 * decision, confirmed by Seth 2026-12-05). Per family, in
 * order:
 *   1. Multicast destination: an explicit counted pass class
 *      (C-A1). A multicast TTL is scope control the sender
 *      chose; the packet keeps it and the pass is counted,
 *      never folded silently into another class.
 *   2. Source 255: preserved and counted (A29; among the value
 *      rules it runs first, exactly as before).
 *   3. Membership against the recorded native initial (the
 *      env, resolved from rose_attach_cfg_map by the caller):
 *      source == native means the stack stamped the packet by
 *      default (default class: stamp the bundle value, which
 *      is thereby the host's initial TTL, not a universal
 *      rewrite); source == the OTHER generation's bundle value
 *      is also a stack stamp (the rotate/cohere skew window,
 *      R1 amended) and is default class; anything else was
 *      chosen by a local socket (traceroute probes,
 *      diagnostics, fixed-TTL applications) and passes byte
 *      for byte, counted per family. With no recorded native
 *      (env has no CFG_VALID) the pre-reconciliation behaviour
 *      stands: stamp everything but 255, because "no
 *      measurement on record" must not silently disable
 *      normalization.
 * Locally generated ICMP errors are default-class by this same
 * rule (the stack stamps them with the initial; design doc
 * section 4.3), and a socket-chosen TCP SYN pins and templates
 * normally (R3): only its TTL is exempt, because this function
 * is the only place membership is decided.
 * An IP-layer control: it applies to every packet whose L3
 * header parsed, TCP or not (the entry point calls this on the
 * ROSE_ERR_NOT_TCP path too; harness v6 caught ICMP leaving
 * with the native TTL while SYNs were rewritten). Returns -1
 * if a checksum/store helper failed (caller passes the packet
 * unchanged), 0 otherwise.
 * __noinline on purpose (see the env comment above): as a
 * subprogram the body is verified once and each call site
 * converges, the same pattern as rose_parse_l2_l3_l4. */
static __noinline int rose_rewrite_ttl(struct __sk_buff *skb,
				       const struct rose_parse_ctx *ctx,
				       const struct rose_bundle *bundle,
				       struct rose_stats *stats,
				       const struct rose_ttl_env *env)
{
	/* Origin is decided ONCE, at the entry point, before
	 * every treatment (see rose_tc_egress): only locally
	 * originated packets ever reach this function, so the
	 * membership rule below never has to ask whose packet
	 * it is holding. Forwarded packets are counted there
	 * (fwd_pass) and never arrive here. */
	if ((bundle->enable_flags & ROSE_EN_TTL) &&
	    ctx->ip_version == ROSE_IP_V4) {
		__u8 old_ttl = 0, proto = 0;
		__u8 new_ttl = bundle->ttl_v4;
		__u32 ttl_off = ctx->l3_off +
				__builtin_offsetof(struct iphdr, ttl);
		__u32 proto_off = ctx->l3_off +
				  __builtin_offsetof(struct iphdr, protocol);

		if (bpf_skb_load_bytes(skb, ttl_off, &old_ttl, 1) == 0 &&
		    bpf_skb_load_bytes(skb, proto_off, &proto, 1) == 0) {
			int stamp = 0;

			if (env->flags & ROSE_ENV_MCAST) {
				/* Multicast pass class (C-A1). */
				if (stats)
					stats->ttl_mcast_pass++;
			} else if (old_ttl == 255) {
				/* A29 (Bart decision): never rewrite a
				 * packet whose SOURCE TTL is 255. 255
				 * on the wire is GTSM (RFC 5082), mDNS,
				 * and ND-class traffic: the peer
				 * EXPECTS 255, rewriting it breaks the
				 * protocol check, and a rewritten value
				 * would mark this host as the thing
				 * that touched it. Counted, not
				 * silent. */
				if (stats)
					stats->ttl_preserved++;
			} else if (!(env->flags & ROSE_ENV_CFG_VALID)) {
				/* no recorded native: the
				 * fallback stamps everything but
				 * 255 (the pre-reconciliation
				 * behaviour, kept as the only safe
				 * reading of "no measurement on
				 * record"). Counted apart from
				 * ttl_rewritten so the fallback is
				 * a visible state, never a silent
				 * mode. */
				stamp = old_ttl != new_ttl;
				if (stamp && stats)
					stats->membership_fallback++;
			} else if (old_ttl == env->native_v4 ||
				   ((env->flags & ROSE_ENV_OTHER_VALID) &&
				    old_ttl == env->other_v4)) {
				stamp = old_ttl != new_ttl;
			} else if (stats) {
				stats->ttl_socket_chosen_v4++;
			}
			if (stamp) {
				/* T3-proven form: the 16-bit (ttl,
				 * protocol) word, htons-wrapped.
				 * Passing the bare byte with size 1
				 * produced bad checksums peer-side
				 * in T3 v1. */
				__u32 old_word = bpf_htons(
					(__u16)(((__u16)old_ttl << 8) | proto));
				__u32 new_word = bpf_htons(
					(__u16)(((__u16)new_ttl << 8) | proto));
				__u32 csum_off = ctx->l3_off +
					__builtin_offsetof(struct iphdr,
							   check);

				if (bpf_l3_csum_replace(skb, csum_off,
							old_word, new_word,
							sizeof(__u16)) < 0) {
					if (stats)
						stats->csum_errors++;
					return -1;
				}
				if (bpf_skb_store_bytes(skb, ttl_off,
							&new_ttl, 1,
							0) < 0) {
					if (stats)
						stats->csum_errors++;
					return -1;
				}
				if (stats)
					stats->ttl_rewritten++;
			}
		}
	}

	if ((bundle->enable_flags & ROSE_EN_HOP_LIMIT) &&
	    ctx->ip_version == ROSE_IP_V6) {
		__u8 old_hl = 0;
		__u8 new_hl = bundle->hop_limit_v6;
		__u32 hl_off = ctx->l3_off +
			       __builtin_offsetof(struct ipv6hdr, hop_limit);

		if (bpf_skb_load_bytes(skb, hl_off, &old_hl, 1) == 0) {
			int stamp = 0;

			if (env->flags & ROSE_ENV_MCAST) {
				/* Multicast pass class (C-A1). */
				if (stats)
					stats->ttl_mcast_pass++;
			} else if (old_hl == 255) {
				/* A29, IPv6 form: Neighbor Discovery
				 * REQUIRES hop limit 255 (RFC 4861);
				 * rewriting it breaks ND outright.
				 * Same rule as v4: preserve and
				 * count. */
				if (stats)
					stats->ttl_preserved++;
			} else if (!(env->flags & ROSE_ENV_CFG_VALID)) {
				/* A71, IPv6 form: see the v4 branch. */
				stamp = old_hl != new_hl;
				if (stamp && stats)
					stats->membership_fallback++;
			} else if (old_hl == env->native_v6 ||
				   ((env->flags & ROSE_ENV_OTHER_VALID) &&
				    old_hl == env->other_v6)) {
				stamp = old_hl != new_hl;
			} else if (stats) {
				stats->ttl_socket_chosen_v6++;
			}
			if (stamp) {
				if (bpf_skb_store_bytes(skb, hl_off,
							&new_hl, 1,
							0) < 0) {
					if (stats)
						stats->csum_errors++;
					return -1;
				}
				if (stats)
					stats->ttl_rewritten++;
			}
		}
	}
	return 0;
}


/* DF + IP-ID atomic pair (Phase 2). An IP-layer control like TTL,
 * with one difference: it must never touch a fragment (A30 gives
 * fragments exactly one treatment, TTL-only, so a datagram cannot
 * leave with mixed IP-ID treatment), so callers invoke it only on
 * the non-fragment paths.
 *
 * The pair is atomic by construction at every layer: the profile
 * carries one enum, the bundle's two policy fields are required by
 * the manager to agree, and this function checks both before acting
 * and changes both in one pass. DF is forced and the IP ID is zeroed:
 * the stack's per-destination ID counter (a hashed, flow-linkable
 * sequence) leaves the wire entirely, and ID 0 on a DF packet is an
 * ordinary population shape. The IP checksum is updated with the
 * T3-proven l3_csum_replace form over each changed 16-bit word. */
static __always_inline int rose_apply_df_ipid(struct __sk_buff *skb,
					      const struct rose_parse_ctx *ctx,
					      const struct rose_bundle *bundle,
					      struct rose_stats *stats)
{
	__u8 idb[2], frb[2];
	__u16 old_id, old_frag, new_frag;
	__u32 id_off, frag_off, csum_off;

	if (ctx->ip_version != ROSE_IP_V4)
		return 0;
	if (bundle->df_policy != ROSE_DF_SET ||
	    bundle->ipid_policy != ROSE_IPID_ZERO_WHEN_DF)
		return 0;

	id_off = ctx->l3_off + __builtin_offsetof(struct iphdr, id);
	frag_off = ctx->l3_off + __builtin_offsetof(struct iphdr, frag_off);
	csum_off = ctx->l3_off + __builtin_offsetof(struct iphdr, check);

	if (bpf_skb_load_bytes(skb, id_off, idb, 2) < 0 ||
	    bpf_skb_load_bytes(skb, frag_off, frb, 2) < 0)
		return -1;
	old_id = ((__u16)idb[0] << 8) | idb[1];
	old_frag = ((__u16)frb[0] << 8) | frb[1];
	new_frag = old_frag | 0x4000; /* DF */

	if (old_id == 0 && new_frag == old_frag)
		return 0; /* already in the pair's shape */

	if (old_id != 0 &&
	    bpf_l3_csum_replace(skb, csum_off, bpf_htons(old_id),
				bpf_htons(0), sizeof(__u16)) < 0) {
		if (stats)
			stats->csum_errors++;
		return -1;
	}
	if (new_frag != old_frag &&
	    bpf_l3_csum_replace(skb, csum_off, bpf_htons(old_frag),
				bpf_htons(new_frag), sizeof(__u16)) < 0) {
		if (stats)
			stats->csum_errors++;
		return -1;
	}
	idb[0] = 0;
	idb[1] = 0;
	if (bpf_skb_store_bytes(skb, id_off, idb, 2, 0) < 0) {
		if (stats)
			stats->csum_errors++;
		return -1;
	}
	frb[0] = (__u8)(new_frag >> 8);
	frb[1] = (__u8)(new_frag & 0xff);
	if (bpf_skb_store_bytes(skb, frag_off, frb, 2, 0) < 0) {
		if (stats)
			stats->csum_errors++;
		return -1;
	}
	if (stats)
		stats->df_ipid_applied++;
	return 0;
}

/* ------------------------------------------------------------------ */
/* rose_offset_tsval: the generic-path TSval shift, moved here from */
/* rose_tc.bpf.c in GW-2 so the gateway treatment program shares    */
/* the host form's implementation verbatim (one implementation,     */
/* two programs; the move was proven xlated-identical for the host   */
/* program). The comment block below is the original text.           */
/* ------------------------------------------------------------------ */
/* TS offset for the generic path (Phase 2, PAWS-driven).
 *
 * The SYN template shifts the SYN's TSval, but a TS clock is a
 * FLOW property: if established packets keep the native TSval, the
 * peer's PAWS check sees the flow's clock jump BACKWARD by the
 * offset after the handshake and drops the data segments as stale
 * (observed directly in the first coherence run: handshake
 * completed, the request segment was PAWS-dropped, the flow hung).
 * So under ROSE_TS_OFFSET every TCP packet carrying a timestamp
 * option gets the same shift here: SYNs the template missed (the
 * layout stays native, the clock stays the flow's) and every
 * established packet. The template path counts its own shift under
 * syn_rewritten; this path counts ts_offset_applied.
 *
 * TS-coherence option A (Bart's ruling on the Ruling 2 design
 * gap): this shift is PIN-GATED. The caller passes the packet's
 * pin state and the shift runs only when it is set, so "no pin" means
 * "TSval never shifted" by construction, and the ingress pairing
 * program can hold the same invariant from its side (it pairs
 * TSecr only for pinned flows). The pin-miss fallback below
 * still shapes an unpinned packet with the active bundle for
 * every OTHER treatment (TTL membership, DF/IP-ID, the SYN
 * window); for TS it now does NOTHING, deliberately:
 *   - a flow that predates the attach keeps its native clock for
 *     life instead of being shifted from the attach on (which
 *     also removes the mid-flow clock step A15 named);
 *   - a flow whose pin was LRU-evicted steps back to native at
 *     eviction rather than riding the active generation;
 *   - a SYN-ACK of an inbound connection this host terminates
 *     (population 3) keeps the native clock: Rose's scope is
 *     outbound client traffic, and shifting server-side replies
 *     was an artifact of the generic path, not a feature.
 * The accepted cost is coverage: TS treatment is exactly the
 * pinned set, in both programs. */
static __noinline int rose_offset_tsval(struct __sk_buff *skb,
					struct rose_parse_ctx *ctx,
					const struct rose_bundle *bundle,
					struct rose_stats *stats,
					int pinned)
{
	struct rose_tcp_opt_inv inv = {};
	__u8 opts[ROSE_MAX_TCP_OPTS_LEN] = {};
	__u32 opts_off, opts_len, val_off;
	__u32 old_v, new_v;
	__u8 old4[4], new4[4];
	__s64 diff;

	/* Option A gate, inside the callee: one branch here keeps
	 * three call sites unconditional, which the verifier's path
	 * budget notices (the entry point verifies at the edge of
	 * the instruction limit; conditional calls multiplied the
	 * explored states past it, E2BIG at load, 2026-12-05). */
	if (!pinned)
		return 0;
	if (bundle->ts_policy != ROSE_TS_OFFSET || bundle->ts_offset == 0)
		return 0;
	if (ctx->tcp_hdr_len < sizeof(struct tcphdr))
		return 0;
	opts_off = ctx->l4_off + sizeof(struct tcphdr);
	opts_len = ctx->tcp_hdr_len - sizeof(struct tcphdr);
	if (opts_len == 0 ||
	    rose_load_opts_bytes(skb, opts_off, opts_len, opts) < 0)
		return 0;
	if (rose_tcp_opts_inventory(opts, opts_len, &inv) != ROSE_OK ||
	    !inv.has_ts)
		return 0;

	old_v = inv.ts_val;
	new_v = old_v + (__u32)bundle->ts_offset;
	if (new_v == old_v)
		return 0;
	val_off = opts_off + inv.ts_off + 2; /* kind,len,TSval */
	old4[0] = (__u8)(old_v >> 24);
	old4[1] = (__u8)(old_v >> 16);
	old4[2] = (__u8)(old_v >> 8);
	old4[3] = (__u8)(old_v & 0xff);
	new4[0] = (__u8)(new_v >> 24);
	new4[1] = (__u8)(new_v >> 16);
	new4[2] = (__u8)(new_v >> 8);
	new4[3] = (__u8)(new_v & 0xff);

	diff = bpf_csum_diff((__be32 *)old4, sizeof(old4),
			     (__be32 *)new4, sizeof(new4), 0);
	if (diff < 0)
		return -1;
	if (diff != 0 &&
	    rose_tcp_csum_replace(skb, ctx, 0, (__u32)diff,
				  BPF_F_MARK_MANGLED_0) < 0)
		return -1;
	if (bpf_skb_store_bytes(skb, val_off, new4, 4, 0) < 0)
		return -1;
	if (stats)
		stats->ts_offset_applied++;
	return 0;
}