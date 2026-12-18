/* TC egress applies the active Rose bundle. Established flows keep the
 * generation they selected at their SYN. Pass packets through unchanged
 * when the bundle is missing or invalid.
 *
 * Update checksums incrementally for edited fields and rebuilt options.
 * For CHECKSUM_PARTIAL, adjust the pseudo-header sum when the length
 * changes. The NIC or veth peer completes the checksum later.
 */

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
#include "maps.h"
#include "parse.h"
#include "tcp_opts.h"
#include "csum.h"
#include "syn_template.h"

#include "treat.h"


/* rose_offset_tsval lives in treat.h: moved there in GW-2 so
 * the gateway treatment program shares the host form's TS shift
 * verbatim (one implementation, two programs). */

/* Build the canonical flow key (initiator tuple, rose_abi.h)
 * from a parsed TCP packet. Addresses and ports are read with
 * load_bytes: the headers are not necessarily linear. */
static __always_inline int
rose_flow_key_from_pkt(struct __sk_buff *skb,
		       const struct rose_parse_ctx *ctx,
		       struct rose_flow_key *k)
{
	__builtin_memset(k, 0, sizeof(*k));
	k->proto = IPPROTO_TCP;
	if (bpf_skb_load_bytes(skb, ctx->l4_off, &k->sport, 2) != 0 ||
	    bpf_skb_load_bytes(skb, ctx->l4_off + 2, &k->dport, 2) != 0)
		return -1;
	if (ctx->ip_version == ROSE_IP_V4) {
		k->family = 4;
		if (bpf_skb_load_bytes(skb, ctx->l3_off + 12,
				       &k->saddr[0], 4) != 0 ||
		    bpf_skb_load_bytes(skb, ctx->l3_off + 16,
				       &k->daddr[0], 4) != 0)
			return -1;
	} else {
		k->family = 6;
		if (bpf_skb_load_bytes(skb, ctx->l3_off + 8,
				       k->saddr, 16) != 0 ||
		    bpf_skb_load_bytes(skb, ctx->l3_off + 24,
				       k->daddr, 16) != 0)
			return -1;
	}
	return 0;
}

SEC("classifier")
int rose_tc_egress(struct __sk_buff *skb)
{
	struct rose_bundle *bundle;
	struct rose_parse_ctx ctx = {};
	struct rose_stats *stats;
	__u32 key = 0;
	__u32 active_gen = 0;
	__u32 gen;
	int pinned;
	int rc;

	stats = bpf_map_lookup_elem(&rose_stats_map, &key);
	if (stats)
		stats->packets++;

	/* Origin test, program-wide (A67 as landed exempted
	 * forwarded packets from the TTL membership rule only;
	 * checker Residual 1 on the pre-soak batch read: the
	 * entry point's OTHER treatments do not test origin, so
	 * a forwarded packet still took DF/IP-ID, the SYN
	 * template, the window rewrite, and the TS offset, and a
	 * forwarded SYN was flow-pinned. Bart's ruling on that
	 * residual: on the HOST form, forwarded traffic is out
	 * of scope ENTIRELY. The gateway form will handle it
	 * deliberately, per device, as its own mechanism;
	 * the host form does not half-treat what it did not
	 * originate. So the test sits here, before generation
	 * resolution and before every treatment: a packet that
	 * arrived on an ingress interface receives NO Rose
	 * treatment of any kind, creates no flow pin, and is
	 * counted exactly once, in fwd_pass. */
	if (skb->ingress_ifindex != 0) {
		if (stats)
			stats->fwd_pass++;
		return TC_ACT_OK;
	}

	/* The active generation is the default configuration: it
	 * shapes everything that has no flow pin (non-TCP traffic,
	 * fragments, and TCP packets until their flow's pin is
	 * resolved below). An out-of-range active value (a map
	 * written behind the manager's back) degrades to slot 0
	 * rather than trusting the writer. */
	{
		__u32 *ag = bpf_map_lookup_elem(&rose_active_gen_map,
						&key);

		if (ag)
			active_gen = *ag;
		if (active_gen >= ROSE_GENERATIONS)
			active_gen = 0;
	}
	rc = rose_parse_l2_l3_l4(skb, &ctx);

	/* A flow keeps the generation selected at its SYN. The flow
	 * map names the birth generation; a pure SYN with no pin
	 * records one at the active generation; a non-SYN packet
	 * with no pin (the flow predates the attach, or its pin was
	 * evicted) takes the active bundle, there being nothing
	 * better to know. Resolution produces an INDEX, and the
	 * bundle is fetched exactly once, below: fetching per
	 * candidate and re-pointing the bundle pointer doubled the
	 * verifier's state space through the template path and
	 * pushed the program over the 1M-instruction limit. */
	gen = active_gen;
	/* TS-coherence option A: pinned records whether THIS packet's
	 * flow has a pin (found, adopted, or recorded by this very
	 * packet's SYN). It gates every TSval shift below, via the
	 * per-CPU scratch the treatment sites read it back from:
	 * the generic path's and the template-miss path's shifts run
	 * only for a pinned flow, and under an OFFSET bundle the SYN
	 * template itself is skipped when the decision is clear (the
	 * template shifts the SYN's TSval as part of the rebuild, in
	 * syn_template.h, beyond the generic gate's reach). Egress
	 * thus shifts TSval only for pinned flows, so the ingress
	 * program's pins-only pairing is exact rather than
	 * approximate. The test mirrors the ingress program's:
	 * a pin RECORD exists (its generation validity is resolved
	 * the same way on both sides: an out-of-range generation
	 * degrades to the active bundle in both programs). */
	pinned = 0;
	if (rc == ROSE_OK) {
		struct rose_flow_key *fkp;
		struct rose_flow_val *fv;
		struct rose_scratch *sc;
		__u8 flags = 0;

		/* Publish the pin decision in the per-CPU scratch
		 * (rose_scratch.ts_pinned), zeroed first so a key
		 * build failure below leaves "unpinned": a packet
		 * whose key cannot be built cannot be paired at
		 * ingress either (the ingress program builds the
		 * same key), so unpinned is the coherent default.
		 * The local `pinned` dies with this block; the
		 * treatment sites read the decision back from the
		 * map, for the verifier-budget reason recorded in
		 * maps.h. */
		sc = bpf_map_lookup_elem(&rose_scratch_map, &key);
		if (sc)
			sc->ts_pinned = 0;

		fkp = bpf_map_lookup_elem(&rose_flow_scratch_map, &key);
		if (fkp &&
		    rose_flow_key_from_pkt(skb, &ctx, fkp) == 0) {
			bpf_skb_load_bytes(skb, ctx.l4_off + 13,
					   &flags, 1);
			fv = bpf_map_lookup_elem(&rose_flow_map, fkp);
			if (fv) {
				pinned = 1;
				if (fv->generation < ROSE_GENERATIONS) {
					gen = fv->generation;
					if (stats && !(flags & 0x02))
						stats->flow_hits++;
					else if (stats && ctx.is_syn &&
						 !(flags & 0x10))
						/* a pure SYN that finds
						 * an existing pin ADOPTS it
						 * (tuple reuse); counted,
						 * not silent. */
						stats->flow_pin_adoptions++;
				}
			} else if (ctx.is_syn && !(flags & 0x10)) {
				struct rose_flow_val nv;

				nv.generation = active_gen;
				if (bpf_map_update_elem(&rose_flow_map,
							fkp, &nv,
							BPF_ANY) == 0) {
					/* This SYN recorded the pin, so
					 * the flow IS pinned from this
					 * packet on and its TSval may
					 * shift. A failed recording
					 * leaves pinned at 0: the SYN
					 * and everything after it keep
					 * the native clock. */
					pinned = 1;
					if (stats)
						stats->flow_pins++;
				}
			} else if (!fv && stats) {
				/* a non-SYN packet with no pin
				 * falls back to the active bundle; the
				 * fallback is counted now (it was the
				 * degradation A15 named and nothing
				 * measured). TS-coherence option A
				 * carves TS out of this fallback: the
				 * packet is shaped by the active
				 * bundle for TTL, DF/IP-ID and window,
				 * but its TSval is NOT shifted (pinned
				 * stays 0), so an unpinned flow's
				 * clock is native at both programs. */
				stats->flow_pin_misses++;
			}
			if (flags & 0x04) /* RST: retire the pin eagerly */
				bpf_map_delete_elem(&rose_flow_map, fkp);
		}
		if (sc)
			sc->ts_pinned = pinned;
	}

	bundle = bpf_map_lookup_elem(&rose_bundle_map, &gen);
	if (!bundle || !rose_bundle_valid(bundle)) {
		/* Fail closed in the only safe direction available to a
		 * packet hook: no mutation. Attaching without a valid
		 * bundle is prevented by the manager, so reaching this
		 * branch means the configuration was lost or corrupted
		 * after attach; passing the packet unchanged keeps the
		 * host connected (no blackhole) and the stats counter
		 * tells the manager the protection is NOT active. */
		if (stats)
			stats->bundle_invalid++;
		return TC_ACT_OK;
	}
#ifdef ROSE_DOCKER_ADMISSION
	/* The paired nftables forward hook consumes this per-packet proof
	 * of local egress through a valid bundle. Host builds never set it. */
	skb->mark |= 0x40000000U;
#endif
	/* Traceroute membership environment (see rose_ttl_env):
	 * resolved once, here, where the verifier state count is
	 * low: the recorded native from the per-attach config,
	 * the other generation's bundle values for the R1 skew
	 * acceptance (bounded by the A74 rotation window), and
	 * the multicast destination test. */
	struct rose_ttl_env env = {};
	int rot_window = 0;
	{
		__u32 zero = 0;
		struct rose_attach_cfg *cfg =
			bpf_map_lookup_elem(&rose_attach_cfg_map, &zero);

		if (cfg && (cfg->flags & ROSE_CFG_F_VALID)) {
			env.native_v4 = cfg->native_v4;
			env.native_v6 = cfg->native_v6;
			env.flags |= ROSE_ENV_CFG_VALID;
			if (cfg->flags & ROSE_CFG_F_ROT_WINDOW)
				rot_window = 1;
		}
	}
	{
		__u32 other = gen ^ 1;

		if (other < ROSE_GENERATIONS) {
			struct rose_bundle *ob =
				bpf_map_lookup_elem(&rose_bundle_map,
						    &other);

			if (ob && rose_bundle_valid(ob) &&
			    (gen != active_gen || rot_window)) {
				/* During rotation, unpinned flows can absorb the standby TTL.
				 * Pinned flows can absorb the active TTL for their lifetime,
				 * then rewrite it to the value from their own generation. */
				env.other_v4 = ob->ttl_v4;
				env.other_v6 = ob->hop_limit_v6;
				env.flags |= ROSE_ENV_OTHER_VALID;
			}
		}
	}
	if (ctx.ip_version == ROSE_IP_V4) {
		__u8 db0 = 0;

		if (bpf_skb_load_bytes(skb, ctx.l3_off +
				       __builtin_offsetof(struct iphdr,
							  daddr),
				       &db0, 1) == 0 &&
		    (db0 & 0xf0) == 0xe0)
			env.flags |= ROSE_ENV_MCAST;
	} else if (ctx.ip_version == ROSE_IP_V6) {
		__u8 db0 = 0;

		if (bpf_skb_load_bytes(skb, ctx.l3_off +
				       __builtin_offsetof(struct ipv6hdr,
							  daddr),
				       &db0, 1) == 0 &&
		    db0 == 0xff)
			env.flags |= ROSE_ENV_MCAST;
	}

	if (rc == ROSE_ERR_NOT_TCP) {
		/* L3 parsed fine; the packet is not TCP. TTL is an
		 * IP-layer control and applies to EVERY packet, not
		 * just TCP: harness v6 showed ICMP echo requests
		 * leaving with the native TTL while SYNs were
		 * rewritten, because this branch used to return
		 * before the TTL block. Rewrite, then pass. */
		if (stats)
			stats->not_tcp++;
		rose_rewrite_ttl(skb, &ctx, bundle, stats, &env);
		rose_apply_df_ipid(skb, &ctx, bundle, stats);
		return TC_ACT_OK;
	}
	if (rc == ROSE_ERR_FRAGMENT) {
		/* fragmented datagrams get exactly one treatment,
		 * the IP-layer TTL/hop-limit rewrite, first fragment
		 * and later fragments alike. No fragment ever reaches
		 * the TCP path. */
		if (stats)
			stats->frag_skips++;
		rose_rewrite_ttl(skb, &ctx, bundle, stats, &env);
		return TC_ACT_OK;
	}
	if (rc == ROSE_ERR_JUMBO) {
		/* an IPv6 jumbogram's real length is not in the
		 * header; nothing about it can be safely computed, so
		 * it passes entirely unchanged (not even hop limit). */
		if (stats) {
			stats->frag_skips++;
			stats->jumbo_pass++; /* the untreated share of
		 * frag_skips, split out so TTL-treated
		 * fragments and wholly untreated
		 * jumbograms are separately readable. */
		}
		return TC_ACT_OK;
	}
		if (rc != ROSE_OK) {
		/* parse_errors stays the aggregate (every
		 * rejection counted once), and exactly one class
		 * counter moves with it, so the aggregate is
		 * always the sum of its classes. The rcs that can
		 * reach this branch are exactly NOT_IP, BOUNDS
		 * and UNSUPPORTED: NOT_TCP, FRAGMENT and JUMBO
		 * are dispatched above, and parse never returns
		 * NOT_SYN. NOT_IP is a frame with no IP header
		 * (nothing treatable); BOUNDS and UNSUPPORTED
		 * are IP frames passed fully untreated.
		 * INVARIANT (checker, A79 rider): parse_errors ==
		 * parse_not_ip + parse_bounds + parse_unsupported
		 * holds ONLY while the reachable set above is
		 * complete. The chain's final else is the guard:
		 * any other rc counts parse_unclassified, which
		 * no parse path can produce today, so a nonzero
		 * parse_unclassified in status means a parse
		 * change added a rejection without a class and
		 * the sum is broken, loudly, instead of the
		 * aggregate silently drifting from its classes.
		 * The unclassifiable code is NOT folded into a
		 * class: that would misattribute an IP-frame
		 * class to a rejection that may not be one. */
		if (stats) {
			stats->parse_errors++;
			if (rc == ROSE_ERR_NOT_IP)
				stats->parse_not_ip++;
			else if (rc == ROSE_ERR_BOUNDS)
				stats->parse_bounds++;
			else if (rc == ROSE_ERR_UNSUPPORTED)
				stats->parse_unsupported++;
			else
				stats->parse_unclassified++;
		}
		return TC_ACT_OK;
	}
	/* Pure SYN determination (parse guarantees TCP here). A pure
	 * SYN has SYN set and ACK clear; a SYN-ACK is a server-side
	 * artefact and Rose normalizes outbound client traffic
	 * (plan 0b), so SYN-ACKs take the generic path below. */
	{
		int pure_syn = 0;

		if (ctx.is_syn) {
			__u8 flags = 0;
			__u32 flags_off = ctx.l4_off + 13;

			if (bpf_skb_load_bytes(skb, flags_off, &flags, 1) == 0 &&
			    !(flags & 0x10)) /* ACK clear */
				pure_syn = 1;
		}

		if (pure_syn && (bundle->enable_flags & ROSE_EN_SYN_TEMPLATE)) {
			/* The pin decision, read back from the
			 * per-CPU scratch where the resolution block
			 * published it. */
			struct rose_scratch *sc =
				bpf_map_lookup_elem(&rose_scratch_map, &key);
			int ts_pin = sc ? sc->ts_pinned : 0;

			/* TS-coherence option A, the template exception:
			 * the template rebuild shifts the SYN's TSval
			 * itself (syn_template.h), so the generic pin
			 * gate below cannot reach it. If this SYN's pin
			 * recording failed under an OFFSET bundle, the
			 * flow will live unpinned with a native clock;
			 * applying the template would shift this one
			 * SYN and break "no pin ⟹ never shifted" at the
			 * flow's first packet. Skip the template
			 * instead: the SYN ships fully native (the A34
			 * disposition for a plan-inapplicable SYN) and
			 * is counted as a template miss. Under KEEP
			 * there is no shift to protect, and the gate
			 * does not bite. */
			if (!ts_pin &&
			    bundle->ts_policy == ROSE_TS_OFFSET) {
				if (stats)
					stats->template_miss++;
				return TC_ACT_OK;
			}
			/* plan BEFORE any store. If the template
			 * does not apply to this SYN, the packet ships
			 * fully native: no bundle TTL and no bundle
			 * window over the native layout, because that
			 * mixture is itself a fingerprint (a population
			 * TTL/window paired with a layout that never
			 * carries them). If it does apply, the bundle
			 * lands as a whole: template, then TTL, then
			 * window (the window edit reads TCP bytes 12..15
			 * fresh from the possibly resized packet). */
			if (rose_apply_syn_template(skb, &ctx, bundle,
						    NULL, 0) == 1) {
				int applied = rose_apply_syn_template(
					skb, &ctx, bundle, stats, 1);

				if (applied < 0) {
					if (stats)
						stats->apply_errors++;
				} else if (applied > 0) {
					if (stats)
						stats->syn_rewritten++;
					if (rose_rewrite_ttl(skb, &ctx, bundle, stats, &env) < 0)
						return TC_ACT_OK;
					rose_apply_df_ipid(skb, &ctx, bundle,
							   stats);
					if ((bundle->enable_flags &
					     ROSE_EN_WINDOW) &&
					    rose_set_window(skb, &ctx,
							    bundle->tcp_window) < 0) {
						if (stats)
							stats->csum_errors++;
						return TC_ACT_OK;
					}
				} else {
					/* Plan said applicable, commit hit a
					 * runtime failure before any store
					 * (change_tail): the packet is still
					 * fully native. Counted as a miss,
					 * never a partial bundle. */
					if (stats)
						stats->template_miss++;
					/* The layout ships native, but
					 * under ROSE_TS_OFFSET the flow
					 * clock must still shift IF the
					 * flow is pinned (this SYN is what
					 * pins it): the established packets
					 * will shift, so the SYN must too,
					 * or PAWS sees the clock jump
					 * backward at the first data
					 * segment. Unpinned (the pin
					 * recording failed), the whole
					 * flow keeps the native clock and
					 * nothing shifts, here or later.
					 * The decision is RE-READ from the
					 * scratch here (and at the miss
					 * below), not carried in ts_pin:
					 * a pin-derived value kept live
					 * across the plan/commit subtree
					 * doubles the verifier's explored
					 * states through it and the
					 * program exceeds the instruction
					 * limit (measured 2026-12-05:
					 * carried >1M, re-read 578k).
					 * Do not simplify this back. */
					rose_offset_tsval(skb, &ctx,
							  bundle, stats,
							  sc ? sc->ts_pinned : 0);
				}
			} else {
				if (stats)
					stats->template_miss++;
				rose_offset_tsval(skb, &ctx, bundle,
						  stats,
						  sc ? sc->ts_pinned : 0);
			}
			return TC_ACT_OK;
		}

		/* Generic path: TTL / hop limit for every TCP packet,
		 * before any further TCP work; the SYN window rewrite
		 * only on pure SYNs (a per-packet window transform of
		 * established flows is Phase 2). */
		if (rose_rewrite_ttl(skb, &ctx, bundle, stats, &env) < 0)
			return TC_ACT_OK;
		rose_apply_df_ipid(skb, &ctx, bundle, stats);
		/* TS-coherence option A: the generic TS shift is
		 * pin-gated. An unpinned packet (a pre-attach flow,
		 * an evicted pin, a SYN-ACK of an inbound connection
		 * this host terminates) keeps its native TSval here,
		 * exactly as the ingress program will leave its
		 * TSecr alone for want of a pin. */
		{
			struct rose_scratch *sc =
				bpf_map_lookup_elem(&rose_scratch_map, &key);

			rose_offset_tsval(skb, &ctx, bundle, stats,
					  sc ? sc->ts_pinned : 0);
		}

		if (!pure_syn) {
			if (stats)
				stats->not_syn++;
			return TC_ACT_OK;
		}

		if (bundle->enable_flags & ROSE_EN_WINDOW) {
			if (rose_set_window(skb, &ctx, bundle->tcp_window) < 0) {
				if (stats)
					stats->csum_errors++;
				return TC_ACT_OK;
			}
		}
	}

	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";