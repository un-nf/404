/*
 * Rose TS ingress pairing program (Phase 2).
 *
 * The egress program's ROSE_TS_OFFSET policy adds the bundle's
 * ts_offset to every SYN's TSval, shifting the TS clock epoch the
 * peer observes. The peer echoes that shifted TSval back as TSecr.
 * Without a pairing rewrite, the local stack would read its own
 * clock shifted by the offset in every echoed value: PAWS stays
 * consistent (it tracks the peer's TSval, not ours), but RTTM
 * samples are inflated by exactly the offset, and any stack logic
 * comparing TSecr against recently sent TSvals sees a permanent
 * skew. This program subtracts the offset from TSecr on ingress,
 * so the stack sees its own clock while the peer sees the shifted
 * one. TSval on ingress (the peer's clock) is never touched: it is
 * not ours to normalize, and TSecr on egress is never touched
 * either (plan section 3 rule).
 *
 * The program is loaded by the manager when the TS pairing is
 * needed, and it reads configuration from the shared maps: the
 * manager reuses the egress object's pinned bundle, active-gen,
 * and flow map fds when loading this object, so there is exactly
 * one configuration channel, as everywhere else in Rose. The
 * offset it subtracts is the one from the bundle of the FLOW'S
 * PINNED GENERATION: the ingress packet's tuple is
 * reversed into the canonical initiator key, the flow map names
 * the generation the flow was born under, and that slot's bundle
 * supplies the offset. If the resolved bundle is absent,
 * invalid, or not OFFSET, every packet passes unchanged.
 *
 * TS-coherence option A (Bart's ruling on the Ruling 2 design
 * gap): pairing is PIN-GATED. A flow with no pin is NEVER paired:
 * the packet passes with TSecr untouched and is counted in the
 * stats map's unpinned slot. The earlier design fell back to the
 * active generation for unpinned flows, which was only sound
 * while "no pin" and "TSval never shifted" happened to coincide;
 * they did not (the egress generic path shifted pre-attach flows,
 * evicted flows, and SYN-ACKs of inbound connections). Option A
 * makes the premise true at the source: the egress program now
 * shifts TSval ONLY for pinned flows, so on both sides the rule
 * is the same sentence: TS treatment is exactly the pinned set.
 * The three unpinned populations are each correct untreated:
 * forwarded flows (never originated here, never shifted), local
 * flows with no pin (pre-attach or evicted; their TSvals stay
 * native at egress, so their TSecr is native here), and inbound
 * connections this host terminates (server-side traffic, outside
 * Rose's outbound-client scope; their TSecr echoes a native
 * TSval because the SYN-ACK was never shifted).
 *
 * Checksum handling follows the egress program's proven idiom for
 * scalar field edits (rose_set_window): bpf_csum_diff over the
 * 4 TSecr bytes, folded with BPF_F_MARK_MANGLED_0; a zero diff is
 * the checksum-neutral case and needs no fold.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "rose_abi.h"
#include "rose_common.h"
#include "parse.h"
#include "tcp_opts.h"
#include "csum.h"

/* Same names, types, and value layouts as the egress object's
 * configuration maps: the manager points these declarations at
 * the egress maps' fds with bpf_map__reuse_fd before load.
 * Declared locally (not via maps.h) so this object carries no
 * maps beyond the shared configuration and its own counter. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ROSE_GENERATIONS);
	__type(key, __u32);
	__type(value, struct rose_bundle);
} rose_bundle_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} rose_active_gen_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct rose_flow_key);
	__type(value, struct rose_flow_val);
} rose_flow_map SEC(".maps");

/* Counters, observability only. Not pinned: readable via the
 * program's map list (bpftool prog show / map dump) while the
 * pinned link keeps the program alive. The coherence suite
 * asserts on them so "the pairing ran" (and "the pairing
 * deliberately did not run") is evidence, not inference.
 *   key 0: TSecr rewrites (paired, pinned flows only);
 *   key 1: unpinned passes (parsed TCP packets whose flow has
 *          no pin: passed with TSecr untouched, option A). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} rose_ts_stats_map SEC(".maps");

/* Load up to ROSE_MAX_TCP_OPTS_LEN option bytes, one byte at a time
 * (the egress program's verifier-proven pattern, duplicated here
 * rather than shared: the two programs are separate objects, and
 * the pattern is small and stable). */
static __always_inline int rose_load_opts_bytes_in(struct __sk_buff *skb,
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

SEC("classifier")
int rose_ts_ingress(struct __sk_buff *skb)
{
	struct rose_bundle *bundle;
	struct rose_parse_ctx ctx = {};
	struct rose_tcp_opt_inv inv = {};
	__u8 opts[ROSE_MAX_TCP_OPTS_LEN] = {};
	__u32 key = 0;
	__u32 gen;
	int have_pin = 0;
	__u32 opts_off, opts_len, ecr_off;
	__u32 old_ecr, new_ecr;
	__u8 old4[4], new4[4];
	__s64 diff;
	int rc;

	rc = rose_parse_l2_l3_l4(skb, &ctx);
	if (rc != ROSE_OK)
		return TC_ACT_OK; /* not TCP / fragment / jumbo / parse
				   * failure: nothing to pair */

	/* Resolve the flow's pinned generation. The
	 * canonical key names the INITIATOR (the Rose host), so
	 * from an ingress packet: key saddr/sport are the packet's
	 * destination, key daddr/dport its source. */
	{
		struct rose_flow_key k;
		struct rose_flow_val *fv;
		__u32 *ag;

		__builtin_memset(&k, 0, sizeof(k));
		k.proto = IPPROTO_TCP;
		if (bpf_skb_load_bytes(skb, ctx.l4_off, &k.dport, 2) != 0 ||
		    bpf_skb_load_bytes(skb, ctx.l4_off + 2, &k.sport,
				       2) != 0)
			return TC_ACT_OK;
		if (ctx.ip_version == ROSE_IP_V4) {
			k.family = 4;
			if (bpf_skb_load_bytes(skb, ctx.l3_off + 12,
					       &k.daddr[0], 4) != 0 ||
			    bpf_skb_load_bytes(skb, ctx.l3_off + 16,
					       &k.saddr[0], 4) != 0)
				return TC_ACT_OK;
		} else {
			k.family = 6;
			if (bpf_skb_load_bytes(skb, ctx.l3_off + 8,
					       k.daddr, 16) != 0 ||
			    bpf_skb_load_bytes(skb, ctx.l3_off + 24,
					       k.saddr, 16) != 0)
				return TC_ACT_OK;
		}
		ag = bpf_map_lookup_elem(&rose_active_gen_map, &key);
		gen = ag ? *ag : 0;
		if (gen >= ROSE_GENERATIONS)
			gen = 0;
		fv = bpf_map_lookup_elem(&rose_flow_map, &k);
		if (fv) {
			have_pin = 1;
			if (fv->generation < ROSE_GENERATIONS)
				gen = fv->generation;
		}
	}

	/* Option A gate: no pin, no pairing. The packet's TSecr
	 * echoes a TSval the egress program never shifted (it
	 * shifts pinned flows only), so subtracting anything here
	 * would CREATE the skew this program exists to remove.
	 * Counted in the stats map's unpinned slot and passed
	 * untouched, before any bundle test: the pass does not
	 * depend on the bundle's policy, because an unpinned flow
	 * is untreated under every policy. */
	if (!have_pin) {
		__u32 ukey = 1;
		__u64 *n = bpf_map_lookup_elem(&rose_ts_stats_map,
					       &ukey);

		if (n)
			__sync_fetch_and_add(n, 1);
		return TC_ACT_OK;
	}

	bundle = bpf_map_lookup_elem(&rose_bundle_map, &gen);
	if (!bundle ||
	    bundle->magic != ROSE_MAGIC ||
	    bundle->abi_version != ROSE_ABI_VERSION ||
	    !(bundle->flags & ROSE_BUNDLE_F_VALID) ||
	    bundle->ts_policy != ROSE_TS_OFFSET ||
	    bundle->ts_offset == 0)
		return TC_ACT_OK;

	opts_off = ctx.l4_off + sizeof(struct tcphdr);
	if (ctx.tcp_hdr_len < sizeof(struct tcphdr))
		return TC_ACT_OK;
	opts_len = ctx.tcp_hdr_len - sizeof(struct tcphdr);
	if (opts_len == 0 ||
	    rose_load_opts_bytes_in(skb, opts_off, opts_len, opts) < 0)
		return TC_ACT_OK;
	if (rose_tcp_opts_inventory(opts, opts_len, &inv) != ROSE_OK ||
	    !inv.has_ts || inv.ts_ecr == 0)
		return TC_ACT_OK;

	old_ecr = inv.ts_ecr;
	new_ecr = old_ecr - (__u32)bundle->ts_offset;
	if (new_ecr == old_ecr)
		return TC_ACT_OK;

	ecr_off = opts_off + inv.ts_off + 6; /* kind,len,TSval(4) */
	old4[0] = (__u8)(old_ecr >> 24);
	old4[1] = (__u8)(old_ecr >> 16);
	old4[2] = (__u8)(old_ecr >> 8);
	old4[3] = (__u8)(old_ecr & 0xff);
	new4[0] = (__u8)(new_ecr >> 24);
	new4[1] = (__u8)(new_ecr >> 16);
	new4[2] = (__u8)(new_ecr >> 8);
	new4[3] = (__u8)(new_ecr & 0xff);

	diff = bpf_csum_diff((__be32 *)old4, sizeof(old4),
			     (__be32 *)new4, sizeof(new4), 0);
	if (diff < 0)
		return TC_ACT_OK;
	if (diff != 0 &&
	    rose_tcp_csum_replace(skb, &ctx, 0, (__u32)diff,
				  BPF_F_MARK_MANGLED_0) < 0)
		return TC_ACT_OK;
	if (bpf_skb_store_bytes(skb, ecr_off, new4, 4, 0) < 0)
		return TC_ACT_OK;
	{
		__u64 *n = bpf_map_lookup_elem(&rose_ts_stats_map, &key);

		if (n)
			__sync_fetch_and_add(n, 1);
	}
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";