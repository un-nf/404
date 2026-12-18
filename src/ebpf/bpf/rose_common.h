/*
 * Rose kernel-side common types.
 *
 * Parse context, option inventory, and result codes shared by the BPF
 * headers. Data shapes only, no logic. NOT part of the userspace ABI:
 * the userspace ABI is rose_abi.h alone.
 *
 * Derived from Version C (404_dev traffic-control branch) common.h, with
 * the config struct removed: configuration now lives in rose_abi.h.
 */
#pragma once

#include <linux/types.h>

#define ROSE_MAX_VLAN_DEPTH 2
#define ROSE_MAX_TCP_OPTS_LEN 40
/* Option staging buffers are 64 bytes: the extra room past the
 * 40-byte option maximum gives the verifier slack for bounded
 * variable-offset stack accesses (see tcp_opts.h). */
#define ROSE_OPTS_BUF_LEN 64
#define ROSE_TCP_BASE_HDR_LEN 20

enum rose_ip_version {
	ROSE_IP_NONE = 0,
	ROSE_IP_V4 = 4,
	ROSE_IP_V6 = 6,
};

enum rose_l4_proto {
	ROSE_L4_NONE = 0,
	ROSE_L4_TCP = 6,
	ROSE_L4_UDP = 17,
};

enum rose_rc {
	ROSE_OK = 0,
	ROSE_ERR_BOUNDS = 1,
	ROSE_ERR_NOT_IP = 2,
	ROSE_ERR_NOT_TCP = 3,
	ROSE_ERR_NOT_SYN = 4,
	ROSE_ERR_UNSUPPORTED = 5,
	/* the datagram is fragmented (IPv4 MF/offset set, or an
	 * IPv6 fragment header is present). Fragments are routed to the
	 * TTL-only path: one datagram, one treatment, and no fragment
	 * ever reaches the TCP template path. */
	ROSE_ERR_FRAGMENT = 6,
	/* IPv6 jumbogram (payload_len == 0, real length lives in a
	 * hop-by-hop option). The length math cannot be done safely, so
	 * the frame passes entirely unchanged. */
	ROSE_ERR_JUMBO = 7,
};

/*
 * Parse context. Offsets are absolute from skb->data. All pointers must be
 * re-derived from offsets after any resize (bpf_skb_change_tail).
 */
struct rose_parse_ctx {
	__u32 l2_off;
	__u32 l3_off;
	__u32 l4_off;
	__u32 ip_hdr_len;
	__u32 tcp_hdr_len;
	__u32 payload_off;
	__u16 l4_len;
	__u16 eth_proto;
	__u8 ip_version;
	__u8 l4_proto;
	__u8 is_syn;
	__u16 ipv4_tot_len;
	__u16 ipv6_payload_len;
};

/* TCP option inventory. Offsets are relative to the start of the TCP header. */
struct rose_tcp_opt_inv {
	__u8 has_mss;
	__u8 has_ws;
	__u8 has_ts;
	__u8 has_sack;
	__u8 unknown_present;
	__u8 opts_len;
	__u16 mss_value;
	__u8 ws_value;
	__u32 ts_val;
	__u32 ts_ecr;
	__u8 mss_off;
	__u8 ws_off;
	__u8 ts_off;
	__u8 sack_off;
};

/* ------------------------------------------------------------------ */
/* Shared counter and scratch types (moved from maps.h, GW-1): the   */
/* gateway program counts into the same struct rose_stats layout in  */
/* its own stats map and stages options in the same struct           */
/* rose_scratch, so the treatment machinery in treat.h compiles      */
/* against one definition. The userspace mirror in rose_manager.c    */
/* must match struct rose_stats exactly, as before.                  */
/* ------------------------------------------------------------------ */

/* Per-CPU counters: the program's only telemetry in Phase 1. */
struct rose_stats {
	__u64 packets;        /* packets seen by the program */
	__u64 parse_errors;   /* parse rejections other than NOT_TCP /
			       * FRAGMENT / JUMBO: bounds failures,
			       * unsupported headers (AH/ESP, >2 VLAN
			       * tags), and non-IP ethertypes
			       * (ROSE_ERR_NOT_IP, e.g. ARP requests).
			       * Attribution (probe_parse_errors.sh,
			       * 2026-12-04): harness v7's 16-17 were
			       * ~15 data-bearing skbs rejected by the
			       * linear-length check (fixed in parse.h:
			       * lengths are checked against skb->len,
			       * not data_end-data) plus 1-2 ARP
			       * requests. On a healthy run the only
			       * expected residue is ARP-class frames.
			       * this field stays the AGGREGATE of
			       * the three classes appended at the end of
			       * this struct (parse_not_ip, parse_bounds,
			       * parse_unsupported); the entry point
			       * increments the aggregate and exactly one
			       * class per rejection, so the aggregate is
			       * always the sum of its classes. Readers
			       * that only need "any untreated frame"
			       * keep reading this field unchanged. */
	__u64 bundle_invalid; /* missing/invalid bundle: passed unchanged */
	__u64 not_tcp;        /* parsed, but not TCP */
	__u64 not_syn;        /* TCP, but not a pure SYN */
	__u64 ttl_rewritten;  /* IPv4 TTL or IPv6 hop-limit rewrites */
	__u64 syn_rewritten;  /* SYN template rebuilds applied */
	__u64 template_miss;  /* SYN seen but no template configured/skipped */
	__u64 csum_errors;    /* checksum helper failures */
	__u64 resized;        /* bpf_skb_change_tail resizes */
	__u64 apply_errors;   /* post-decision rebuild failures:
			       * counted apart from template_miss and
			       * csum_errors so a failed rebuild is
			       * never mislabeled as either */
	__u64 ttl_preserved;  /* packets whose SOURCE TTL/hop-limit was
			       * 255 and were deliberately NOT rewritten
			       * (A29: GTSM / mDNS / ND traffic keeps its
			       * 255; rewriting it would break the
			       * protocol and mark the host). Appended
			       * at the end: the userspace mirror in
			       * rose_manager.c must match this layout. */
	__u64 frag_skips;     /* fragmented datagrams routed to the
			       * TTL-only path plus IPv6
			       * jumbograms passed entirely unchanged
			       *. Neither reaches the TCP path.
			       * this field stays the AGGREGATE of
			       * the two; the jumbogram share is split
			       * out in the appended jumbo_pass counter,
			       * so the TTL-treated share is
			       * frag_skips - jumbo_pass. */
	__u64 df_ipid_applied; /* packets that took the Phase 2 DF +
			       * IP-ID atomic pair rewrite (bundle
			       * df_policy ROSE_DF_SET). Appended at the
			       * end: the userspace mirror in
			       * rose_manager.c must match this layout. */
	__u64 ts_offset_applied; /* non-template packets whose TSval
			       * took the ROSE_TS_OFFSET shift on the
			       * generic path (established flow + template
			       * misses). The SYN template path counts
			       * its own shift under syn_rewritten. */
	__u64 flow_pins;      /* SYNs that recorded a generation pin
				 *. Appended at the end: the
				 * userspace mirror must match. */
	__u64 flow_hits;      /* non-SYN packets shaped by a pinned
				 * generation rather than the active
				 * one (the A15 landing working). */
	__u64 flow_pin_adoptions; /* pure SYNs that found an
				 * existing pin and adopted it (tuple
				 * reuse). Before A52 the adoption
				 * was silent: nothing distinguished
				 * a first SYN from a reincarnation. */
	__u64 flow_pin_misses;	  /* non-SYN packets with no pin,
				 * which fall back to the active
				 * bundle. Before A52 that degradation
				 * (named by A15) was counted
				 * nowhere. */
	__u64 ttl_socket_chosen_v4; /* packets whose source TTL
				 * differed from the recorded native initial
				 * (and from both generations' bundle
				 * values): a local socket chose the TTL
				 * (traceroute-class), so the packet kept
				 * it byte for byte (traceroute
				 * reconciliation, design doc section 1).
				 * Appended at the end: the userspace
				 * mirror must match. */
	__u64 ttl_socket_chosen_v6; /* same, IPv6 hop limit. */
	__u64 ttl_mcast_pass; /* multicast-destined packets passed
				 * with TTL untouched, an explicit counted
				 * pass class (C-A1): multicast TTL is
				 * scope control chosen by the sender, and
				 * the class is named rather than folded
				 * into socket-chosen. */
	__u64 fwd_pass;       /* forwarded packets (ingress
			 * ifindex nonzero at egress): out of
			 * membership scope for the host form.
			 * The membership rule was written for
			 * locally originated traffic; a
			 * forwarded packet's TTL was chosen by
			 * ANOTHER stack, and classifying it
			 * against this host's recorded native
			 * either rewrites a stranger's default
			 * or exempts a stranger's traffic
			 * whole. Forwarded packets keep their
			 * TTL and are counted here, apart.
			 * EXTENDED program-wide (checker
			 * Residual 1 on the pre-soak read,
			 * Bart's ruling): the origin test now
			 * sits at the entry point, before
			 * generation resolution and every
			 * treatment, so a forwarded packet
			 * receives NO treatment of any kind
			 * (no DF/IP-ID, no SYN template, no
			 * window, no TS offset, no flow pin)
			 * and this counter is the ONLY counter
			 * that moves for it, exactly once.
			 * Appended at the end: the userspace
			 * mirror must match. */
	__u64 membership_fallback; /* TTL stamps applied with
			 * NO recorded native (cfg invalid):
			 * the fallback flattens everything
			 * but 255. Counted apart from
			 * ttl_rewritten so the fallback is a
			 * visible state, not a silent mode;
			 * eval_protection also refuses to
			 * call a native-recorded attach
			 * PROTECTED while its cfg is invalid.
			 * Appended at the end. */
	__u64 parse_not_ip;   /* the NOT_IP class of
			 * parse_errors: ROSE_ERR_NOT_IP, a
			 * non-IP ethertype (ARP, LLDP, EAPOL,
			 * neighbour probes). No IP header
			 * exists; nothing Rose could ever
			 * treat. Appended at the end: the
			 * userspace mirror in rose_manager.c
			 * must match this layout. */
	__u64 parse_bounds;   /* the BOUNDS class of
			 * parse_errors: ROSE_ERR_BOUNDS on an
			 * IP frame (a header running past the
			 * packet, a length field contradicting
			 * the frame). A fully untreated IP
			 * packet: with parse_unsupported, the
			 * fail-open class A79 exists to make
			 * visible apart from NOT_IP noise. */
	__u64 parse_unsupported; /* the UNSUPPORTED class of
			 * parse_errors: ROSE_ERR_UNSUPPORTED
			 * (VLAN tags past the depth limit,
			 * IPv6 AH/ESP in the header chain).
			 * Also a fully untreated IP packet. */
	__u64 jumbo_pass;     /* IPv6 jumbograms passed
			 * entirely unchanged, split out
			 * of frag_skips so the two populations
			 * sharing that counter are separately
			 * readable: TTL-treated fragments
			 * (frag_skips - jumbo_pass) versus
			 * wholly untreated jumbograms. */
	__u64 parse_unclassified; /* A79 rider (checker): counted
			 * ONLY by the final else of the entry
			 * point's parse-error class chain, for a
			 * parse return code that is none of
			 * NOT_IP / BOUNDS / UNSUPPORTED. No parse
			 * path returns such a code today (NOT_TCP,
			 * FRAGMENT and JUMBO are dispatched before
			 * the chain, and parse never returns
			 * NOT_SYN), so the counter is zero by
			 * construction; a nonzero value means a
			 * new rejection landed without a class and
			 * the parse_errors aggregate no longer
			 * equals the sum of its three classes. It
			 * exists so that failure is loud in status
			 * output instead of a silent invariant
			 * break. Appended at the end: the
			 * userspace mirror in rose_manager.c must
			 * match this layout. */
};

/* Per-CPU scratch for the SYN option staging buffers. The BPF stack
 * is 512 bytes; two 64-byte buffers plus parse context do not fit
 * alongside everything else once the helpers inline (clang: "BPF
 * stack limit exceeded", 2026-12-04). Per-CPU means a packet being
 * processed on one CPU never races another CPU's packet. */
struct rose_scratch {
	__u8 old_opts[ROSE_OPTS_BUF_LEN];
	__u8 new_opts[ROSE_OPTS_BUF_LEN];
	__u32 ts_pinned; /* TS-coherence option A: the per-packet
			 * pin decision, published by the egress
			 * generation-resolution block and read back
			 * at the TS treatment sites. It travels in
			 * this per-CPU map rather than in a local
			 * variable because a two-valued local kept
			 * live across the whole treatment section
			 * multiplied the verifier's explored states
			 * past the instruction limit (570k -> 1M+,
			 * E2BIG at load, 2026-12-05): map contents
			 * are not verifier state, and each read site
			 * pays only its own local branch. BPF-only:
			 * no userspace mirror reads this struct. */
};