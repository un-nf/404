/*
 * Rose shared ABI: the identity bundle.
 *
 * This header is the SINGLE source of truth for the bundle layout. It is
 * included by the BPF program, the manager/loader, and the bundle tools.
 * Both sides static-assert the struct size (see ROSE_BUNDLE_SIZE and the
 * _Static_assert at the bottom of this file).
 *
 * One bundle = the Rose half of one someguy identity. When the fingerprint
 * rotates, the whole bundle is redrawn as one coherent unit from the common
 * population of ordinary devices (redesign plan section 0b). The kernel
 * program never invents values: everything it writes comes from this struct.
 *
 * Layout rules:
 * - All fields are fixed-size, naturally aligned, with explicit reserved
 *   padding. Never reorder or resize fields within an ABI version; bump
 *   ROSE_ABI_VERSION and keep the old struct available for migration.
 * - Multi-byte fields are stored in HOST byte order in the map; the BPF
 *   program converts at the wire boundary. (Version D's raw struct had no
 *   versioning at all; this header exists to make that class of drift
 *   impossible.)
 * - profile_revision + profile_digest bind the bundle to the profile it was
 *   generated from (plan section 11 item 7): readback of these fields is the
 *   "applied" acknowledgement. Requested != applied != observed.
 */
#pragma once

#include <linux/types.h>

#define ROSE_MAGIC 0x524F5345u /* "ROSE" */
/* ABI 2: profile_epoch added to the bundle. A generation's
 * identity is the triple (profile_id, profile_revision,
 * profile_epoch); the epoch is the manager-kept rotation counter,
 * decoupled from the authoring revision, and it is carried IN the
 * bundle so the manager enforces the monotonicity rules from the
 * artifact itself, not from a caller's say-so. ABI acceptance is
 * exact-or-nothing, so v1 bundles are refused, not migrated. */
#define ROSE_ABI_VERSION 2

/* Bundle flags (rose_bundle.flags) */
#define ROSE_BUNDLE_F_VALID 0x0001 /* bundle is complete and validated */

/* Enable flags (rose_bundle.enable_flags): which rewrites are active. */
#define ROSE_EN_TTL 0x00000001u        /* rewrite IPv4 TTL */
#define ROSE_EN_HOP_LIMIT 0x00000002u  /* rewrite IPv6 hop limit */
#define ROSE_EN_WINDOW 0x00000004u     /* rewrite TCP window on SYN */
#define ROSE_EN_SYN_TEMPLATE 0x00000008u /* rebuild SYN option layout */

/* df_policy values */
#define ROSE_DF_KEEP 0 /* leave DF and IP ID alone (Phase 1) */
#define ROSE_DF_SET 1  /* force DF on IPv4 packets. Only valid paired
			* with ROSE_IPID_ZERO_WHEN_DF: the pair is atomic
			* (Phase 2). The manager refuses any other
			* combination, and the kernel applies both in one
			* branch, so a half-pair state is unrepresentable
			* end to end. */

/* ipid_policy values */
#define ROSE_IPID_KEEP 0 /* leave IP ID to the stack (Phase 1) */
#define ROSE_IPID_ZERO_WHEN_DF 1 /* write IP ID 0 on IPv4 packets
				  * (the DF pair, above). Zero ID on a
				  * DF packet is what several ordinary
				  * stacks emit and removes the stack's
				  * per-destination ID counter from the
				  * wire entirely. */

/* sack_policy values */
#define ROSE_SACK_AS_TEMPLATE 0 /* SACK-permitted presence comes from template */

/* ts_policy values */
#define ROSE_TS_KEEP 0 /* copy the stack's TSval/TSecr into the template */
#define ROSE_TS_OFFSET 1 /* egress: TSval += ts_offset in the template;
			  * ingress: TSecr -= ts_offset (the pairing
			  * program, rose_ts_ingress.bpf.c, which the
			  * manager attaches iff this policy is active).
			  * The offset shifts the observed TS clock to a
			  * population-shaped epoch while keeping the
			  * stack's own clock rate and the PAWS/RTTM
			  * arithmetic coherent on both sides. */

/* ecn_policy values */
#define ROSE_ECN_KEEP 0 /* leave ECN negotiation to the stack/sysctl */

#define ROSE_OPT_TEMPLATE_MAX 40
#define ROSE_OFF_NONE 0xFF /* offset field sentinel: option absent */

struct rose_bundle {
	__u32 magic;              /* ROSE_MAGIC */
	__u16 abi_version;        /* ROSE_ABI_VERSION */
	__u16 flags;              /* ROSE_BUNDLE_F_* */
	__u32 profile_id;         /* generator-assigned profile identifier */
	__u32 profile_revision;   /* monotonic revision within the profile */
	__u64 profile_epoch;      /* rotation epoch: manager-kept
				   * monotonic counter, decoupled from
				   * the authoring revision. Generation
				   * identity is (id, revision, epoch). */
	__u8 profile_digest[16];  /* truncated SHA-256 of the source profile */
	__u32 enable_flags;       /* ROSE_EN_* */
	__u8 ttl_v4;              /* ordinary end-device TTL (e.g. 64, 128) */
	__u8 hop_limit_v6;        /* ordinary end-device hop limit */
	__u8 dscp_v4;             /* reserved: DSCP rewrite is not Phase 1 */
	__u8 ecn_policy;          /* ROSE_ECN_* */
	__u8 df_policy;           /* ROSE_DF_* */
	__u8 ipid_policy;         /* ROSE_IPID_* */
	__u8 sack_policy;         /* ROSE_SACK_* */
	__u8 ts_policy;           /* ROSE_TS_* */
	__u16 tcp_window;         /* window advertised on SYN (host order) */
	__u16 mss_v4;             /* MSS value written into the SYN template */
	__u16 mss_v6;             /* same, for IPv6 flows */
	__u8 wscale;              /* window scale written into the template */
	__u8 opt_template_len;    /* bytes used in opt_template, multiple of 4 */
	__u8 mss_off;             /* offset of MSS kind byte, or ROSE_OFF_NONE */
	__u8 ws_off;              /* offset of WS kind byte, or ROSE_OFF_NONE */
	__u8 ts_off;              /* offset of TS kind byte, or ROSE_OFF_NONE */
	__u8 reserved0;
	__s32 ts_offset;          /* reserved for Phase 2 TS offset policy */
	__u8 opt_template[ROSE_OPT_TEMPLATE_MAX];
	__u32 reserved1;
};

#define ROSE_BUNDLE_SIZE 112

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct rose_bundle) == ROSE_BUNDLE_SIZE,
	       "rose_bundle size drifted from ROSE_BUNDLE_SIZE");
#endif

/* ------------------------------------------------------------------ */
/* Rotation generations and per-flow pinning. The bundle map holds */
/* ROSE_GENERATIONS slots; an active-generation map names the slot    */
/* new flows adopt. At a TCP flow's SYN the egress program records    */
/* the flow's generation in the flow map, and every later packet of   */
/* the flow (egress and ingress alike) is shaped by the PINNED        */
/* generation's bundle, never the currently active one: a flow is     */
/* one stack personality end to end, and a rotation cannot rewrite    */
/* it mid-flight (A15 channel 1). The key is the canonical initiator  */
/* tuple: saddr/sport are the Rose host's (the flow initiator's),     */
/* daddr/dport the peer's, so the ingress program builds the same     */
/* key from the reversed packet. Ports are stored in network byte     */
/* order, exactly as read from the wire.                              */
/*                                                                    */
/* Recorded limit: a pin names a SLOT, not a bundle. The        */
/* manager therefore REFUSES a rotation whose target slot still has   */
/* live pins (state ROTATE_BLOCKED_PINS, no effect; "live" is the     */
/* manager socket-table definition at struct rose_flow_val): never    */
/* recycled under a live flow, and a flow that outlives two rotation   */
/* intervals keeps its birth personality to the end of its life. The  */
/* price is that a very long-lived flow can hold a rotation until it  */
/* ends, which is the operator's call to wait out, not the manager's  */
/* to override. Generation refcounting (holding the old bundle alive  */
/* in a dynamically allocated slot until its last pin dies) is the    */
/* known stronger design and the recorded upgrade path if the         */
/* refusal ever bites in practice.                                    */
/* ------------------------------------------------------------------ */
#define ROSE_GENERATIONS 2

struct rose_flow_key {
	__u8 family;		/* 4 or 6 */
	__u8 proto;		/* IPPROTO_TCP */
	__u16 sport;		/* initiator port, network order */
	__u16 dport;		/* peer port, network order */
	__u16 reserved;
	__u32 saddr[4];		/* initiator address (v4: word 0) */
	__u32 daddr[4];		/* peer address (v4: word 0) */
};

/* A51 liveness: a pin in the flow map is NOT proof of a live
 * flow. Pins die on RST or by LRU eviction, so a graceful FIN
 * close leaves a grave, and rotate's refusal (which counts
 * pins to its target slot) must not count graves: within a few
 * rotations every slot would hold one and rotation would
 * refuse forever. "Live" is therefore defined by the MANAGER,
 * from its own socket table: a pin is live iff a socket with
 * its tuple exists in /proc/net/tcp{,6} outside TIME_WAIT.
 * The kernel-side alternative (FIN tracking in the egress
 * program, retiring the pin on the close's final ACK) was
 * built and does not fit: rose_tc_egress verifies at the
 * 1M-instruction edge and every placement of the bookkeeping
 * pushed it over the limit. Giving the egress program
 * verifier headroom (a tail-call split) is the recorded route
 * to the kernel-side tracker, and a gateway form of Rose,
 * whose forwarded flows have no local sockets to consult,
 * needs it (or a conntrack read). Until then the socket-table
 * definition is the semantics of ROTATE_BLOCKED_PINS.
 *
 * One incompleteness in the race argument, recorded at the
 * Phase 2 closure audit: "pins can only retire" is not
 * strictly complete. A grave pin on the INACTIVE slot can be
 * re-adopted by 4-tuple reuse after TIME_WAIT expiry (the
 * adoption A52 now counts); an adoption landing between
 * rotate's pin count and its standby write becomes a live
 * flow on the slot being overwritten and takes one mid-flow
 * discontinuity when the slot is overwritten. The window is
 * narrow (graved tuple, inactive slot, reuse concurrent
 * with the rotation) and the blast radius is one flow.
 * Grave retirement (expiring pins the socket table no
 * longer backs, rather than merely not counting them) or
 * generation refcounting is what closes it; neither is
 * built. */
struct rose_flow_val {
	__u32 generation;	/* slot index into the bundle map */
};

/* ------------------------------------------------------------------ */
/* Per-attach config (traceroute reconciliation, Phase 3): the        */
/* host's RECORDED native initial TTL / hop limit, per family.        */
/* Written once by the manager at load-attach into its own map,       */
/* never rotated, never part of any bundle or digest: it is a         */
/* measured host fact, not profile content (design doc section        */
/* 4.4, rule R4). The egress program compares each packet's source    */
/* TTL against it to decide membership in the socket-chosen class:    */
/* a packet whose source TTL differs from the recorded native was     */
/* stamped by a socket that chose its TTL (traceroute probes,         */
/* diagnostics, fixed-TTL applications) and keeps its value; a        */
/* packet stamped with the native initial is default-class and        */
/* takes the bundle value, which is thereby reframed as the host's    */
/* initial TTL rather than a universal rewrite. An invalid/absent     */
/* config (flags without ROSE_CFG_F_VALID) means no native was        */
/* recorded and the program falls back to the pre-reconciliation      */
/* behaviour (stamp everything except 255), which is the only         */
/* safe reading of "no measurement on record".                        */
/* ------------------------------------------------------------------ */
#define ROSE_CFG_F_VALID 0x01 /* native_v4/native_v6 were recorded */
#define ROSE_CFG_F_ROT_WINDOW 0x02 /* rotation-coherence window
				    * open: set by rotate at the
				    * flip, cleared by the manager's
				    * close-rotation-window after watch
				    * --settings verifies coherence for
				    * the new active generation. While
				    * open, the OTHER generation's bundle
				    * values classify default (the A62
				    * skew acceptance); once closed,
				    * only the recorded native and the
				    * ACTIVE generation's value do. */

struct rose_attach_cfg {
	__u8 native_v4;		/* recorded native initial TTL */
	__u8 native_v6;		/* recorded native initial hop limit */
	__u8 flags;		/* ROSE_CFG_F_* */
	__u8 reserved0;
	__u32 reserved1;
};

/* ------------------------------------------------------------------ */
/* Gateway form (GW-1): per-device membership and bundles for        */
/* FORWARDED traffic. The gateway program (rose_gw.bpf.c) is a       */
/* separate program from the host egress program: the host form's    */
/* A67 rule (forwarded traffic receives NO treatment) is unchanged   */
/* and the host program is not modified. The gateway program         */
/* attaches at TC ingress on the gateway's LAN interface, where a    */
/* forwarded frame still carries its sender's MAC and its            */
/* un-decremented TTL.                                               */
/*                                                                   */
/* Membership (A59 as recommended, design note section 2): a         */
/* forwarded packet is a candidate only if its source MAC has a      */
/* record in rose_gw_dev_map; within candidacy, the TTL classifier   */
/* of treat.h runs keyed to THAT DEVICE's recorded native, so the    */
/* traceroute exemption survives per device. A device with no        */
/* record passes byte-identical (counted in rose_gw_counters). A     */
/* device whose family native is unrecorded passes that family's     */
/* TTL untreated (counted): the host form's A71 no-native fallback   */
/* (stamp everything but 255) is a statement about the host's own    */
/* stack and does NOT transfer to a stranger's device.               */
/*                                                                   */
/* Bundles: rose_gw_bundle_map holds ROSE_GENERATIONS slots per      */
/* device, slot_base + generation, assigned by the manager at        */
/* enrolment. The kernel binds a slot to its device by checking      */
/* the bundle's profile_id against the device record's (A58          */
/* guarantee 2, applied at read time: a planted or misplaced bundle  */
/* whose profile does not match the device's is invalid FOR THAT     */
/* DEVICE and the packet passes untreated). GW-1 creates no flow     */
/* pins for forwarded traffic: membership and bundle are resolved    */
/* per packet from the MAC, so A58's pin guarantees are GW-2         */
/* obligations (they arrive with TS pairing and A51 liveness),       */
/* designed for here but not yet load-bearing.                       */
/* ------------------------------------------------------------------ */
#define ROSE_GW_MAX_DEVICES 64

struct rose_gw_dev_key {
	__u8 mac[6];		/* the frame's source MAC, the key */
	__u8 reserved[2];
};

#define ROSE_GW_DEV_F_NATIVE_V4 0x01 /* native_v4 was recorded */
#define ROSE_GW_DEV_F_NATIVE_V6 0x02 /* native_v6 was recorded */
#define ROSE_GW_DEV_F_PROV_V4 0x04   /* native_v4 is PROVISIONAL
				      * (learned, not declared) */
#define ROSE_GW_DEV_F_PROV_V6 0x08   /* native_v6 is PROVISIONAL */

struct rose_gw_dev_val {
	__u32 slot_base;	/* this device's generation-0 index
				 * into rose_gw_bundle_map */
	__u32 active_gen;	/* 0 or 1 (bounds-checked at read) */
	__u32 profile_id;	/* the profile family the device
				 * draws from; bundles in its slots
				 * must carry this id to be valid
				 * for the device */
	__u8 native_v4;		/* recorded native initial TTL */
	__u8 native_v6;		/* recorded native initial hop limit */
	__u8 flags;		/* ROSE_GW_DEV_F_* */
	__u8 reserved0;
	__u64 epoch;		/* the device's rotation epoch, as
				 * published (GW-2 rotates it) */
};

/* Gateway-only counters that have no host-form counterpart (the
 * rest of the gateway program's telemetry uses struct rose_stats
 * in its own map). */
struct rose_gw_counters {
	__u64 unenrolled_pass;	/* forwarded packets whose source
				 * MAC has no device record: passed
				 * byte-identical, counted here */
	__u64 no_native_v4;	/* enrolled device, v4 native
				 * unrecorded: TTL passed untreated */
	__u64 no_native_v6;	/* same, IPv6 hop limit */
	/* GW-2 appends: fields are only ever appended,
	 * never inserted, so a GW-1 reader of the prefix is
	 * unaffected. */
	__u64 pin_device_mismatch; /* a flow pin whose recorded
				 * owning device does not match the
				 * packet's device (A58 guarantee 1):
				 * the pin is void for this packet,
				 * counted here */
	__u64 tail_call_fail;	/* bpf_tail_call to the treatment
				 * program returned (empty prog-array
				 * slot): the packet passed untreated.
				 * Attach verifies the slot, so a
				 * nonzero value means the chain was
				 * broken after attach */
	__u64 wan_unpinned;	/* return-path (WAN ingress) TCP
				 * packets whose flow has no pin:
				 * passed with TSecr untouched
				 * (option A, per direction) */
	__u64 ts_tsecr_shifted;	/* return-path TSecr values unshifted
				 * for pinned OFFSET flows (GW-2 TS
				 * pairing) */
	__u64 counter_anomaly;	/* generation-counter guard trips:
				 * a decrement found the counter at
				 * zero, or an increment found it
				 * saturated; the guard refused the
				 * arithmetic rather than wrapping */
	/* VPN V3.1 appends (B3): same append-only discipline. */
	__u64 uplink_v6_dropped; /* forwarded IPv6 packets dropped
				 * at LAN ingress because the gateway
				 * uplink is a v4-only tunnel: they
				 * could not egress through it, and
				 * the route-table blackhole does not
				 * govern the forwarded path (an
				 * on-segment destination never
				 * consults the default route), so
				 * the drop lives in the forwarding
				 * path itself */
};

/* Gateway forwarding policy (VPN V3.1, B3): one entry (key 0),
 * written by the manager at gw-attach and updated by
 * gw-uplink-on / gw-uplink-off. The ingress program reads it
 * per packet on the LAN role only.
 *
 * flags: ROSE_GW_POLICY_DROP_FWD_V6 while set, LAN-ingress
 * IPv6 packets with a global unicast destination are dropped
 * (TC_ACT_SHOT) instead of forwarded, EXCEPT neighbour
 * discovery (ICMPv6 types 133 to 136: link machinery, never
 * forwarded off the segment) and packets addressed to the
 * gateway itself (dst in own6: local delivery, not
 * forwarding). Link-local and multicast destinations are not
 * forwarded by a router at all and pass untouched.
 *
 * own6 holds the gateway's own global/ULA IPv6 addresses on
 * the LAN interface, captured by the manager at attach time
 * (at most ROSE_GW_POLICY_MAX_OWN6). */
#define ROSE_GW_POLICY_DROP_FWD_V6 0x1u
#define ROSE_GW_POLICY_MAX_OWN6 4
struct rose_gw_policy {
	__u32 flags;
	__u32 n_own6;
	__u8 own6[ROSE_GW_POLICY_MAX_OWN6][16];
};

/* ------------------------------------------------------------------ */
/* Gateway flow pins and generation counters (GW-2, A51 as designed, */
/* design note sections 3 and 4). GW-1 resolved membership and       */
/* bundle per packet and kept no flow state. GW-2 adds the flow      */
/* pin: at a forwarded flow's birth SYN the ingress program records  */
/* the generation the flow was born under, in rose_gw_flow_map,      */
/* keyed by the canonical initiator tuple (struct rose_flow_key,     */
/* the device is the initiator). Every later packet of the flow, in  */
/* BOTH directions (the gateway program also attaches at WAN         */
/* ingress, where the key is built reversed), is shaped by the       */
/* PINNED generation's bundle, never the device's currently active   */
/* one: the A15 rule, per device.                                    */
/*                                                                   */
/* A58 guarantees, carried by this struct: (1) a pin names its       */
/* owning device (slot_base) and profile; a lookup whose packet      */
/* device does not match the pin's owner finds the pin VOID          */
/* (counted in pin_device_mismatch, resolved as unpinned), never     */
/* honored across devices. (2) Generation selection is bounded by    */
/* the owning device's own two slots and the bundle fetched must     */
/* still pass rose_bundle_valid and the profile cross-check, so a    */
/* planted pin's worst case stays inside one device's coherence.     */
/* (3) Pins and counters live only in kernel maps: nothing is        */
/* logged, journaled, or written to disk, and gw-detach removes      */
/* the pins, so the state dies with the attach.                      */
/*                                                                   */
/* Liveness (A51(d), generation refcounting):                        */
/* rose_gw_gen_count_map[slot_base + generation] counts the flows    */
/* pinned to that device generation. The count is incremented        */
/* exactly once, when a pin is created at a birth SYN, and           */
/* decremented exactly once, when the pin retires. A pin retires     */
/* when (a) an RST is observed in either direction (immediately),    */
/* or (b) FINs have been observed in BOTH directions and a later     */
/* ACK-bearing packet is observed in either direction (the close's   */
/* final ACK, or an ACK of it): the retire test runs BEFORE the      */
/* current packet's FIN is recorded, so the final ACK itself is      */
/* still shaped by the pin it retires. A half-closed flow (one FIN)  */
/* keeps its pin until the second FIN or an RST. A pure SYN that     */
/* finds a pin with both FINs recorded (the final ACK was lost) is   */
/* a rebirth: the old pin's count is decremented, a fresh pin is     */
/* recorded at the active generation, and its count incremented. A   */
/* pure SYN that finds any other pin is a retransmission or tuple    */
/* reuse of a live flow (an adoption, counted in rose_stats): the    */
/* pin and the counters are untouched. A flow whose close is never   */
/* observed (the device vanishes mid-flow) leaks its count by        */
/* design: the count is the rotation guard's evidence, a leak        */
/* degrades toward refusal (the safe direction), and the escape is   */
/* the manager's journaled operator override at gw-rotate, never     */
/* an automatic timeout. The counters are __u64 and guarded: an      */
/* increment at saturation and a decrement at zero are refused       */
/* and counted (counter_anomaly), never wrapped.                     */
/*                                                                   */
/* The counters and pins are KERNEL-SIDE ONLY: the manager reads     */
/* the counters (gw-status, gw-rotate's refusal test) and never      */
/* writes them. A writer who could plant or corrupt a counter is     */
/* in the root/CAP_SYS_ADMIN trust class that can already replace    */
/* the manager, and the read-time guards bound the damage: a         */
/* corrupted counter can at worst make a rotation refuse (or, if     */
/* zeroed, let a rotation proceed whose guard evidence was forged    */
/* away, the same exposure the host form accepts for its socket      */
/* table, which is equally forgeable by that class). It can never    */
/* make the program serve a wrong bundle: bundle selection is        */
/* bounded per device and validated per packet regardless of the     */
/* counters, which carry no bundle content.                          */
/* ------------------------------------------------------------------ */
struct rose_gw_flow_val {
	__u32 slot_base;	/* owning device: its generation-0
				 * index into rose_gw_bundle_map */
	__u32 profile_id;	/* the profile the pin was created
				 * under; the fetched bundle must
				 * carry this id */
	__u32 generation;	/* birth generation (slot index
				 * relative to slot_base) */
	__u8 fin_out;		/* FIN observed from the initiator
				 * (the device) */
	__u8 fin_in;		/* FIN observed from the responder */
	__u8 counted;		/* this pin holds one count in
				 * rose_gw_gen_count_map */
	__u8 reserved0;
	__u32 reserved1;
};