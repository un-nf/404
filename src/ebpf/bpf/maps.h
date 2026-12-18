/*
 * Rose BPF map definitions.
 *
 * The bundle map is the ONLY configuration channel. It is pinned by name
 * under /sys/fs/bpf/404/ by the manager, which is the single writer
 * (redesign plan section 11 item 3). The kernel program treats an absent,
 * malformed, or unvalidated bundle as "no configuration": it passes the
 * packet unchanged. It never falls back to compiled-in values (that was
 * Version A's model) and never sees a zeroed profile as instructions
 * (that was Version D's boot blackhole).
 */
#pragma once

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "rose_abi.h"
#include "rose_common.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ROSE_GENERATIONS);
	__type(key, __u32);
	__type(value, struct rose_bundle);
	/* No LIBBPF_PIN_BY_NAME here, deliberately: libbpf would
	 * auto-pin at /sys/fs/bpf/<name> on load, outside the private
	 * pin directory (checker F-1: pin permissions are the map ACL),
	 * and would then refuse the manager's explicit pin at the
	 * private path (found by harness v3, 2026-12-04). The manager
	 * is the only pinning actor and pins at /sys/fs/bpf/404/. */
} rose_bundle_map SEC(".maps");

/* The active rotation generation: the bundle-map slot new flows
 * adopt at their SYN. One u32 in an array map so the
 * manager flips it with a single verified map write. Zero at
 * load: generation 0 is the attach generation. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} rose_active_gen_map SEC(".maps");
/* Per-attach config (traceroute reconciliation): the recorded
 * native initial TTL / hop limit for this attach, written once by
 * the manager at load-attach and never rotated (rose_abi.h,
 * struct rose_attach_cfg). Pinned alongside the other maps; the
 * pin directory's privacy is the access control, as with every
 * map here. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rose_attach_cfg);
} rose_attach_cfg_map SEC(".maps");


/* Per-flow generation pins: at a flow's SYN the egress program records the
 * generation the flow was born under; every later packet of the
 * flow uses that slot. LRU so a long-lived host sheds dead flows
 * under memory pressure instead of failing new ones; a pin lost
 * to eviction degrades that flow to the active generation (its
 * SYN predates the loss, so the visible effect is bounded).
 * RST deletes the pin eagerly; a FIN close leaves the pin
 * until LRU eviction, and rotate's liveness test (the socket
 * table, rose_abi.h) is what keeps such graves from blocking
 * rotation. The pin-less non-SYN fallback and the SYN adoption
 * of a surviving pin are both counted (rose_stats, A52).
 * Non-TCP traffic has no tuple to pin and always uses the
 * active generation. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct rose_flow_key);
	__type(value, struct rose_flow_val);
} rose_flow_map SEC(".maps");

/* Per-CPU scratch holding the flow key while it is built. The
 * key lives in map memory, NOT on the BPF stack, on purpose:
 * with the key on the stack, the verifier's state at the SYN
 * template path diverged per flow-resolution outcome (hit, miss,
 * insert) and the program went over the 1M-instruction
 * complexity limit (measured: the same program with the key in
 * this map loads; with the key on the stack it does not). Map
 * value contents are not part of verifier state equivalence, so
 * the resolution outcomes converge before the template path. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rose_flow_key);
} rose_flow_scratch_map SEC(".maps");

/* (The value type lives in rose_common.h, shared with the
 * gateway program, which defines its own maps of the same types.) */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rose_stats);
} rose_stats_map SEC(".maps");

/* (The value type lives in rose_common.h, shared with the
 * gateway program, which defines its own maps of the same types.) */

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rose_scratch);
} rose_scratch_map SEC(".maps");