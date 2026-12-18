/*
 * Rose sockops coherence program (Phase 2).
 *
 * Some SYN-shape fields are decided by the stack below TC's reach:
 * the initial receive window and ECN negotiation when the stack
 * sysctl default is off. The generator's stack section carries
 * these as sockops settings; this program applies them per socket
 * through the sock_ops operator interface:
 *
 *   - BPF_SOCK_OPS_RWND_INIT: the configured initial advertised
 *     window IN PACKETS (MSS units), delivered through
 *     skops->reply, the sock_ops value channel. The program's own
 *     return value is only a status (the verifier enforces
 *     [0, 1] for this program type: an earlier draft returned the
 *     window and -1 directly and was rejected at load, R0 range
 *     [0,1] in the log). The generator computes the packet count
 *     from the profile's byte window and MSS, so the value the
 *     kernel applies is the profile's value, expressed in the
 *     units this interface speaks.
 *   - BPF_SOCK_OPS_NEEDS_ECN: reply 1 when the profile negotiates
 *     ECN, so ECN is negotiated even when the tcp_ecn sysctl is 0.
 *     (This is an operator the kernel consults, not a callback
 *     flag: an earlier draft of this file set cb flags that do not
 *     exist in the uapi enum, caught at first compile.)
 *   - TCP_WINDOW_CLAMP, when configured, is applied with
 *     bpf_setsockopt at the connect and established callbacks: the
 *     clamp caps the receive window the stack will ever advertise,
 *     so the profile's window story stays coherent for the flow's
 *     whole life, not just its first packet.
 *
 * Configuration is a single-entry ARRAY map, written by the
 * coherence tooling (bpftool in the reference flow) from the
 * generator's .settings file. Absent or all-zero config: the
 * program has no opinion about anything. This is a settings
 * applier, not a second configuration channel: the values
 * originate in the same profile JSON as the TC bundle, and
 * generation refuses divergence.
 *
 * Documented non-goals (plan section 3): ISN values, the TSval
 * clock RATE, and retransmission behaviour are not reachable from
 * sockops either; they stay native and are recorded as residual
 * coherence limits, not silently implied.
 */
#include <linux/bpf.h>
#include <linux/tcp.h>
#include <linux/in.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct rose_sockops_cfg {
	__u32 rwnd_init_packets; /* BPF_SOCK_OPS_RWND_INIT units;
				  * 0 = no opinion */
	__u32 window_clamp;      /* bytes; 0 = no clamp */
	__u32 flags;             /* bit 0: needs_ecn */
};

#define ROSE_SOCKOPS_F_NEEDS_ECN (1U << 0)

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rose_sockops_cfg);
} rose_sockops_cfg_map SEC(".maps");

static __always_inline struct rose_sockops_cfg *rose_cfg(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&rose_sockops_cfg_map, &key);
}

/* Invocation counts per op (index = op, capped). Observability
 * for the coherence tests: whether an op fired is evidence, not
 * something to infer from side effects that have other causes. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64);
} rose_sockops_stats_map SEC(".maps");

static __always_inline void rose_count_op(__u32 op)
{
	__u64 *n;

	if (op >= 64)
		op = 63;
	n = bpf_map_lookup_elem(&rose_sockops_stats_map, &op);
	if (n)
		__sync_fetch_and_add(n, 1);
}

static __always_inline void rose_apply_clamp(struct bpf_sock_ops *skops)
{
	struct rose_sockops_cfg *cfg = rose_cfg();

	if (cfg && cfg->window_clamp) {
		__u32 clamp = cfg->window_clamp;

		bpf_setsockopt(skops, IPPROTO_TCP, TCP_WINDOW_CLAMP,
			       &clamp, sizeof(clamp));
	}
}

SEC("sockops")
int rose_sockops(struct bpf_sock_ops *skops)
{
	rose_count_op(skops->op);
	/* Value ops answer through skops->reply and return 0:
	 * tcp_call_bpf() returns the reply only when the program
	 * returns 0 (any other return reads as "no opinion", -1).
	 * A first version returned 1 with the reply set and the
	 * kernel ignored the values entirely; the wire showed the
	 * native stack. Notification callbacks return 1; their
	 * return value is discarded. */
	switch (skops->op) {
	case BPF_SOCK_OPS_RWND_INIT: {
		struct rose_sockops_cfg *cfg = rose_cfg();

		if (cfg && cfg->rwnd_init_packets)
			skops->reply = cfg->rwnd_init_packets;
		return 0;
	}
	case BPF_SOCK_OPS_NEEDS_ECN: {
		struct rose_sockops_cfg *cfg = rose_cfg();

		if (cfg && (cfg->flags & ROSE_SOCKOPS_F_NEEDS_ECN))
			skops->reply = 1;
		return 0;
	}
	case BPF_SOCK_OPS_TCP_CONNECT_CB:
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
	case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
		rose_apply_clamp(skops);
		break;
	default:
		break;
	}
	return 1;
}

char _license[] SEC("license") = "GPL";