/*
Packet Parsing Helpers (derived from Version C, 404_dev traffic-control branch)

Purpose
- Provide safe, verifier-friendly parsing for Ethernet/VLAN/IP/TCP.
- Produce offsets, protocol identifiers, and header pointers.
- Centralize bounds checks to keep program logic clean.

Best Practices
- Always validate bounds before dereferencing.
- Avoid pointer reuse after variable-length parsing.
- Keep VLAN loop bounded (max 2 tags).
*/

#pragma once

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/icmpv6.h>
#include <linux/tcp.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/in6.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "rose_common.h"

/* Bounds macro: ensure (ptr + len) <= data_end. */
#define ROSE_BOUNDS_OK(ptr, data_end, len) ((void *)(ptr) + (len) <= (void *)(data_end))

/*
Fallback minimal headers for BPF compilation on userspace headers
that only forward-declare these structs.
*/
#ifndef VLAN_HLEN
#define VLAN_HLEN 4
struct vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};
#endif

/* Local IPv6 extension headers to avoid system header conflicts. */
struct rose_ipv6_opt_hdr {
	__u8 nexthdr;
	__u8 hdrlen;
};

struct rose_frag_hdr {
	__u8 nexthdr;
	__u8 reserved;
	__be16 frag_off;
	__be32 identification;
};

/* Limit IPv6 extension header walk to keep verifier happy. */
#define ROSE_MAX_IPV6_EXT 6

/*
Single entry for L2/L3/L4 parsing to keep the main program small.

TODO:
- Split into parse_eth/parse_ipv4/parse_ipv6/parse_tcp helpers.
- Add VLAN parsing (max depth: ROSE_MAX_VLAN_DEPTH).
- Populate ctx offsets and protocol enums.
*/
static __noinline int rose_parse_l2_l3_l4(struct __sk_buff *skb,
													struct rose_parse_ctx *ctx)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	/* Packet length for the L3 length sanity checks is skb->len,
	 * NOT (data_end - data). data/data_end span only the LINEAR
	 * region; a data-carrying skb at TC egress is normally
	 * non-linear (payload in page frags, seen pre-segmentation),
	 * so comparing tot_len against the linear length rejected
	 * every data frame as ROSE_ERR_BOUNDS (probe-attributed,
	 * 2026-12-04: exactly one parse_error per data-bearing skb,
	 * and those frames silently got no TTL rewrite). Header
	 * ACCESS below still bounds-checks against data_end: headers
	 * live in the linear head, payload may not. */
	__u32 pkt_len = skb->len;
	__u32 off = 0;
	__u16 eth_proto;
	int i;

	if (!ROSE_BOUNDS_OK(data + off, data_end, sizeof(struct ethhdr)))
		return ROSE_ERR_BOUNDS;

	{
		struct ethhdr *eth = data + off;
		eth_proto = bpf_ntohs(eth->h_proto);
		off += sizeof(struct ethhdr);
	}

	#pragma unroll
	for (i = 0; i < ROSE_MAX_VLAN_DEPTH; i++) {
		if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
			if (!ROSE_BOUNDS_OK(data + off, data_end, sizeof(struct vlan_hdr)))
				return ROSE_ERR_BOUNDS;
			{
				struct vlan_hdr *vh = data + off;
				eth_proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
				off += sizeof(struct vlan_hdr);
			}
		} else {
			break;
		}
	}

	if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD)
		return ROSE_ERR_UNSUPPORTED;

	ctx->l2_off = 0;
	ctx->l3_off = off;
	ctx->eth_proto = eth_proto;

	if (eth_proto == ETH_P_IP) {
		struct iphdr *iph;
		__u32 ihl;
		__u32 tot_len;

		if (!ROSE_BOUNDS_OK(data + off, data_end, sizeof(struct iphdr)))
			return ROSE_ERR_BOUNDS;
		iph = data + off;
		ihl = iph->ihl * 4;
		if (ihl < sizeof(struct iphdr) || ihl > 60)
			return ROSE_ERR_BOUNDS;
		if (!ROSE_BOUNDS_OK(data + off, data_end, ihl))
			return ROSE_ERR_BOUNDS;

		tot_len = (__u32)bpf_ntohs(iph->tot_len);
		if (tot_len < ihl)
			return ROSE_ERR_BOUNDS;
		if (off + tot_len > pkt_len)
			return ROSE_ERR_BOUNDS;

		ctx->ip_version = ROSE_IP_V4;
		ctx->l4_off = off + ihl;
		ctx->ip_hdr_len = ihl;
		ctx->ipv4_tot_len = tot_len;
		ctx->l4_len = tot_len - ihl;
		ctx->l4_proto = (iph->protocol == IPPROTO_TCP) ? ROSE_L4_TCP :
					(iph->protocol == IPPROTO_UDP) ? ROSE_L4_UDP : ROSE_L4_NONE;

		/* fragmented datagrams (MF set or nonzero offset)
		 * route to the TTL-only path, mirroring the IPv6
		 * fragment guard below. Before this, a first fragment
		 * could take the template path while later fragments
		 * (no TCP header) fell into parse_errors: one
		 * datagram, two treatments. ctx already carries
		 * everything the TTL rewrite needs (l3_off,
		 * ip_version). */
		{
			__u16 frag_off = bpf_ntohs(iph->frag_off);

			if (frag_off & 0x3fff) /* MF (0x2000) | offset (0x1fff) */
				return ROSE_ERR_FRAGMENT;
		}
	} else if (eth_proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6h;
		__u16 payload_len;
		__u32 total_len;
		__u8 nexthdr;
		__u32 l4_off;
		__u32 l4_len;
		int ext_i;

		if (!ROSE_BOUNDS_OK(data + off, data_end, sizeof(struct ipv6hdr)))
			return ROSE_ERR_BOUNDS;
		ip6h = data + off;
		payload_len = bpf_ntohs(ip6h->payload_len);
		/* payload_len == 0 is a jumbogram (RFC 2675): the
		 * real payload length lives in a hop-by-hop option and
		 * can exceed 16 bits. Every length computation below
		 * would be wrong, including the resize math, so route
		 * it out here; the entry point passes it unchanged. */
		if (payload_len == 0) {
			ctx->ip_version = ROSE_IP_V6;
			return ROSE_ERR_JUMBO;
		}
		total_len = sizeof(struct ipv6hdr) + payload_len;
		if (off + total_len > pkt_len)
			return ROSE_ERR_BOUNDS;

		nexthdr = ip6h->nexthdr;
		l4_off = off + sizeof(struct ipv6hdr);
		l4_len = payload_len;

		#pragma unroll
		for (ext_i = 0; ext_i < ROSE_MAX_IPV6_EXT; ext_i++) {
			if (nexthdr == IPPROTO_HOPOPTS || nexthdr == IPPROTO_ROUTING ||
			    nexthdr == IPPROTO_DSTOPTS) {
				struct rose_ipv6_opt_hdr *oh;
				__u32 hdr_len;
				if (!ROSE_BOUNDS_OK(data + l4_off, data_end, sizeof(*oh)))
					return ROSE_ERR_BOUNDS;
				oh = data + l4_off;
				hdr_len = (__u32)(oh->hdrlen + 1) * 8;
				if (hdr_len < sizeof(*oh))
					return ROSE_ERR_BOUNDS;
				if (!ROSE_BOUNDS_OK(data + l4_off, data_end, hdr_len))
					return ROSE_ERR_BOUNDS;
				nexthdr = oh->nexthdr;
				l4_off += hdr_len;
				if (l4_len < hdr_len)
					return ROSE_ERR_BOUNDS;
				l4_len -= hdr_len;
				continue;
			}

			if (nexthdr == IPPROTO_FRAGMENT) {
				/* ANY fragment header routes the
				 * datagram to the TTL-only path, first
				 * fragment included. The old code walked
				 * through a first fragment into the TCP
				 * template path while non-first fragments
				 * were rejected as unsupported: one
				 * datagram, two treatments. */
				ctx->ip_version = ROSE_IP_V6;
				return ROSE_ERR_FRAGMENT;
			}

			if (nexthdr == IPPROTO_AH || nexthdr == IPPROTO_ESP)
				return ROSE_ERR_UNSUPPORTED;

			break;
		}

		if (nexthdr == IPPROTO_TCP) {
			ctx->l4_proto = ROSE_L4_TCP;
		} else if (nexthdr == IPPROTO_UDP) {
			ctx->l4_proto = ROSE_L4_UDP;
		} else {
			ctx->l4_proto = ROSE_L4_NONE;
		}

		ctx->ip_version = ROSE_IP_V6;
		ctx->l4_off = l4_off;
		ctx->ip_hdr_len = sizeof(struct ipv6hdr);
		ctx->ipv6_payload_len = payload_len;
		ctx->l4_len = l4_len;
	} else {
		return ROSE_ERR_NOT_IP;
	}

	if (ctx->l4_proto != ROSE_L4_TCP)
		return ROSE_ERR_NOT_TCP;

	if (!ROSE_BOUNDS_OK(data + ctx->l4_off, data_end, sizeof(struct tcphdr)))
		return ROSE_ERR_BOUNDS;

	{
		struct tcphdr *tcph = data + ctx->l4_off;
		__u32 doff = tcph->doff * 4;
		__u32 opts_len;

		if (doff < sizeof(struct tcphdr))
			return ROSE_ERR_BOUNDS;
		if (!ROSE_BOUNDS_OK(data + ctx->l4_off, data_end, doff))
			return ROSE_ERR_BOUNDS;
		opts_len = doff - sizeof(struct tcphdr);
		if (opts_len > ROSE_MAX_TCP_OPTS_LEN)
			return ROSE_ERR_BOUNDS;

		ctx->tcp_hdr_len = doff;
		ctx->payload_off = ctx->l4_off + doff;
		ctx->is_syn = tcph->syn ? 1 : 0;
	}

	return ROSE_OK;
}

/*
Robust Deployment TODOs
- Normalize parsing behavior across IPv4/IPv6 (consistent offsets).
- Track and expose parse errors in stats map.
*/