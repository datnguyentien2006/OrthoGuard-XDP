// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP Phase 2 LAN-facing XDP program.
 *
 * Attached to the LAN-facing interface of the middlebox (Rule 3):
 * XDP sees ingress on that interface, which is the server-to-client
 * reply direction. For every IPv4 TCP/UDP reply whose source is the
 * configured victim, this program folds the packet into
 * lan_reply_map under the reversed canonical key (client -> victim
 * 5-tuple), so tier1 can derive server-side features (srv_pkts,
 * srv_bytes, TCP ack/rst sightings, asymmetry ratio) for the
 * matching forward flow. With the Phase 4.5A defaults
 * (frag_policy=0, lan_drop_prob_pct=0) it always returns XDP_PASS:
 * it accounts, it never filters. Non-default frag_policy=2 drops
 * fragments, and a non-zero lan_drop_prob_pct skips the reply
 * update (still PASS) for a flow-consistent subset of replies.
 *
 * Verifier discipline: every packet dereference is bounds-checked
 * against data_end before use (Ethernet, IPv4 with header length,
 * TCP with a minimum 20-byte header, UDP), every map lookup result
 * is checked, all arithmetic is integer, and there are no loops.
 *
 * Honesty notes (project-memory Rules 3 and 9): this program sees
 * only traffic ingressing the LAN-facing interface in generic SKB
 * mode under WSL2 / veth / NetNS through og_loader; it inspects no
 * egress on the victim host itself. Reply accounting is therefore
 * exactly as available at this tap point, and no performance claim
 * beyond that environment follows from it.
 *
 * Map definitions are identical in type, size, key, and value to
 * the tier1 object so og_loader can reuse the pinned fds.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "og_common.h"

#define OG_ETH_P_IP 0x0800
#define OG_IPPROTO_TCP 6
#define OG_IPPROTO_UDP 17

#define OG_TCP_ACK 0x10
#define OG_TCP_RST 0x04

struct eth_hdr {
	__u8 dst[6];
	__u8 src[6];
	__be16 proto;
} __attribute__((packed));

struct ipv4_hdr {
	__u8 version_ihl;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__be16 check;
	__be32 saddr;
	__be32 daddr;
} __attribute__((packed));

struct tcp_hdr {
	__be16 source;
	__be16 dest;
	__be32 seq;
	__be32 ack_seq;
	__u8 doff_res;
	__u8 flags;
	__be16 window;
	__be16 check;
	__be16 urg_ptr;
} __attribute__((packed));

struct udp_hdr {
	__be16 source;
	__be16 dest;
	__be16 len;
	__be16 check;
} __attribute__((packed));

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_LAN_REPLY_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_lan_reply_state);
} lan_reply_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_rt_config);
} og_config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_metrics);
} og_metrics_map SEC(".maps");

char _license[] SEC("license") = "GPL";

SEC("xdp")
int orthoguard_lan_rx(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 zero = 0;
	struct og_rt_config *cfg = bpf_map_lookup_elem(&og_config_map, &zero);
	struct og_metrics *met = NULL;
	__u32 ihl_bytes = 0;
	struct eth_hdr *eth;
	struct ipv4_hdr *iph;
	struct og_flow_key rev_key;
	struct og_lan_reply_state *st;
	__u64 frame_len;
	__u16 src_port = 0;
	__u16 dst_port = 0;
	__u8 tcp_flags = 0;
	__u8 is_tcp = 0;

	if (!cfg)
		return XDP_PASS;

	met = bpf_map_lookup_elem(&og_metrics_map, &zero);

	eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	if (eth->proto != bpf_htons(OG_ETH_P_IP))
		return XDP_PASS;

	iph = (struct ipv4_hdr *)((void *)eth + sizeof(struct eth_hdr));
	if ((void *)(iph + 1) > data_end)
		return XDP_PASS;
	{
		__u32 ihl = (__u32)(iph->version_ihl & 0x0f) * 4;

		ihl_bytes = ihl;
		if (ihl < (unsigned int)sizeof(struct ipv4_hdr) || ihl > 60U ||
		    (void *)iph + ihl > data_end)
			return XDP_PASS;
		/* Fragmented packets are not reassembled at XDP ingress.
		 * Count every fragment before the policy decision.
		 * Policy 0: non-initial fragments PASS with no reply
		 * update (historical); initial fragments fall through. */
		{
			__u16 frag = bpf_ntohs(iph->frag_off);
			__u8 is_frag = ((frag & 0x3fffU) != 0) ? 1 : 0;
			__u8 is_non_initial =
				((frag & 0x1fffU) != 0) ? 1 : 0;

			if (is_frag) {
				if (met)
					met->ipv4_frag_pkts++;
				if (cfg->frag_policy == 2 ||
				    (cfg->frag_policy == 1 &&
				     is_non_initial)) {
					if (met)
						met->ipv4_frag_dropped++;
					return XDP_DROP;
				}
				if (is_non_initial)
					return XDP_PASS;
			}
		}
	}

	/* Only victim-sourced replies belong in the reply table.
	 * victim_ip_be == 0 is the Phase 4.5A wildcard: every source
	 * is accepted into the reply table. */
	if (cfg->victim_ip_be != 0 &&
	    (__u32)iph->saddr != cfg->victim_ip_be)
		return XDP_PASS;

	if (iph->protocol == OG_IPPROTO_TCP) {
		struct tcp_hdr *tcp =
			(struct tcp_hdr *)((void *)iph + ihl_bytes);
		__u32 doff;

		if ((void *)(tcp + 1) > data_end)
			return XDP_PASS;

		doff = (__u32)(tcp->doff_res >> 4);
		if (doff < 5)
			return XDP_PASS;

		src_port = bpf_ntohs(tcp->source);
		dst_port = bpf_ntohs(tcp->dest);
		tcp_flags = tcp->flags;
		is_tcp = 1;
	} else if (iph->protocol == OG_IPPROTO_UDP) {
		struct udp_hdr *udp =
			(struct udp_hdr *)((void *)iph + ihl_bytes);

		if ((void *)(udp + 1) > data_end)
			return XDP_PASS;

		src_port = bpf_ntohs(udp->source);
		dst_port = bpf_ntohs(udp->dest);
	} else {
		return XDP_PASS;
	}

	/* Reversed canonical key in forward (client -> victim)
	 * direction, with host-order ports. */
	rev_key.src_ip = (__u32)iph->daddr;
	rev_key.dst_ip = (__u32)iph->saddr;
	rev_key.src_port = dst_port;
	rev_key.dst_port = src_port;
	rev_key.proto = iph->protocol;
	rev_key.pad[0] = 0;
	rev_key.pad[1] = 0;
	rev_key.pad[2] = 0;

	/* Phase 4.5A asymmetric-drop coin, before any lan_reply_map
	 * lookup/update: the hash is over the forward-direction
	 * rev_key with a fixed salt, so the decision is consistent
	 * for every packet of the same flow. pct is validated to
	 * 0..100 by the loader; a corrupt pct > 100 simply drops
	 * (as PASS with no update) every reply. */
	if (cfg->lan_drop_prob_pct > 0 &&
	    (og_hash32_a(&rev_key, 0x9e3779b9U) % 100U) <
		    cfg->lan_drop_prob_pct) {
		if (met)
			met->lan_reply_dropped_asym++;
		return XDP_PASS;
	}

	frame_len = (__u64)((char *)data_end - (char *)data);

	st = bpf_map_lookup_elem(&lan_reply_map, &rev_key);
	if (!st) {
		struct og_lan_reply_state init_state;

		init_state.srv_pkts = 0;
		init_state.srv_bytes = 0;
		init_state.srv_ack_seen = 0;
		init_state.srv_rst_seen = 0;

		if (bpf_map_update_elem(&lan_reply_map, &rev_key, &init_state,
					BPF_ANY) != 0)
			return XDP_PASS;
		st = bpf_map_lookup_elem(&lan_reply_map, &rev_key);
		if (!st)
			return XDP_PASS;
	}

	__sync_fetch_and_add(&st->srv_pkts, 1ULL);
	__sync_fetch_and_add(&st->srv_bytes, frame_len);
	/* srv_ack_seen/srv_rst_seen are set-once monotonic flags, so a
	 * plain store is race-safe here; the BPF backend cannot select
	 * a 32-bit atomic fetch-or for these __u32 fields. */
	if (is_tcp) {
		if (tcp_flags & OG_TCP_ACK)
			st->srv_ack_seen = 1;
		if (tcp_flags & OG_TCP_RST)
			st->srv_rst_seen = 1;
	}

	if (met)
		met->lan_reply_updates++;

	return XDP_PASS;
}
