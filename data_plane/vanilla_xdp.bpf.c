// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP vanilla (single-tier) XDP program.
 *
 * Ingress fast path: track flows destined to the configured victim IP,
 * maintain integer per-flow statistics in an LRU hash, and evaluate a
 * depth-bounded decision tree (at most VANILLA_MAX_DEPTH (12) node
 * visits, per-node ARRAY lookups; visit 1 is the root, so 12 visits
 * cover the root plus up to 11 descents along a path, which supports
 * depth-10 trees)
 * once a flow reaches min_pkts_to_eval packets. In enforce mode a
 * leaf_class of 1 drops the packet; everything else passes.
 *
 * Verifier discipline: every packet dereference is bounds-checked
 * against data_end before use, every map lookup result is checked,
 * all loops are compile-time bounded, all arithmetic is integer, the
 * stack stays well under 512 bytes (one 128-byte scratch state slot
 * plus a 96-byte feature vector, lifetimes disjoint), and there is no
 * tail call in this tier.
 *
 * Honesty notes (project-memory Rules 3 and 9): XDP sees ingress only,
 * so this program classifies RX traffic in whatever environment it is
 * attached in. Through the loader it is attached with the generic SKB
 * XDP mode (see og_loader.c); numbers produced under WSL2 / veth /
 * NetNS must be labeled as such and never reported as bare-metal
 * native-XDP line-rate results. byte_count counts whole frames
 * (data_end - data, including Ethernet/IP/transport headers), which is
 * the only length an ingress XDP program observes.
 *
 * LRU note: flow_table is an LRU hash. A lookup refreshes the entry
 * recency in the kernel LRU list, so hot flows stay resident; existing
 * flows are updated in place through the lookup pointer and need no
 * map update call. Only newly created flows are inserted.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "common_defs.h"

_Static_assert(VANILLA_MAX_DEPTH == 12, "VANILLA_MAX_DEPTH must be 12 node visits");

#define OG_ETH_P_IP 0x0800
#define OG_IPPROTO_TCP 6
#define OG_IPPROTO_UDP 17

#define OG_TCP_FIN 0x01
#define OG_TCP_SYN 0x02
#define OG_TCP_RST 0x04
#define OG_TCP_PSH 0x08
#define OG_TCP_ACK 0x10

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

/* Phase 4.5A vanilla-local config/metrics extensions.
 * common_defs.h keeps the Phase 1 og_config (16 bytes) and
 * xdp_metrics (72 bytes) layouts; these flat mirrors append the
 * new fields so the pinned vanilla maps grow in place (config
 * 32 bytes, metrics 96 bytes) without changing any pre-existing
 * field offset. og_loader.c carries byte-identical mirror
 * definitions for its vanilla writes/reads. Defaults (all-zero
 * extension fields) preserve the Phase 1 behaviour exactly:
 * frag_policy=0 passes non-initial fragments, and the wildcard
 * victim check below is inert when victim_ip_be is set. */
struct og_vanilla_config_ext {
	__u32 enforce_mode;
	__u32 min_pkts_to_eval;
	__u32 victim_ip_be;
	__u32 tree_loaded;
	__u32 frag_policy;
	__u32 lan_drop_prob_pct;
	__u32 cms_bank_idx;
	__u32 pad;
};

struct og_vanilla_metrics_ext {
	__u64 rx_pkts;
	__u64 pass_pkts;
	__u64 drop_pkts;
	__u64 flow_creates;
	__u64 flow_evals;
	__u64 bypass_pkts;
	__u64 unique_flows_eval;
	__u64 unique_flows_flagged;
	__u64 flow_flag_latched;
	__u64 ipv4_frag_pkts;
	__u64 ipv4_frag_dropped;
	__u64 lan_reply_dropped_asym;
};

_Static_assert(sizeof(struct og_vanilla_config_ext) == 32,
	       "og_vanilla_config_ext must be 32 bytes");
_Static_assert(sizeof(struct og_vanilla_metrics_ext) == 96,
	       "og_vanilla_metrics_ext must be 96 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, VANILLA_LRU_MAX_ENTRIES);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} flow_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, OG_MAX_TREE_NODES);
	__type(key, __u32);
	__type(value, struct dt_node);
} tree_nodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_vanilla_config_ext);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_vanilla_metrics_ext);
} metrics_map SEC(".maps");

char _license[] SEC("license") = "GPL";

static __always_inline int og_act_pass(struct og_vanilla_metrics_ext *met)
{
	if (met)
		met->pass_pkts++;
	return XDP_PASS;
}

static __always_inline int og_act_bypass(struct og_vanilla_metrics_ext *met)
{
	if (met) {
		met->bypass_pkts++;
		met->pass_pkts++;
	}
	return XDP_PASS;
}

static __always_inline int og_act_drop(struct og_vanilla_metrics_ext *met)
{
	if (met)
		met->drop_pkts++;
	return XDP_DROP;
}

SEC("xdp")
int xdp_prog(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 zero = 0;
	struct og_vanilla_metrics_ext *met =
		bpf_map_lookup_elem(&metrics_map, &zero);
	struct og_vanilla_config_ext *cfg =
		bpf_map_lookup_elem(&config_map, &zero);
	struct eth_hdr *eth;
	struct ipv4_hdr *iph;
	struct flow_key key;
	struct flow_state *st;
	__u64 ts;
	__u64 pkt_len;
	__u16 src_port = 0;
	__u16 dst_port = 0;
	__u8 tcp_flags = 0;
	__u8 is_syn = 0;
	__u8 is_ack = 0;
	__u8 is_psh = 0;
	__u8 is_fin = 0;
	__u8 is_rst = 0;
	__u32 verdict = 0;
	__u32 ihl_bytes = 0;

	if (met)
		met->rx_pkts++;

	if (!cfg)
		return og_act_pass(met);

	eth = data;
	if ((void *)(eth + 1) > data_end)
		return og_act_bypass(met);

	if (eth->proto != bpf_htons(OG_ETH_P_IP))
		return og_act_bypass(met);

	iph = (struct ipv4_hdr *)((void *)eth + sizeof(struct eth_hdr));
	if ((void *)(iph + 1) > data_end)
		return og_act_bypass(met);
	{
		__u32 ihl = (__u32)(iph->version_ihl & 0x0f) * 4;

		ihl_bytes = ihl;
		if (ihl < (unsigned int)sizeof(struct ipv4_hdr) || ihl > 60U)
			return og_act_bypass(met);
		if ((void *)iph + ihl > data_end)
			return og_act_bypass(met);
		/* Fragmented packets are not reassembled at XDP ingress.
		 * Count every fragment before the policy decision.
		 * Policy 0: non-initial fragments bypass (historical),
		 * initial fragments fall through to L4 parsing. */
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
					return og_act_drop(met);
				}
				if (is_non_initial)
					return og_act_bypass(met);
			}
		}
	}

	if (cfg->victim_ip_be != 0 &&
	    (__u32)iph->daddr != cfg->victim_ip_be)
		return og_act_bypass(met);

	if (iph->protocol == OG_IPPROTO_TCP) {
		struct tcp_hdr *tcp =
			(struct tcp_hdr *)((void *)iph + ihl_bytes);
		__u32 doff;

		if ((void *)(tcp + 1) > data_end)
			return og_act_bypass(met);

		doff = (__u32)(tcp->doff_res >> 4);
		if (doff < 5)
			return og_act_bypass(met);

		src_port = bpf_ntohs(tcp->source);
		dst_port = bpf_ntohs(tcp->dest);
		tcp_flags = tcp->flags;
		is_syn = (tcp_flags & OG_TCP_SYN) ? 1 : 0;
		is_ack = (tcp_flags & OG_TCP_ACK) ? 1 : 0;
		is_psh = (tcp_flags & OG_TCP_PSH) ? 1 : 0;
		is_fin = (tcp_flags & OG_TCP_FIN) ? 1 : 0;
		is_rst = (tcp_flags & OG_TCP_RST) ? 1 : 0;
	} else if (iph->protocol == OG_IPPROTO_UDP) {
		struct udp_hdr *udp =
			(struct udp_hdr *)((void *)iph + ihl_bytes);

		if ((void *)(udp + 1) > data_end)
			return og_act_bypass(met);

		src_port = bpf_ntohs(udp->source);
		dst_port = bpf_ntohs(udp->dest);
	} else {
		return og_act_bypass(met);
	}

	key.src_ip = (__u32)iph->saddr;
	key.dst_ip = (__u32)iph->daddr;
	key.src_port = src_port;
	key.dst_port = dst_port;
	key.proto = iph->protocol;
	key.pad[0] = 0;
	key.pad[1] = 0;
	key.pad[2] = 0;

	ts = bpf_ktime_get_ns();
	pkt_len = (__u64)((char *)data_end - (char *)data);

	st = bpf_map_lookup_elem(&flow_table, &key);
	if (!st) {
		struct flow_state init;

		init.pkt_count = 0;
		init.byte_count = 0;
		init.min_pkt_len = 0;
		init.max_pkt_len = 0;
		init.first_ts_ns = 0;
		init.last_ts_ns = 0;
		init.min_iat_us = 0;
		init.max_iat_us = 0;
		init.sum_iat_us = 0;
		init.syn_cnt = 0;
		init.ack_cnt = 0;
		init.psh_cnt = 0;
		init.fin_cnt = 0;
		init.rst_cnt = 0;
		init.verdict = 0;
		init.eval_count = 0;
		init.ever_evaluated = 0;
		init.ever_flagged = 0;

		if (bpf_map_update_elem(&flow_table, &key, &init, BPF_ANY) != 0)
			return og_act_pass(met);
		if (met)
			met->flow_creates++;

		st = bpf_map_lookup_elem(&flow_table, &key);
		if (!st)
			return og_act_pass(met);
	}

	if (st->pkt_count == 0) {
		st->min_pkt_len = pkt_len;
		st->max_pkt_len = pkt_len;
		st->first_ts_ns = ts;
		st->last_ts_ns = ts;
	} else {
		__u64 iat_us = 0;

		if (ts >= st->last_ts_ns)
			iat_us = (ts - st->last_ts_ns) / 1000;

		if (st->pkt_count == 1) {
			st->min_iat_us = iat_us;
			st->max_iat_us = iat_us;
		} else {
			if (iat_us < st->min_iat_us)
				st->min_iat_us = iat_us;
			if (iat_us > st->max_iat_us)
				st->max_iat_us = iat_us;
		}
		st->sum_iat_us += iat_us;
		st->last_ts_ns = ts;

		if (pkt_len < st->min_pkt_len)
			st->min_pkt_len = pkt_len;
		if (pkt_len > st->max_pkt_len)
			st->max_pkt_len = pkt_len;
	}

	st->pkt_count++;
	st->byte_count += pkt_len;
	if (is_syn)
		st->syn_cnt++;
	if (is_ack)
		st->ack_cnt++;
	if (is_psh)
		st->psh_cnt++;
	if (is_fin)
		st->fin_cnt++;
	if (is_rst)
		st->rst_cnt++;

	if (cfg->tree_loaded == 1 && st->pkt_count >= cfg->min_pkts_to_eval) {
		__s64 feat[12];
		__u16 idx = 0;
		int step;
		/* Latched counters (same definitions as og_metrics):
		 * capture the pre-eval flag first, latch this flow as
		 * evaluated once, and count this eval entry as latched
		 * when the flow was already flagged before it. */
		__u32 latched_before = st->ever_flagged ? 1 : 0;

		if (!st->ever_evaluated) {
			st->ever_evaluated = 1;
			if (met)
				met->unique_flows_eval++;
		}
		if (latched_before && met)
			met->flow_flag_latched++;

		og_compute_features(st, feat);

		/* At most VANILLA_MAX_DEPTH (12) node visits: visit 1 is the
		 * root and each further visit descends one edge, so 12 visits
		 * cover a root-to-leaf path of 12 nodes (depth-10 trees in the
		 * Phase 7 counting). */
		for (step = 0; step < VANILLA_MAX_DEPTH; step++) {
			__u32 idx32 = (__u32)idx;
			struct dt_node *node;
			__u16 next = 0;
			__u8 decision = 0;
			int rc;

			if (idx >= OG_MAX_TREE_NODES)
				break;

			node = bpf_map_lookup_elem(&tree_nodes, &idx32);
			if (!node)
				break;

			rc = og_tree_next(node, feat, &next, &decision);
			if (rc > 0) {
				verdict = (__u32)decision;
				break;
			}
			if (rc < 0)
				break;

			idx = next;
		}

		st->verdict = verdict;
		st->eval_count++;
		if (met)
			met->flow_evals++;
		if (verdict == 1 && !st->ever_flagged) {
			st->ever_flagged = 1;
			if (met)
				met->unique_flows_flagged++;
		}
	}

	if (cfg->enforce_mode == 1 && verdict == 1)
		return og_act_drop(met);

	return og_act_pass(met);
}
