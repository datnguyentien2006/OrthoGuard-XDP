// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP vanilla (single-tier) XDP program, Phase 7D-1 v2
 * upgrade.
 *
 * Baseline semantics (intentional comparison point against tier1/
 * tier2): one bounded decision tree on the victim host ingress,
 * silent DROP on a clear-attack leaf in enforce mode, no RST
 * injection, no teardown, no quarantine, no tier2 escalation. A
 * leaf_class 2 (uncertain) decision PASSes in this baseline.
 *
 * Contract: this program includes only og_common.h (v2). Flow keys
 * are the canonical client->server og_flow_key (ports and address
 * words as-on-wire), per-flow state is og_flow_state, and the
 * shared maps og_config_map (og_rt_config), og_metrics_map
 * (og_metrics) and egress_reply_map (og_egress_reply) are defined
 * byte-identically to orthoguard_tier1.bpf.c and
 * orthoguard_egress_tc.bpf.c so og-attach-vanilla-host can pin one
 * shared instance that the TC egress program reuses.
 *
 * Tree node layout: the tree map value is a LOCAL 16-byte node
 * identical to common_defs.h struct dt_node (feature_id u16,
 * is_leaf u8, leaf_class u8, left_child u16, right_child u16,
 * threshold s64 at offset 8), NOT og_common.h struct og_dt_node
 * (24 bytes, threshold at offset 16, plus leaf_score/pad). The
 * loader's existing vanilla model path (og_parse_model_csv into
 * struct dt_node, og_write_tree_fd) writes 16-byte values; keeping
 * this layout byte-identical keeps those CSVs loadable unchanged.
 * Capacity is unchanged from the pre-v2 program (512 nodes); the
 * map is renamed tree_nodes -> vanilla_nodes per the Phase 7D-1
 * brief (loader pinning and og-detach-host follow the new name).
 *
 * Per-packet order for tracked flows (mirrors tier1):
 *   stats update (og_update_flow_stats below, copied from tier1)
 *   -> window rollover when win_pkts > OG_WINDOW_PKTS (32), with
 *      base_srv_pkts/base_srv_bytes re-snapshotted from
 *      egress_reply_map and epoch_id incremented
 *   -> eval gate: win_pkts (feature 6) < min_pkts_to_eval PASSes
 *      with sub_threshold_pass++
 *   -> handshake RTT derivation (see below), feature computation
 *      via og_compute_features18, bounded tree walk (at most
 *      VANILLA_MAX_DEPTH (12) node visits).
 *
 * Handshake RTT divergence from tier1 (documented): tier1 derives
 * handshake_rtt_us from the stateless SYN cache (syn_cache_map)
 * entry plus the egress first-reply timestamp. This baseline has
 * no SYN cache, so it derives the same quantity from the flow
 * state itself: once a SYN has been seen on this flow
 * (syn_cnt > 0 after the stats update) and the egress entry's
 * first_reply_ns is later than the flow's first_ts_ns (the first
 * tracked packet, normally the SYN), handshake_rtt_us is set
 * once to (first_reply_ns - first_ts_ns) / 1000.
 *
 * Victim filter: og_rt_config carries only the IPv4 victim field
 * (victim_ip_be). When it is nonzero, IPv4 flows whose
 * dst_ip[0] != victim_ip_be bypass (PASS + bypass_pkts), and ALL
 * IPv6 flows bypass (PASS + bypass_pkts): there is no IPv6 victim
 * field to match against, so a configured victim disables IPv6
 * tracking in this baseline rather than tracking every IPv6 flow.
 * This differs from tier1, which tracks IPv6 flows regardless.
 *
 * Metrics mapping onto shared og_metrics (no fields are invented;
 * legacy vanilla-only counters without an og_metrics equivalent
 * are dropped and noted here):
 *   rx_pkts, bypass_pkts, flow_creates, sub_threshold_pass,
 *   ipv4_frag_pkts, ipv4_frag_dropped, ipv6_pkts, vlan_pkts:
 *        same names/semantics as tier1 (egress_reply_updates is
 *        counted by the TC egress program on this shared map);
 *   legacy pass_pkts (tree leaf 0 -> PASS, plus all other PASSes)
 *     -> tier1_fast_pass++ only when the walk resolves to leaf
 *        class 0 (including the invalid-feature-id and
 *        visit-exhaustion defaults to leaf 0 below);
 *   legacy drop_pkts (leaf 1 in enforce mode -> DROP)
 *     -> tier1_fast_drop++ (enforce mode only, as in tier1);
 *   legacy flow_evals (one per tree eval) -> NO og_metrics field
 *        exists; per-flow st->eval_count++ counts every eval, and
 *        the latch counters unique_flows_eval (first eval per
 *        flow), unique_flows_flagged (first leaf-1 verdict per
 *        flow) and flow_flag_latched (eval entries entered with
 *        ever_flagged already set) keep the pre-v2 definitions;
 *   a leaf-1 verdict in observe mode and a leaf-2 verdict PASS
 *        without any fast-pass/free-drop counter (tier1 likewise
 *        counts only clear-benign executions in tier1_fast_pass).
 *   Fragment-policy drops (frag_policy 1/2) count
 *        ipv4_frag_dropped only, exactly as tier1.
 *
 * Verifier discipline: every packet dereference is bounds-checked
 * against data_end before use, every map lookup result is checked,
 * loops are compile-time bounded (VLAN handling is unrolled to at
 * most 2 tags at constant offsets; the tree walk is at most 12
 * visits), all arithmetic is integer, the 328-byte flow state is
 * never built on the stack (a file-scope zero state is inserted
 * by copy and initialized through the looked-up pointer, the
 * tier1 og_admit_flow pattern), and there is no tail call.
 *
 * Honesty notes (project-memory Rules 3 and 9): XDP sees ingress
 * only; server->client accounting comes from the TC egress
 * program on this same host via egress_reply_map (never a LAN
 * middlebox in v2). Through the loader the program attaches in
 * generic SKB mode under WSL2 / veth / NetNS; numbers produced
 * there must be labeled as such and never reported as bare-metal
 * native-XDP line-rate results. byte_count and win_bytes count
 * whole frames (data_end - data), the only length an ingress XDP
 * program observes.
 *
 * LRU note: flow_table and egress_reply_map are LRU hashes. A
 * lookup refreshes entry recency in the kernel LRU list, so hot
 * flows stay resident; existing flows are updated in place
 * through the lookup pointer. Only newly created flows insert.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "og_common.h"

#define OG_ETH_P_IP 0x0800
#define OG_ETH_P_IPV6 0x86dd
#define OG_ETH_P_8021Q 0x8100
#define OG_ETH_P_8021AD 0x88a8
#define OG_IPPROTO_TCP 6
#define OG_IPPROTO_UDP 17

#define OG_TCP_FIN 0x01
#define OG_TCP_SYN 0x02
#define OG_TCP_RST 0x04
#define OG_TCP_PSH 0x08
#define OG_TCP_ACK 0x10

/* Vanilla tree bounds (pre-v2 common_defs.h values, kept local now
 * that this program no longer includes common_defs.h): at most 12
 * node visits (visit 1 is the root, so 12 visits cover the root
 * plus up to 11 descents, supporting depth-10 trees) over a
 * 512-entry node array. */
#ifndef VANILLA_MAX_DEPTH
#define VANILLA_MAX_DEPTH 12
#endif

#ifndef OG_VANILLA_MAX_NODES
#define OG_VANILLA_MAX_NODES 512
#endif

_Static_assert(VANILLA_MAX_DEPTH == 12,
	       "VANILLA_MAX_DEPTH must be 12 node visits");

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

struct ipv6_hdr {
	__u8 ver_tc_flow[4];
	__be16 payload_len;
	__u8 next_header;
	__u8 hop_limit;
	__be32 saddr[4];
	__be32 daddr[4];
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

/* Local tree node, byte-identical to common_defs.h struct dt_node
 * (16 bytes, threshold at offset 8). Deliberately NOT
 * og_common.h struct og_dt_node (24 bytes): the loader vanilla
 * CSV path writes struct dt_node values (see file header). */
struct dt_node {
	__u16 feature_id;
	__u8 is_leaf;
	__u8 leaf_class;
	__u16 left_child;
	__u16 right_child;
	__s64 threshold;
};

_Static_assert(sizeof(struct dt_node) == 16,
	       "dt_node must be 16 bytes (dt_node-identical)");
_Static_assert(__builtin_offsetof(struct dt_node, threshold) == 8,
	       "dt_node.threshold must be at offset 8");

/* Pinned maps (names pinned by og_loader og-attach-vanilla-host).
 * og_config_map / og_metrics_map / egress_reply_map definitions
 * are identical to tier1 and the TC egress program so one pinned
 * instance is shared across the XDP and TC programs. */

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_FLOW_TABLE_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_flow_state);
} flow_table SEC(".maps");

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

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, OG_VANILLA_MAX_NODES);
	__type(key, __u32);
	__type(value, struct dt_node);
} vanilla_nodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_EGRESS_REPLY_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_egress_reply);
} egress_reply_map SEC(".maps");

char _license[] SEC("license") = "GPL";

/* File-scope zero flow state for map insertion by copy, so the
 * 328-byte state never occupies the BPF stack (same pattern as
 * tier1 og_zero_flow_state). */
static struct og_flow_state og_zero_flow_state;

/* Shared per-packet statistics update. This is tier1
 * og_update_flow_stats copied exactly: legacy cumulative counters
 * (pkt_count, byte_count, min/max len, small_pkt_cnt <= 100,
 * syn/ack/psh/fin/rst cumulative, legacy min/max/sum IAT) plus the
 * v2 window counters, EWMA pkt_len/IAT seeding and blending via
 * og_ewma_u32, per-window min/max IAT, win_psh/ack counts, and
 * last_pkt_ns stamped last. tcp_flags is the raw TCP flags byte,
 * or 0 for UDP packets. */
static __always_inline void og_update_flow_stats(struct og_flow_state *st,
						 __u64 pkt_len, __u64 ts,
						 __u8 tcp_flags)
{
	__u64 pkt_count_before = st->pkt_count;
	__u64 win_pkts_before = st->win_pkts;

	if (pkt_count_before == 0) {
		st->min_pkt_len = pkt_len;
		st->max_pkt_len = pkt_len;
		st->first_ts_ns = ts;
		st->last_ts_ns = ts;
	} else {
		__u64 iat_us = 0;

		if (ts >= st->last_ts_ns)
			iat_us = (ts - st->last_ts_ns) / 1000;

		if (pkt_count_before == 1) {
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
	if (pkt_len <= OG_SMALL_PKT_MAX_BYTES)
		st->small_pkt_cnt++;
	if (tcp_flags & OG_TCP_SYN)
		st->syn_cnt++;
	if (tcp_flags & OG_TCP_ACK)
		st->ack_cnt++;
	if (tcp_flags & OG_TCP_PSH)
		st->psh_cnt++;
	if (tcp_flags & OG_TCP_FIN)
		st->fin_cnt++;
	if (tcp_flags & OG_TCP_RST)
		st->rst_cnt++;

	/* v2 window state. */
	if (win_pkts_before == 0) {
		st->win_start_ns = ts;
		st->win_min_pkt_len = pkt_len;
		st->win_max_pkt_len = pkt_len;
		st->ewma_pkt_len = pkt_len;
	} else {
		st->ewma_pkt_len =
			(__u64)og_ewma_u32((__u32)st->ewma_pkt_len,
					  (__u32)pkt_len);
		if (pkt_len < st->win_min_pkt_len)
			st->win_min_pkt_len = pkt_len;
		if (pkt_len > st->win_max_pkt_len)
			st->win_max_pkt_len = pkt_len;
	}

	st->win_bytes += pkt_len;
	if (pkt_len <= OG_SMALL_PKT_MAX_BYTES)
		st->win_small_pkt_cnt++;

	if (pkt_count_before > 0 && st->last_pkt_ns != 0 &&
	    ts >= st->last_pkt_ns) {
		__u64 iat_us = (ts - st->last_pkt_ns) / 1000;

		if (pkt_count_before == 1)
			st->ewma_iat_us = iat_us;
		else
			st->ewma_iat_us =
				(__u64)og_ewma_u32((__u32)st->ewma_iat_us,
						  (__u32)iat_us);

		if (win_pkts_before <= 1) {
			st->win_min_iat_us = iat_us;
			st->win_max_iat_us = iat_us;
		} else {
			if (iat_us < st->win_min_iat_us)
				st->win_min_iat_us = iat_us;
			if (iat_us > st->win_max_iat_us)
				st->win_max_iat_us = iat_us;
		}
	}

	st->win_pkts++;
	if (tcp_flags & OG_TCP_PSH)
		st->win_psh_cnt++;
	if (tcp_flags & OG_TCP_ACK)
		st->win_ack_cnt++;
	st->last_pkt_ns = ts;
}

/* Create a fresh flow_table entry (best-effort NO_EXIST insert of
 * the zero state, then in-place initialization of the looked-up
 * pointer), mirroring tier1 og_admit_flow. Initialization is
 * idempotent under a two-CPU creation race and runs only while
 * the entry is still untouched (pkt_count and win_pkts both 0).
 * Divergence from tier1: vanilla has no expert/bank pinning, so
 * expert_id/model_gen_id stay 0; epoch starts at 0. */
static __always_inline struct og_flow_state *og_vanilla_admit_flow(
	const struct og_flow_key *key, __u64 base_srv_pkts,
	__u64 base_srv_bytes, __u64 now_ns)
{
	struct og_flow_state *st;

	bpf_map_update_elem(&flow_table, key, &og_zero_flow_state,
			    BPF_NOEXIST);
	st = bpf_map_lookup_elem(&flow_table, key);
	if (!st)
		return NULL;

	if (st->pkt_count == 0 && st->win_pkts == 0) {
		st->tier_state = OG_TIER_STATE_FLOW;
		st->epoch_id = 0;
		st->fast_pass_cached_epoch = 0;
		st->win_start_ns = now_ns;
		st->base_srv_pkts = base_srv_pkts;
		st->base_srv_bytes = base_srv_bytes;
		st->handshake_rtt_us = 0;
	}
	return st;
}

SEC("xdp")
int xdp_prog(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 zero = 0;
	struct og_metrics *met = bpf_map_lookup_elem(&og_metrics_map, &zero);
	struct og_rt_config *cfg = bpf_map_lookup_elem(&og_config_map, &zero);
	__u32 ihl = 0;
	__u32 l2_len = (__u32)sizeof(struct eth_hdr);
	__u8 ip_proto = 0;
	__u32 pkt_saddr_words[4];
	__u32 pkt_daddr_words[4];
	struct og_flow_key key;
	struct og_flow_state *st;
	__u64 ts;
	__u64 pkt_len;
	__be16 src_port = 0;
	__be16 dst_port = 0;
	__u8 tcp_flags = 0;
	__u8 is_v6 = 0;
	int wi;

	if (met)
		met->rx_pkts++;

	if (!cfg)
		return XDP_PASS;

	for (wi = 0; wi < 4; wi++) {
		pkt_saddr_words[wi] = 0;
		pkt_daddr_words[wi] = 0;
	}

	/* Ethernet + up to 2 VLAN tags, constant offsets only (same
	 * discipline as tier1): tag 1 etherType at 12, next
	 * etherType at 16, L3 at 18; tag 2 etherType at 20, L3 at
	 * 22. A third tag or any truncation bypasses (PASS +
	 * bypass_pkts). vlan_pkts counts a packet once when at
	 * least one tag was seen. */
	if ((void *)data + sizeof(struct eth_hdr) > data_end) {
		if (met)
			met->bypass_pkts++;
		return XDP_PASS;
	}
	{
		__be16 ethertype = ((struct eth_hdr *)data)->proto;

		if (ethertype == bpf_htons(OG_ETH_P_8021Q) ||
		    ethertype == bpf_htons(OG_ETH_P_8021AD)) {
			if (met)
				met->vlan_pkts++;
			if ((void *)data + 18 > data_end) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
			ethertype = *(__be16 *)((void *)data + 16);
			l2_len = 18;
			if (ethertype == bpf_htons(OG_ETH_P_8021Q) ||
			    ethertype == bpf_htons(OG_ETH_P_8021AD)) {
				if ((void *)data + 22 > data_end) {
					if (met)
						met->bypass_pkts++;
					return XDP_PASS;
				}
				ethertype = *(__be16 *)((void *)data + 20);
				l2_len = 22;
				if (ethertype ==
						bpf_htons(OG_ETH_P_8021Q) ||
				    ethertype ==
						bpf_htons(OG_ETH_P_8021AD)) {
					if (met)
						met->bypass_pkts++;
					return XDP_PASS;
				}
			}
		}

		if (ethertype == bpf_htons(OG_ETH_P_IP)) {
			struct ipv4_hdr *iph;

			if ((void *)data + l2_len +
			    sizeof(struct ipv4_hdr) > data_end) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
			iph = (struct ipv4_hdr *)((void *)data + l2_len);

			ihl = (__u32)(iph->version_ihl & 0x0f) * 4;
			if (ihl < (unsigned int)sizeof(struct ipv4_hdr) ||
			    ihl > 60U || (void *)iph + ihl > data_end) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
			/* Fragment policy, retained exactly: count
			 * every fragment first; policy 2 drops all,
			 * policy 1 drops non-initial, policy 0
			 * bypasses non-initial and lets initial
			 * (offset 0, MF) fragments fall through to
			 * L4 parsing. Drops here are the frag_policy
			 * drop, not a tree verdict: no
			 * tier1_fast_drop increment (as in tier1). */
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
					if (is_non_initial) {
						if (met)
							met->bypass_pkts++;
						return XDP_PASS;
					}
				}
			}

			ip_proto = iph->protocol;
			pkt_saddr_words[0] = (__u32)iph->saddr;
			pkt_daddr_words[0] = (__u32)iph->daddr;

			/* Victim filter (IPv4): a nonzero
			 * victim_ip_be tracks only flows to that
			 * victim; everything else bypasses. */
			if (cfg->victim_ip_be != 0 &&
			    pkt_daddr_words[0] != cfg->victim_ip_be) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
		} else if (ethertype == bpf_htons(OG_ETH_P_IPV6)) {
			struct ipv6_hdr *iph6;

			if (met)
				met->ipv6_pkts++;
			if ((void *)data + l2_len +
			    sizeof(struct ipv6_hdr) > data_end) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
			iph6 = (struct ipv6_hdr *)((void *)data + l2_len);
			ihl = sizeof(struct ipv6_hdr);

			if (iph6->next_header != OG_IPPROTO_TCP &&
			    iph6->next_header != OG_IPPROTO_UDP) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
			/* Victim filter (IPv6): og_rt_config has no
			 * IPv6 victim field, so any nonzero IPv4
			 * victim_ip_be disables IPv6 tracking in
			 * this baseline (bypass, counted once). */
			if (cfg->victim_ip_be != 0) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
			ip_proto = iph6->next_header;
			is_v6 = 1;
			for (wi = 0; wi < 4; wi++) {
				pkt_saddr_words[wi] =
					(__u32)iph6->saddr[wi];
				pkt_daddr_words[wi] =
					(__u32)iph6->daddr[wi];
			}
		} else {
			if (met)
				met->bypass_pkts++;
			return XDP_PASS;
		}
	}

	/* L4: TCP/UDP only (both families); anything else bypasses.
	 * Ports are kept as-on-wire (__be16) for the v2 key. */
	if (ip_proto == OG_IPPROTO_TCP) {
		void *l4 = (void *)data + l2_len + ihl;

		if ((void *)l4 + sizeof(struct tcp_hdr) > data_end) {
			if (met)
				met->bypass_pkts++;
			return XDP_PASS;
		}
		{
			struct tcp_hdr *tcp = (struct tcp_hdr *)l4;
			__u32 doff = (__u32)(tcp->doff_res >> 4);

			if (doff < 5) {
				if (met)
					met->bypass_pkts++;
				return XDP_PASS;
			}
			src_port = tcp->source;
			dst_port = tcp->dest;
			tcp_flags = tcp->flags;
		}
	} else if (ip_proto == OG_IPPROTO_UDP) {
		void *l4 = (void *)data + l2_len + ihl;

		if ((void *)l4 + sizeof(struct udp_hdr) > data_end) {
			if (met)
				met->bypass_pkts++;
			return XDP_PASS;
		}
		{
			struct udp_hdr *udp = (struct udp_hdr *)l4;

			src_port = udp->source;
			dst_port = udp->dest;
		}
	} else {
		if (met)
			met->bypass_pkts++;
		return XDP_PASS;
	}

	/* Canonical client->server key, as-on-wire ports/addresses
	 * (ingress direction is taken as client->server, as in
	 * tier1). */
	key.family = is_v6 ? OG_AF_INET6 : OG_AF_INET;
	key.proto = ip_proto;
	key.src_port = src_port;
	key.dst_port = dst_port;
	key.pad = 0;
	for (wi = 0; wi < 4; wi++) {
		key.src_ip[wi] = pkt_saddr_words[wi];
		key.dst_ip[wi] = pkt_daddr_words[wi];
	}

	ts = bpf_ktime_get_ns();
	pkt_len = (__u64)((char *)data_end - (char *)data);

	st = bpf_map_lookup_elem(&flow_table, &key);
	if (!st) {
		__u64 base_pkts = 0;
		__u64 base_bytes = 0;
		struct og_egress_reply *eg =
			bpf_map_lookup_elem(&egress_reply_map, &key);

		if (eg) {
			base_pkts = eg->srv_pkts;
			base_bytes = eg->srv_bytes;
		}
		st = og_vanilla_admit_flow(&key, base_pkts, base_bytes, ts);
		if (!st)
			return XDP_PASS;
		if (met)
			met->flow_creates++;
	}

	og_update_flow_stats(st, pkt_len, ts, tcp_flags);

	/* Window rollover past OG_WINDOW_PKTS (32), exactly as
	 * tier1: bump epoch, re-base server counters from the
	 * egress entry (0 when absent), reset window counters to
	 * just this packet. EWMA and handshake RTT are retained;
	 * the cached fast-pass epoch is cleared explicitly. */
	if (st->win_pkts > OG_WINDOW_PKTS) {
		struct og_egress_reply *eg =
			bpf_map_lookup_elem(&egress_reply_map, &key);

		st->epoch_id++;
		st->base_srv_pkts = eg ? eg->srv_pkts : 0;
		st->base_srv_bytes = eg ? eg->srv_bytes : 0;
		st->win_bytes = pkt_len;
		st->win_min_pkt_len = pkt_len;
		st->win_max_pkt_len = pkt_len;
		st->win_small_pkt_cnt =
			(pkt_len <= OG_SMALL_PKT_MAX_BYTES) ? 1 : 0;
		st->win_pkts = 1;
		st->win_start_ns = ts;
		st->win_psh_cnt = (tcp_flags & OG_TCP_PSH) ? 1 : 0;
		st->win_ack_cnt = (tcp_flags & OG_TCP_ACK) ? 1 : 0;
		st->win_min_iat_us = 0;
		st->win_max_iat_us = 0;
		st->fast_pass_cached_epoch = 0;
	}

	/* Eval gate: the current window (feature 6) must reach
	 * min_pkts_to_eval. Below it the packet PASSes with
	 * sub_threshold_pass++ and no latch counters move. */
	if (st->win_pkts < (__u64)cfg->min_pkts_to_eval) {
		if (met)
			met->sub_threshold_pass++;
		return XDP_PASS;
	}

	{
		__s64 feat[18];
		struct og_egress_reply *egress_st = NULL;
		__u32 latched_before = st->ever_flagged ? 1 : 0;
		__u32 decision = (__u32)OG_LEAF_CLEAR_BENIGN;
		__u32 idx = 0;
		int visit;

		if (cfg->bidirectional_mode == 1 ||
		    st->handshake_rtt_us == 0)
			egress_st = bpf_map_lookup_elem(&egress_reply_map,
							&key);
		/* Handshake RTT (baseline derivation, no SYN cache;
		 * see file header): SYN seen on this flow and a
		 * first egress reply after the flow's first
		 * packet. first_ts_ns is set by the stats update
		 * for every in-program flow; the nonzero guard only
		 * excludes loader-seeded states with no first
		 * packet timestamp. */
		if (egress_st && st->handshake_rtt_us == 0 &&
		    st->syn_cnt > 0 && st->first_ts_ns != 0 &&
		    egress_st->first_reply_ns > st->first_ts_ns)
			st->handshake_rtt_us =
				(egress_st->first_reply_ns -
				 st->first_ts_ns) / 1000;
		if (cfg->bidirectional_mode != 1)
			egress_st = NULL;

		og_compute_features18(st, egress_st,
				      cfg->bidirectional_mode, feat);

		/* Latched counters (same definitions as tier1):
		 * latch this flow as evaluated once, and count this
		 * eval entry as latched when the flow was already
		 * flagged before it. */
		if (!st->ever_evaluated) {
			st->ever_evaluated = 1;
			if (met)
				met->unique_flows_eval++;
		}
		if (latched_before && met)
			met->flow_flag_latched++;

		/* Bounded tree walk: at most VANILLA_MAX_DEPTH (12)
		 * node visits (visit 1 is the root). An index at or
		 * beyond OG_VANILLA_MAX_NODES, a missing node, a
		 * feature_id >= OG_NUM_FEATURES (18), a leaf_class
		 * above 2, or visit exhaustion all resolve to the
		 * leaf-0 (clear-benign) default decision. Silent-drop
		 * baseline: no RST is ever injected here. */
		for (visit = 0; visit < VANILLA_MAX_DEPTH; visit++) {
			struct dt_node *node;
			__u32 idx32;

			if (idx >= OG_VANILLA_MAX_NODES) {
				decision = (__u32)OG_LEAF_CLEAR_BENIGN;
				break;
			}
			idx32 = idx;
			node = bpf_map_lookup_elem(&vanilla_nodes,
						   &idx32);
			if (!node) {
				decision = (__u32)OG_LEAF_CLEAR_BENIGN;
				break;
			}
			if (node->is_leaf) {
				decision = node->leaf_class <=
					       (__u8)OG_LEAF_UNCERTAIN_ESCALATE ?
					(__u32)node->leaf_class :
					(__u32)OG_LEAF_CLEAR_BENIGN;
				break;
			}
			if (node->feature_id >= OG_NUM_FEATURES) {
				decision = (__u32)OG_LEAF_CLEAR_BENIGN;
				break;
			}
			idx = (__u32)(feat[node->feature_id] <=
					      node->threshold ?
				      node->left_child :
				      node->right_child);
		}

		st->verdict = decision;
		st->eval_count++;
		if (decision == (__u32)OG_LEAF_CLEAR_ATTACK) {
			if (!st->ever_flagged) {
				st->ever_flagged = 1;
				if (met)
					met->unique_flows_flagged++;
			}
			if (cfg->enforce_mode == 1) {
				if (met)
					met->tier1_fast_drop++;
				return XDP_DROP;
			}
			/* Observe mode: leaf 1 PASSes with no
			 * fast-drop counter (see metrics mapping
			 * in the file header). */
			return XDP_PASS;
		}
		if (decision == (__u32)OG_LEAF_CLEAR_BENIGN) {
			if (met)
				met->tier1_fast_pass++;
			return XDP_PASS;
		}
		/* Leaf 2 (uncertain): PASS in this baseline (the
		 * comparison point against tier1/tier2 escalation). */
		return XDP_PASS;
	}
}
