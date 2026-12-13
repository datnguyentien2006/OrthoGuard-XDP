#ifndef OG_COMMON_DEFS_H
#define OG_COMMON_DEFS_H

/*
 * OrthoGuard-XDP shared data-plane contracts (Track A).
 *
 * This header is compiled both into BPF programs (clang -target bpf) and
 * into userspace tools (og_loader, c_tree_eval). It therefore uses only
 * integer types and integer arithmetic: no floating-point types, no
 * variable-length arrays, and every loop is bounded. The helpers below
 * must behave identically in the BPF program (per-node map lookups) and
 * in userspace (contiguous array evaluation).
 *
 * Environment honesty (project-memory Rule 9): these definitions are
 * environment-neutral; any performance number produced with code that
 * includes this header must state its actual environment (e.g. WSL2
 * veth/NetNS with generic SKB XDP) and must never be relabeled as a
 * native-XDP line-rate result.
 */

#include <linux/types.h>

#ifndef OG_MAX_TREE_DEPTH
#define OG_MAX_TREE_DEPTH 12
#endif

#ifndef OG_MAX_TREE_NODES
#define OG_MAX_TREE_NODES 512
#endif

/* Vanilla (Phase 1) traversal bound in node visits: 12 visits examine
 * the root plus up to 11 further nodes along a path, which supports
 * depth-10 trees. Kept identical to OG_MAX_TREE_DEPTH so the BPF
 * vanilla loop and the userspace og_eval_tree_array helper share one
 * bound. No array in common_defs.h, vanilla_xdp.bpf.c or
 * c_tree_eval.c is sized by tree depth (node storage stays
 * OG_MAX_TREE_NODES), so raising the visit bound needs no storage
 * change. */
#ifndef VANILLA_MAX_DEPTH
#define VANILLA_MAX_DEPTH OG_MAX_TREE_DEPTH
#endif

_Static_assert(OG_MAX_TREE_DEPTH == VANILLA_MAX_DEPTH,
	       "OG_MAX_TREE_DEPTH and VANILLA_MAX_DEPTH must match");

#ifndef VANILLA_LRU_MAX_ENTRIES
#define VANILLA_LRU_MAX_ENTRIES 2048
#endif

/* Feature identifiers, in contract order 0..11 (flows.csv feature columns). */
enum og_feature_id {
	OG_FEATURE_PKT_COUNT = 0,
	OG_FEATURE_BYTE_COUNT = 1,
	OG_FEATURE_MEAN_PKT_LEN = 2,
	OG_FEATURE_MIN_PKT_LEN = 3,
	OG_FEATURE_MAX_PKT_LEN = 4,
	OG_FEATURE_DURATION_US = 5,
	OG_FEATURE_MEAN_IAT_US = 6,
	OG_FEATURE_MIN_IAT_US = 7,
	OG_FEATURE_MAX_IAT_US = 8,
	OG_FEATURE_SYN_CNT = 9,
	OG_FEATURE_PSH_CNT = 10,
	OG_FEATURE_ACK_CNT = 11,
	OG_NUM_FEATURES = 12
};

/*
 * Flow key as seen on the wire. src_ip/dst_ip are stored as __be32-style
 * values (the raw in-memory bytes are the network-order packet bytes);
 * ports are stored in host byte order (bpf_ntohs in the BPF program).
 * Size is 16 bytes including pad.
 */
struct flow_key {
	__u32 src_ip;
	__u32 dst_ip;
	__u16 src_port;
	__u16 dst_port;
	__u8 proto;
	__u8 pad[3];
};

/* Per-flow state. Every counter is an integer; timestamps are ns. */
struct flow_state {
	__u64 pkt_count;
	__u64 byte_count;
	__u64 min_pkt_len;
	__u64 max_pkt_len;
	__u64 first_ts_ns;
	__u64 last_ts_ns;
	__u64 min_iat_us;
	__u64 max_iat_us;
	__u64 sum_iat_us;
	__u64 syn_cnt;
	__u64 ack_cnt;
	__u64 psh_cnt;
	__u64 fin_cnt;
	__u64 rst_cnt;
	__u32 verdict;
	__u32 eval_count;
	/*
	 * Latched evaluation flags (Phase 2 addition, identical meaning
	 * to og_flow_state in og_common.h): ever_evaluated flips to 1 at
	 * the first evaluation of this flow; ever_flagged flips to 1 at
	 * the first attack verdict for this flow. Both only ever rise.
	 */
	__u32 ever_evaluated;
	__u32 ever_flagged;
};

/*
 * Decision-tree node (model.csv row, flat node order).
 * Field order is part of the on-disk / in-map contract.
 * Size is 16 bytes: 2+1+1+2+2 = 8, then the 8-byte threshold.
 */
struct dt_node {
	__u16 feature_id;
	__u8 is_leaf;
	__u8 leaf_class;
	__u16 left_child;
	__u16 right_child;
	__s64 threshold;
};

/* Runtime configuration (config_map, single entry at key 0). */
struct og_config {
	__u32 enforce_mode;
	__u32 min_pkts_to_eval;
	__u32 victim_ip_be;
	__u32 tree_loaded;
};

/*
 * Per-CPU metrics (metrics_map, single entry at key 0). The last
 * three fields are the Phase 2 latched counters, with the same
 * definitions as og_metrics in og_common.h:
 *   unique_flows_eval    flows whose ever_evaluated flipped 0->1;
 *   unique_flows_flagged flows whose ever_flagged flipped 0->1;
 *   flow_flag_latched    eval entries entered with ever_flagged
 *                        already 1 (a per-eval-entry count, not a
 *                        per-flow count).
 */
struct xdp_metrics {
	__u64 rx_pkts;
	__u64 pass_pkts;
	__u64 drop_pkts;
	__u64 flow_creates;
	__u64 flow_evals;
	__u64 bypass_pkts;
	__u64 unique_flows_eval;
	__u64 unique_flows_flagged;
	__u64 flow_flag_latched;
};

/* Compile-time size checks only; safe in BPF and in userspace. */
_Static_assert(sizeof(struct flow_key) == 16, "flow_key must be 16 bytes");
_Static_assert(sizeof(struct dt_node) == 16, "dt_node must be 16 bytes");
_Static_assert(sizeof(struct og_config) == 16, "og_config must be 16 bytes");
_Static_assert(sizeof(struct flow_state) == 128, "flow_state must be 128 bytes");
_Static_assert(sizeof(struct xdp_metrics) == 72, "xdp_metrics must be 72 bytes");

/*
 * Derive the 12 contract features from flow state.
 *
 * Definitions (exact):
 *   mean_pkt_len = pkt_count > 0 ? byte_count / pkt_count : 0  (floor)
 *   duration_us  = (last >= first) ? (last - first) / 1000 : 0 (ns -> us)
 *   mean_iat_us  = pkt_count > 1 ? sum_iat_us / (pkt_count - 1) : 0
 *   min/max_iat_us are gated on pkt_count > 1, else 0.
 * All divisions are integer divisions guarded against a zero divisor.
 */
static inline __attribute__((always_inline)) void og_compute_features(const struct flow_state *st,
				       __s64 feat[12])
{
	__u64 pkt_count = 0;
	__u64 byte_count = 0;
	__u64 sum_iat_us = 0;

	if (!feat)
		return;

	/* Zero every slot first so a NULL state stays deterministic. */
	feat[OG_FEATURE_PKT_COUNT] = 0;
	feat[OG_FEATURE_BYTE_COUNT] = 0;
	feat[OG_FEATURE_MEAN_PKT_LEN] = 0;
	feat[OG_FEATURE_MIN_PKT_LEN] = 0;
	feat[OG_FEATURE_MAX_PKT_LEN] = 0;
	feat[OG_FEATURE_DURATION_US] = 0;
	feat[OG_FEATURE_MEAN_IAT_US] = 0;
	feat[OG_FEATURE_MIN_IAT_US] = 0;
	feat[OG_FEATURE_MAX_IAT_US] = 0;
	feat[OG_FEATURE_SYN_CNT] = 0;
	feat[OG_FEATURE_PSH_CNT] = 0;
	feat[OG_FEATURE_ACK_CNT] = 0;

	if (!st)
		return;

	pkt_count = st->pkt_count;
	byte_count = st->byte_count;
	sum_iat_us = st->sum_iat_us;

	feat[OG_FEATURE_PKT_COUNT] = (__s64)pkt_count;
	feat[OG_FEATURE_BYTE_COUNT] = (__s64)byte_count;

	if (pkt_count > 0)
		feat[OG_FEATURE_MEAN_PKT_LEN] = (__s64)(byte_count / pkt_count);

	feat[OG_FEATURE_MIN_PKT_LEN] = (__s64)st->min_pkt_len;
	feat[OG_FEATURE_MAX_PKT_LEN] = (__s64)st->max_pkt_len;

	if (st->last_ts_ns >= st->first_ts_ns)
		feat[OG_FEATURE_DURATION_US] =
			(__s64)((st->last_ts_ns - st->first_ts_ns) / 1000);

	if (pkt_count > 1) {
		feat[OG_FEATURE_MEAN_IAT_US] =
			(__s64)(sum_iat_us / (pkt_count - 1));
		feat[OG_FEATURE_MIN_IAT_US] = (__s64)st->min_iat_us;
		feat[OG_FEATURE_MAX_IAT_US] = (__s64)st->max_iat_us;
	}

	feat[OG_FEATURE_SYN_CNT] = (__s64)st->syn_cnt;
	feat[OG_FEATURE_PSH_CNT] = (__s64)st->psh_cnt;
	feat[OG_FEATURE_ACK_CNT] = (__s64)st->ack_cnt;
}

/*
 * One tree step.
 *
 * Returns:
 *   1 - a leaf decision is available in *decision (including the
 *       invalid-feature case, which decides class 0);
 *   0 - descend to node index *next;
 *  -1 - invalid arguments (NULL pointers); caller must stop with 0.
 *
 * Rule: if is_leaf, return leaf_class; otherwise descend to
 * left_child when feat[feature_id] <= threshold, else right_child.
 */
static inline __attribute__((always_inline)) int og_tree_next(const struct dt_node *node,
			       const __s64 feat[12],
			       __u16 *next, __u8 *decision)
{
	if (!node || !feat || !next || !decision)
		return -1;

	if (node->is_leaf) {
		*decision = node->leaf_class;
		return 1;
	}

	if (node->feature_id >= OG_NUM_FEATURES) {
		*decision = 0;
		return 1;
	}

	if (feat[node->feature_id] <= node->threshold)
		*next = node->left_child;
	else
		*next = node->right_child;

	return 0;
}

/*
 * Userspace array evaluation: bounded loop, at most VANILLA_MAX_DEPTH
 * (12) node visits (one visit examines one node; visit 1 is the root,
 * so the bound covers the root plus up to 11 descents along a path,
 * which supports depth-10 trees), every index guarded against
 * num_nodes. Any out-of-range index, NULL input, or exhausted visit
 * bound yields class 0. This is the same 12-visit traversal used by
 * the vanilla BPF program and by c_tree_eval.
 */
static inline __attribute__((always_inline)) __u8 og_eval_tree_array(const __s64 feat[12],
				      const struct dt_node *nodes,
				      __u32 num_nodes)
{
	__u32 idx = 0;
	__u8 decision = 0;
	int step = 0;

	if (!feat || !nodes || num_nodes == 0)
		return 0;

	for (step = 0; step < VANILLA_MAX_DEPTH; step++) {
		__u16 next = 0;
		int rc = 0;

		if (idx >= num_nodes)
			return 0;

		rc = og_tree_next(&nodes[idx], feat, &next, &decision);
		if (rc > 0)
			return decision;
		if (rc < 0)
			return 0;

		idx = (__u32)next;
	}

	return 0;
}

/* Convenience for userspace: compute features, then evaluate the array. */
static inline __attribute__((always_inline)) __u8 og_extract_features_and_eval(const struct flow_state *st,
						const struct dt_node *nodes,
						__u32 num_nodes)
{
	__s64 feat[12];

	og_compute_features(st, feat);
	return og_eval_tree_array(feat, nodes, num_nodes);
}

#endif /* OG_COMMON_DEFS_H */
