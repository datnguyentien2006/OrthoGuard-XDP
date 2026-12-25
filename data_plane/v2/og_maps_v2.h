/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OrthoGuard-XDP v2 data-plane map ABI and shared integer evaluation.
 *
 * SINGLE SOURCE OF TRUTH for the six v2 BPF maps, the fixed-layout model
 * bundle stored in og_models_map, the per-CPU scratch record, and the
 * verifier-safe integer evaluators shared by:
 *   - data_plane/v2/og_xdp_v2.bpf.c        (XDP ingress cascade)
 *   - data_plane/v2/og_tc_egress_v2.bpf.c  (TC egress reply accounting)
 *   - tools/og_v2_dataplane/og_v2_test_harness.c (loader + parity + bench)
 *
 * Dual-compiled exactly like common/og_abi_v2.h: clang -target bpf defines
 * __BPF__/__bpf__ (kernel branch), gcc leaves it undefined (user branch).
 * Everything here is integer-only: no float, no 64-bit division in BPF
 * hot paths, no data-dependent loops that the verifier cannot bound.
 *
 * Map ownership: og_flow_map, og_src_rate_map, og_models_map,
 * og_scratch_map, og_progs_map and og_stats_map are created once by the
 * XDP object and reused by the TC object through bpf_map__reuse_fd (the
 * harness does this); both objects declare byte-identical definitions.
 */
#ifndef OG_MAPS_V2_H
#define OG_MAPS_V2_H

#include "og_abi_v2.h"
#include "og_model_v2_abi.h"

#if defined(__BPF__) || defined(__bpf__)
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#endif

/* ---- map sizing (tunable constants, one place) -------------------- */
#define OG_V2_FLOW_MAP_MAX 16384      /* LRU_HASH flow records */
#define OG_V2_SRC_RATE_MAP_MAX 8192   /* LRU_PERCPU_HASH per-source 1s */
#define OG_V2_MODELS_MAP_MAX 1       /* ARRAY: one model bundle */
#define OG_V2_SCRATCH_MAP_MAX 2      /* PERCPU_ARRAY: eval + init template */
#define OG_V2_PROGS_MAP_MAX 4        /* PROG_ARRAY: one slot per stage */
#define OG_V2_STATS_MAP_MAX 1        /* PERCPU_ARRAY: counters */

/* Per-CPU scratch indices. */
#define OG_V2_SCRATCH_EVAL 0u
#define OG_V2_SCRATCH_INIT 1u

/* og_progs_map slots (tail-call targets). */
#define OG_V2_SLOT_TIER05 0u
#define OG_V2_SLOT_TIER1 1u
#define OG_V2_SLOT_TIER2_GBDT_MTD 2u
#define OG_V2_SLOT_TIER2_TINYMLP 3u

/* ---- model bundle capacities -------------------------------------- *//* Tier-0.5: 8 trees, depth 3 in the exported model (cap 4 -> 31 nodes). */
#define OG_V2_T05_MAX_TREES 8
#define OG_V2_T05_MAX_NODES_PER_TREE 32
#define OG_V2_T05_MAX_DEPTH 4
/* Tier-1: 1 tree, depth 5 in the exported model (63 nodes max). */
#define OG_V2_T1_MAX_TREES 1
#define OG_V2_T1_MAX_NODES_PER_TREE 64
#define OG_V2_T1_MAX_DEPTH 5
/* Tier-2 GBDT-MTD experts: 3 x 6 trees, depth 4 (31 nodes max). */
#define OG_V2_EXP_MAX_TREES 6
#define OG_V2_EXP_MAX_NODES_PER_TREE 32
#define OG_V2_EXP_MAX_DEPTH 4
/* Tier-2 TinyMLP: fixed 30 -> 16 -> 8 -> 1 shape. */
#define OG_V2_MLP_MAX_LAYERS 3
#define OG_V2_MLP_MAX_IN 30
#define OG_V2_MLP_MAX_OUT 16
#define OG_V2_MLP_REQUIRED_LAYERS 3

/* Weighted MTD expert vote: primary 24, others 13, divisor 50. */
#define OG_V2_MAX_EXPERTS 3
#define OG_V2_EXPERT_PRIMARY_WEIGHT 24
#define OG_V2_EXPERT_OTHER_WEIGHT 13
#define OG_V2_EXPERT_WEIGHT_DIV 50

/* Tier-1 gray band half-width around tau_2 (score units, x1024). */
#define OG_V2_T1_GRAY_MARGIN 128

/* Periodic snapshot period in TOTAL packets after WINDOW_FIRST
 * (og_extract_v2.c --emit-periodic default semantics, 32). */
#define OG_V2_PERIODIC_PKTS OG_V2_WINDOW_PKTS

#define OG_V2_NS_PER_SEC 1000000000ULL

/* sc->prog_id values: which stage program produced the last verdict. */
#define OG_V2_PROG_T05 1u
#define OG_V2_PROG_TIER1 2u
#define OG_V2_PROG_T2_GBDT 3u
#define OG_V2_PROG_T2_MLP 4u

/* Uncalibrated placeholder thresholds (control plane overrides). */
#define OG_V2_DEFAULT_TAU_05 512
#define OG_V2_DEFAULT_TAU_2 256
#define OG_V2_DEFAULT_TAU_2_MLP 64
#define OG_V2_DEFAULT_MTD_EPOCH_SALT 0x9E3779B9u
#define OG_V2_DEFAULT_TIER2_ACTIVE_SLOT OG_V2_SLOT_TIER2_GBDT_MTD

#define OG_V2_MODEL_BUNDLE_MAGIC 0x324D4F47u /* "GOM2" */

/* ---- tier-1 leaf classes ------------------------------------------- */
/* Per-node routing class of the single tier-1 tree, stored in
 * og_v2_model_bundle.tier1_leaf_class[] indexed by node id. These codes
 * are NOT og_v2_verdict values: 0 is the default/fail-safe code and any
 * value other than 1 or 2 escalates to tier-2. */
#define OG_V2_T1_LEAF_ESCALATE 0u        /* default: escalate to tier-2 */
#define OG_V2_T1_LEAF_CLEAR_BENIGN 1u    /* cached CLEAR_BENIGN verdict */
#define OG_V2_T1_LEAF_CLEAR_ATTACK 2u    /* cached BLOCK verdict */

/* ---- verdicts ------------------------------------------------------ */
/* BLOCK and CLEAR_BENIGN are the only cacheable verdicts; CLEAR_ATTACK is
 * folded into BLOCK (fast drop) and PASS/ESCALATE are never cached. */
enum og_v2_verdict {
	OG_VERDICT_NONE = 0,
	OG_VERDICT_BLOCK = 1,
	OG_VERDICT_CLEAR_BENIGN = 2,
	OG_VERDICT_ESCALATE = 3,
	OG_VERDICT_PASS = 4,
};

/* ---- fixed-layout model bundle ------------------------------------ */
/* 12-byte GBDT node: leaf when feature < 0. */
struct og_v2_tree_node {
	og_s32 threshold;
	og_s32 leaf_score;
	og_s8 feature;
	og_u8 left;
	og_u8 right;
	og_u8 pad;
};

struct og_v2_tree_t05 {
	og_u32 n_nodes;
	og_u32 root;
	struct og_v2_tree_node nodes[OG_V2_T05_MAX_NODES_PER_TREE];
};

struct og_v2_tree_t1 {
	og_u32 n_nodes;
	og_u32 root;
	struct og_v2_tree_node nodes[OG_V2_T1_MAX_NODES_PER_TREE];
};

struct og_v2_tree_exp {
	og_u32 n_nodes;
	og_u32 root;
	struct og_v2_tree_node nodes[OG_V2_EXP_MAX_NODES_PER_TREE];
};

struct og_v2_gbdt_t05 {
	og_u32 score_shift;
	og_u32 n_trees;
	struct og_v2_tree_t05 trees[OG_V2_T05_MAX_TREES];
};

struct og_v2_gbdt_t1 {
	og_u32 score_shift;
	og_u32 n_trees;
	struct og_v2_tree_t1 trees[OG_V2_T1_MAX_TREES];
};

struct og_v2_gbdt_expert {
	og_u32 score_shift;
	og_u32 n_trees;
	struct og_v2_tree_exp trees[OG_V2_EXP_MAX_TREES];
};

struct og_v2_mlp_layer {
	og_u32 in_dim;
	og_u32 out_dim;
	og_s32 shift;
	og_s8 weights[OG_V2_MLP_MAX_OUT][OG_V2_MLP_MAX_IN];
	og_s32 bias[OG_V2_MLP_MAX_OUT];
};

struct og_v2_mlp {
	og_u32 n_layers;
	og_u32 n_in;
	og_s32 mean_q4[OG_V2_MLP_MAX_IN];
	og_s32 inv_std_q8[OG_V2_MLP_MAX_IN];
	struct og_v2_mlp_layer layers[OG_V2_MLP_MAX_LAYERS];
};

struct og_v2_model_bundle {
	og_u32 magic;
	og_u32 abi_version;
	og_s32 tau_05;
	og_s32 tau_2;
	og_s32 tau_2_mlp;
	og_u32 mtd_epoch_salt;
	og_u32 tier2_active_slot;
	og_u32 pad0;
	struct og_v2_gbdt_t05 tier0_5;
	struct og_v2_gbdt_t1 tier1;
	/* Tier-1 leaf routing class per node id (OG_V2_T1_LEAF_* codes);
	 * only leaf node ids are meaningful, everything else stays 0
	 * (ESCALATE, the fail-safe default). */
	og_u8 tier1_leaf_class[OG_V2_T1_MAX_NODES_PER_TREE];
	struct og_v2_gbdt_expert expert[OG_V2_MAX_EXPERTS];
	struct og_v2_mlp tiny_mlp;
};

/* ---- flow record --------------------------------------------------- */
/* One LRU_HASH entry: the ABI flow state, cascade bookkeeping, and the
 * egress-side counters that feed features 28/29. */
struct og_v2_flow_rec {
	struct og_v2_flow_state st;
	og_u64 last_eval_pkt;
	og_u64 window_epoch;
	og_u64 egress_bytes;
	og_u64 egress_pkts;
	og_s32 last_score_t05;
	og_s32 last_score_t1;
	og_s32 last_score_t2;
	og_u32 verdict;
	og_u32 tier_hits;
	og_u32 expert_id;
	og_u32 flags;
};

/* ---- per-CPU scratch record ---------------------------------------- */
/* Shared hand-off between the entry program and its tail-call targets.
 * ts_override_ns is a harness-only deterministic clock for
 * BPF_PROG_TEST_RUN parity (0 in production: the entry program then uses
 * bpf_ktime_get_ns). */
struct og_v2_scratch {
	struct og_v2_feature_vec fv;
	struct og_v2_flow_key key;
	og_u64 pkt_ns;
	og_u64 pkt_idx;
	og_u64 frame_len;
	og_u64 payload_len;
	og_u64 ts_override_ns;
	og_u64 window_epoch;
	og_s32 scores[4];
	og_s32 final_score;
	/* TinyMLP workspace lives in the per-CPU map, never on the stack. */
	og_s32 mlp_act[OG_V2_MLP_MAX_IN];
	og_s32 mlp_next[OG_V2_MLP_MAX_OUT];
	og_u32 stage;
	og_u32 verdict;
	og_u32 expert_id;
	og_u32 tier_hits;
	og_u32 prog_id; /* 1=t05 2=tier1 3=t2 gbdt 4=t2 mlp */
	og_u32 l4_off;
	og_u8 proto;
	og_u8 af;
	og_u8 pkt_dir;
	og_u8 pad[5];
};

/* ---- per-CPU counters ---------------------------------------------- */
struct og_v2_stats {
	og_u64 pkts_seen;
	og_u64 pkts_parsed;
	og_u64 pkts_malformed;
	og_u64 flows_created;
	og_u64 stage_tier05;
	og_u64 stage_tier1;
	og_u64 stage_tier2_gbdt;
	og_u64 stage_tier2_mlp;
	og_u64 stage_periodic;   /* periodic (32-pkt cadence) re-evals */
	og_u64 verdict_block;
	og_u64 verdict_pass;
	og_u64 cache_hits;
	og_u64 tailcall_fail;
	og_u64 tailcall_fail_t05; /* entry -> SLOT_TIER05 */
	og_u64 tailcall_fail_t1;  /* entry -> SLOT_TIER1 */
	og_u64 tailcall_fail_t2;  /* tier1 -> active tier-2 slot */
	og_u64 egress_pkts;
	og_u64 egress_bytes;
	og_u64 egress_drop;      /* TC egress replies shot (cached BLOCK) */
};

/* ---- parsed packet description (shared by XDP and TC) -------------- */
struct og_v2_pkt_info {
	og_u64 frame_len;
	og_u64 payload_len;
	og_u32 l4_off;
	og_u16 sport;
	og_u16 dport;
	og_u8 proto;
	og_u8 tcp_flags;
	og_u8 icmp_type;
	og_u8 valid;
	const og_u8 *payload;
};

/* ---- the six maps (kernel side only) -------------------------------- */
#if defined(__BPF__) || defined(__bpf__)
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_V2_FLOW_MAP_MAX);
	__type(key, struct og_v2_flow_key);
	__type(value, struct og_v2_flow_rec);
} og_flow_map SEC(".maps");

/*
 * LRU_PERCPU_HASH: every CPU keeps its own copy and there is no cross-CPU
 * aggregation (that is what keeps the data plane lock-free). The offline
 * extractor keeps one global source table, so on a multi-CPU host a
 * source's 1-second new-flow count (f26) and dport fanout (f27) are split
 * per CPU and features read the running CPU's copy. This is a documented
 * approximation, not the extractor's global counter.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, OG_V2_SRC_RATE_MAP_MAX);
	__type(key, og_u32);
	__type(value, struct og_v2_src_state);
} og_src_rate_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, OG_V2_MODELS_MAP_MAX);
	__type(key, og_u32);
	__type(value, struct og_v2_model_bundle);
} og_models_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, OG_V2_SCRATCH_MAP_MAX);
	__type(key, og_u32);
	__type(value, struct og_v2_scratch);
} og_scratch_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, OG_V2_PROGS_MAP_MAX);
	__type(key, og_u32);
	__type(value, og_u32);
} og_progs_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, OG_V2_STATS_MAP_MAX);
	__type(key, og_u32);
	__type(value, struct og_v2_stats);
} og_stats_map SEC(".maps");
#endif /* __BPF__ || __bpf__ */

/* ---- shared integer helpers ---------------------------------------- */
#if defined(__BPF__) || defined(__bpf__)
#define OG_V2_UNROLL _Pragma("unroll")
#else
#define OG_V2_UNROLL
#endif

OG_V2_INLINE og_u64 og_v2_min_u64(og_u64 a, og_u64 b)
{
	return a < b ? a : b;
}

/* Branchless clamp of a signed score to the int8 activation range. */
OG_V2_INLINE og_s32 og_v2_clamp_i8(og_s32 q)
{
	og_s32 neg = q >> 31;         /* 0 or -1 */
	og_s32 mag = (q ^ neg) - neg; /* |q| */
	og_s32 over = (127 - mag) >> 31; /* -1 when mag > 127 */

	mag = (mag & ~over) | (127 & over);
	return (mag ^ neg) - neg;
}

/*
 * Canonical flow hash: FNV-1a over the fully initialized key bytes,
 * salted with the MTD epoch salt and finalized. Used once at flow
 * creation for flow-sticky expert assignment (Rule 5) and by the
 * harness to derive the same assignment in userspace.
 */
OG_V2_INLINE og_u32 og_v2_hash_key(const struct og_v2_flow_key *k, og_u32 salt)
{
	og_u32 h = 2166136261u ^ salt;
	og_u32 i;

	OG_V2_UNROLL
	for (i = 0; i < (og_u32)sizeof(*k); i++) {
		h ^= (og_u32)((const og_u8 *)k)[i];
		h *= 16777619u;
	}
	h ^= h >> 16;
	h *= 0x7feb352du;
	h ^= h >> 15;
	return h;
}

/*
 * Verifier-safe bounded GBDT tree walk. max_depth is the maximum tree
 * depth (edge count), so the loop runs max_depth+1 times: iteration k
 * examines the node at depth k, and a leaf at depth max_depth is still
 * examined. The node index is bounded by the fixed array capacity
 * BEFORE it is used for addressing, then by the runtime node count; the
 * feature index is bounded by OG_V2_FEAT_PAD before the scratch read.
 * No early return: one merged state at the loop back edge.
 */
#define OG_V2_DEFINE_TREE_WALK(fn, max_nodes, max_depth)                       \
	OG_V2_INLINE og_s32 fn(const struct og_v2_tree_node *nodes,            \
			       og_u32 n_nodes, og_u32 root,                    \
			       const og_s32 *f)                                \
	{                                                                      \
		og_u32 idx = root;                                             \
		og_s32 total = 0;                                              \
		int done = 0;                                                  \
		og_u32 d;                                                      \
                                                                               \
		for (d = 0; d < (og_u32)(max_depth) + 1u; d++) {                \
			og_s32 fi;                                             \
			if (!done) {                                           \
				if (idx >= (og_u32)(max_nodes)) {               \
					done = 1;                              \
				} else if (idx >= n_nodes) {                    \
					done = 1;                              \
				} else {                                       \
					fi = (og_s32)nodes[idx].feature;        \
					if (fi < 0) {                          \
						total += nodes[idx].leaf_score;\
						done = 1;                      \
					} else if ((og_u32)fi >=              \
						   (og_u32)OG_V2_FEAT_PAD) {   \
						done = 1;                      \
					} else {                               \
						idx = (f[fi] <=                \
						       nodes[idx].threshold)   \
						      ? (og_u32)nodes[idx].left \
						      : (og_u32)nodes[idx].right;\
					}                                      \
				}                                              \
			}                                                      \
		}                                                              \
		return total;                                                  \
	}

/*
 * Leaf-returning variant of the tree walk above: identical traversal
 * and verifier discipline (the node index is bounded by max_nodes and
 * then by n_nodes BEFORE any nodes[idx] read, the feature index is
 * bounded by OG_V2_FEAT_PAD before the feature read, and there is no
 * early return), but it also reports the index of the leaf node that
 * produced the score through leaf_idx_out (caller must pass a valid
 * pointer). When no leaf is reached -- out-of-range index, invalid
 * feature, or depth exhaustion -- *leaf_idx_out is the sentinel
 * max_nodes, which is out of range for every fixed array, so callers
 * fail safe (tier-1: ESCALATE) instead of reading a bogus class.
 */
#define OG_V2_DEFINE_TREE_WALK_LEAF(fn, max_nodes, max_depth)                  \
	OG_V2_INLINE og_s32 fn(const struct og_v2_tree_node *nodes,            \
			       og_u32 n_nodes, og_u32 root,                    \
			       const og_s32 *f, og_u32 *leaf_idx_out)          \
	{                                                                      \
		og_u32 idx = root;                                             \
		og_u32 leaf = (og_u32)(max_nodes);                             \
		og_s32 total = 0;                                              \
		int done = 0;                                                  \
		og_u32 d;                                                      \
                                                                               \
		for (d = 0; d < (og_u32)(max_depth) + 1u; d++) {                \
			og_s32 fi;                                             \
			if (!done) {                                           \
				if (idx >= (og_u32)(max_nodes)) {               \
					done = 1;                              \
				} else if (idx >= n_nodes) {                    \
					done = 1;                              \
				} else {                                       \
					fi = (og_s32)nodes[idx].feature;        \
					if (fi < 0) {                          \
						total += nodes[idx].leaf_score;\
						leaf = idx;                  \
						done = 1;                      \
					} else if ((og_u32)fi >=              \
						   (og_u32)OG_V2_FEAT_PAD) {   \
						done = 1;                      \
					} else {                               \
						idx = (f[fi] <=                \
						       nodes[idx].threshold)   \
						      ? (og_u32)nodes[idx].left \
						      : (og_u32)nodes[idx].right;\
					}                                      \
				}                                              \
			}                                                      \
		}                                                              \
		*leaf_idx_out = leaf;                                          \
		return total;                                                  \
	}

/*
 * Fixed-shape TinyMLP forward pass: 30 -> 16 -> 8 -> 1 int8 quantized
 * layers with ilog2_q4 input normalization, arithmetic shift and
 * clamp [-127, 127], matching common/og_model_v2_abi.h exactly.
 *
 * Requires n_layers == OG_V2_MLP_REQUIRED_LAYERS (the harness rejects
 * any other shape). Weights/dims beyond a layer's real dimensions are
 * zero-padded by the loader, so every loop below is fully unrolled with
 * constant bounds: no data-dependent branches, no verifier state
 * explosion, and the ReLU is branchless.
 *
 * The KERNEL variant reads fv/layer pointers from BPF maps and uses a
 * per-CPU workspace for the activations (act[30] + next[16]) so no large
 * array ever lives on the BPF stack; the userspace reference in the
 * harness re-implements the same math independently with plain loops.
 */
OG_V2_INLINE og_s32 og_v2_mlp_forward(const struct og_v2_mlp *m,
				     const og_s32 *f, og_s32 *act,
				     og_s32 *next)
{
	int i, o;

	/*
	 * Bounded (NOT unrolled) normalization loop: ilog2_q4 is a small
	 * branch chain, and keeping one loop instance lets the verifier
	 * prune every path at the loop header (map-memory writes are not
	 * part of the verifier state), instead of 30 unrolled copies.
	 */
	for (i = 0; i < OG_V2_MLP_MAX_IN; i++) {
		og_s32 q = (((og_s32)og_v2_ilog2_q4((og_u32)f[i]) -
			     m->mean_q4[i]) *
			    m->inv_std_q8[i]) >>
			   8;

		act[i] = og_v2_clamp_i8(q);
	}

#define OG_V2_MLP_LAYER(L, RELU)                                              \
	do {                                                                   \
		const struct og_v2_mlp_layer *ly = &m->layers[L];              \
		int shift = ly->shift & 31;                                     \
                                                                               \
		OG_V2_UNROLL                                                   \
		for (o = 0; o < OG_V2_MLP_MAX_OUT; o++) {                       \
			og_s32 acc = ly->bias[o];                              \
                                                                               \
			OG_V2_UNROLL                                           \
			for (i = 0; i < OG_V2_MLP_MAX_IN; i++)                  \
				acc += (og_s32)ly->weights[o][i] * act[i];      \
			acc >>= shift;                                         \
			if (RELU)                                              \
				acc &= ~(acc >> 31); /* branchless ReLU */      \
			next[o] = acc;                                         \
		}                                                              \
		OG_V2_UNROLL                                                   \
		for (o = 0; o < OG_V2_MLP_MAX_OUT; o++)                         \
			act[o] = next[o];                                      \
	} while (0)

	OG_V2_MLP_LAYER(0, 1);
	OG_V2_MLP_LAYER(1, 1);
	OG_V2_MLP_LAYER(2, 0);
#undef OG_V2_MLP_LAYER

	return act[0];
}

/*
 * Weighted MTD expert vote: the flow-sticky primary expert carries 24,
 * the other two 13 each, divided by 50. eBPF has no signed division, so
 * the magnitude is divided as unsigned and the sign re-applied using
 * FLOOR semantics (Python's `// 50`): for a negative numerator,
 * q = -((mag + 49) / 50). C truncation would round toward zero and
 * disagree with the training-side reference. The harness cross-checks
 * this against a plain floor-division reference.
 */
OG_V2_INLINE og_s32 og_v2_weighted_expert_score(og_s32 s0, og_s32 s1, og_s32 s2,
					       og_u32 primary)
{
	og_s32 num;
	og_u32 mag;

	if (primary >= OG_V2_MAX_EXPERTS)
		primary = 0;
	if (primary == 0)
		num = (og_s32)OG_V2_EXPERT_PRIMARY_WEIGHT * s0 +
		      (og_s32)OG_V2_EXPERT_OTHER_WEIGHT * s1 +
		      (og_s32)OG_V2_EXPERT_OTHER_WEIGHT * s2;
	else if (primary == 1)
		num = (og_s32)OG_V2_EXPERT_OTHER_WEIGHT * s0 +
		      (og_s32)OG_V2_EXPERT_PRIMARY_WEIGHT * s1 +
		      (og_s32)OG_V2_EXPERT_OTHER_WEIGHT * s2;
	else
		num = (og_s32)OG_V2_EXPERT_OTHER_WEIGHT * s0 +
		      (og_s32)OG_V2_EXPERT_OTHER_WEIGHT * s1 +
		      (og_s32)OG_V2_EXPERT_PRIMARY_WEIGHT * s2;
	mag = (og_u32)num;
	if (num < 0) {
		mag = 0u - mag;
		return -(og_s32)((mag + (og_u32)OG_V2_EXPERT_WEIGHT_DIV - 1u) /
				 (og_u32)OG_V2_EXPERT_WEIGHT_DIV);
	}
	return (og_s32)(mag / (og_u32)OG_V2_EXPERT_WEIGHT_DIV);
}

/* Bit set in the per-source destination-port fanout bitmap. The offline
 * extractor hashes the server port multiplicatively
 * (og_extract_v2.c: (srv_port * 2654435761u >> 26) & 63). */
OG_V2_INLINE og_u64 og_v2_srv_port_bit(og_u16 port)
{
	return 1ULL << ((((og_u32)port * 2654435761u) >> 26) & 63u);
}

/*
 * Initial client/server orientation at flow creation, mirroring
 * og_extract_v2.c: a SYN-ACK first means the sender is the server, a
 * plain SYN means the sender is the client, anything else assumes the
 * sender is the client.
 */
OG_V2_INLINE og_u32 og_v2_initial_client_is_a(og_u32 x_is_a, og_u8 proto,
					      og_u8 tcp_flags)
{
	if (proto == 6 && (tcp_flags & 0x02u) && !(tcp_flags & 0x10u))
		return x_is_a;
	if (proto == 6 && (tcp_flags & 0x02u) && (tcp_flags & 0x10u))
		return x_is_a ? 0u : 1u;
	return x_is_a;
}

/*
 * Bounded Ethernet (+1 VLAN) / IPv4 / TCP-UDP-ICMP header parser.
 *
 * Verifier contract: the L4 pointer is materialized ONCE as a named value
 * and the very same value is used for the data_end check and for every
 * read. The verifier mints a new packet id for each variable-offset
 * addition and propagates a proven range only to registers sharing that
 * id, so re-deriving `p + l4` after the check would lose the bound.
 *
 * Returns 0 on success, 1 when the packet must be passed untouched.
 * Checksums are NOT validated; non-first IPv4 fragments are rejected
 * because their L4 header is not present.
 */
OG_V2_INLINE int og_v2_parse_packet(const og_u8 *p, const og_u8 *end,
				   struct og_v2_pkt_info *pi,
				   struct og_v2_endpoint *src,
				   struct og_v2_endpoint *dst)
{
	const og_u8 *ip;
	const og_u8 *l4;
	og_u32 ipoff = 14;
	og_u32 ihl;
	og_u32 l4off;
	og_u32 doff;
	og_u16 eth_type;
	og_u16 sport = 0;
	og_u16 dport = 0;
	og_u8 proto;
	og_u8 flags = 0;
	og_u8 icmp_type = 0;

	if (p + 14 > end)
		return 1;
	eth_type = ((og_u16)p[12] << 8) | (og_u16)p[13];
	if (eth_type == 0x8100u || eth_type == 0x88a8u) {
		if (p + 18 > end)
			return 1;
		eth_type = ((og_u16)p[16] << 8) | (og_u16)p[17];
		ipoff = 18;
	}
	ip = p + ipoff;
	if (eth_type != 0x0800u)
		return 1;
	if (ip + 20 > end)
		return 1;
	ihl = ((og_u32)ip[0] & 0x0Fu) * 4u;
	if (ihl < 20u)
		return 1;
	l4off = ipoff + ihl; /* scalar, <= 78 */
	l4 = ip + ihl;       /* one value: id shared by check and reads */
	if (l4 + 8 > end)
		return 1;
	if ((((og_u16)ip[6] << 8) | (og_u16)ip[7]) & 0x1FFFu)
		return 1; /* non-first fragment: no L4 header */
	proto = ip[9];
	src->ip[0] = ((og_u32)ip[12] << 24) | ((og_u32)ip[13] << 16) |
		     ((og_u32)ip[14] << 8) | (og_u32)ip[15];
	dst->ip[0] = ((og_u32)ip[16] << 24) | ((og_u32)ip[17] << 16) |
		     ((og_u32)ip[18] << 8) | (og_u32)ip[19];
	src->ip[1] = 0;
	src->ip[2] = 0;
	src->ip[3] = 0;
	dst->ip[1] = 0;
	dst->ip[2] = 0;
	dst->ip[3] = 0;
	src->pad = 0;
	dst->pad = 0;
	if (proto == 6) {
		if (l4 + 20 > end)
			return 1;
		sport = ((og_u16)l4[0] << 8) | (og_u16)l4[1];
		dport = ((og_u16)l4[2] << 8) | (og_u16)l4[3];
		doff = ((og_u32)l4[12] >> 4) * 4u;
		if (doff < 20u)
			return 1;
		if (l4 + doff > end)
			return 1;
		flags = l4[13];
		l4off += doff; /* <= 138 */
	} else if (proto == 17) {
		if (l4 + 8 > end)
			return 1;
		sport = ((og_u16)l4[0] << 8) | (og_u16)l4[1];
		dport = ((og_u16)l4[2] << 8) | (og_u16)l4[3];
		l4off += 8u;
	} else if (proto == 1) {
		if (l4 + 8 > end)
			return 1;
		icmp_type = l4[0];
		l4off += 8u;
	} else {
		return 1;
	}
	/* l4off is a compile-time-bounded scalar (<= 138): the payload
	 * pointer built from it keeps a small variable offset, which is
	 * what lets the verifier mark ranges inside the cleartext
	 * parsers (find_good_pkt_pointers rejects umax > 0xffff). */
	pi->l4_off = l4off;
	pi->sport = sport;
	pi->dport = dport;
	pi->proto = proto;
	pi->tcp_flags = flags;
	pi->icmp_type = icmp_type;
	pi->valid = 1;
	src->port = sport;
	dst->port = dport;
	return 0;
}

/*
 * Fill the packet-derived fields after a successful header parse.
 * The payload pointer is the only pointer with a computed offset; it is
 * consumed exclusively by the frozen cleartext parsers, which re-check
 * every access against data_end.
 */
OG_V2_INLINE void og_v2_pkt_payload(const og_u8 *data, const og_u8 *end,
				   struct og_v2_pkt_info *pi)
{
	og_u64 frame_len = (og_u64)(end - data);
	og_u64 l4 = (og_u64)pi->l4_off;

	pi->frame_len = frame_len;
	pi->payload = data + pi->l4_off;
	pi->payload_len = frame_len > l4 ? frame_len - l4 : 0;
}

#ifndef __BPF__
_Static_assert(sizeof(struct og_v2_tree_node) == 12,
	       "og_v2_tree_node must stay 12 bytes");
_Static_assert(sizeof(struct og_v2_flow_key) == 44,
	       "og_v2_flow_key must stay 44 bytes");
_Static_assert((1u << (OG_V2_T05_MAX_DEPTH + 1)) - 1u <=
		       OG_V2_T05_MAX_NODES_PER_TREE,
	       "tier0.5 node capacity covers a full tree");
_Static_assert((1u << (OG_V2_T1_MAX_DEPTH + 1)) - 1u <=
		       OG_V2_T1_MAX_NODES_PER_TREE,
	       "tier1 node capacity covers a full tree");
_Static_assert(sizeof(((struct og_v2_model_bundle *)0)->tier1_leaf_class) ==
	       OG_V2_T1_MAX_NODES_PER_TREE,
	       "tier1 leaf-class array is indexed by tier1 node id");
_Static_assert((1u << (OG_V2_EXP_MAX_DEPTH + 1)) - 1u <=
		       OG_V2_EXP_MAX_NODES_PER_TREE,
	       "expert node capacity covers a full tree");
_Static_assert(OG_V2_SLOT_TIER05 < OG_V2_PROGS_MAP_MAX &&
		       OG_V2_SLOT_TIER1 < OG_V2_PROGS_MAP_MAX &&
		       OG_V2_SLOT_TIER2_GBDT_MTD < OG_V2_PROGS_MAP_MAX &&
		       OG_V2_SLOT_TIER2_TINYMLP < OG_V2_PROGS_MAP_MAX,
	       "every tail-call slot fits og_progs_map");
_Static_assert(OG_V2_SLOT_TIER05 != OG_V2_SLOT_TIER1 &&
		       OG_V2_SLOT_TIER05 != OG_V2_SLOT_TIER2_GBDT_MTD &&
		       OG_V2_SLOT_TIER05 != OG_V2_SLOT_TIER2_TINYMLP &&
		       OG_V2_SLOT_TIER1 != OG_V2_SLOT_TIER2_GBDT_MTD &&
		       OG_V2_SLOT_TIER1 != OG_V2_SLOT_TIER2_TINYMLP &&
		       OG_V2_SLOT_TIER2_GBDT_MTD != OG_V2_SLOT_TIER2_TINYMLP,
	       "tail-call slots must be distinct");
_Static_assert(OG_V2_DEFAULT_TIER2_ACTIVE_SLOT == OG_V2_SLOT_TIER2_GBDT_MTD,
	       "default tier2_active_slot must be the GBDT-MTD slot");
#endif

#endif /* OG_MAPS_V2_H */
