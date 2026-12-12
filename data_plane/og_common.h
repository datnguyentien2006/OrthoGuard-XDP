#ifndef OG_COMMON_H
#define OG_COMMON_H

/*
 * OrthoGuard-XDP Phase 2 shared contracts (Track A).
 *
 * This header is compiled both into BPF programs (clang -target bpf) and
 * into userspace tools (og_loader, c_og_eval). It uses integer types and
 * integer arithmetic only; every loop is bounded; there are no
 * variable-length arrays. Helpers must behave identically in the BPF
 * programs (per-node map lookups) and in userspace (contiguous arrays).
 *
 * Include order note: og_loader.c includes common_defs.h (Phase 1,
 * 12 features) before this header. The macro below therefore undefines
 * the Phase 1 enumerator of the same name first; BPF programs for
 * Phase 2 include only this header.
 *
 * Environment honesty (project-memory Rules 3 and 9): XDP sees ingress
 * only, and in this repository programs are attached in generic SKB
 * mode under WSL2 / veth / NetNS. Any number produced with code that
 * includes this header must state that actual environment and must
 * never be reported as a native-XDP line-rate result. byte_count
 * counts whole frames (data_end - data), the only length an ingress
 * XDP program observes.
 */

#include <linux/types.h>

#ifdef OG_NUM_FEATURES
#undef OG_NUM_FEATURES
#endif
#define OG_NUM_FEATURES 18

#ifndef OG_TIER1_MAX_DEPTH
#define OG_TIER1_MAX_DEPTH 4
#endif

#ifndef OG_TIER1_MAX_NODES
#define OG_TIER1_MAX_NODES 32
#endif

#ifndef OG_NUM_EXPERTS
#define OG_NUM_EXPERTS 3
#endif

#ifndef OG_TIER2_MAX_DEPTH
#define OG_TIER2_MAX_DEPTH 10
#endif

#ifndef OG_TIER2_MAX_NODES_PER_EXPERT
#define OG_TIER2_MAX_NODES_PER_EXPERT 1024
#endif

#ifndef OG_FLOW_TABLE_MAX
#define OG_FLOW_TABLE_MAX 2048
#endif

#ifndef OG_SUSPECT_MAX
#define OG_SUSPECT_MAX 4096
#endif

#ifndef OG_LAN_REPLY_MAX
#define OG_LAN_REPLY_MAX 8192
#endif

#ifndef OG_CMS_ROWS
#define OG_CMS_ROWS 2
#endif

#ifndef OG_CMS_BUCKETS
#define OG_CMS_BUCKETS 4096
#endif

/* Flow tier-state values stored in og_flow_state.tier_state. */
enum og_tier_state {
	OG_TIER_STATE_FLOW = 0,
	OG_TIER_STATE_SUSPECT_ESCALATED = 1,
	OG_TIER_STATE_SUSPECT_FLAGGED = 2
};

/* Decision-tree leaf classes (tier1 model.csv leaf_class column). */
enum og_leaf_class {
	OG_LEAF_CLEAR_BENIGN = 0,
	OG_LEAF_CLEAR_ATTACK = 1,
	OG_LEAF_UNCERTAIN_ESCALATE = 2
};

/*
 * Why tier1 handed a packet to tier2 (og_tier2_ctx.tier1_reason).
 * NONE means tier2 was re-entered for a suspect-resident flow with no
 * tier1 decision on this packet; FORCE_TIER2 is the configured forced
 * escalation; UNCERTAIN covers a tier1 leaf_class 2 decision plus
 * tier1 depth exhaustion and invalid tier1 indices/features.
 */
enum og_tier1_reason {
	OG_TIER1_REASON_NONE = 0,
	OG_TIER1_REASON_FORCE_TIER2 = 1,
	OG_TIER1_REASON_UNCERTAIN = 2
};

/* Feature identifiers 0..17, in contract order. */
enum og_feature_id18 {
	OG18_FEATURE_PKT_COUNT = 0,
	OG18_FEATURE_BYTE_COUNT = 1,
	OG18_FEATURE_MEAN_PKT_LEN = 2,
	OG18_FEATURE_MIN_PKT_LEN = 3,
	OG18_FEATURE_MAX_PKT_LEN = 4,
	OG18_FEATURE_DURATION_US = 5,
	OG18_FEATURE_MEAN_IAT_US = 6,
	OG18_FEATURE_MIN_IAT_US = 7,
	OG18_FEATURE_MAX_IAT_US = 8,
	OG18_FEATURE_SYN_CNT = 9,
	OG18_FEATURE_PSH_CNT = 10,
	OG18_FEATURE_ACK_CNT = 11,
	OG18_FEATURE_PKT_LEN_SPAN = 12,
	OG18_FEATURE_IAT_SPAN_US = 13,
	OG18_FEATURE_SMALL_PKT_CNT = 14,
	OG18_FEATURE_SRV_PKTS = 15,
	OG18_FEATURE_SRV_BYTES = 16,
	OG18_FEATURE_ASYM_RATIO_X100 = 17
};

/*
 * Canonical flow key. src_ip/dst_ip hold the raw network-order address
 * bytes as __u32 values; ports are host byte order. Size 16 bytes.
 */
struct og_flow_key {
	__u32 src_ip;
	__u32 dst_ip;
	__u16 src_port;
	__u16 dst_port;
	__u8 proto;
	__u8 pad[3];
};

/* LAN-side reply accounting for one canonical (client -> victim) key. */
struct og_lan_reply_state {
	__u64 srv_pkts;
	__u64 srv_bytes;
	__u32 srv_ack_seen;
	__u32 srv_rst_seen;
};

/*
 * Per-flow state. The first 15 __u64 counters are updated for every
 * tracked packet (see the tier1 stats helper). expert_id and
 * model_gen_id are assigned once at flow creation (flow-sticky,
 * epoch-pinned) and never rewritten for that flow entry.
 * ever_evaluated / ever_flagged latch the first evaluation and the
 * first attack verdict for this flow:
 *   unique_flows_eval    counts flows whose ever_evaluated flips 0->1;
 *   unique_flows_flagged counts flows whose ever_flagged flips 0->1;
 *   flow_flag_latched    counts eval entries entered with
 *                        ever_flagged already 1 (counted per tier
 *                        eval entry, in the tier1 and tier2 paths).
 */
struct og_flow_state {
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
	__u64 small_pkt_cnt;
	__u32 expert_id;
	__u32 model_gen_id;
	__u32 tier_state;
	__u32 ever_evaluated;
	__u32 ever_flagged;
	__u64 last_ringbuf_ns;
	__u32 verdict;
	__u32 eval_count;
};

/*
 * Decision-tree node shared by the tier1 and tier2 banks. This layout
 * is the single in-map / on-disk contract used by the BPF programs,
 * og_loader model writers, and c_og_eval. threshold sits at offset 16;
 * sizeof is 24. leaf_score is meaningful only on tier2 leaves and is
 * stored as 0 on internal nodes and on every tier1 node.
 */
struct og_dt_node {
	__u16 feature_id;
	__u8 is_leaf;
	__u8 leaf_class;
	__u16 left_child;
	__u16 right_child;
	__s16 leaf_score;
	__s16 pad;
	__s64 threshold;
};

/* Per-CPU scratchpad handed from tier1 to tier2 via tail call. */
struct og_tier2_ctx {
	struct og_flow_key key;
	__s64 features[18];
	__u32 expert_id;
	__u32 model_gen_id;
	__u32 tier1_reason;
	__u32 pkt_len;
	__u32 is_suspect_resident;
	__u64 now_ns;
	__u64 last_ringbuf_ns;
};

/* One ring-buffer suspect event (192 bytes, no trailing padding). */
struct og_suspect_event {
	__u64 now_ns;
	struct og_flow_key key;
	__s64 features[18];
	__u32 expert_id;
	__u32 active_bank_idx;
	__u32 final_verdict;
	__u32 disagreement_flag;
	__s16 expert_scores[3];
	__s16 pad;
};

/* Per-CPU ring-buffer token bucket state (ringbuf_rl_map). */
struct og_rl_state {
	__u64 last_refill_ns;
	__u32 tokens;
	__u32 pad;
};

/* Runtime configuration (og_config_map, single entry at key 0). */
struct og_rt_config {
	__u32 enforce_mode;
	__u32 bidirectional_mode;
	__u32 active_bank_idx;
	__u32 epoch_salt;
	__u32 min_pkts_to_eval;
	__u32 admission_threshold;
	__u32 victim_ip_be;
	__u32 ringbuf_enabled;
	__u32 ringbuf_rate_per_sec;
	__u32 ringbuf_burst;
	__u64 ringbuf_cooldown_ns;
	__u32 force_tier2_mode;
	__u32 sticky_weight_x10;
	__u32 tier2_vote_threshold;
	/* Phase 4A: 1 enables live-horizon snapshot capture in tier1
	 * (enforce_mode==0 only; see orthoguard_tier1.bpf.c). Replaces
	 * the former trailing pad[1] at offset 60. */
	__u32 capture_horizons_mode;
	/* Phase 4.5A: rotating admission-CMS bank index (0/1; masked
	 * with &1 in tier1), IPv4 fragment policy (0 = pass
	 * non-initial fragments as before, 1 = drop non-initial
	 * fragments, 2 = drop all fragments), and LAN reply
	 * asymmetric-drop probability in percent (0..100, applied by
	 * orthoguard_lan_rx only). Appended after
	 * capture_horizons_mode at offsets 64/68/72; sizeof is now 80. */
	__u32 cms_bank_idx;
	__u32 frag_policy;
	__u32 lan_drop_prob_pct;
};

/* Per-CPU metrics (og_metrics_map, single entry at key 0). Field order
 * and names are the og-stats JSON contract, in this exact order.
 * Counter definitions (Phase 4A):
 *   sub_threshold_pass = packets passed because pkt_count <
 *     min_pkts_to_eval (never evaluated);
 *   tier1_fast_pass = packets that EXECUTED tier-1 tree and exited
 *     leaf 0 (OG_LEAF_CLEAR_BENIGN) only. */
struct og_metrics {
	__u64 rx_pkts;
	__u64 bypass_pkts;
	__u64 admission_syn_filtered;
	__u64 admission_admitted;
	__u64 flow_creates;
	__u64 suspect_promotions;
	__u64 suspect_hits;
	__u64 unique_flows_eval;
	__u64 unique_flows_flagged;
	__u64 flow_flag_latched;
	__u64 tier1_fast_pass;
	__u64 tier1_fast_drop;
	__u64 tier1_escalate_t2;
	__u64 tier2_execs;
	__u64 tier2_pass;
	__u64 tier2_drop;
	__u64 tail_call_failures;
	__u64 ringbuf_emitted;
	__u64 ringbuf_cooldown_suppressed;
	__u64 ringbuf_rate_limited;
	__u64 ringbuf_reserve_failed;
	__u64 lan_reply_updates;
	__u64 sub_threshold_pass;
	/* Phase 4.5A: IPv4 fragment sightings (counted before the
	 * frag_policy drop decision, so under policy 2 dropped ==
	 * pkts for fragments reaching the check), fragments dropped
	 * by policy, and LAN replies skipped by the lan_drop_prob_pct
	 * asymmetric-drop coin. Appended at the end; all pre-existing
	 * offsets are unchanged. */
	__u64 ipv4_frag_pkts;
	__u64 ipv4_frag_dropped;
	__u64 lan_reply_dropped_asym;
};

_Static_assert(sizeof(struct og_flow_key) == 16, "og_flow_key must be 16 bytes");
_Static_assert(sizeof(struct og_lan_reply_state) == 24,
	       "og_lan_reply_state must be 24 bytes");
_Static_assert(sizeof(struct og_dt_node) == 24, "og_dt_node must be 24 bytes");
_Static_assert(__builtin_offsetof(struct og_dt_node, threshold) == 16,
	       "og_dt_node.threshold must be at offset 16");
_Static_assert(__builtin_offsetof(struct og_dt_node, leaf_score) == 8,
	       "og_dt_node.leaf_score must be at offset 8");
_Static_assert(sizeof(struct og_flow_state) == 160,
	       "og_flow_state must be 160 bytes");
_Static_assert(sizeof(struct og_tier2_ctx) == 200,
	       "og_tier2_ctx must be 200 bytes");
_Static_assert(sizeof(struct og_suspect_event) == 192,
	       "og_suspect_event must be 192 bytes");
_Static_assert(sizeof(struct og_rl_state) == 16, "og_rl_state must be 16 bytes");
_Static_assert(sizeof(struct og_rt_config) == 80, "og_rt_config must be 80 bytes");
_Static_assert((sizeof(struct og_rt_config) % 8) == 0,
	       "og_rt_config size must be a multiple of 8");
_Static_assert(sizeof(struct og_metrics) == 208, "og_metrics must be 208 bytes");
_Static_assert(__builtin_offsetof(struct og_rt_config,
				   capture_horizons_mode) == 60,
	       "og_rt_config.capture_horizons_mode must be at offset 60");
_Static_assert(__builtin_offsetof(struct og_rt_config,
				   cms_bank_idx) == 64,
	       "og_rt_config.cms_bank_idx must be at offset 64");
_Static_assert(__builtin_offsetof(struct og_rt_config,
				   frag_policy) == 68,
	       "og_rt_config.frag_policy must be at offset 68");
_Static_assert(__builtin_offsetof(struct og_rt_config,
				   lan_drop_prob_pct) == 72,
	       "og_rt_config.lan_drop_prob_pct must be at offset 72");

/*
 * Derive the 18 contract features from flow state plus optional LAN
 * reply state. Definitions (all __s64 results, floor division):
 *   features 0..11 as in the Phase 1 contract (mean_pkt_len,
 *   duration_us, mean_iat_us by integer division; min/max IAT gated
 *   on pkt_count > 1);
 *   12 pkt_len_span = max_pkt_len - min_pkt_len (0 when pkt_count==0,
 *      since both bounds are 0 then);
 *   13 iat_span_us = (pkt_count > 1) ? max_iat_us - min_iat_us : 0;
 *   14 small_pkt_cnt from the state counter;
 *   15 srv_pkts / 16 srv_bytes from lan, but only when bidir == 1 and
 *      lan is not NULL, else 0;
 *   17 asym_ratio_x100 = (bidir == 1) ?
 *      pkt_count * 100 / (srv_pkts + 1) : 0, with the effective
 *      srv_pkts from feature 15.
 */
static inline __attribute__((always_inline)) void og_compute_features18(
	const struct og_flow_state *st, const struct og_lan_reply_state *lan,
	__u32 bidir, __s64 feat[18])
{
	__u64 pkt_count = 0;
	__u64 byte_count = 0;
	__u64 sum_iat_us = 0;
	__u64 srv_pkts = 0;
	int i;

	if (!feat)
		return;

	for (i = 0; i < 18; i++)
		feat[i] = 0;

	if (!st)
		return;

	pkt_count = st->pkt_count;
	byte_count = st->byte_count;
	sum_iat_us = st->sum_iat_us;

	feat[OG18_FEATURE_PKT_COUNT] = (__s64)pkt_count;
	feat[OG18_FEATURE_BYTE_COUNT] = (__s64)byte_count;

	if (pkt_count > 0)
		feat[OG18_FEATURE_MEAN_PKT_LEN] = (__s64)(byte_count / pkt_count);

	feat[OG18_FEATURE_MIN_PKT_LEN] = (__s64)st->min_pkt_len;
	feat[OG18_FEATURE_MAX_PKT_LEN] = (__s64)st->max_pkt_len;

	if (st->last_ts_ns >= st->first_ts_ns)
		feat[OG18_FEATURE_DURATION_US] =
			(__s64)((st->last_ts_ns - st->first_ts_ns) / 1000);

	if (pkt_count > 1) {
		feat[OG18_FEATURE_MEAN_IAT_US] =
			(__s64)(sum_iat_us / (pkt_count - 1));
		feat[OG18_FEATURE_MIN_IAT_US] = (__s64)st->min_iat_us;
		feat[OG18_FEATURE_MAX_IAT_US] = (__s64)st->max_iat_us;
		if (st->max_iat_us >= st->min_iat_us)
			feat[OG18_FEATURE_IAT_SPAN_US] = (__s64)(st->max_iat_us -
							       st->min_iat_us);
	}

	if (st->max_pkt_len >= st->min_pkt_len)
		feat[OG18_FEATURE_PKT_LEN_SPAN] =
			(__s64)(st->max_pkt_len - st->min_pkt_len);

	feat[OG18_FEATURE_SYN_CNT] = (__s64)st->syn_cnt;
	feat[OG18_FEATURE_PSH_CNT] = (__s64)st->psh_cnt;
	feat[OG18_FEATURE_ACK_CNT] = (__s64)st->ack_cnt;
	feat[OG18_FEATURE_SMALL_PKT_CNT] = (__s64)st->small_pkt_cnt;

	if (bidir == 1 && lan) {
		srv_pkts = lan->srv_pkts;
		feat[OG18_FEATURE_SRV_PKTS] = (__s64)lan->srv_pkts;
		feat[OG18_FEATURE_SRV_BYTES] = (__s64)lan->srv_bytes;
	}

	if (bidir == 1)
		feat[OG18_FEATURE_ASYM_RATIO_X100] =
			(__s64)((pkt_count * 100U) / (srv_pkts + 1U));
}

static inline __attribute__((always_inline)) __u32 og_hash_mix_word(__u32 h,
								    __u32 w)
{
	__u32 shift = 0;

	for (shift = 0; shift < 32; shift += 8) {
		h ^= (w >> shift) & 0xffU;
		h *= 16777619U;
	}
	return h;
}

/*
 * Hash A: FNV-1a (offset basis 2166136261, prime 16777619) over five
 * 32-bit words in this exact order: salt, src_ip, dst_ip, the packed
 * word (src_port << 16) | dst_port, and the packed word
 * proto | (pad[0] << 8) | (pad[1] << 16) | (pad[2] << 24). Each word
 * contributes its four bytes from low shift to high shift, xor then
 * multiply per byte. A NULL key hashes the salt word only. This one
 * definition backs both expert assignment and CMS row A.
 */
static inline __attribute__((always_inline)) __u32 og_hash32_a(
	const struct og_flow_key *key, __u32 salt)
{
	__u32 h = 2166136261U;

	h = og_hash_mix_word(h, salt);
	if (!key)
		return h;
	h = og_hash_mix_word(h, key->src_ip);
	h = og_hash_mix_word(h, key->dst_ip);
	h = og_hash_mix_word(h,
			     ((__u32)key->src_port << 16) | (__u32)key->dst_port);
	h = og_hash_mix_word(h, (__u32)key->proto | ((__u32)key->pad[0] << 8) |
				((__u32)key->pad[1] << 16) |
				((__u32)key->pad[2] << 24));
	return h;
}

/*
 * Hash B: splitmix32-style finalizer applied to hash A plus the
 * golden constant 0x9e3779b9. Independent of hash A's output stream,
 * so CMS row B decorrelates from row A for the same key and salt.
 */
static inline __attribute__((always_inline)) __u32 og_hash32_b(
	const struct og_flow_key *key, __u32 salt)
{
	__u32 z = og_hash32_a(key, salt) + 0x9e3779b9U;

	z = (z ^ (z >> 16)) * 0x85ebca6bU;
	z = (z ^ (z >> 13)) * 0xc2b2ae35U;
	return z ^ (z >> 16);
}

static inline __attribute__((always_inline)) __u32 og_expert_id(
	const struct og_flow_key *key, __u32 salt)
{
	return og_hash32_a(key, salt) % OG_NUM_EXPERTS;
}

/*
 * One tier1 tree step. Returns 1 when a leaf decision is available in
 * *decision (invalid feature_id or a leaf_class above 2 both decide
 * OG_LEAF_UNCERTAIN_ESCALATE), 0 to descend to *next, and -1 on NULL
 * arguments (caller must stop with the uncertain class).
 */
static inline __attribute__((always_inline)) int og_tier1_step(
	const struct og_dt_node *node, const __s64 feat[18], __u16 *next,
	__u8 *decision)
{
	if (!node || !feat || !next || !decision)
		return -1;

	if (node->is_leaf) {
		*decision = node->leaf_class <= OG_LEAF_UNCERTAIN_ESCALATE ?
				    node->leaf_class :
				    (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
		return 1;
	}

	if (node->feature_id >= OG_NUM_FEATURES) {
		*decision = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
		return 1;
	}

	if (feat[node->feature_id] <= node->threshold)
		*next = node->left_child;
	else
		*next = node->right_child;

	return 0;
}

/*
 * Userspace tier1 evaluation over a contiguous bank array: at most
 * OG_TIER1_MAX_DEPTH (4) node visits. Exhaustion, an out-of-range
 * index, an invalid feature, or NULL input all yield
 * OG_LEAF_UNCERTAIN_ESCALATE (2).
 */
static inline __attribute__((always_inline)) __u8 og_tier1_eval_array(
	const __s64 feat[18], const struct og_dt_node *nodes, __u32 count)
{
	__u32 idx = 0;
	__u8 decision = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
	int visit;

	if (!feat || !nodes || count == 0)
		return (__u8)OG_LEAF_UNCERTAIN_ESCALATE;

	for (visit = 0; visit < OG_TIER1_MAX_DEPTH; visit++) {
		__u16 next = 0;
		__u8 dec = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
		int rc;

		if (idx >= count)
			return (__u8)OG_LEAF_UNCERTAIN_ESCALATE;

		rc = og_tier1_step(&nodes[idx], feat, &next, &dec);
		if (rc > 0)
			return dec;
		if (rc < 0)
			return (__u8)OG_LEAF_UNCERTAIN_ESCALATE;

		idx = (__u32)next;
	}

	return decision;
}

static inline __attribute__((always_inline)) __s16 og_clamp_score(__s32 score)
{
	if (score > 100)
		return 100;
	if (score < -100)
		return -100;
	return (__s16)score;
}

/*
 * One tier2 tree step. Returns 1 on a leaf (*decision is the
 * normalized class 0/1, *score the clamped leaf_score), 0 to descend
 * to *next, and -1 on NULL arguments or an invalid feature_id
 * (callers stop with score 0, class 0).
 */
static inline __attribute__((always_inline)) int og_tier2_step(
	const struct og_dt_node *node, const __s64 feat[18], __u16 *next,
	__u8 *decision, __s16 *score)
{
	if (!node || !feat || !next || !decision || !score)
		return -1;

	if (node->is_leaf) {
		*decision = node->leaf_class ? 1 : 0;
		*score = og_clamp_score((__s32)node->leaf_score);
		return 1;
	}

	if (node->feature_id >= OG_NUM_FEATURES)
		return -1;

	if (feat[node->feature_id] <= node->threshold)
		*next = node->left_child;
	else
		*next = node->right_child;

	return 0;
}

/*
 * Userspace tier2 evaluation for one expert: at most
 * OG_TIER2_MAX_DEPTH (10) node visits. Exhaustion, an out-of-range
 * index, an invalid feature, or NULL input all yield score 0 and
 * class 0. *out_class may be NULL when only the score is needed.
 */
static inline __attribute__((always_inline)) __s16 og_tier2_eval_array(
	const __s64 feat[18], const struct og_dt_node *nodes, __u32 count,
	__u8 *out_class)
{
	__u32 idx = 0;
	__s16 score = 0;
	__u8 cls = 0;
	int visit;

	if (!feat || !nodes || count == 0) {
		if (out_class)
			*out_class = 0;
		return 0;
	}

	for (visit = 0; visit < OG_TIER2_MAX_DEPTH; visit++) {
		__u16 next = 0;
		__u8 dec = 0;
		__s16 sc = 0;
		int rc;

		if (idx >= count) {
			if (out_class)
				*out_class = 0;
			return 0;
		}

		rc = og_tier2_step(&nodes[idx], feat, &next, &dec, &sc);
		if (rc > 0) {
			if (out_class)
				*out_class = dec;
			return sc;
		}
		if (rc < 0) {
			if (out_class)
				*out_class = 0;
			return 0;
		}

		idx = (__u32)next;
	}

	if (out_class)
		*out_class = cls;
	return score;
}

/*
 * Tier2 consensus over the three experts. The sticky expert (the
 * flow's expert_id) carries weight sticky_weight_x10; the other two
 * carry weight 10. An expert_id outside 0..2 leaves every weight at
 * 10. weighted = (w0*s0 + w1*s1 + w2*s2) / 10 via manual
 * unsigned-magnitude division matching C trunc semantics; callers
 * bound sticky to +/-1000 so the __s32 weighted result cannot
 * overflow for scores in [-100,100]. disagreement is
 * 1 when the three normalized classes are not all equal. NULL inputs
 * yield weighted 0 and disagreement 0. The caller decides the final
 * attack verdict as weighted >= threshold.
 */
static inline __attribute__((always_inline)) void og_tier2_consensus(
	const __s16 scores[3], const __u8 clss[3], __u32 expert_id,
	__s32 sticky_weight_x10, __s32 *weighted_out, __u8 *disagree_out)
{
	__s32 w0 = 10;
	__s32 w1 = 10;
	__s32 w2 = 10;
	__s64 sum = 0;
	__u8 c0 = 0;
	__u8 c1 = 0;
	__u8 c2 = 0;
	__s32 weighted = 0;
	__u8 disagree = 0;

	if (expert_id == 0)
		w0 = sticky_weight_x10;
	else if (expert_id == 1)
		w1 = sticky_weight_x10;
	else if (expert_id == 2)
		w2 = sticky_weight_x10;

	if (scores && clss) {
		sum = (__s64)w0 * (__s64)scores[0] +
		      (__s64)w1 * (__s64)scores[1] +
		      (__s64)w2 * (__s64)scores[2];
		/* Manual unsigned-magnitude division matching C trunc
		 * semantics (the BPF backend has no signed division):
		 * divide the absolute value, then apply the sign.
		 * Callers bound sticky to +/-1000, so the __s32 result
		 * cannot overflow for scores in [-100,100]. */
		if (sum >= 0)
			weighted = (__s32)((__u64)sum / 10ULL);
		else
			weighted = -(__s32)((__u64)(-sum) / 10ULL);
		c0 = clss[0] ? 1 : 0;
		c1 = clss[1] ? 1 : 0;
		c2 = clss[2] ? 1 : 0;
		disagree = (c0 != c1 || c1 != c2) ? 1 : 0;
	}

	if (weighted_out)
		*weighted_out = weighted;
	if (disagree_out)
		*disagree_out = disagree;
}

#endif /* OG_COMMON_H */
