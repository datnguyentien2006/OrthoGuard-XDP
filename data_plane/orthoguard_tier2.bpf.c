// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP Phase 2 tier-2 (slow path) XDP program.
 *
 * Reached only by a bpf_tail_call from tier1. The 18-feature vector
 * and flow scalars arrive in the per-CPU tier2_scratchpad. Three
 * hardened experts (one node bank slice each, at most
 * OG_TIER2_MAX_DEPTH visits per expert) vote with integer leaf
 * scores; the flow-sticky expert carries the configured sticky
 * weight and the weighted score uses the same truncating signed
 * division as userspace (og_tier2_consensus). Suspect events are
 * emitted to suspect_ringbuf under a per-CPU token bucket with a
 * per-flow cooldown (Rule 6); the control plane drains the ring.
 *
 * Verifier discipline: the scratchpad pointer, config pointer,
 * every tree-node map lookup, and every suspect lookup are checked;
 * feature ids and child indices are range-checked before use; all
 * loops are compile-time bounded and unrolled; all arithmetic is
 * integer; stack use is a few scalars plus two 3-element arrays.
 *
 * Honesty notes (project-memory Rules 3, 6 and 9): this program
 * runs only on ingress packets handed over by tier1, in generic SKB
 * mode under WSL2 / veth / NetNS through og_loader. Its cost is the
 * measured tail-call plus scratchpad overhead, reported separately;
 * no line-rate claim follows from these receipts.
 *
 * Map definitions below are byte-identical in type, size, key, and
 * value to the tier1 object so og_loader can reuse the pinned fds
 * (bpf_map__reuse_fd) instead of creating second instances.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "og_common.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 6144);
	__type(key, __u32);
	__type(value, struct og_dt_node);
} tier2_nodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_tier2_ctx);
} tier2_scratchpad SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_SUSPECT_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_flow_state);
} suspect_flow_map SEC(".maps");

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
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_rl_state);
} ringbuf_rl_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 262144);
} suspect_ringbuf SEC(".maps");

char _license[] SEC("license") = "GPL";

SEC("xdp")
int orthoguard_tier2(struct xdp_md *ctx)
{
	(void)ctx; /* verdict comes from the scratchpad, not the packet */
	__u32 zero = 0;
	struct og_tier2_ctx *scratch =
		bpf_map_lookup_elem(&tier2_scratchpad, &zero);
	struct og_metrics *met;
	struct og_rt_config *cfg;
	struct og_flow_state *suspect_st;
	struct og_flow_key key;
	__u32 expert_id;
	__u32 bank;
	__u32 tier1_reason;
	__u32 is_suspect_resident;
	__u64 now_ns;
	__u64 last_ringbuf_ns;
	__u32 cfg_enforce = 0;
	__s32 sticky_weight_x10 = 20;
	__s32 vote_threshold = 0;
	__u32 ringbuf_enabled = 0;
	__u32 ringbuf_rate = 300;
	__u32 ringbuf_burst = 32;
	__u64 ringbuf_cooldown_ns = 5000000000ULL;
	__s16 scores[3];
	__u8 clss[3];
	__s32 weighted_score = 0;
	__u8 disagreement = 0;
	__u8 is_attack = 0;
	int e;

	if (!scratch)
		return XDP_PASS;

	met = bpf_map_lookup_elem(&og_metrics_map, &zero);
	if (met)
		met->tier2_execs++;

	/* Copy the scalars tier2 needs; the feature vector stays in
	 * per-CPU scratchpad memory and is read field-wise below. */
	key = scratch->key;
	expert_id = scratch->expert_id;
	bank = scratch->model_gen_id;
	tier1_reason = scratch->tier1_reason;
	is_suspect_resident = scratch->is_suspect_resident;
	now_ns = scratch->now_ns;
	last_ringbuf_ns = scratch->last_ringbuf_ns;
	(void)scratch->pkt_len;
	(void)tier1_reason;
	(void)is_suspect_resident;

	if (bank > 1)
		bank = 1;

	cfg = bpf_map_lookup_elem(&og_config_map, &zero);
	if (cfg) {
		cfg_enforce = cfg->enforce_mode;
		sticky_weight_x10 = (__s32)cfg->sticky_weight_x10;
		vote_threshold = (__s32)cfg->tier2_vote_threshold;
		ringbuf_enabled = cfg->ringbuf_enabled;
		ringbuf_rate = cfg->ringbuf_rate_per_sec;
		ringbuf_burst = cfg->ringbuf_burst;
		ringbuf_cooldown_ns = cfg->ringbuf_cooldown_ns;
	}

	scores[0] = 0;
	scores[1] = 0;
	scores[2] = 0;
	clss[0] = 0;
	clss[1] = 0;
	clss[2] = 0;

#pragma unroll
	for (e = 0; e < OG_NUM_EXPERTS; e++) {
		__u32 base = bank * (OG_NUM_EXPERTS *
				     OG_TIER2_MAX_NODES_PER_EXPERT) +
			     (__u32)e * OG_TIER2_MAX_NODES_PER_EXPERT;
		__u32 idx = 0;
		__s16 score = 0;
		__u8 cls = 0;
		int visit;

#pragma unroll
		for (visit = 0; visit < OG_TIER2_MAX_DEPTH; visit++) {
			__u32 map_idx;
			struct og_dt_node *node;
			__u32 fid;
			__s64 feat_val;
			__u32 next_idx;

			if (idx >= OG_TIER2_MAX_NODES_PER_EXPERT)
				break;

			map_idx = base + idx;
			node = bpf_map_lookup_elem(&tier2_nodes, &map_idx);
			if (!node)
				break;

			if (node->is_leaf) {
				score = og_clamp_score((__s32)node->leaf_score);
				cls = node->leaf_class ? 1 : 0;
				break;
			}

			fid = (__u32)node->feature_id;
			if (fid >= OG_NUM_FEATURES)
				break;

			feat_val = scratch->features[fid];
			next_idx = feat_val <= node->threshold ?
				   (__u32)node->left_child :
				   (__u32)node->right_child;
			if (next_idx >= OG_TIER2_MAX_NODES_PER_EXPERT)
				break;

			idx = next_idx;
		}

		scores[e] = score;
		clss[e] = cls;
	}

	og_tier2_consensus(scores, clss, expert_id, sticky_weight_x10,
			   &weighted_score, &disagreement);
	is_attack = weighted_score >= vote_threshold ? 1 : 0;

	/* Suspect bookkeeping: statistics were already updated by
	 * tier1 before the tail call. Latch flags use the same
	 * definitions as tier1 (per-eval-entry flow_flag_latched). */
	suspect_st = bpf_map_lookup_elem(&suspect_flow_map, &key);
	if (suspect_st) {
		__u32 latched_before = suspect_st->ever_flagged ? 1 : 0;

		if (latched_before && met)
			met->flow_flag_latched++;
		if (is_attack && !suspect_st->ever_flagged) {
			suspect_st->ever_flagged = 1;
			if (met)
				met->unique_flows_flagged++;
		}
		suspect_st->tier_state = is_attack ?
			OG_TIER_STATE_SUSPECT_FLAGGED :
			OG_TIER_STATE_SUSPECT_ESCALATED;
		suspect_st->verdict = is_attack;
		suspect_st->eval_count++;
		last_ringbuf_ns = suspect_st->last_ringbuf_ns;
	}

	/* Ring-buffer emission: only for attack verdicts and for
	 * expert disagreement, guarded by the per-flow cooldown and
	 * the per-CPU token bucket, in that order. */
	if (ringbuf_enabled == 1 && (is_attack || disagreement)) {
		__u8 emit = 1;

		if (now_ns >= last_ringbuf_ns &&
		    now_ns - last_ringbuf_ns < ringbuf_cooldown_ns) {
			if (met)
				met->ringbuf_cooldown_suppressed++;
			emit = 0;
		}

		if (emit) {
			struct og_rl_state *rl =
				bpf_map_lookup_elem(&ringbuf_rl_map, &zero);

			if (!rl) {
				emit = 0;
			} else {
				if (now_ns > rl->last_refill_ns) {
					__u64 elapsed_ms =
						(now_ns - rl->last_refill_ns) /
						1000000ULL;
					__u64 refill =
						elapsed_ms *
						(__u64)ringbuf_rate / 1000ULL;

					if (refill > (__u64)ringbuf_burst) {
						rl->tokens = ringbuf_burst;
					} else {
						__u64 nt = (__u64)rl->tokens +
							   refill;

						if (nt > (__u64)ringbuf_burst)
							nt = (__u64)ringbuf_burst;
						rl->tokens = (__u32)nt;
					}
					rl->last_refill_ns = now_ns;
				}

				if (rl->tokens == 0) {
					if (met)
						met->ringbuf_rate_limited++;
					emit = 0;
				} else {
					rl->tokens--;
				}
			}
		}

		if (emit) {
			struct og_suspect_event *ev =
				bpf_ringbuf_reserve(&suspect_ringbuf,
						    sizeof(*ev), 0);

			if (!ev) {
				if (met)
					met->ringbuf_reserve_failed++;
			} else {
				int i;

				ev->now_ns = now_ns;
				ev->key = key;
#pragma unroll
				for (i = 0; i < 18; i++)
					ev->features[i] = scratch->features[i];
				ev->expert_id = expert_id;
				ev->active_bank_idx = bank;
				ev->final_verdict = is_attack;
				ev->disagreement_flag = disagreement;
				ev->expert_scores[0] = scores[0];
				ev->expert_scores[1] = scores[1];
				ev->expert_scores[2] = scores[2];
				ev->pad = 0;

				if (suspect_st)
					suspect_st->last_ringbuf_ns = now_ns;
				bpf_ringbuf_submit(ev, 0);
				if (met)
					met->ringbuf_emitted++;
			}
		}
	}

	if (is_attack && cfg_enforce == 1) {
		if (met)
			met->tier2_drop++;
		return XDP_DROP;
	}

	if (met)
		met->tier2_pass++;
	return XDP_PASS;
}
