// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP Phase 7B v2 tier-2 (slow path) XDP program.
 *
 * Reached only by a bpf_tail_call from tier1. The 18-feature vector
 * and flow scalars arrive in the per-CPU tier2_scratchpad. Three
 * hardened experts (one node bank slice each, at most
 * OG_TIER2_MAX_DEPTH visits per expert) vote with integer leaf
 * scores in [-100, 100]; og_norm_consensus_v2 combines them into a
 * normalized score in [-1000, 1000] (sticky weight
 * cfg->sticky_weight, other weight cfg->other_weight) and the packet
 * is an attack exactly when norm_score >=
 * (__s32)cfg->tier2_vote_threshold. The same helper text is mirrored
 * in c_og_eval.c (see the mapping documented there).
 *
 * Suspect events are emitted to suspect_ringbuf before any action
 * is applied, under a per-flow cooldown and the per-CPU token
 * bucket refilled by og_tb_refill (og_common.h); the control plane
 * drains the ring. When the verdict is attack, tiered actions are
 * then dispatched from cfg: shadow alert when not enforcing, the
 * TLS-port action for TCP traffic to cfg->tls_shared_port_be, the
 * TCP mitigation action for other TCP traffic, and hard drop for
 * UDP. Actions are applied to the flow_table entry (see the
 * dispatch at the end of orthoguard_tier2): hard drop and soft
 * rate limiting set ever_flagged/action_taken/quarantine_until_ns,
 * active teardown additionally rewrites the packet's TCP flags to
 * RST via og_inject_tcp_rst_inplace (re-parsing the packet here),
 * and soft rate limiting enforces the per-flow token bucket.
 *
 * Verifier discipline: the scratchpad pointer, config pointer,
 * every tree-node map lookup, and every suspect/flow lookup are
 * checked; feature ids and child indices are range-checked before
 * use; the teardown re-parse bounds-checks every header against
 * data_end before dereference (Ethernet plus at most two VLAN tags
 * at constant offsets, then IPv4 IHL or fixed IPv6, then the full
 * 20-byte TCP header); all loops are compile-time bounded and
 * unrolled; all arithmetic is integer; stack use stays well under
 * the 512-byte limit.
 *
 * Honesty notes (project-memory Rules 3, 6 and 9): this program
 * runs only on ingress packets handed over by tier1, in generic SKB
 * mode under WSL2 / veth / NetNS through og_loader. Its cost is the
 * measured tail-call plus scratchpad overhead, reported separately;
 * no line-rate claim follows from these receipts.
 *
 * Map definitions below are byte-identical in type, size, key, and
 * value to the tier1 object so og_loader can reuse the pinned fds
 * (bpf_map__reuse_fd) instead of creating second instances;
 * flow_table uses OG_FLOW_TABLE_MAX to match tier1 (A2).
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

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_FLOW_TABLE_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_flow_state);
} flow_table SEC(".maps");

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

/*
 * Normalized tier2 consensus (v2; identical logic mirrored in
 * c_og_eval.c as og_norm_consensus_v2). Expert scores are in
 * [-100, 100] from og_clamp_score. The sticky expert (sticky_id)
 * carries cfg->sticky_weight and the other two carry
 * cfg->other_weight; when both weights are 0 they default to
 * 10 and 10. total = sw + 2*ow is then always > 0 (guarded).
 *
 *   weighted   = s[sticky]*sw + s[other1]*ow + s[other2]*ow
 *   norm_score = ((__s64)weighted * 10) / total
 *
 * so norm_score is in [-1000, 1000]. A NULL cfg uses the 10/10
 * default; NULL scores return 0. A sticky_id outside 0..2 leaves
 * every expert at the other weight (as in the legacy
 * og_tier2_consensus). The division is done as unsigned magnitude
 * (total > 0) because the BPF backend has no portable signed
 * division; for a positive divisor this is exactly the C
 * truncating signed result of the formula above.
 */
static __always_inline __s32 og_norm_consensus_v2(const __s16 scores[3],
						  __u32 sticky_id,
						  const struct og_rt_config *cfg)
{
	__u32 sw = 10;
	__u32 ow = 10;
	__u64 total = 0;
	__s64 weighted = 0;
	__s64 scaled = 0;

	if (!scores)
		return 0;

	if (cfg) {
		sw = cfg->sticky_weight;
		ow = cfg->other_weight;
	}
	if (sw == 0 && ow == 0) {
		sw = 10;
		ow = 10;
	}

	total = (__u64)sw + 2ULL * (__u64)ow;
	if (total == 0)
		return 0;

	if (sticky_id == 0) {
		weighted = (__s64)sw * (__s64)scores[0] +
			   (__s64)ow * (__s64)scores[1] +
			   (__s64)ow * (__s64)scores[2];
	} else if (sticky_id == 1) {
		weighted = (__s64)ow * (__s64)scores[0] +
			   (__s64)sw * (__s64)scores[1] +
			   (__s64)ow * (__s64)scores[2];
	} else if (sticky_id == 2) {
		weighted = (__s64)ow * (__s64)scores[0] +
			   (__s64)ow * (__s64)scores[1] +
			   (__s64)sw * (__s64)scores[2];
	} else {
		weighted = (__s64)ow * ((__s64)scores[0] +
					(__s64)scores[1] +
					(__s64)scores[2]);
	}

	scaled = weighted * 10;
	if (scaled >= 0)
		return (__s32)((__u64)scaled / total);
	return -(__s32)((__u64)(-scaled) / total);
}

SEC("xdp")
int orthoguard_tier2(struct xdp_md *ctx)
{
	/* ctx is used only by the ACTIVE_TEARDOWN re-parse below; the
	 * verdict itself comes from the scratchpad. */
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
	__s32 vote_threshold = 0;
	__u32 ringbuf_enabled = 0;
	__u32 ringbuf_rate = 300;
	__u32 ringbuf_burst = 32;
	__u64 ringbuf_cooldown_ns = 5000000000ULL;
	/* tcp_mitigation_action / tls_port_action / tls_shared_port_be
	 * are read via og_select_action(cfg, ...) at dispatch (K1);
	 * no locals are kept for them. */
	__u32 soft_rl_pps = 0;
	__u32 soft_rl_burst = 0;
	__u64 quarantine_ttl_ns = 0;
	__s16 scores[3];
	__u8 clss[3];
	__s32 norm_score = 0;
	__u8 disagreement = 0;
	__u8 is_attack = 0;
	__u32 eff_action = OG_ACT_PASS;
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
		vote_threshold = (__s32)cfg->tier2_vote_threshold;
		ringbuf_enabled = cfg->ringbuf_enabled;
		ringbuf_rate = cfg->ringbuf_rate_per_sec;
		ringbuf_burst = cfg->ringbuf_burst;
		ringbuf_cooldown_ns = cfg->ringbuf_cooldown_ns;
		soft_rl_pps = cfg->soft_rl_pps;
		soft_rl_burst = cfg->soft_rl_burst;
		quarantine_ttl_ns = cfg->quarantine_ttl_ns;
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

	norm_score = og_norm_consensus_v2(scores, expert_id, cfg);
	is_attack = norm_score >= vote_threshold ? 1 : 0;
	disagreement = (clss[0] != clss[1] || clss[1] != clss[2]) ? 1 : 0;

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
				/* og_tb_refill never sets last_refill_ns
				 * to now when the refill is 0, so
				 * sub-token elapsed time is preserved
				 * (the old manual refill discarded it
				 * by overwriting last_refill_ns). */
				og_tb_refill(&rl->last_refill_ns,
					     &rl->tokens, ringbuf_rate,
					     ringbuf_burst, now_ns);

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

	/* Tiered action dispatch (v2). The ring-buffer alert above
	 * has already been emitted subject to its bucket, so the
	 * control plane sees every emitted attack regardless of the
	 * action applied here. unique_flows_flagged accounting stays
	 * in the suspect bookkeeping above; the flow_table mutations
	 * below deliberately do not recount it. */
	if (!is_attack) {
		if (met)
			met->tier2_pass++;
		return XDP_PASS;
	}

	/* Phase 7D-1 (K1): single policy point shared with tier1
	 * (og_common.h og_select_action). cfg is the live map pointer
	 * here (the scalars above are copies for the other consumers);
	 * calling the helper on it keeps the TLS-port override --
	 * including the tls_shared_port_be != 0 guard the old inline
	 * selection lacked -- identical in both tiers. Non-enforcing
	 * mode still resolves to SHADOW before the helper. */
	if (cfg_enforce == 0)
		eff_action = (__u32)OG_ACT_SHADOW_ALERT;
	else
		eff_action = og_select_action(cfg, &key);

	if (eff_action == (__u32)OG_ACT_SHADOW_ALERT ||
	    eff_action == (__u32)OG_ACT_PASS) {
		/* Shadow mode (and a configured PASS action) passes;
		 * the ring-buffer emit above is the only effect.
		 * For attacked flows, latch action_taken=SHADOW on
		 * the resident state (flow_table or suspect) so
		 * tier1's quarantine path falls through to normal
		 * evaluation instead of resolving action 0 to a
		 * hard drop on subsequent packets. */
		if (is_attack) {
			struct og_flow_state *sflow =
				bpf_map_lookup_elem(&flow_table, &key);

			if (!sflow)
				sflow = bpf_map_lookup_elem(&suspect_flow_map, &key);
			if (sflow)
				sflow->action_taken =
				    (__u32)OG_ACT_SHADOW_ALERT;
		}
		if (met)
			met->tier2_pass++;
		return XDP_PASS;
	}

	if (eff_action == (__u32)OG_ACT_HARD_DROP) {
		struct og_flow_state *flow =
			bpf_map_lookup_elem(&flow_table, &key);

		if (!flow)
			flow = bpf_map_lookup_elem(&suspect_flow_map, &key);

		if (flow) {
			flow->ever_flagged = 1;
			flow->action_taken = (__u32)OG_ACT_HARD_DROP;
			flow->quarantine_until_ns =
				now_ns + quarantine_ttl_ns;
		}
		if (met)
			met->tier2_drop++;
		return XDP_DROP;
	}

	if (eff_action == (__u32)OG_ACT_ACTIVE_TEARDOWN) {
		void *data = (void *)(unsigned long)ctx->data;
		void *data_end = (void *)(unsigned long)ctx->data_end;
		struct og_flow_state *flow = NULL;
		void *tcph = NULL;
		__u8 parse_ok = 0;
		__u32 l2_len = sizeof(struct eth_hdr);
		__be16 ethertype = 0;

		/* Constant-offset re-parse mirroring tier1 (A2):
		 * Ethernet, at most two VLAN tags, then IPv4 IHL
		 * or the fixed IPv6 header, then the full 20-byte
		 * TCP header (the helper precondition). IPv6
		 * extension headers are not walked: a non-TCP
		 * next_header (including extension-header values)
		 * fails the parse and takes the hard-drop fallback
		 * below. A third VLAN tag likewise fails here. */
		if ((void *)data + sizeof(struct eth_hdr) <= data_end) {
			ethertype = ((struct eth_hdr *)data)->proto;
			if (ethertype == bpf_htons(OG_ETH_P_8021Q) ||
			    ethertype == bpf_htons(OG_ETH_P_8021AD)) {
				if ((void *)data + 18 <= data_end) {
					ethertype =
						*(__be16 *)((void *)data + 16);
					l2_len = 18;
					if (ethertype ==
						    bpf_htons(OG_ETH_P_8021Q) ||
					    ethertype ==
						    bpf_htons(OG_ETH_P_8021AD)) {
						if ((void *)data + 22 <=
						    data_end) {
							ethertype =
								*(__be16 *)((void *)data + 20);
							l2_len = 22;
						}
					}
				}
			}
			if (ethertype == bpf_htons(OG_ETH_P_IP)) {
				if ((void *)data + l2_len +
					    sizeof(struct ipv4_hdr) <=
					    data_end) {
					struct ipv4_hdr *iph =
						(struct ipv4_hdr *)((void *)data +
								    l2_len);
					__u32 ihl = (__u32)(iph->version_ihl &
							    0x0f) * 4;

					if (iph->protocol == OG_IPPROTO_TCP &&
					    ihl >= sizeof(struct ipv4_hdr) &&
					    ihl <= 60U &&
					    (void *)iph + ihl +
						    sizeof(struct tcp_hdr) <=
						    data_end) {
						tcph = (void *)iph + ihl;
						parse_ok = 1;
					}
				}
			} else if (ethertype == bpf_htons(OG_ETH_P_IPV6)) {
				if ((void *)data + l2_len +
					    sizeof(struct ipv6_hdr) +
					    sizeof(struct tcp_hdr) <=
					    data_end) {
					struct ipv6_hdr *iph6 =
						(struct ipv6_hdr *)((void *)data +
								    l2_len);

					if (iph6->next_header ==
					    OG_IPPROTO_TCP) {
						tcph = (void *)iph6 +
						       sizeof(struct ipv6_hdr);
						parse_ok = 1;
					}
				}
			}
		}

		if (!parse_ok) {
			/* HARD_DROP fallback: unparseable or
			 * non-TCP packet under ACTIVE_TEARDOWN. */
			flow = bpf_map_lookup_elem(&flow_table, &key);
			if (!flow)
				flow = bpf_map_lookup_elem(&suspect_flow_map, &key);
			if (flow) {
				flow->ever_flagged = 1;
				flow->action_taken =
					(__u32)OG_ACT_HARD_DROP;
				flow->quarantine_until_ns =
					now_ns + quarantine_ttl_ns;
			}
			if (met)
				met->tier2_drop++;
			return XDP_DROP;
		}

		flow = bpf_map_lookup_elem(&flow_table, &key);
		if (!flow)
			flow = bpf_map_lookup_elem(&suspect_flow_map, &key);
		if (!flow) {
			if (met)
				met->tier2_drop++;
			return XDP_DROP;
		}
		flow->ever_flagged = 1;
		flow->action_taken = (__u32)OG_ACT_ACTIVE_TEARDOWN;
		flow->quarantine_until_ns = now_ns + quarantine_ttl_ns;
		if (og_inject_tcp_rst_inplace(tcph, flow, cfg, met,
					      now_ns)) {
			/* RST written into this packet and passed
			 * to the victim stack. The helper latches
			 * teardown_rst_sent and action_taken and
			 * counts active_teardown_rst_injected. */
			if (met)
				met->tier2_pass++;
			return XDP_PASS;
		}
		/* RST already sent for this flow entry: drop. */
		if (met)
			met->tier2_drop++;
		return XDP_DROP;
	}

	if (eff_action == (__u32)OG_ACT_SOFT_RATE_LIMIT) {
		struct og_flow_state *flow =
			bpf_map_lookup_elem(&flow_table, &key);

		if (!flow)
			flow = bpf_map_lookup_elem(&suspect_flow_map, &key);
		__u32 tokens = 0;

		if (!flow) {
			/* Fail closed (documented): no flow entry
			 * exists to hold the per-flow bucket. */
			if (met)
				met->tier2_drop++;
			return XDP_DROP;
		}
		/* First packet of a fresh flow has tokens=0 and
		 * last_ns=0, so this refill saturates to
		 * soft_rl_burst (bucket starts effectively full).
		 * soft_rl_pps is passed as-is; 0 disables refill
		 * and leaves the bucket empty (drop). */
		tokens = og_tb_refill(&flow->soft_rl_last_ns,
				      &flow->soft_rl_tokens, soft_rl_pps,
				      soft_rl_burst, now_ns);
		/* The flow stays in soft-throttle mode until the
		 * quarantine TTL: flag/action/expiry are set
		 * unconditionally so tier1's quarantined soft
		 * branch re-checks this same bucket per packet
		 * (without re-evaluating) and passes or drops per
		 * token. */
		flow->ever_flagged = 1;
		flow->action_taken = (__u32)OG_ACT_SOFT_RATE_LIMIT;
		flow->quarantine_until_ns = now_ns + quarantine_ttl_ns;
		if (tokens > 0) {
			flow->soft_rl_tokens--;
			if (met)
				met->tier2_pass++;
			return XDP_PASS;
		}
		if (met)
			met->soft_rl_throttled++;
		if (met)
			met->tier2_drop++;
		return XDP_DROP;
	}

	/* Unknown OG_ACT_* value from config: fail closed. */
	if (met)
		met->tier2_drop++;
	return XDP_DROP;
}
