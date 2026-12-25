// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP v2 XDP ingress cascade.
 *
 * Programs (tail-call graph, slots in og_progs_map):
 *   xdp_og_v2_entry   (SLOT none, entry)  parse -> flow state -> f0..f29
 *                                         -> dispatch
 *   xdp_og_v2_t05     (SLOT_TIER05)      8-tree GBDT on the early/proto
 *                                        features, score > tau_05 blocks
 *   xdp_og_v2_tier1   (SLOT_TIER1)        depth-5 ingress tree; exact
 *                                        per-leaf class routing
 *                                        (clear-benign / clear-attack,
 *                                        else tail-call to active tier2)
 *   xdp_og_v2_gbdt (SLOT_TIER2_GBDT_MTD) 3 disjoint experts, sticky
 *                                        primary salt, (24:13:13)/50
 *   xdp_og_v2_mlp  (SLOT_TIER2_TINYMLP) 30->16->8->1 int8 MLP
 *
 * Verifier discipline: every packet access bounds-checked; every map
 * lookup checked for NULL; every node/feature index bounded before use;
 * no floating point; tree walks are bounded loops with a merged back-edge
 * state; the MLP is fully unrolled branchless; the only large records
 * (flow rec, scratch, model bundle) live in BPF maps, never on the stack.
 *
 * Honesty notes (project-memory Rules 3 and 9): XDP sees ingress only.
 * Server->client reply accounting arrives from the TC egress program on
 * the same host; a middlebox deployment sees both directions as ingress.
 * Attached in generic SKB mode under WSL2/veth this is not a line-rate
 * claim, and no Mpps number is produced by this file.
 *
 * Compile (WSL2 Ubuntu-24.04, clang 18; the multiarch include is required
 * for <asm/types.h> pulled in by <linux/bpf.h>):
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
 *         -I/usr/include/x86_64-linux-gnu -I common -I data_plane/v2 \
 *         -Wall -Wextra -Werror -c data_plane/v2/og_xdp_v2.bpf.c \
 *         -o /tmp/og_xdp_v2.bpf.o
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "og_abi_v2.h"
#include "og_features_v2.h"
#include "og_model_v2_abi.h"
#include "og_maps_v2.h"

char _license[] SEC("license") = "GPL";

/*
 * Single pass-exit accounting helper: verdict_pass counts every packet
 * the XDP cascade lets through (cached pass, tier-0.5 pass, tier-1
 * fast-pass, escalate-pass on tail-call failure, tier-2 pass, and the
 * malformed / out-of-scope pass-throughs), so
 * verdict_pass + verdict_block == packets that left the pipeline with
 * an action. Malformed and gated packets are still tracked separately
 * (pkts_malformed) and are passed unchanged.
 */
OG_V2_INLINE void og_v2_stat_pass(struct og_v2_stats *stats)
{
	if (stats)
		stats->verdict_pass++;
}

/* Verifier-safe bounded walkers (bounded loop, no data-dependent exit). */
OG_V2_DEFINE_TREE_WALK(og_v2_walk_t05, OG_V2_T05_MAX_NODES_PER_TREE,
		      OG_V2_T05_MAX_DEPTH)
OG_V2_DEFINE_TREE_WALK_LEAF(og_v2_walk_t1_leaf, OG_V2_T1_MAX_NODES_PER_TREE,
		      OG_V2_T1_MAX_DEPTH)
OG_V2_DEFINE_TREE_WALK(og_v2_walk_exp, OG_V2_EXP_MAX_NODES_PER_TREE,
		      OG_V2_EXP_MAX_DEPTH)

/*
 * Entry: parse, update the per-flow ABI state and per-source 1s window,
 * materialize f0..f29 into the per-CPU scratch and tail-call the stage
 * program. The flow record caches only BLOCK / CLEAR_BENIGN verdicts;
 * CLEAR_BENIGN is re-evaluated whenever the 32-packet window rolls over.
 */
SEC("xdp")
int xdp_og_v2_entry(struct xdp_md *ctx)
{
	const og_u8 *data = (const og_u8 *)(long)ctx->data;
	const og_u8 *end = (const og_u8 *)(long)ctx->data_end;
	struct og_v2_pkt_info pi;
	struct og_v2_endpoint sx;
	struct og_v2_endpoint dx;
	struct og_v2_flow_key key;
	struct og_v2_scratch *sc;
	struct og_v2_model_bundle *mb;
	struct og_v2_stats *stats;
	struct og_v2_flow_rec *rec;
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	og_u32 slot;
	og_u64 ts;
	og_u32 rate = 0;
	og_u32 fanout = 0;
	og_u32 is_a;
	og_u32 pkt_dir;
	int periodic;

	stats = bpf_map_lookup_elem(&og_stats_map, &zero);
	if (stats)
		stats->pkts_seen++;

	pi.valid = 0;
	if (og_v2_parse_packet(data, end, &pi, &sx, &dx) != 0) {
		if (stats)
			stats->pkts_malformed++;
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	og_v2_pkt_payload(data, end, &pi);
	if (stats)
		stats->pkts_parsed++;

	/* Extractor parity: ICMP/other protocols are counted but never
	 * enter the flow table (og_extract_v2.c: "ICMP/other: counted,
	 * no flow"). The parser above still understands ICMP; the
	 * cascade intentionally gates it exactly like the training
	 * extractor instead of inventing an out-of-distribution path. */
	if (pi.proto != 6 && pi.proto != 17) {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}

	sc = bpf_map_lookup_elem(&og_scratch_map, &zero);
	if (!sc) {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}

	/* Harness-only deterministic clock for BPF_PROG_TEST_RUN parity;
	 * zero in production, where the real monotonic clock is used. */
	ts = bpf_ktime_get_ns();
	if (sc->ts_override_ns)
		ts = sc->ts_override_ns;

	is_a = (og_u32)og_v2_flow_key_build(&key, &sx, &dx, pi.proto, 4);

	rec = bpf_map_lookup_elem(&og_flow_map, &key);
	if (!rec) {
		og_u32 one = OG_V2_SCRATCH_INIT;
		struct og_v2_flow_rec *init =
			bpf_map_lookup_elem(&og_scratch_map, &one);
		og_u32 initial;
		long upd;

		mb = bpf_map_lookup_elem(&og_models_map, &zero);
		if (!init || !mb) {
			og_v2_stat_pass(stats);
			return XDP_PASS;
		}
		__builtin_memset(init, 0, sizeof(*init));
		initial = og_v2_initial_client_is_a(is_a, pi.proto,
						   pi.tcp_flags);
		init->st.client_is_a = (og_u8)initial;
		init->st.proto = pi.proto;
		init->st.af = 4;
		init->st.first_ts_ns = ts;
		/* Flow-sticky MTD assignment (Rule 5): salted once here. */
		init->expert_id = og_v2_hash_key(&key, mb->mtd_epoch_salt) %
				  OG_V2_MAX_EXPERTS;
		upd = bpf_map_update_elem(&og_flow_map, &key, init, BPF_NOEXIST);
		rec = bpf_map_lookup_elem(&og_flow_map, &key);
		if (!rec) {
			og_v2_stat_pass(stats);
			return XDP_PASS;
		}
		/* Only the winner of the insert may account the source. */
		if (upd == 0) {
			og_u32 cip = initial ? key.a.ip[0] : key.b.ip[0];
			og_u16 srvp = initial ? key.b.port : key.a.port;
			og_u64 sec = ts / OG_V2_NS_PER_SEC;
			struct og_v2_src_state *ss =
				bpf_map_lookup_elem(&og_src_rate_map, &cip);

			if (stats)
				stats->flows_created++;
			if (!ss) {
				struct og_v2_src_state fresh;

				__builtin_memset(&fresh, 0, sizeof(fresh));
				fresh.epoch_sec = sec;
				bpf_map_update_elem(&og_src_rate_map, &cip,
						    &fresh, BPF_NOEXIST);
				ss = bpf_map_lookup_elem(&og_src_rate_map,
							 &cip);
			}
			if (ss) {
				if (ss->epoch_sec != sec) {
					ss->epoch_sec = sec;
					ss->new_flows_1s = 0;
					ss->dport_bitmap = 0;
				}
				ss->new_flows_1s++;
				ss->dport_bitmap |= og_v2_srv_port_bit(srvp);
			}
		}
	}

	if (rec->verdict == OG_VERDICT_BLOCK) {
		if (stats) {
			stats->cache_hits++;
			stats->verdict_block++;
		}
		return XDP_DROP;
	}

	pkt_dir = (is_a == (og_u32)rec->st.client_is_a) ? 1u : 0u;
	periodic = 0;
	if (pkt_dir) {
		if (pi.proto == 6 && (pi.tcp_flags & 0x02u) &&
		    !(pi.tcp_flags & 0x10u) && rec->st.syn_ts_ns == 0)
			rec->st.syn_ts_ns = ts;
		/* Extractor parity: early_len[client_pkts] for the first
		 * three client packets, INCLUDING zero payloads. */
		if (rec->st.client_pkts < 3) {
			og_u32 pl = (og_u32)og_v2_min_u64(pi.payload_len,
							 65535u);
			og_u32 ci = (og_u32)rec->st.client_pkts;

			if (ci == 0)
				rec->st.early_len[0] = pl;
			else if (ci == 1)
				rec->st.early_len[1] = pl;
			else
				rec->st.early_len[2] = pl;
		}
		if (pi.proto == 6 && pi.payload_len > 0) {
			struct og_v2_tls_meta tm;

			if (og_v2_parse_tls_ch(pi.payload, end, &tm)) {
				rec->st.tls_sni_len = tm.sni_len;
				rec->st.tls_cipher_cnt = tm.cipher_cnt;
			}
		}
		if (pi.dport == 53 && pi.payload_len > 0) {
			struct og_v2_dns_meta dm;

			if (og_v2_parse_dns_qname(pi.payload, end, pi.dport,
						 pi.proto, &dm)) {
				rec->st.dns_qname_len = dm.qname_len;
				rec->st.dns_entropy_x100 = dm.entropy_x100;
			}
		}
		og_v2_update_flow_window(&rec->st, pi.frame_len,
					 pi.payload_len, ts, pi.tcp_flags);
		/* Extractor parity: periodic snapshot every 32 TOTAL
		 * packets after the WINDOW_FIRST packet. */
		if (rec->st.total_pkts > (og_u64)OG_V2_MIN_PKTS_EVAL &&
		    (rec->st.total_pkts - (og_u64)OG_V2_MIN_PKTS_EVAL) %
			    (og_u64)OG_V2_PERIODIC_PKTS == 0)
			periodic = 1;
		if (periodic) {
			rec->window_epoch++;
			if (stats)
				stats->stage_periodic++;
		}
	} else {
		if (pi.proto == 6 && (pi.tcp_flags & 0x02u) &&
		    (pi.tcp_flags & 0x10u) && rec->st.synack_ts_ns == 0)
			rec->st.synack_ts_ns = ts;
		if (rec->st.syn_ts_ns != 0 && rec->st.synack_ts_ns != 0 &&
		    rec->st.synack_ts_ns >= rec->st.syn_ts_ns)
			rec->st.handshake_rtt_us =
				(rec->st.synack_ts_ns - rec->st.syn_ts_ns) /
				1000u;
		og_v2_update_server(&rec->st, pi.payload_len);
	}
	rec->st.last_seen_ns = ts;

	if (rec->verdict == OG_VERDICT_CLEAR_BENIGN && !periodic) {
		if (stats)
			stats->cache_hits++;
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	if (!pkt_dir) {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}

	/* f26/f27: this CPU's per-source window of the CLIENT endpoint,
	 * read only when its epoch matches the flow's last-seen second
	 * (extractor emit_row semantics). */
	{
		og_u32 cip = rec->st.client_is_a ? key.a.ip[0] : key.b.ip[0];
		og_u64 now_s = rec->st.last_seen_ns / OG_V2_NS_PER_SEC;
		struct og_v2_src_state *ss =
			bpf_map_lookup_elem(&og_src_rate_map, &cip);

		rate = 0;
		fanout = 0;
		if (ss && ss->epoch_sec == now_s) {
			rate = ss->new_flows_1s;
			fanout = og_v2_swar_popcount64(ss->dport_bitmap);
		}
	}

	og_v2_extract_features(&rec->st, rate, fanout, &sc->fv);
	sc->key = key;
	sc->pkt_ns = ts;
	sc->pkt_idx = rec->st.total_pkts;
	sc->frame_len = pi.frame_len;
	sc->payload_len = pi.payload_len;
	sc->window_epoch = rec->window_epoch;
	sc->proto = pi.proto;
	sc->af = 4;
	sc->pkt_dir = (og_u8)pkt_dir;
	sc->verdict = rec->verdict;
	sc->expert_id = rec->expert_id;
	sc->tier_hits = rec->tier_hits;
	sc->prog_id = 0;
	sc->l4_off = pi.l4_off;
	sc->final_score = 0;
	sc->scores[0] = 0;
	sc->scores[1] = 0;
	sc->scores[2] = 0;
	sc->scores[3] = 0;

	/* Snapshot policy mirrors og_extract_v2.c: EARLY_PKT1 only at pkt 1
	 * when cleartext metadata exists, EARLY_PKT3 at pkt 3, WINDOW_FIRST
	 * at pkt 6, periodic every 32 total packets. */
	if (sc->pkt_idx == 1u && (rec->st.tls_sni_len || rec->st.tls_cipher_cnt ||
				 rec->st.dns_qname_len)) {
		sc->stage = OG_STAGE_EARLY_PKT1;
		slot = OG_V2_SLOT_TIER05;
		if (stats)
			stats->stage_tier05++;
	} else if (sc->pkt_idx == 3u) {
		sc->stage = OG_STAGE_EARLY_PKT3;
		slot = OG_V2_SLOT_TIER05;
		if (stats)
			stats->stage_tier05++;
	} else if (sc->pkt_idx == (og_u64)OG_V2_MIN_PKTS_EVAL) {
		sc->stage = OG_STAGE_WINDOW_FIRST;
		slot = OG_V2_SLOT_TIER1;
		if (stats)
			stats->stage_tier1++;
	} else if (periodic) {
		sc->stage = OG_STAGE_WINDOW_PERIODIC;
		slot = OG_V2_SLOT_TIER1;
		if (stats)
			stats->stage_tier1++;
	} else {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	if (sc->stage == OG_STAGE_EARLY_PKT1)
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_EARLY_PKT1;
	else if (sc->stage == OG_STAGE_EARLY_PKT3)
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_EARLY_PKT3;
	else if (sc->stage == OG_STAGE_WINDOW_PERIODIC)
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_WINDOW_PERIODIC;
	else
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_WINDOW_FIRST;

	/*
	 * On success bpf_tail_call transfers control and never returns, so
	 * reaching this instruction IS the failure case (empty slot / bad
	 * index); the verifier forbids reading R0 after the helper. This
	 * is never counted for a packet that is simply not due for a
	 * stage: the call above is only reached after stage selection.
	 */
	bpf_tail_call(ctx, &og_progs_map, slot);
	if (stats) {
		/* Attribute the fall-through to the site that was called:
		 * slot is 0 (tier-0.5) or 1 (tier-1) here. */
		stats->tailcall_fail++;
		if (slot == OG_V2_SLOT_TIER05)
			stats->tailcall_fail_t05++;
		else
			stats->tailcall_fail_t1++;
	}
	og_v2_stat_pass(stats);
	return XDP_PASS;
}

/*
 * Tier-0.5: 8-tree integer GBDT over the early/cleartext/cross-flow
 * features (the exported model splits only on f18..f27). A score
 * strictly above tau_05 blocks the flow - the same strict `>` predicate
 * the Python calibration uses (P(benign > thr) <= 1.5%); the verdict is
 * cached in og_flow_map.
 */
SEC("xdp")
int xdp_og_v2_t05(struct xdp_md *ctx)
{
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	struct og_v2_scratch *sc = bpf_map_lookup_elem(&og_scratch_map, &zero);
	struct og_v2_model_bundle *mb =
		bpf_map_lookup_elem(&og_models_map, &zero);
	struct og_v2_stats *stats;
	og_s32 score = 0;
	int t;

	(void)ctx;
	stats = bpf_map_lookup_elem(&og_stats_map, &zero);
	if (!sc || !mb) {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	sc->prog_id = OG_V2_PROG_T05;
	OG_V2_UNROLL
	for (t = 0; t < OG_V2_T05_MAX_TREES; t++)
		score += og_v2_walk_t05(mb->tier0_5.trees[t].nodes,
					mb->tier0_5.trees[t].n_nodes,
					mb->tier0_5.trees[t].root, sc->fv.f);
	sc->scores[0] = score;
	sc->final_score = score;
	if (score > mb->tau_05) {
		struct og_v2_flow_rec *rec =
			bpf_map_lookup_elem(&og_flow_map, &sc->key);

		if (rec) {
			rec->verdict = OG_VERDICT_BLOCK;
			rec->last_score_t05 = score;
			rec->last_eval_pkt = sc->pkt_idx;
		}
		sc->verdict = OG_VERDICT_BLOCK;
		if (stats)
			stats->verdict_block++;
		return XDP_DROP;
	}
	og_v2_stat_pass(stats);
	return XDP_PASS;
}

/*
 * Tier-1: one depth-5 integer tree with EXACT per-leaf class routing
 * (no tau_2 gray band): the leaf the walk lands on carries a class in
 * mb->tier1_leaf_class[leaf] -- 1 clears benign (cached fast pass),
 * 2 clears attack (cached fast drop), and anything else (0, an unknown
 * code, or no leaf reached) escalates to whichever tier-2 program is
 * active. The leaf score is still recorded in scores[1]. tau_2 remains
 * the tier-2 GBDT operating point; it no longer routes tier-1.
 */
SEC("xdp")
int xdp_og_v2_tier1(struct xdp_md *ctx)
{
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	struct og_v2_scratch *sc = bpf_map_lookup_elem(&og_scratch_map, &zero);
	struct og_v2_model_bundle *mb =
		bpf_map_lookup_elem(&og_models_map, &zero);
	struct og_v2_stats *stats;
	struct og_v2_flow_rec *rec;
	og_s32 score;
	og_u32 leaf_idx;
	og_u8 leaf_class = OG_V2_T1_LEAF_ESCALATE;
	og_u32 slot;

	stats = bpf_map_lookup_elem(&og_stats_map, &zero);
	if (!sc || !mb) {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	rec = bpf_map_lookup_elem(&og_flow_map, &sc->key);
	sc->prog_id = OG_V2_PROG_TIER1;
	score = og_v2_walk_t1_leaf(mb->tier1.trees[0].nodes,
				   mb->tier1.trees[0].n_nodes,
				   mb->tier1.trees[0].root, sc->fv.f,
				   &leaf_idx);
	sc->scores[1] = score;
	sc->final_score = score;
	/* Fail-safe ESCALATE: only a leaf index proven inside BOTH the
	 * fixed array capacity and the runtime node count may be used
	 * to read the class table; the sentinel (no leaf reached) and
	 * any out-of-range index keep the ESCALATE default. */
	if (leaf_idx < (og_u32)OG_V2_T1_MAX_NODES_PER_TREE &&
	    leaf_idx < mb->tier1.trees[0].n_nodes)
		leaf_class = mb->tier1_leaf_class[leaf_idx];

	if (leaf_class == OG_V2_T1_LEAF_CLEAR_ATTACK) {
		if (rec) {
			rec->verdict = OG_VERDICT_BLOCK;
			rec->last_score_t1 = score;
			rec->last_eval_pkt = sc->pkt_idx;
		}
		sc->verdict = OG_VERDICT_BLOCK;
		if (stats)
			stats->verdict_block++;
		return XDP_DROP;
	}
	if (leaf_class == OG_V2_T1_LEAF_CLEAR_BENIGN) {
		if (rec) {
			rec->verdict = OG_VERDICT_CLEAR_BENIGN;
			rec->last_score_t1 = score;
			rec->last_eval_pkt = sc->pkt_idx;
		}
		sc->verdict = OG_VERDICT_CLEAR_BENIGN;
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	/* ESCALATE leaf (or no leaf reached): tail-call the active
	 * tier-2. Slot is re-read every time so the control plane can
	 * hot-swap the tier-2 program without a reload. */
	sc->verdict = OG_VERDICT_ESCALATE;
	if (rec)
		rec->tier_hits++;
	slot = mb->tier2_active_slot;
	if (slot < OG_V2_SLOT_TIER2_GBDT_MTD || slot > OG_V2_SLOT_TIER2_TINYMLP)
		slot = OG_V2_SLOT_TIER2_GBDT_MTD;
	/* Fall-through after the helper is the failure case (see entry). */
	bpf_tail_call(ctx, &og_progs_map, slot);
	if (stats) {
		stats->tailcall_fail++;
		stats->tailcall_fail_t2++;
	}
	og_v2_stat_pass(stats);
	return XDP_PASS;
}

OG_V2_INLINE og_s32
og_v2_expert_score(const struct og_v2_gbdt_expert *ex, const og_s32 *f)
{
	og_s32 s = 0;
	int t;

	OG_V2_UNROLL
	for (t = 0; t < OG_V2_EXP_MAX_TREES; t++)
		s += og_v2_walk_exp(ex->trees[t].nodes, ex->trees[t].n_nodes,
				    ex->trees[t].root, f);
	return s;
}

/*
 * Tier-2 GBDT-MTD: three disjoint-feature experts, each 6 trees of
 * depth <= 4. The flow-sticky primary expert (assigned at flow creation
 * from hash(flow_key, mtd_epoch_salt) % 3) carries weight 24, the other
 * two weight 13; the weighted sum is divided by 50. tau_2 is the
 * operating point.
 */
SEC("xdp")
int xdp_og_v2_gbdt(struct xdp_md *ctx)
{
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	struct og_v2_scratch *sc = bpf_map_lookup_elem(&og_scratch_map, &zero);
	struct og_v2_model_bundle *mb =
		bpf_map_lookup_elem(&og_models_map, &zero);
	struct og_v2_stats *stats;
	struct og_v2_flow_rec *rec;
	og_s32 s0;
	og_s32 s1;
	og_s32 s2;
	og_s32 score;
	og_u32 primary;

	(void)ctx;
	stats = bpf_map_lookup_elem(&og_stats_map, &zero);
	if (!sc || !mb) {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	rec = bpf_map_lookup_elem(&og_flow_map, &sc->key);
	sc->prog_id = OG_V2_PROG_T2_GBDT;
	if (stats)
		stats->stage_tier2_gbdt++;
	s0 = og_v2_expert_score(&mb->expert[0], sc->fv.f);
	s1 = og_v2_expert_score(&mb->expert[1], sc->fv.f);
	s2 = og_v2_expert_score(&mb->expert[2], sc->fv.f);
	primary = rec ? rec->expert_id : 0u;
	score = og_v2_weighted_expert_score(s0, s1, s2, primary);
	sc->scores[2] = score;
	sc->final_score = score;
	if (score > mb->tau_2) {
		if (rec) {
			rec->verdict = OG_VERDICT_BLOCK;
			rec->last_score_t2 = score;
			rec->last_eval_pkt = sc->pkt_idx;
		}
		sc->verdict = OG_VERDICT_BLOCK;
		if (stats)
			stats->verdict_block++;
		return XDP_DROP;
	}
	og_v2_stat_pass(stats);
	return XDP_PASS;
}

/*
 * Tier-2 TinyMLP: 30 -> 16 -> 8 -> 1 int8 quantized dense layers with
 * ilog2_q4 normalization, arithmetic shifts and branchless ReLU/clamp
 * (see og_v2_mlp_forward). tau_2_mlp is the operating point.
 */
SEC("xdp")
int xdp_og_v2_mlp(struct xdp_md *ctx)
{
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	struct og_v2_scratch *sc = bpf_map_lookup_elem(&og_scratch_map, &zero);
	struct og_v2_model_bundle *mb =
		bpf_map_lookup_elem(&og_models_map, &zero);
	struct og_v2_stats *stats;
	struct og_v2_flow_rec *rec;
	og_s32 score;

	(void)ctx;
	stats = bpf_map_lookup_elem(&og_stats_map, &zero);
	if (!sc || !mb) {
		og_v2_stat_pass(stats);
		return XDP_PASS;
	}
	rec = bpf_map_lookup_elem(&og_flow_map, &sc->key);
	sc->prog_id = OG_V2_PROG_T2_MLP;
	if (stats)
		stats->stage_tier2_mlp++;
	score = og_v2_mlp_forward(&mb->tiny_mlp, sc->fv.f, sc->mlp_act,
				 sc->mlp_next);
	sc->scores[3] = score;
	sc->final_score = score;
	if (score > mb->tau_2_mlp) {
		if (rec) {
			rec->verdict = OG_VERDICT_BLOCK;
			rec->last_score_t2 = score;
			rec->last_eval_pkt = sc->pkt_idx;
		}
		sc->verdict = OG_VERDICT_BLOCK;
		if (stats)
			stats->verdict_block++;
		return XDP_DROP;
	}
	og_v2_stat_pass(stats);
	return XDP_PASS;
}
