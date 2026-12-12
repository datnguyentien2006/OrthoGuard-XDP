// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP Phase 2 tier-1 (fast path) XDP program.
 *
 * Inline decision-tree evaluation (at most OG_TIER1_MAX_DEPTH node
 * visits, per-node ARRAY map lookups, no recursion) clears benign
 * flows and drops clear attacks in enforce mode. Uncertain flows,
 * forced-tier2 flows, and suspect-resident flows are promoted to the
 * isolated suspect map and handed to tier2 with one bpf_tail_call
 * through prog_array[0], carrying the 18-feature vector in the
 * per-CPU tier2_scratchpad.
 *
 * Verifier discipline: every packet dereference is bounds-checked
 * against data_end before use; every map lookup result is checked;
 * all feature ids and tree indices are range-checked before use; all
 * loops are compile-time bounded; all arithmetic is integer; the
 * stack stays under the 512-byte limit (the 144-byte feature vector
 * lives in disjoint branch scopes and the scratchpad is filled
 * through the per-CPU map pointer, never copied on the stack).
 *
 * Honesty notes (project-memory Rules 3 and 9): XDP sees ingress
 * only, so bidirectional features come from the separate LAN-facing
 * program (orthoguard_lan_rx.bpf.c) through lan_reply_map, never from
 * egress inspection on this host. Through og_loader this program is
 * attached in generic SKB mode; any number produced under WSL2 /
 * veth / NetNS must be labeled as such. byte_count counts whole
 * frames (data_end - data).
 *
 * Bank choice: tier1 evaluates against the bank pinned to the flow
 * at creation (flow state's model_gen_id), not the currently active
 * bank, so a hot-swap never changes the model mid-flow (Rule 7).
 * og_loader validates active_bank_idx to 0..1 before writing config;
 * a defensive clamp below keeps a corrupt value in range.
 *
 * admission_admitted counts every new flow created in the flow-table
 * step (whether or not the admission gate applied to that packet):
 * one admitted counter per created flow, kept simple and documented.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "og_common.h"

#define OG_ETH_P_IP 0x0800
#define OG_IPPROTO_TCP 6
#define OG_IPPROTO_UDP 17

#define OG_TCP_FIN 0x01
#define OG_TCP_SYN 0x02
#define OG_TCP_RST 0x04
#define OG_TCP_PSH 0x08
#define OG_TCP_ACK 0x10

#define OG_CMS_CAP 60000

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
	__uint(max_entries, OG_FLOW_TABLE_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_flow_state);
} flow_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_SUSPECT_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_flow_state);
} suspect_flow_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_LAN_REPLY_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_lan_reply_state);
} lan_reply_map SEC(".maps");

/* CMS buckets are __u32 in the map even though the logical counters
 * are u16-range (capped at 60000 below): BPF atomics support only
 * 32/64-bit operands, so a __u16 bucket cannot use fetch-and-add. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * OG_CMS_ROWS * OG_CMS_BUCKETS);
	__type(key, __u32);
	__type(value, __u32);
} admission_cms SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * OG_TIER1_MAX_NODES);
	__type(key, __u32);
	__type(value, struct og_dt_node);
} tier1_nodes SEC(".maps");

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
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} prog_array SEC(".maps");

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

/* Shared per-packet statistics update for flow and suspect states.
 * tcp_flags is the raw TCP flags byte, or 0 for UDP packets. The
 * second packet initializes min/max IAT; a zero pkt_count (freshly
 * inserted state) defensively initializes first/last timestamps and
 * the length bounds. */
static __always_inline void og_update_flow_stats(struct og_flow_state *st,
						 __u64 pkt_len, __u64 ts,
						 __u8 tcp_flags)
{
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
	if (pkt_len <= 100)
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
}

/* Two-row count-min style admission estimate over rotating banks
 * (Phase 4.5A): increment row A at hash_a(key) % OG_CMS_BUCKETS and
 * row B at OG_CMS_BUCKETS + hash_b(key) % OG_CMS_BUCKETS, each capped
 * at OG_CMS_CAP, and return the smaller bucket value. The bank
 * offset is (bank & 1) * (OG_CMS_ROWS * OG_CMS_BUCKETS), so at the
 * contract defaults every index is bank*8192 + row*4096 + bucket
 * inside the 16384-entry ARRAY. A missing bucket (unreachable for
 * ARRAY) fails open with the largest __u32 value. */
static __always_inline __u32 og_cms_estimate(const struct og_flow_key *key,
					     __u32 salt, __u32 bank)
{
	__u32 base = (bank & 1U) * (__u32)(OG_CMS_ROWS * OG_CMS_BUCKETS);
	__u32 idx0 = base + (og_hash32_a(key, salt) % OG_CMS_BUCKETS);
	__u32 idx1 = base + OG_CMS_BUCKETS +
		     (og_hash32_b(key, salt) % OG_CMS_BUCKETS);
	__u32 *bucket0 = bpf_map_lookup_elem(&admission_cms, &idx0);
	__u32 *bucket1 = bpf_map_lookup_elem(&admission_cms, &idx1);
	__u32 est0;
	__u32 est1;

	if (!bucket0 || !bucket1)
		return 0xffffffffU;

	if (*bucket0 < OG_CMS_CAP)
		__sync_fetch_and_add(bucket0, 1);
	if (*bucket1 < OG_CMS_CAP)
		__sync_fetch_and_add(bucket1, 1);

	est0 = (__u32)(*bucket0);
	est1 = (__u32)(*bucket1);
	return est0 < est1 ? est0 : est1;
}

/* Fill the per-CPU scratchpad through its map pointer (no stack copy
 * of the 200-byte context) and tail-call tier2. tier1_escalate_t2
 * counts every escalation attempt, including a missing scratchpad
 * slot. After bpf_tail_call the program is replaced by tier2, so the
 * fall-through return is unreachable on success but must still be a
 * verifier-safe XDP_PASS. */
static __always_inline int og_escalate_to_tier2(
	struct xdp_md *ctx, struct og_metrics *met,
	const struct og_flow_key *key, const __s64 feat[18],
	const struct og_flow_state *st, __u32 bank, __u32 tier1_reason,
	__u64 pkt_len, __u64 ts, __u32 is_suspect_resident)
{
	__u32 zero = 0;
	struct og_tier2_ctx *scratch;
	int i;

	if (met)
		met->tier1_escalate_t2++;

	scratch = bpf_map_lookup_elem(&tier2_scratchpad, &zero);
	if (!scratch) {
		if (met)
			met->tail_call_failures++;
		return XDP_PASS;
	}

	scratch->key = *key;
#pragma unroll
	for (i = 0; i < 18; i++)
		scratch->features[i] = feat[i];
	scratch->expert_id = st->expert_id;
	scratch->model_gen_id = bank;
	scratch->tier1_reason = tier1_reason;
	scratch->pkt_len = (__u32)pkt_len;
	scratch->is_suspect_resident = is_suspect_resident;
	scratch->now_ns = ts;
	scratch->last_ringbuf_ns = st->last_ringbuf_ns;

	/* No post-call test is possible here: this kernel/compiler
	 * combination poisons R0 and the other registers after
	 * bpf_tail_call (evidence: "r0 <<= 32 / R0 !read_ok" at the
	 * ret test in the verifier log), so the failure-path counter
	 * increment cannot be done post-call and tail_call_failures
	 * stays 0 in practice. On tail-call failure execution falls
	 * through to this PASS, the safe default; og_loader wires
	 * prog_array[0] before attach/test-run, so failure should
	 * not occur in practice. */
	bpf_tail_call(ctx, &prog_array, 0);
	return XDP_PASS;
}

/* Phase 4A live-horizon snapshot capture. When enforce_mode==0 and
 * capture_horizons_mode==1 and pkt_count is a horizon in
 * {min_pkts_to_eval, 6, 8, 12, 20} (a single boolean test, so a
 * min_pkts_to_eval equal to a constant emits at most once per
 * packet), reserve one og_suspect_event from suspect_ringbuf
 * (sizeof(struct og_suspect_event)) and submit it with flags 0.
 * Callers pass the already-computed feature vector (shared with the
 * eval/escalate path, computed via og_compute_features18 with the
 * canonical-key LAN lookup only when bidirectional_mode==1) and the
 * clamped bank used for eval (model_gen_id clamped to 0..1).
 * Capture mode bypasses the ring-buffer cooldown and token bucket
 * entirely: no ringbuf_* counter is touched and last_ringbuf_ns is
 * not altered. A NULL reserve skips silently with no counter
 * change. Emission never affects verdict or drop behaviour (and is
 * only enabled when enforce_mode==0). final_verdict is the flow's
 * ever_flagged latch at the emission moment; expert_scores are
 * {0,0,0} and disagreement_flag is 0 in capture events. */
static __always_inline void og_capture_horizon_if_needed(
	const struct og_rt_config *cfg, const struct og_flow_key *key,
	const struct og_flow_state *st, const __s64 feat[18], __u32 bank,
	__u64 ts)
{
	struct og_suspect_event *ev;
	int i;
	__u64 pc;

	if (!cfg || !key || !st || !feat)
		return;
	if (cfg->enforce_mode != 0 || cfg->capture_horizons_mode != 1)
		return;

	pc = st->pkt_count;
	if (pc != (__u64)cfg->min_pkts_to_eval && pc != 6 && pc != 8 &&
	    pc != 12 && pc != 20)
		return;

	ev = bpf_ringbuf_reserve(&suspect_ringbuf,
				 sizeof(struct og_suspect_event), 0);
	if (!ev)
		return;

	ev->now_ns = ts;
	ev->key = *key;
#pragma unroll
	for (i = 0; i < 18; i++)
		ev->features[i] = feat[i];
	ev->expert_id = st->expert_id;
	ev->active_bank_idx = bank;
	ev->expert_scores[0] = 0;
	ev->expert_scores[1] = 0;
	ev->expert_scores[2] = 0;
	ev->pad = 0;
	ev->final_verdict = st->ever_flagged ? 1 : 0;
	ev->disagreement_flag = 0;
	bpf_ringbuf_submit(ev, 0);
}

SEC("xdp")
int orthoguard_tier1(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 zero = 0;
	struct og_metrics *met = bpf_map_lookup_elem(&og_metrics_map, &zero);
	struct og_rt_config *cfg = bpf_map_lookup_elem(&og_config_map, &zero);
	__u32 ihl = 0;
	__u8 ip_proto = 0;
	__u32 pkt_saddr = 0;
	__u32 pkt_daddr = 0;
	struct og_flow_key key;
	struct og_flow_state *st;
	struct og_flow_state *suspect_st;
	__u64 ts;
	__u64 pkt_len;
	__u16 src_port = 0;
	__u16 dst_port = 0;
	__u8 tcp_flags = 0;

	if (met)
		met->rx_pkts++;

	if (!cfg)
		return XDP_PASS;

	/* Packet parsing (verifier-friendly): bounds-check via the
	 * data base register first, then derive each header pointer
	 * after its check and extract scalars immediately. No
	 * long-lived eth/iph pointer copy is made before a bounds
	 * check, so every field read uses a pointer whose tracked
	 * range covers it. Header layouts match vanilla_xdp.bpf.c.
	 * Check order and bypass conditions are unchanged. */
	if ((void *)data + sizeof(struct eth_hdr) > data_end) {
		if (met)
			met->bypass_pkts++;
		return XDP_PASS;
	}

	if (((struct eth_hdr *)data)->proto != bpf_htons(OG_ETH_P_IP)) {
		if (met)
			met->bypass_pkts++;
		return XDP_PASS;
	}

	if ((void *)data + sizeof(struct eth_hdr) +
	    sizeof(struct ipv4_hdr) > data_end) {
		if (met)
			met->bypass_pkts++;
		return XDP_PASS;
	}
	{
		struct ipv4_hdr *iph = (struct ipv4_hdr *)((void *)data +
						  sizeof(struct eth_hdr));

		ihl = (__u32)(iph->version_ihl & 0x0f) * 4;

		if (ihl < (unsigned int)sizeof(struct ipv4_hdr) || ihl > 60U ||
		    (void *)iph + ihl > data_end) {
			if (met)
				met->bypass_pkts++;
			return XDP_PASS;
		}
		/* Fragmented packets are not reassembled at XDP ingress.
		 * Count every fragment before the policy decision so
		 * ipv4_frag_dropped == ipv4_frag_pkts under policy 2.
		 * Policy 0 keeps the historical behaviour: non-initial
		 * fragments bypass, initial fragments (offset 0, MF set)
		 * fall through to L4 parsing. */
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
		pkt_saddr = (__u32)iph->saddr;
		pkt_daddr = (__u32)iph->daddr;
	}

	if (cfg->victim_ip_be != 0 && pkt_daddr != cfg->victim_ip_be) {
		if (met)
			met->bypass_pkts++;
		return XDP_PASS;
	}

	if (ip_proto == OG_IPPROTO_TCP) {
		void *l4 = (void *)data + sizeof(struct eth_hdr) + ihl;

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

			src_port = bpf_ntohs(tcp->source);
			dst_port = bpf_ntohs(tcp->dest);
			tcp_flags = tcp->flags;
		}
	} else if (ip_proto == OG_IPPROTO_UDP) {
		void *l4 = (void *)data + sizeof(struct eth_hdr) + ihl;

		if ((void *)l4 + sizeof(struct udp_hdr) > data_end) {
			if (met)
				met->bypass_pkts++;
			return XDP_PASS;
		}

		{
			struct udp_hdr *udp = (struct udp_hdr *)l4;

			src_port = bpf_ntohs(udp->source);
			dst_port = bpf_ntohs(udp->dest);
		}
	} else {
		if (met)
			met->bypass_pkts++;
		return XDP_PASS;
	}

	key.src_ip = pkt_saddr;
	key.dst_ip = pkt_daddr;
	key.src_port = src_port;
	key.dst_port = dst_port;
	key.proto = ip_proto;
	key.pad[0] = 0;
	key.pad[1] = 0;
	key.pad[2] = 0;

	ts = bpf_ktime_get_ns();
	pkt_len = (__u64)((char *)data_end - (char *)data);

	/* Step A: suspect-resident flows skip tier1 evaluation and go
	 * straight to tier2 (the suspect map is the isolation tier for
	 * uncertain or flagged flows, Rule 6). A flagged suspect in
	 * enforce mode drops here without a tail call. */
	suspect_st = bpf_map_lookup_elem(&suspect_flow_map, &key);
	if (suspect_st) {
		if (met)
			met->suspect_hits++;

		og_update_flow_stats(suspect_st, pkt_len, ts, tcp_flags);

		{
			__s64 feat[18];
			struct og_lan_reply_state *lan_st = NULL;
			__u32 bank = suspect_st->model_gen_id;

			if (bank > 1)
				bank = 1;
			/* lan_reply_map is keyed by the canonical
			 * client->victim key (lan_rx stores each
			 * reversed reply under that key), so look
			 * up with key directly, never a reversed key. */
			if (cfg->bidirectional_mode == 1)
				lan_st = bpf_map_lookup_elem(&lan_reply_map,
							     &key);
			og_compute_features18(suspect_st, lan_st,
					      cfg->bidirectional_mode, feat);
			/* Phase 4A capture after stats update, before the
			 * enforce drop / tier2 escalation below; shares the
			 * feat[] computed above. Emission does not affect
			 * the verdict/drop behaviour. */
			og_capture_horizon_if_needed(cfg, &key, suspect_st,
						     feat, bank, ts);
			if (suspect_st->ever_flagged &&
			    suspect_st->pkt_count >= cfg->min_pkts_to_eval &&
			    cfg->enforce_mode == 1) {
				if (met)
					met->tier1_fast_drop++;
				return XDP_DROP;
			}
			return og_escalate_to_tier2(ctx, met, &key, feat,
						    suspect_st, bank,
						    OG_TIER1_REASON_NONE,
						    pkt_len, ts, 1);
		}
	}

	/* Step B: flow-table lookup, admission gate on creation, then
	 * the shared in-place statistics update. */
	st = bpf_map_lookup_elem(&flow_table, &key);
	if (!st) {
		__u8 gate_applies = 0;

		if (cfg->admission_threshold > 1 &&
		    ip_proto == OG_IPPROTO_TCP &&
		    (tcp_flags & OG_TCP_SYN) && !(tcp_flags & OG_TCP_ACK)) {
			/* Canonical-key presence here means the victim
			 * already replied to this flow (see above). */
			struct og_lan_reply_state *canon_lan =
				bpf_map_lookup_elem(&lan_reply_map, &key);

			if (!canon_lan)
				gate_applies = 1;
		}

		if (gate_applies) {
			__u32 est = og_cms_estimate(&key, cfg->epoch_salt,
						   cfg->cms_bank_idx);

			if (est < cfg->admission_threshold) {
				if (met)
					met->admission_syn_filtered++;
				return XDP_PASS;
			}
		}

		{
			struct og_flow_state init_state;

			init_state.pkt_count = 0;
			init_state.byte_count = 0;
			init_state.min_pkt_len = 0;
			init_state.max_pkt_len = 0;
			init_state.first_ts_ns = 0;
			init_state.last_ts_ns = 0;
			init_state.min_iat_us = 0;
			init_state.max_iat_us = 0;
			init_state.sum_iat_us = 0;
			init_state.syn_cnt = 0;
			init_state.ack_cnt = 0;
			init_state.psh_cnt = 0;
			init_state.fin_cnt = 0;
			init_state.rst_cnt = 0;
			init_state.small_pkt_cnt = 0;
			/* Sticky expert and epoch-pinned bank: assigned
			 * once here, via the 5-tuple hash plus epoch
			 * salt, and never changed for this flow. */
			init_state.expert_id =
				og_expert_id(&key, cfg->epoch_salt);
			init_state.model_gen_id = cfg->active_bank_idx;
			init_state.tier_state = OG_TIER_STATE_FLOW;
			init_state.ever_evaluated = 0;
			init_state.ever_flagged = 0;
			init_state.last_ringbuf_ns = 0;
			init_state.verdict = 0;
			init_state.eval_count = 0;

			if (bpf_map_update_elem(&flow_table, &key, &init_state,
						BPF_ANY) != 0)
				return XDP_PASS;
			if (met) {
				met->flow_creates++;
				met->admission_admitted++;
			}

			st = bpf_map_lookup_elem(&flow_table, &key);
			if (!st)
				return XDP_PASS;
		}
	}

	og_update_flow_stats(st, pkt_len, ts, tcp_flags);

	/* Step C: features are computed first (shared by capture and
	 * eval) so Phase 4A horizon capture can run after the stats
	 * update and before eval/drop logic, including horizons below
	 * min_pkts_to_eval. Below the evaluation threshold the packet
	 * then passes unevaluated and counts sub_threshold_pass (never
	 * tier1_fast_pass). At or above it, latch the eval/flag
	 * counters (unique_flows_eval on the first eval of this flow,
	 * flow_flag_latched when the flow was already flagged before
	 * this eval entry) and run tier1 unless forced into tier2. */
	{
		__s64 feat[18];
		struct og_lan_reply_state *lan_st = NULL;
		__u32 latched_before = st->ever_flagged ? 1 : 0;
		__u32 bank = st->model_gen_id;
		__u8 decision = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
		__u32 node_idx = 0;
		int visit;

		if (bank > 1)
			bank = 1;
		/* Canonical-key lookup, as in the suspect path. */
		if (cfg->bidirectional_mode == 1)
			lan_st = bpf_map_lookup_elem(&lan_reply_map, &key);
		og_compute_features18(st, lan_st, cfg->bidirectional_mode, feat);

		og_capture_horizon_if_needed(cfg, &key, st, feat, bank, ts);

		if (st->pkt_count < cfg->min_pkts_to_eval) {
			if (met)
				met->sub_threshold_pass++;
			return XDP_PASS;
		}

		if (!st->ever_evaluated) {
			st->ever_evaluated = 1;
			if (met)
				met->unique_flows_eval++;
		}
		if (latched_before && met)
			met->flow_flag_latched++;

		/* bank/lan_st/feat were computed above (shared with
		 * capture) before the sub-threshold return. */
		if (cfg->force_tier2_mode == 1) {
			st->tier_state = OG_TIER_STATE_SUSPECT_ESCALATED;
			if (bpf_map_update_elem(&suspect_flow_map, &key, st,
						BPF_ANY) == 0 &&
			    met)
				met->suspect_promotions++;
			return og_escalate_to_tier2(ctx, met, &key, feat, st,
						    bank,
						    OG_TIER1_REASON_FORCE_TIER2,
						    pkt_len, ts, 0);
		}

		for (visit = 0; visit < OG_TIER1_MAX_DEPTH; visit++) {
			__u32 map_idx;
			struct og_dt_node *node;
			__u16 next = 0;
			__u8 dec = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
			int rc;

			if (node_idx >= OG_TIER1_MAX_NODES) {
				decision = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
				break;
			}

			map_idx = bank * OG_TIER1_MAX_NODES + node_idx;
			node = bpf_map_lookup_elem(&tier1_nodes, &map_idx);
			if (!node) {
				decision = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
				break;
			}

			rc = og_tier1_step(node, feat, &next, &dec);
			if (rc > 0) {
				decision = dec;
				break;
			}
			if (rc < 0) {
				decision = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
				break;
			}

			node_idx = (__u32)next;
		}

		if (decision == OG_LEAF_CLEAR_BENIGN) {
			/* eval_count counts terminal tier1 evals (benign +
			 * attack); uncertain/forced flows are counted by
			 * tier2 eval_count in the suspect copy instead. */
			st->eval_count++;
			if (met)
				met->tier1_fast_pass++;
			return XDP_PASS;
		}

		if (decision == OG_LEAF_CLEAR_ATTACK) {
			if (!st->ever_flagged) {
				st->ever_flagged = 1;
				if (met)
					met->unique_flows_flagged++;
			}
			st->verdict = 1;
			st->eval_count++;
			st->tier_state = OG_TIER_STATE_SUSPECT_FLAGGED;
			if (bpf_map_update_elem(&suspect_flow_map, &key, st,
						BPF_ANY) == 0 &&
			    met)
				met->suspect_promotions++;
			if (cfg->enforce_mode == 1) {
				if (met)
					met->tier1_fast_drop++;
				return XDP_DROP;
			}
			/* Non-enforce clear-attack passes here without the
			 * fast-pass counter: tier1_fast_pass counts
			 * clear-benign only. */
			return XDP_PASS;
		}

		/* Uncertain leaf, exhaustion, or invalid index/feature:
		 * promote to the suspect map and escalate to tier2. */
		st->tier_state = OG_TIER_STATE_SUSPECT_ESCALATED;
		if (bpf_map_update_elem(&suspect_flow_map, &key, st,
					BPF_ANY) == 0 &&
		    met)
			met->suspect_promotions++;
		return og_escalate_to_tier2(ctx, met, &key, feat, st, bank,
					    OG_TIER1_REASON_UNCERTAIN,
					    pkt_len, ts, 0);
	}
}
