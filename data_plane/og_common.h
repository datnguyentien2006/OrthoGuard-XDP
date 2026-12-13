#ifndef OG_COMMON_H
#define OG_COMMON_H

/*
 * OrthoGuard-XDP v2 shared contracts (Track A, Phase 7B A1).
 *
 * v2 single-host dual-stack design: canonical flow keys are always
 * client -> server direction (see og_flow_key), IPv4 and IPv6 share
 * the 18-feature window contract below, and the data plane runs on
 * the victim host only. This header is compiled both into BPF
 * programs (clang -target bpf) and into userspace tools (og_loader,
 * c_og_eval). It uses integer types and integer arithmetic only;
 * every loop is bounded; there are no variable-length arrays.
 * Helpers must behave identically in the BPF programs (per-node map
 * lookups) and in userspace (contiguous arrays).
 *
 * Include order note: og_loader.c includes common_defs.h (Phase 1,
 * 12 features) before this header. The macro below therefore
 * undefines the Phase 1 OG_NUM_FEATURES enumerator name first; BPF
 * programs for Phase 2+ include only this header.
 *
 * Environment honesty (project-memory Rules 3 and 9): XDP sees
 * ingress only, and in this repository programs are attached in
 * generic SKB mode under WSL2 / veth / NetNS. Any number produced
 * with code that includes this header must state that actual
 * environment and must never be reported as a native-XDP line-rate
 * result. The legacy cumulative byte_count field in og_flow_state
 * counts whole frames (data_end - data), the only length an ingress
 * XDP program observes; v2 window byte totals (win_bytes) use the
 * same whole-frame length maintained by tier1 (A2).
 */

#include <linux/types.h>

#ifdef OG_NUM_FEATURES
#undef OG_NUM_FEATURES
#endif
#define OG_NUM_FEATURES 18

/* v2 sliding-window width in packets (tier1 A2 maintains the win_*
 * counters in og_flow_state over the most recent window and resets
 * them when win_pkts reaches this bound). */
#ifndef OG_WINDOW_PKTS
#define OG_WINDOW_PKTS 32
#endif

/* og_flow_key.family values (numeric AF_INET / AF_INET6). */
#ifndef OG_AF_INET
#define OG_AF_INET 2
#endif

#ifndef OG_AF_INET6
#define OG_AF_INET6 10
#endif

/* Historical tier1 small-packet threshold (<= 100 bytes), kept so the
 * v2 win_small_pkt_cnt counter uses the same definition as the
 * legacy cumulative small_pkt_cnt counter. */
#ifndef OG_SMALL_PKT_MAX_BYTES
#define OG_SMALL_PKT_MAX_BYTES 100
#endif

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
#define OG_FLOW_TABLE_MAX 65536
#endif

#ifndef OG_SUSPECT_MAX
#define OG_SUSPECT_MAX 16384
#endif

#ifndef OG_EGRESS_REPLY_MAX
#define OG_EGRESS_REPLY_MAX 65536
#endif

#ifndef OG_SYN_CACHE_MAX
#define OG_SYN_CACHE_MAX 16384
#endif

#ifndef OG_SUBNET_RL_MAX
#define OG_SUBNET_RL_MAX 16384
#endif

/* Legacy LAN-reply map capacity, retained only for the unbuilt
 * lan_rx compatibility path; v2 egress replies use
 * OG_EGRESS_REPLY_MAX above. */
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

/* v2 mitigation actions. og_flow_state.action_taken stores the last
 * action tier1 applied to the flow; og_rt_config.tcp_mitigation_action
 * and tls_port_action carry OG_ACT_* values from the loader. */
enum og_action {
	OG_ACT_PASS = 0,
	OG_ACT_HARD_DROP = 1,
	OG_ACT_ACTIVE_TEARDOWN = 2,
	OG_ACT_SOFT_RATE_LIMIT = 3,
	OG_ACT_SHADOW_ALERT = 4
};

/* Feature identifiers 0..17, in v2 contract order. These names are
 * strictly disjoint from the Phase 1 OG_FEATURE_* names in
 * common_defs.h and from all pre-v2 18-feature names; A2/A3/A4
 * must use only the names below. The enum type name og_feature_id18
 * is kept for compatibility. Window features describe the most
 * recent OG_WINDOW_PKTS packets maintained by tier1 (A2); see
 * og_compute_features18 for exact definitions. */
enum og_feature_id18 {
	OG18_WIN_BYTES = 0,
	OG18_EWMA_PKT_LEN = 1,
	OG18_WIN_MIN_PKT_LEN = 2,
	OG18_WIN_MAX_PKT_LEN = 3,
	OG18_WIN_PKT_LEN_SPAN = 4,
	OG18_WIN_SMALL_PKT_CNT = 5,
	OG18_WIN_PKTS = 6,
	OG18_WIN_DURATION_US = 7,
	OG18_EWMA_IAT_US = 8,
	OG18_WIN_MIN_IAT_US = 9,
	OG18_WIN_MAX_IAT_US = 10,
	OG18_WIN_IAT_SPAN_US = 11,
	OG18_HANDSHAKE_RTT_US = 12,
	OG18_WIN_PSH_CNT = 13,
	OG18_WIN_ACK_CNT = 14,
	OG18_WIN_SRV_PKTS = 15,
	OG18_WIN_SRV_BYTES = 16,
	OG18_WIN_ASYM_RATIO_X100 = 17
};

/*
 * Canonical dual-stack flow key, always client -> server direction.
 * family is OG_AF_INET (2) or OG_AF_INET6 (10); proto is the IP
 * protocol number (6 TCP, 17 UDP). Ports are stored in network byte
 * order (__be16 values as they appear in the packet).
 * IPv4: src_ip[0] / dst_ip[0] hold the raw network-order address
 * bytes as __u32 (the in-memory bytes are the packet bytes);
 * src_ip[1..3] and dst_ip[1..3] are 0.
 * IPv6: src_ip[0..3] / dst_ip[0..3] hold the four raw network-order
 * 32-bit words of the address as they appear in the packet.
 * pad must be 0 (constructors zero it; og_hash32_a mixes it).
 * Size 40 bytes.
 */
struct og_flow_key {
	__u8 family;
	__u8 proto;
	__be16 src_port;
	__be16 dst_port;
	__u16 pad;
	__u32 src_ip[4];
	__u32 dst_ip[4];
};

/* Legacy LAN-side reply accounting for one canonical (client ->
 * victim) key. Retained for the unbuilt lan_rx compatibility path
 * only; v2 tier1 egress replies use struct og_egress_reply below. */
struct og_lan_reply_state {
	__u64 srv_pkts;
	__u64 srv_bytes;
	__u32 srv_ack_seen;
	__u32 srv_rst_seen;
};

/* v2 egress (server -> client) reply accounting, keyed by the
 * canonical client -> server og_flow_key. Cumulative counters over
 * the life of the egress entry; tier1 derives window server counts
 * as (srv_* - og_flow_state.base_srv_*). first_reply_ns is set on
 * the first reply packet and never rewritten afterwards;
 * last_reply_ns updates on every reply. syn_ack_seen latches to 1
 * when a SYN+ACK reply is observed. Size 40 bytes. */
struct og_egress_reply {
	__u64 srv_pkts;
	__u64 srv_bytes;
	__u64 first_reply_ns;
	__u64 last_reply_ns;
	__u32 syn_ack_seen;
	__u32 pad;
};

/* v2 stateless SYN cache entry (one per canonical flow key):
 * syn_ts_ns is the timestamp of the client's SYN that admitted the
 * flow without a flow-table entry (see syn_admission_mode). Size 16. */
struct og_syn_cache_entry {
	__u64 syn_ts_ns;
	__u64 pad;
};

/* v2 subnet token-bucket key. IPv4: family=OG_AF_INET,
 * prefix_len=24, prefix[0] holds the top 24 bits of the IPv4
 * address in network-order bytes masked to /24, prefix[1..3]=0.
 * IPv6: family=OG_AF_INET6, prefix_len=48, prefix[0..1] hold the
 * first 48 bits of the IPv6 address in network-order bytes,
 * prefix[2..3]=0. Size 20 bytes. */
struct og_subnet_key {
	__u8 family;
	__u8 prefix_len;
	__u16 pad;
	__u32 prefix[4];
};

/* v2 per-subnet token-bucket state. tokens/last_ns are refilled by
 * og_tb_refill with og_rt_config.subnet_rl_rate / subnet_rl_burst.
 * Size 16 bytes. */
struct og_subnet_rl {
	__u64 last_ns;
	__u32 tokens;
	__u32 pad;
};

/*
 * Per-flow state. The legacy cumulative fields (pkt_count through
 * small_pkt_cnt, expert_id/model_gen_id/tier_state/ever_evaluated/
 * ever_flagged, last_ringbuf_ns, verdict, eval_count) keep their
 * pre-v2 field order and offsets (bytes 0..159) for loader dump
 * compatibility; A2 may still emit pkt_count/byte_count-derived
 * legacy dump columns. expert_id and model_gen_id are assigned once
 * at flow creation (flow-sticky, epoch-pinned) and never rewritten
 * for that flow entry. ever_evaluated / ever_flagged latch the first
 * evaluation and the first attack verdict for this flow:
 *   unique_flows_eval    counts flows whose ever_evaluated flips 0->1;
 *   unique_flows_flagged counts flows whose ever_flagged flips 0->1;
 *   flow_flag_latched    counts eval entries entered with
 *                        ever_flagged already 1 (counted per tier
 *                        eval entry, in the tier1 and tier2 paths).
 * v2 window fields are appended at offset 160 (tier1 A2 keeps them
 * current): win_* counters cover the most recent OG_WINDOW_PKTS
 * client->server packets and reset together at each window
 * boundary, at which point A2 also re-bases base_srv_pkts /
 * base_srv_bytes from the egress entry and restarts win_start_ns.
 * win_duration_us is NOT stored; og_compute_features18 derives it
 * as (last_pkt_ns - win_start_ns) / 1000. ewma_pkt_len / ewma_iat_us
 * are seeded by A2 with the first sample of a flow (later samples
 * use og_ewma_u32). handshake_rtt_us is set by A2 when the first
 * server SYN+ACK reply is observed (0 until then). epoch_id is the
 * flow's pinned model epoch; fast_pass_cached_epoch is the epoch
 * for which a fast-pass verdict is cached (A2 compares the two).
 * quarantine_until_ns expires quarantine (0 = not quarantined).
 * teardown_rst_sent latches once og_inject_tcp_rst_inplace has sent
 * an RST for this flow entry. soft_rl_last_ns / soft_rl_tokens are
 * the per-flow soft-rate-limit token bucket (refilled with
 * og_tb_refill using soft_rl_pps / soft_rl_burst). action_taken
 * stores the last OG_ACT_* action applied to this flow.
 * last_pkt_ns is the timestamp of the last tracked packet.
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
	/* v2 appended fields (offset 160 onward); see comment above. */
	__u64 win_bytes;
	__u64 win_min_pkt_len;
	__u64 win_max_pkt_len;
	__u64 win_small_pkt_cnt;
	__u64 win_pkts;
	__u64 win_start_ns;
	__u64 ewma_pkt_len;
	__u64 ewma_iat_us;
	__u64 win_min_iat_us;
	__u64 win_max_iat_us;
	__u64 win_psh_cnt;
	__u64 win_ack_cnt;
	__u64 base_srv_pkts;
	__u64 base_srv_bytes;
	__u64 handshake_rtt_us;
	__u64 quarantine_until_ns;
	__u64 soft_rl_last_ns;
	__u64 last_pkt_ns;
	__u32 epoch_id;
	__u32 fast_pass_cached_epoch;
	__u32 teardown_rst_sent;
	__u32 soft_rl_tokens;
	__u32 action_taken;
	__u32 pad_v2;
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

/* One ring-buffer suspect event (216 bytes, no trailing padding). */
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
	 * capture_horizons_mode at offsets 64/68/72; sizeof became 80 at
	 * that phase (the v2 append below supersedes it). */
	__u32 cms_bank_idx;
	__u32 frag_policy;
	__u32 lan_drop_prob_pct;
	/* Phase 7B v2 (A1): appended after lan_drop_prob_pct (offset 72).
	 * tcp_mitigation_action / tls_port_action carry OG_ACT_* values.
	 * tls_shared_port_be is a __be16 network-order port matching
	 * og_flow_key ports. soft_rl_pps / soft_rl_burst configure the
	 * per-flow soft-rate-limit bucket; quarantine_ttl_ns is added to
	 * now_ns by tier1 to compute quarantine_until_ns. sticky_weight
	 * and other_weight are the v2 tier2 consensus weights (the legacy
	 * sticky_weight_x10 above is retained for compat). subnet_rl_rate
	 * / subnet_rl_burst configure the per-subnet bucket.
	 * unsolicited_ack_policy and syn_admission_mode select the v2
	 * tier1 ACK/SYN admission behaviours. pad_tail_v2 pads the struct
	 * to a multiple of 8; sizeof is now 136 bytes. */
	__u32 tcp_mitigation_action;
	__u32 tls_port_action;
	__be16 tls_shared_port_be;
	__u16 pad_tls_port;
	__u32 soft_rl_pps;
	__u32 soft_rl_burst;
	__u64 quarantine_ttl_ns;
	__u32 fast_path_audit_mask;
	__u32 sticky_weight;
	__u32 other_weight;
	__u32 subnet_rl_rate;
	__u32 subnet_rl_burst;
	__u32 unsolicited_ack_policy;
	__u32 syn_admission_mode;
	__u32 pad_tail_v2;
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
	/* Phase 7B v2 (A1): appended counters (all pre-existing offsets
	 * unchanged). ipv6_pkts / vlan_pkts count IPv6 and VLAN-tagged
	 * packets reaching the respective tier1 parse stages.
	 * syn_stateless_passed counts SYNs passed via the stateless SYN
	 * cache path. unsolicited_ack_filtered counts ACKs dropped by
	 * unsolicited_ack_policy. subnet_rl_dropped counts packets
	 * dropped by the per-subnet token bucket.
	 * active_teardown_rst_injected counts RSTs injected by
	 * og_inject_tcp_rst_inplace. soft_rl_throttled counts packets
	 * throttled by the per-flow soft-rate-limit bucket.
	 * fast_path_cache_hits counts packets passed via the cached
	 * fast-pass epoch check. probabilistic_audits counts packets
	 * selected for audit by fast_path_audit_mask. quarantine_expired
	 * counts flow entries whose quarantine_until_ns passed and were
	 * released. egress_reply_updates counts egress reply map updates. */
	__u64 ipv6_pkts;
	__u64 vlan_pkts;
	__u64 syn_stateless_passed;
	__u64 unsolicited_ack_filtered;
	__u64 subnet_rl_dropped;
	__u64 active_teardown_rst_injected;
	__u64 soft_rl_throttled;
	__u64 fast_path_cache_hits;
	__u64 probabilistic_audits;
	__u64 quarantine_expired;
	__u64 egress_reply_updates;
};

_Static_assert(sizeof(struct og_flow_key) == 40, "og_flow_key must be 40 bytes");
_Static_assert(sizeof(struct og_lan_reply_state) == 24, "og_lan_reply_state must be 24 bytes");
_Static_assert(sizeof(struct og_egress_reply) == 40, "og_egress_reply must be 40 bytes");
_Static_assert(sizeof(struct og_syn_cache_entry) == 16, "og_syn_cache_entry must be 16 bytes");
_Static_assert(sizeof(struct og_subnet_rl) == 16, "og_subnet_rl must be 16 bytes");
_Static_assert(sizeof(struct og_subnet_key) == 20, "og_subnet_key must be 20 bytes");
_Static_assert(__builtin_offsetof(struct og_subnet_key, prefix) == 4, "og_subnet_key.prefix must be at offset 4");
_Static_assert(sizeof(struct og_dt_node) == 24, "og_dt_node must be 24 bytes");
_Static_assert(__builtin_offsetof(struct og_dt_node, threshold) == 16, "og_dt_node.threshold must be at offset 16");
_Static_assert(__builtin_offsetof(struct og_dt_node, leaf_score) == 8, "og_dt_node.leaf_score must be at offset 8");
_Static_assert(sizeof(struct og_flow_state) == 328, "og_flow_state must be 328 bytes");
_Static_assert(__builtin_offsetof(struct og_flow_state, win_bytes) == 160, "og_flow_state.win_bytes must be at offset 160");
_Static_assert(__builtin_offsetof(struct og_flow_state, epoch_id) == 304, "og_flow_state.epoch_id must be at offset 304");
_Static_assert(sizeof(struct og_tier2_ctx) == 224, "og_tier2_ctx must be 224 bytes");
_Static_assert(sizeof(struct og_suspect_event) == 216, "og_suspect_event must be 216 bytes");
_Static_assert(sizeof(struct og_rl_state) == 16, "og_rl_state must be 16 bytes");
_Static_assert(sizeof(struct og_rt_config) == 136, "og_rt_config must be 136 bytes");
_Static_assert((sizeof(struct og_rt_config) % 8) == 0, "og_rt_config size must be a multiple of 8");
_Static_assert(sizeof(struct og_metrics) == 296, "og_metrics must be 296 bytes");
_Static_assert(__builtin_offsetof(struct og_rt_config, capture_horizons_mode) == 60, "og_rt_config.capture_horizons_mode must be at offset 60");
_Static_assert(__builtin_offsetof(struct og_rt_config, cms_bank_idx) == 64, "og_rt_config.cms_bank_idx must be at offset 64");
_Static_assert(__builtin_offsetof(struct og_rt_config, frag_policy) == 68, "og_rt_config.frag_policy must be at offset 68");
_Static_assert(__builtin_offsetof(struct og_rt_config, lan_drop_prob_pct) == 72, "og_rt_config.lan_drop_prob_pct must be at offset 72");
_Static_assert(__builtin_offsetof(struct og_rt_config, tcp_mitigation_action) == 76, "og_rt_config.tcp_mitigation_action must be at offset 76");
_Static_assert(__builtin_offsetof(struct og_rt_config, tls_shared_port_be) == 84, "og_rt_config.tls_shared_port_be must be at offset 84");
_Static_assert(__builtin_offsetof(struct og_rt_config, quarantine_ttl_ns) == 96, "og_rt_config.quarantine_ttl_ns must be at offset 96");
_Static_assert(__builtin_offsetof(struct og_rt_config, syn_admission_mode) == 128, "og_rt_config.syn_admission_mode must be at offset 128");

/*
 * Derive the 18 v2 contract features from flow state plus optional
 * egress reply state. All results are __s64, floor division.
 * Definitions (enum og_feature_id18 order):
 *   0  win_bytes            st->win_bytes
 *   1  ewma_pkt_len         st->ewma_pkt_len
 *   2  win_min_pkt_len      st->win_min_pkt_len
 *   3  win_max_pkt_len      st->win_max_pkt_len
 *   4  win_pkt_len_span     win_pkts>0 && max>=min ? max-min : 0
 *   5  win_small_pkt_cnt    st->win_small_pkt_cnt (pkt_len <= OG_SMALL_PKT_MAX_BYTES)
 *   6  win_pkts             st->win_pkts
 *   7  win_duration_us      win_pkts>0 && win_start_ns!=0 &&
 *                           last_pkt_ns>=win_start_ns ?
 *                           (last_pkt_ns-win_start_ns)/1000 : 0
 *   8  ewma_iat_us          st->ewma_iat_us
 *   9  win_min_iat_us       win_pkts>1 ? st->win_min_iat_us : 0
 *   10 win_max_iat_us       win_pkts>1 ? st->win_max_iat_us : 0
 *   11 win_iat_span_us      win_pkts>1 && max>=min ? max-min : 0
 *   12 handshake_rtt_us     st->handshake_rtt_us (0 until A2 observes
 *                           the first SYN+ACK reply for this flow)
 *   13 win_psh_cnt          st->win_psh_cnt
 *   14 win_ack_cnt          st->win_ack_cnt
 *   15 win_srv_pkts         bidir==1 && egress ? max(egress->srv_pkts
 *                           - st->base_srv_pkts, 0) : 0
 *   16 win_srv_bytes        bidir==1 && egress ? max(egress->srv_bytes
 *                           - st->base_srv_bytes, 0) : 0
 *   17 win_asym_ratio_x100  bidir==1 ? win_pkts*100/(win_srv_pkts+1) : 0
 *                     (win_srv_pkts is the feature-15 value)
 * A NULL st yields all-zero features (after zeroing feat). A NULL
 * egress yields zero server features. Legacy cumulative counters
 * (pkt_count/byte_count/...) are intentionally NOT used here; they
 * remain in og_flow_state only for loader dump compatibility.
 */
static inline __attribute__((always_inline)) void og_compute_features18(
	const struct og_flow_state *st, const struct og_egress_reply *egress,
	__u32 bidir, __s64 feat[18])
{
	__u64 win_pkts = 0;
	__u64 win_srv_pkts = 0;
	__u64 win_srv_bytes = 0;
	int i;

	if (!feat)
		return;

	for (i = 0; i < 18; i++)
		feat[i] = 0;

	if (!st)
		return;

	win_pkts = st->win_pkts;

	feat[OG18_WIN_BYTES] = (__s64)st->win_bytes;
	feat[OG18_EWMA_PKT_LEN] = (__s64)st->ewma_pkt_len;
	feat[OG18_WIN_MIN_PKT_LEN] = (__s64)st->win_min_pkt_len;
	feat[OG18_WIN_MAX_PKT_LEN] = (__s64)st->win_max_pkt_len;
	if (win_pkts > 0 && st->win_max_pkt_len >= st->win_min_pkt_len)
		feat[OG18_WIN_PKT_LEN_SPAN] =
			(__s64)(st->win_max_pkt_len - st->win_min_pkt_len);
	feat[OG18_WIN_SMALL_PKT_CNT] = (__s64)st->win_small_pkt_cnt;
	feat[OG18_WIN_PKTS] = (__s64)win_pkts;

	if (win_pkts > 0 && st->win_start_ns != 0 &&
	    st->last_pkt_ns >= st->win_start_ns)
		feat[OG18_WIN_DURATION_US] =
			(__s64)((st->last_pkt_ns - st->win_start_ns) / 1000);

	feat[OG18_EWMA_IAT_US] = (__s64)st->ewma_iat_us;
	if (win_pkts > 1) {
		feat[OG18_WIN_MIN_IAT_US] = (__s64)st->win_min_iat_us;
		feat[OG18_WIN_MAX_IAT_US] = (__s64)st->win_max_iat_us;
		if (st->win_max_iat_us >= st->win_min_iat_us)
			feat[OG18_WIN_IAT_SPAN_US] =
				(__s64)(st->win_max_iat_us - st->win_min_iat_us);
	}

	feat[OG18_HANDSHAKE_RTT_US] = (__s64)st->handshake_rtt_us;
	feat[OG18_WIN_PSH_CNT] = (__s64)st->win_psh_cnt;
	feat[OG18_WIN_ACK_CNT] = (__s64)st->win_ack_cnt;

	if (bidir == 1 && egress) {
		if (egress->srv_pkts >= st->base_srv_pkts)
			win_srv_pkts = egress->srv_pkts - st->base_srv_pkts;
		if (egress->srv_bytes >= st->base_srv_bytes)
			win_srv_bytes = egress->srv_bytes - st->base_srv_bytes;
	}

	feat[OG18_WIN_SRV_PKTS] = (__s64)win_srv_pkts;
	feat[OG18_WIN_SRV_BYTES] = (__s64)win_srv_bytes;

	if (bidir == 1)
		feat[OG18_WIN_ASYM_RATIO_X100] =
			(__s64)((win_pkts * 100ULL) / (win_srv_pkts + 1ULL));
}

/*
 * EWMA blend for packet-length / IAT samples: ewma' = (3*ewma+cur)>>2
 * (alpha 1/4 for the new sample), computed with a __u64 intermediate
 * so 3*ewma cannot overflow __u32. The caller seeds the first sample
 * of a flow/window by storing cur directly instead of blending.
 */
static inline __attribute__((always_inline)) __u32 og_ewma_u32(__u32 ewma,
								__u32 cur)
{
	__u64 v = (__u64)ewma * 3ULL + (__u64)cur;

	return (__u32)(v >> 2);
}

/*
 * Token-bucket refill shared by the tier2 ring-buffer bucket
 * (og_rl_state), the per-flow soft-rate-limit bucket
 * (og_flow_state.soft_rl_last_ns / soft_rl_tokens) and the
 * per-subnet bucket (og_subnet_rl). Returns the post-refill token
 * count. ns_per_token = 1000000000 / rate_per_sec (rate 0 means no
 * refill; rates above 1e9/s saturate to burst immediately, which
 * also avoids a zero divisor). elapsed = now_ns - *last_ns when
 * now_ns > *last_ns else 0; refill = elapsed / ns_per_token. When
 * refill == 0 nothing is written (in particular *last_ns is NEVER
 * assigned now_ns, preserving sub-token elapsed time). On
 * saturation (*tokens + refill >= burst) tokens are clamped to
 * burst and *last_ns is set to now_ns. Otherwise tokens grows by
 * refill and *last_ns advances by refill * ns_per_token (<= now_ns,
 * no overflow: the product is <= elapsed).
 */
static inline __attribute__((always_inline)) __u32 og_tb_refill(
	__u64 *last_ns, __u32 *tokens, __u32 rate_per_sec, __u32 burst,
	__u64 now_ns)
{
	__u64 ns_per_token = 0;
	__u64 elapsed = 0;
	__u64 refill = 0;

	if (!last_ns || !tokens)
		return 0;
	if (rate_per_sec == 0)
		return *tokens;

	ns_per_token = 1000000000ULL / (__u64)rate_per_sec;
	if (ns_per_token == 0) {
		*tokens = burst;
		*last_ns = now_ns;
		return *tokens;
	}
	if (now_ns <= *last_ns)
		return *tokens;

	elapsed = now_ns - *last_ns;
	refill = elapsed / ns_per_token;
	if (refill == 0)
		return *tokens;

	if ((__u64)*tokens + refill >= (__u64)burst) {
		*tokens = burst;
		*last_ns = now_ns;
	} else {
		*tokens = (__u32)((__u64)*tokens + refill);
		*last_ns += refill * ns_per_token;
	}
	return *tokens;
}

/*
 * RFC 1624 checksum update for one replaced 16-bit word:
 *   HC' = ~(~HC + ~m + m')
 * where HC is the old checksum (*check), m the old word, m' the new
 * word, and + is ones-complement (end-around-carry) addition.
 * Proof sketch: ones-complement negation is ~x, and the new total
 * replaces m by m', so HC' = HC + m - m' in ones-complement terms,
 * which is the complement of ~HC + ~m + m'. The three masked terms
 * sum to at most 3*65535 < 2^18, so two end-around folds always
 * reduce the sum to 16 bits. All three words are treated in the
 * same representation (the __be16 values as stored), so the update
 * is correct on either host endianness. A NULL check pointer is a
 * no-op.
 */
static inline __attribute__((always_inline)) void og_csum_replace2(
	__be16 *check, __be16 old_word, __be16 new_word)
{
	__u32 sum = 0;

	if (!check)
		return;

	sum = ((~(__u32)(*check)) & 0xffffU) +
	      ((~(__u32)old_word) & 0xffffU) + ((__u32)new_word & 0xffffU);
	sum = (sum & 0xffffU) + (sum >> 16);
	sum = (sum & 0xffffU) + (sum >> 16);
	*check = (__be16)((~sum) & 0xffffU);
}

/*
 * Inject a TCP RST in place into the packet whose TCP header starts
 * at tcph_v. Precondition (caller obligation, verified by the BPF
 * verifier at the call site because this helper is always inlined):
 * the caller must have bounds-checked at least the first 20 bytes
 * of the TCP header (data_end) before calling.
 * Behaviour: returns 0 without touching the packet when tcph_v or
 * flow is NULL or flow->teardown_rst_sent is already 1. Otherwise
 * it saves the 16-bit word at tcph+12 (data offset / flags), sets
 * the flags byte at tcph+13 to (old & 0xD0) | 0x04 -- byte13 bits
 * are CWR(0x80) ECE(0x40) URG(0x20) ACK(0x10) PSH(0x08) RST(0x04)
 * SYN(0x02) FIN(0x01), so CWR/ECE/ACK are preserved, RST is set and
 * URG/PSH/SYN/FIN are cleared (the data-offset byte at tcph+12 is
 * unchanged) -- fixes the TCP checksum at tcph+16 with
 * og_csum_replace2, latches flow->teardown_rst_sent = 1 and
 * flow->action_taken = OG_ACT_ACTIVE_TEARDOWN, increments
 * m->active_teardown_rst_injected when m is non-NULL, and returns 1.
 * cfg and now_ns are accepted for caller symmetry but deliberately
 * unused here: mitigation-action dispatch and quarantine expiry
 * (quarantine_until_ns = now_ns + cfg->quarantine_ttl_ns) stay with
 * the tier1 caller, which owns the action decision.
 */
static inline __attribute__((always_inline)) __u32 og_inject_tcp_rst_inplace(
	void *tcph_v, struct og_flow_state *flow, struct og_rt_config *cfg,
	struct og_metrics *m, __u64 now_ns)
{
	__u8 *tcp = (__u8 *)tcph_v;
	__be16 *flags_word = NULL;
	__be16 *csum = NULL;
	__be16 old_word = 0;
	__be16 new_word = 0;
	__u8 new_flags = 0;

	if (!tcph_v || !flow)
		return 0;
	if (flow->teardown_rst_sent)
		return 0;

	(void)cfg;
	(void)now_ns;

	flags_word = (__be16 *)(tcp + 12);
	csum = (__be16 *)(tcp + 16);
	old_word = *flags_word;
	new_flags = (__u8)((tcp[13] & 0xD0U) | 0x04U);
	tcp[13] = new_flags;
	new_word = *flags_word;
	og_csum_replace2(csum, old_word, new_word);

	flow->teardown_rst_sent = 1;
	flow->action_taken = (__u32)OG_ACT_ACTIVE_TEARDOWN;
	if (m)
		m->active_teardown_rst_injected++;
	return 1;
}

/*
 * Single mitigation-policy point (Phase 7D-1 K1), used identically
 * by tier1 and tier2 to resolve the effective OG_ACT_* action for
 * a flow from the live runtime config; callers must not re-derive
 * the TLS-port / TCP / UDP selection locally (that divergence was
 * the leak: tier1's clear-attack fast-drop and latched quarantine
 * action ignored the configured port policy, silently dropping
 * flows whose configured action is soft rate limiting, shadow or
 * pass).
 *
 * Byte-order contract: key->dst_port and
 * cfg->tls_shared_port_be are both __be16 values as-on-wire (the
 * key port is copied verbatim from the packet header; the loader
 * stores htons(port) in tls_shared_port_be), so a direct ==
 * comparison is correct -- neither side is ever host-ordered here.
 * tls_shared_port_be == 0 disables the TLS override entirely (no
 * port matches, not even dst_port 0).
 *
 * proto is the IP protocol number (key->proto == 6 is TCP;
 * OG_IPPROTO_TCP is not defined in this header, which is also
 * compiled into userspace, so the literal is used): TCP to the
 * configured TLS shared port yields cfg->tls_port_action, other
 * TCP yields cfg->tcp_mitigation_action, and UDP/other protocols
 * always yield OG_ACT_HARD_DROP. A NULL cfg or key fails closed
 * to OG_ACT_HARD_DROP rather than passing traffic unexamined.
 */
static inline __attribute__((always_inline)) __u32 og_select_action(
	const struct og_rt_config *cfg, const struct og_flow_key *key)
{
	if (!cfg || !key)
		return (__u32)OG_ACT_HARD_DROP;
	if (key->proto == 6) { /* OG_IPPROTO_TCP */
		if (cfg->tls_shared_port_be != 0 &&
		    key->dst_port == cfg->tls_shared_port_be)
			return cfg->tls_port_action;
		return cfg->tcp_mitigation_action;
	}
	return (__u32)OG_ACT_HARD_DROP;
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
 * Hash A: FNV-1a (offset basis 2166136261, prime 16777619) over
 * 32-bit words in this exact order: salt, the packed word
 * family | (proto << 8) | (pad << 16), src_ip[0..3], dst_ip[0..3],
 * and the packed word (src_port << 16) | dst_port (ports are the
 * __be16 values as stored in og_flow_key). Each word contributes
 * its four bytes from low shift to high shift, xor then multiply
 * per byte. A NULL key hashes the salt word only. This one
 * definition backs both expert assignment and CMS row A.
 */
static inline __attribute__((always_inline)) __u32 og_hash32_a(
	const struct og_flow_key *key, __u32 salt)
{
	__u32 h = 2166136261U;
	int i = 0;

	h = og_hash_mix_word(h, salt);
	if (!key)
		return h;
	h = og_hash_mix_word(h, (__u32)key->family |
				      ((__u32)key->proto << 8) |
				      ((__u32)key->pad << 16));
	for (i = 0; i < 4; i++)
		h = og_hash_mix_word(h, key->src_ip[i]);
	for (i = 0; i < 4; i++)
		h = og_hash_mix_word(h, key->dst_ip[i]);
	h = og_hash_mix_word(h,
			     ((__u32)key->src_port << 16) | (__u32)key->dst_port);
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
