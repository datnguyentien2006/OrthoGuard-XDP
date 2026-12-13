// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP Phase 7B v2 tier-1 (fast path) XDP program:
 * single-host victim ingress.
 *
 * Parses Ethernet (+ up to 2 VLAN tags), IPv4 (IHL validated,
 * historical frag_policy retained) or IPv6 (fixed 40-byte header,
 * next_header TCP/UDP only), builds the canonical client->server
 * og_flow_key (ports/addresses stored as-on-wire), and runs, in
 * this mandatory per-packet order for tracked flows:
 *   (4) window+legacy stats update -> (5) epoch rollover ->
 *   (2) quarantine expiry -> quarantine action (teardown-drop
 *   first among actions, then soft-rate-limit / hard-drop /
 *   shadow) -> (6) epoch fast-path cache with probabilistic
 *   audit -> (7) normal tier1 eval (min-pkts gate, forced tier2,
 *   bounded tree walk) or, for suspect-resident flows, tier2
 *   escalation as before. Uncertain/forced/audit flows are
 *   promoted to suspect_flow_map and handed to tier2 via one
 *   bpf_tail_call through prog_array[0] with the 18-feature
 *   vector in the per-CPU tier2_scratchpad.
 *
 * Layer-0 admission (tuple in NEITHER suspect_flow_map NOR
 * flow_table, checked first) precedes normal flow creation:
 * SYN (stateless cache or legacy), ACK-type (egress-reply
 * evidence + unsolicited-ACK policy), UDP (subnet bucket), and
 * other TCP flag combinations (legacy admit). The historical
 * admission CMS gate still applies to legacy-mode SYN creation
 * when no egress reply exists yet; Layer-0 takes precedence for
 * new flows.
 *
 * Verifier discipline: every packet dereference bounds-checked
 * against data_end; VLAN loop unrolled to at most 2 tags with
 * constant offsets; tree walk bounded by OG_TIER1_MAX_DEPTH;
 * every map lookup checked; integer arithmetic only; the
 * 328-byte flow state is never built on the stack (admission
 * copies a file-scope zero state into the map and initializes
 * the looked-up pointer in place).
 *
 * Honesty notes (project-memory Rules 3 and 9): XDP sees ingress
 * only; server->client reply accounting comes from the separate
 * TC egress program on this same host (orthoguard_egress_tc.bpf.c,
 * egress_reply_map), never from a LAN middlebox in v2. Through
 * og_loader this program attaches in generic SKB mode under
 * WSL2 / veth / NetNS; any number produced there must be labeled
 * as such, never as a native-XDP line-rate result. byte_count
 * and win_bytes count whole frames (data_end - data).
 *
 * Bank choice: tier1 evaluates against the bank pinned to the
 * flow at creation (model_gen_id), clamped to 0..1, so a hot-swap
 * never changes the model mid-flow (Rule 7).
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

/* ---- pinned maps (names/types preserved from the pre-v2 object;
 * loader pinning in A4 adapts to this final set) ---- */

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

/* Legacy LAN reply map (pre-v2 middlebox tap). Retained defined
 * for pinned-name compatibility; v2 reply accounting uses
 * egress_reply_map below and this program never reads it. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_LAN_REPLY_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_lan_reply_state);
} lan_reply_map SEC(".maps");

/* v2 server->client reply accounting, written by the TC egress
 * program on this host, read by tier1 for features 15-17 and
 * handshake RTT. Non-per-CPU HASH so __sync_fetch_and_add on
 * value pointers works from both programs. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_EGRESS_REPLY_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_egress_reply);
} egress_reply_map SEC(".maps");

/* v2 stateless SYN cache (canonical key -> SYN timestamp). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_SYN_CACHE_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_syn_cache_entry);
} syn_cache_map SEC(".maps");

/* v2 per-subnet token buckets (/24 IPv4, /48 IPv6). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_SUBNET_RL_MAX);
	__type(key, struct og_subnet_key);
	__type(value, struct og_subnet_rl);
} subnet_rl_map SEC(".maps");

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
	/* 4 MiB: burst headroom for the testbed, where no ringbuf
	 * consumer drains during verification runs (production
	 * telemetry drains continuously, Wave 4). */
	__uint(max_entries, 4194304);
} suspect_ringbuf SEC(".maps");

char _license[] SEC("license") = "GPL";

/* File-scope zero flow state for map insertion by copy, so the
 * 328-byte state never occupies the BPF stack. Its address is a
 * .bss global; bpf_map_update_elem copies sizeof(state) bytes
 * from it. (If a verifier ever rejects a .bss value pointer,
 * fall back to field-by-field stack initialization as in the
 * pre-v2 program.) */
static struct og_flow_state og_zero_flow_state;

/* Shared per-packet statistics update for flow and suspect states.
 * tcp_flags is the raw TCP flags byte, or 0 for UDP packets.
 *
 * Legacy cumulative counters (pkt_count, byte_count, min/max len,
 * small_pkt_cnt <= 100, syn/ack/psh/fin/rst cumulative, legacy
 * min/max/sum IAT) are maintained exactly as before this redesign.
 *
 * v2 window counters: on the first packet of a flow (win_pkts==0)
 * seed win_start_ns/min/max/ewma_pkt_len; otherwise blend
 * ewma_pkt_len via og_ewma_u32 and update win min/max. win_bytes,
 * win_small_pkt_cnt, win_pkts, win_psh_cnt and win_ack_cnt always
 * advance. Window IAT: ewma_iat_us is seeded with the flow's
 * first IAT sample (second packet overall) and blended thereafter;
 * per-window win_min/max_iat_us seed on the window's second packet
 * (win_pkts==1 before increment, which rollover also resets to 1)
 * and update thereafter. last_pkt_ns is stamped last. */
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

/* Two-row count-min style admission estimate over rotating banks
 * (Phase 4.5A), unchanged: increment row A at hash_a(key) % buckets
 * and row B at buckets + hash_b(key) % buckets, each capped at
 * OG_CMS_CAP, return the smaller bucket value. A missing bucket
 * (unreachable for ARRAY) fails open with the largest __u32. */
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

/* Per-subnet token-bucket consume shared by the Layer-0 SYN and
 * UDP paths. Returns 1 when one token was consumed (admitted),
 * 0 when the bucket is empty (throttled). A missing bucket is
 * created full (tokens = subnet_rl_burst, last_ns = now) using
 * NO_EXIST so a racing creator never loses its refill, then
 * re-looked-up; if it is still missing the call fails open (1)
 * so a map failure never blackholes a subnet. Callers count and
 * enforce the 0 case.
 *
 * Byte order: packet address bytes b0 b1 b2 b3 sit in memory in
 * network order; the __u32 word stored in og_flow_key.src_ip[0]
 * was loaded from those bytes, so on the little-endian x86-64
 * BPF target its numeric value is b0 | b1<<8 | b2<<16 | b3<<24.
 * A /24 keeps b0,b1,b2, i.e. mask 0x00FFFFFF on that word. For
 * IPv6 /48: the first word is kept whole and the second word is
 * masked to its low 16 bits (bytes 4,5 in LE load), 0x0000FFFF.
 * This assumes the LE load above (Makefile -D__TARGET_ARCH_x86). */
static __always_inline __u32 og_subnet_consume(
	const struct og_flow_key *key, const struct og_rt_config *cfg,
	__u64 now_ns)
{
	struct og_subnet_key sk;
	struct og_subnet_rl *bucket;
	struct og_subnet_rl init_bucket;
	int i;

	for (i = 0; i < 4; i++)
		sk.prefix[i] = 0;
	sk.pad = 0;
	if (key->family == OG_AF_INET6) {
		sk.family = OG_AF_INET6;
		sk.prefix_len = 48;
		sk.prefix[0] = key->src_ip[0];
		sk.prefix[1] = key->src_ip[1] & 0x0000FFFFU;
	} else {
		sk.family = OG_AF_INET;
		sk.prefix_len = 24;
		sk.prefix[0] = key->src_ip[0] & 0x00FFFFFFU;
	}

	bucket = bpf_map_lookup_elem(&subnet_rl_map, &sk);
	if (!bucket) {
		init_bucket.last_ns = now_ns;
		init_bucket.tokens = cfg->subnet_rl_burst;
		init_bucket.pad = 0;
		bpf_map_update_elem(&subnet_rl_map, &sk, &init_bucket,
				    BPF_NOEXIST);
		bucket = bpf_map_lookup_elem(&subnet_rl_map, &sk);
		if (!bucket)
			return 1;
	}

	og_tb_refill(&bucket->last_ns, &bucket->tokens,
		     cfg->subnet_rl_rate, cfg->subnet_rl_burst, now_ns);
	if (bucket->tokens == 0)
		return 0;
	bucket->tokens--;
	return 1;
}

/* Create a fresh flow_table entry (best-effort NO_EXIST insert of
 * the zero state, then in-place initialization of the looked-up
 * pointer) and return its pointer, or NULL if the entry cannot be
 * obtained. Initialization is idempotent under a two-CPU creation
 * race (expert/bank are pure functions of key+config; base/RTT
 * snapshots may differ by at most the packets racing the insert).
 * epoch_id starts 0, win_start_ns = now (the window update that
 * follows re-seeds it identically), soft bucket starts empty with
 * last_ns 0 (first refill saturates to burst by og_tb_refill). */
static __always_inline struct og_flow_state *og_admit_flow(
	const struct og_flow_key *key, const struct og_rt_config *cfg,
	__u64 base_srv_pkts, __u64 base_srv_bytes, __u64 handshake_rtt_us,
	__u64 now_ns)
{
	struct og_flow_state *st;

	bpf_map_update_elem(&flow_table, key, &og_zero_flow_state,
			    BPF_NOEXIST);
	st = bpf_map_lookup_elem(&flow_table, key);
	if (!st)
		return NULL;

	if (st->pkt_count == 0 && st->win_pkts == 0) {
		st->expert_id = og_expert_id(key, cfg->epoch_salt);
		st->model_gen_id = cfg->active_bank_idx;
		st->tier_state = OG_TIER_STATE_FLOW;
		st->epoch_id = 0;
		st->fast_pass_cached_epoch = 0;
		st->win_start_ns = now_ns;
		st->base_srv_pkts = base_srv_pkts;
		st->base_srv_bytes = base_srv_bytes;
		st->handshake_rtt_us = handshake_rtt_us;
	}
	return st;
}

/* Fill the per-CPU scratchpad through its map pointer (no stack copy
 * of the 224-byte context) and tail-call tier2. tier1_escalate_t2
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

/* Phase 4A live-horizon snapshot capture, unchanged: when
 * enforce_mode==0 and capture_horizons_mode==1 and pkt_count is a
 * horizon in {min_pkts_to_eval, 6, 8, 12, 20}, reserve one
 * og_suspect_event and submit it. Callers pass the already-computed
 * feature vector (og_compute_features18 with the v2 egress_reply
 * lookup when bidirectional_mode==1) and the clamped bank. Capture
 * bypasses the ringbuf cooldown/token bucket entirely. A NULL
 * reserve skips silently. Emission never affects the verdict. */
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
	__u32 l2_len = (__u32)sizeof(struct eth_hdr);
	__u8 ip_proto = 0;
	__u32 pkt_saddr_words[4];
	__u32 pkt_daddr_words[4];
	struct og_flow_key key;
	struct og_flow_state *st = NULL;
	struct og_flow_state *suspect_st;
	struct og_egress_reply *egress_st = NULL;
	__u64 ts;
	__u64 pkt_len;
	__be16 src_port = 0;
	__be16 dst_port = 0;
	__u8 tcp_flags = 0;
	__u8 is_tcp = 0;
	__u8 is_v6 = 0;
	__u32 is_suspect = 0;
	__u32 audit_escalate = 0;
	int wi;

	if (met)
		met->rx_pkts++;

	if (!cfg)
		return XDP_PASS;

	for (wi = 0; wi < 4; wi++) {
		pkt_saddr_words[wi] = 0;
		pkt_daddr_words[wi] = 0;
	}

	/* Ethernet + up to 2 VLAN tags, constant offsets only:
	 * tag 1 etherType at 12, next etherType at 16, L3 at 18;
	 * tag 2 etherType at 20, L3 at 22. A third tag or any
	 * truncation bypasses (PASS + bypass_pkts). vlan_pkts counts
	 * a packet once when at least one tag was seen. */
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
			/* Fragment policy, retained exactly: count every
			 * fragment first; policy 2 drops all, policy 1
			 * drops non-initial, policy 0 bypasses
			 * non-initial and lets initial (offset 0, MF)
			 * fragments fall through to L4 parsing. */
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

			/* Historical single-host filter, IPv4 only (no
			 * IPv6 victim field exists in og_rt_config). */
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
			is_tcp = 1;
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

	/* Canonical client->server key, as-on-wire ports/addresses. */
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

	/* Tracked? Suspect-resident first (today's Step A precedence),
	 * then flow_table. Layer-0 below runs only when neither hits. */
	suspect_st = bpf_map_lookup_elem(&suspect_flow_map, &key);
	if (suspect_st) {
		st = suspect_st;
		is_suspect = 1;
		if (met)
			met->suspect_hits++;
	} else {
		st = bpf_map_lookup_elem(&flow_table, &key);
	}

	if (!st) {
		__u64 admit_rtt_us = 0;
		__u64 base_pkts = 0;
		__u64 base_bytes = 0;
		struct og_egress_reply *eg =
			bpf_map_lookup_elem(&egress_reply_map, &key);

		/* ---- Layer-0 admission for untracked tuples ---- */
		if (is_tcp && (tcp_flags & OG_TCP_SYN) &&
		    !(tcp_flags & OG_TCP_ACK)) {
			/* SYN, no ACK: subnet bucket first. */
			if (!og_subnet_consume(&key, cfg, ts)) {
				if (met)
					met->subnet_rl_dropped++;
				return cfg->enforce_mode == 1 ? XDP_DROP :
							       XDP_PASS;
			}
			if (cfg->syn_admission_mode == 1) {
				struct og_syn_cache_entry se;

				se.syn_ts_ns = ts;
				se.pad = 0;
				bpf_map_update_elem(&syn_cache_map, &key,
						    &se, BPF_ANY);
				if (met)
					met->syn_stateless_passed++;
				return XDP_PASS;
			}
			/* syn_admission_mode==0: legacy fall-through to
			 * CMS gate + normal creation below. The subnet
			 * token stays consumed. */
		} else if (is_tcp && (tcp_flags & OG_TCP_ACK) &&
			   !(tcp_flags & OG_TCP_SYN)) {
			/* ACK-type, untracked: require egress-reply
			 * evidence when the policy demands it. */
			if (!eg && cfg->unsolicited_ack_policy == 1) {
				if (met)
					met->unsolicited_ack_filtered++;
				return cfg->enforce_mode == 1 ? XDP_DROP :
							       XDP_PASS;
			}
			if (eg) {
				struct og_syn_cache_entry *sce =
					bpf_map_lookup_elem(&syn_cache_map,
							    &key);

				if (sce && eg->first_reply_ns >
						   sce->syn_ts_ns)
					admit_rtt_us =
						(eg->first_reply_ns -
						 sce->syn_ts_ns) /
						1000;
			}
		} else if (ip_proto == OG_IPPROTO_UDP) {
			if (!og_subnet_consume(&key, cfg, ts)) {
				if (met)
					met->subnet_rl_dropped++;
				return cfg->enforce_mode == 1 ? XDP_DROP :
							       XDP_PASS;
			}
			/* Stateless-first-packet UDP admission (mode 1):
			 * cache the tuple and PASS without allocating;
			 * a repeat packet of the same tuple admits below.
			 * Random-tuple UDP floods therefore create ~0 flows. */
			if (cfg->syn_admission_mode == 1 &&
			    !bpf_map_lookup_elem(&syn_cache_map, &key)) {
				struct og_syn_cache_entry se;

				se.syn_ts_ns = ts;
				se.pad = 0;
				bpf_map_update_elem(&syn_cache_map, &key,
						    &se, BPF_ANY);
				if (met)
					met->syn_stateless_passed++;
				return XDP_PASS;
			}
		} else {
			/* Other TCP flag combinations (FIN/RST/bare/SYN+FIN
			 * etc.): admit normally, legacy behaviour. */
		}

		if (eg) {
			base_pkts = eg->srv_pkts;
			base_bytes = eg->srv_bytes;
		}

		/* Historical CMS admission gate, legacy SYN creation
		 * only: applies when threshold > 1 and the victim has
		 * not replied yet (no egress entry). Layer-0 above
		 * has already handled stateless-SYN mode. */
		if (cfg->admission_threshold > 1 && is_tcp &&
		    (tcp_flags & OG_TCP_SYN) && !(tcp_flags & OG_TCP_ACK) &&
		    !eg) {
			__u32 est = og_cms_estimate(&key, cfg->epoch_salt,
						    cfg->cms_bank_idx);

			if (est < cfg->admission_threshold) {
				if (met)
					met->admission_syn_filtered++;
				return XDP_PASS;
			}
		}

		st = og_admit_flow(&key, cfg, base_pkts, base_bytes,
				   admit_rtt_us, ts);
		if (!st)
			return XDP_PASS;
		if (met) {
			met->flow_creates++;
			met->admission_admitted++;
		}
	}

	/* ---- Tracked-flow processing, mandatory order ----
	 * (4) window update -> (5) epoch rollover -> (2) quarantine
	 * expiry -> quarantine action -> (6) fast-path cache ->
	 * (7) eval. Newly admitted flows join here so the first
	 * packet is never skipped by accounting. */

	/* (4) window + legacy stats update. */
	og_update_flow_stats(st, pkt_len, ts, tcp_flags);

	/* (5) epoch rollover past the window width: bump epoch,
	 * re-base server counters from the egress entry (0 when
	 * absent), reset window counters to just this packet.
	 * EWMA and handshake RTT are retained; the cached fast-pass
	 * epoch is cleared explicitly. */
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

	/* (2) quarantine expiry. */
	if (st->quarantine_until_ns && ts >= st->quarantine_until_ns) {
		st->ever_flagged = 0;
		st->tier_state = 0;
		st->teardown_rst_sent = 0;
		st->quarantine_until_ns = 0;
		st->action_taken = 0;
		if (met)
			met->quarantine_expired++;
	}

	/* Quarantine action enforcement (still ever_flagged after
	 * expiry handling). Teardown-drop is evaluated first among
	 * the actions. action_taken==0 (unset, e.g. legacy tier1
	 * clear-attack latch) resolves to HARD_DROP, the historical
	 * enforce-mode drop. SHADOW falls through to eval. Soft
	 * limit: a token buys an immediate PASS without eval (the
	 * window update above already ran, keeping features fresh);
	 * exhaustion counts soft_rl_throttled and drops in enforce
	 * mode, passes (counted) in observe mode. A teardown action
	 * with no RST sent yet injects one in place into this TCP
	 * packet (pointer re-derived, first 20 bytes re-checked) and
	 * passes the modified packet so the RST actually leaves;
	 * later packets drop at the teardown-drop check above.
	 * UDP cannot carry an injected RST and drops. */
	if (st->ever_flagged) {
		__u32 act = st->action_taken;

		/* Phase 7D-1 (K1): for TCP flows to the configured TLS
		 * shared port, the CURRENT configured tls_port_action
		 * overrides the latched action_taken (which may predate
		 * the config, e.g. a hard-drop/teardown latched before
		 * the TLS port policy was set). og_select_action applies
		 * the same byte-ordered compare. Soft-bucket fields
		 * (soft_rl_*) are untouched: a SOFT override simply runs
		 * the bucket branch below and never retroactively RSTs,
		 * even if teardown_rst_sent latched under the old policy.
		 * Non-TLS flows keep the latched action exactly
		 * (including the 0 -> hard-drop resolution further down). */
		if (is_tcp && cfg->tls_shared_port_be != 0 &&
		    key.dst_port == cfg->tls_shared_port_be)
			act = og_select_action(cfg, &key);

		if (act == OG_ACT_ACTIVE_TEARDOWN && st->teardown_rst_sent)
			return XDP_DROP;

		if (act == OG_ACT_ACTIVE_TEARDOWN) {
			/* Re-derive the TCP pointer with a fresh bounds
			 * check (first 20 bytes) rather than relying on
			 * packet-pointer tracking across the flow code. */
			void *tcp_now = (void *)data + l2_len + ihl;

			if (is_tcp && tcp_now + 20 <= data_end) {
				og_inject_tcp_rst_inplace(tcp_now, st, cfg,
							  met, ts);
				if (!st->quarantine_until_ns)
					st->quarantine_until_ns =
						ts + cfg->quarantine_ttl_ns;
				return XDP_PASS;
			}
			return XDP_DROP;
		}

		if (act == OG_ACT_SOFT_RATE_LIMIT) {
			__u32 tok = og_tb_refill(&st->soft_rl_last_ns,
						 &st->soft_rl_tokens,
						 cfg->soft_rl_pps,
						 cfg->soft_rl_burst, ts);

			if (tok > 0) {
				st->soft_rl_tokens--;
				return XDP_PASS;
			}
			if (met)
				met->soft_rl_throttled++;
			return cfg->enforce_mode == 1 ? XDP_DROP : XDP_PASS;
		}

		if (act == OG_ACT_SHADOW_ALERT) {
			/* fall through to eval normally */
		} else if (cfg->enforce_mode == 1) {
			/* HARD_DROP (1), unset/PASS (0), unknown: legacy */
			return XDP_DROP;
		}
		/* observe-mode HARD_DROP: fall through to eval/tier2 */
	}

	/* (6) epoch fast-path cache. Valid iff the cached epoch
	 * equals the flow epoch AND epoch > 0: epoch 0 is every new
	 * flow's initial epoch, so an unguarded equality would
	 * false-hit all first-epoch flows. Consequence: no flow
	 * can cache-hit during its first epoch; caching starts
	 * after the first rollover (documented v2 behaviour).
	 * Audit: mask==0 disables auditing (cache always hits);
	 * otherwise an (h & mask)==0 draw (probability 1/(mask+1))
	 * escalates to tier2 as an audited uncertain packet. */
	if (st->epoch_id > 0 &&
	    st->fast_pass_cached_epoch == st->epoch_id) {
		__u32 mask = cfg->fast_path_audit_mask;

		if (mask == 0) {
			if (met) {
				met->fast_path_cache_hits++;
				met->tier1_fast_pass++;
			}
			return XDP_PASS;
		}
		{
			__u32 h = og_hash32_a(&key, cfg->epoch_salt) ^
				  (__u32)(ts >> 8) ^ (__u32)st->win_pkts;

			if ((h & mask) == 0) {
				if (met)
					met->probabilistic_audits++;
				audit_escalate = 1;
			} else {
				if (met) {
					met->fast_path_cache_hits++;
					met->tier1_fast_pass++;
				}
				return XDP_PASS;
			}
		}
	}

	/* (7) eval section. Features first (shared by capture, the
	 * audit/suspect escalations and tier1 eval). Egress lookup
	 * when bidirectional features are on or the handshake RTT
	 * is still unset; if a SYN+ACK reply was latched by the TC
	 * egress program and the stateless SYN cache has the SYN
	 * timestamp, derive handshake_rtt_us now (first observation
	 * only). Flows admitted by the ACK Layer-0 path already got
	 * their RTT at admission and skip this. */
	{
		__s64 feat[18];
		__u32 latched_before = st->ever_flagged ? 1 : 0;
		__u32 bank = st->model_gen_id;
		__u8 decision = (__u8)OG_LEAF_UNCERTAIN_ESCALATE;
		__u32 node_idx = 0;
		int visit;

		if (bank > 1)
			bank = 1;

		if (cfg->bidirectional_mode == 1 || st->handshake_rtt_us == 0)
			egress_st = bpf_map_lookup_elem(&egress_reply_map,
							&key);
		if (egress_st && st->handshake_rtt_us == 0 &&
		    egress_st->syn_ack_seen) {
			struct og_syn_cache_entry *sce =
				bpf_map_lookup_elem(&syn_cache_map, &key);

			if (sce && egress_st->first_reply_ns > sce->syn_ts_ns)
				st->handshake_rtt_us =
					(egress_st->first_reply_ns -
					 sce->syn_ts_ns) /
					1000;
		}
		if (cfg->bidirectional_mode != 1)
			egress_st = NULL;

		og_compute_features18(st, egress_st, cfg->bidirectional_mode,
				      feat);
		og_capture_horizon_if_needed(cfg, &key, st, feat, bank, ts);

		/* Probabilistic-audit escalation (fast-path cache
		 * draw): like the uncertain path. Suspect-resident
		 * flows already live in the suspect map. */
		if (audit_escalate) {
			if (!is_suspect) {
				st->tier_state =
					OG_TIER_STATE_SUSPECT_ESCALATED;
				if (bpf_map_update_elem(&suspect_flow_map,
							&key, st,
							BPF_ANY) == 0 &&
				    met)
					met->suspect_promotions++;
			}
			return og_escalate_to_tier2(
				ctx, met, &key, feat, st, bank,
				is_suspect ? OG_TIER1_REASON_NONE :
					     OG_TIER1_REASON_UNCERTAIN,
				pkt_len, ts, is_suspect);
		}

		/* Suspect-resident flows skip tier1 tree eval and go
		 * straight to tier2, exactly as before this redesign
		 * (their quarantine handling already happened above;
		 * observe-mode flagged suspects reach tier2 here). */
		if (is_suspect) {
			return og_escalate_to_tier2(ctx, met, &key, feat, st,
						    bank,
						    OG_TIER1_REASON_NONE,
						    pkt_len, ts, 1);
		}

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
			st->fast_pass_cached_epoch = st->epoch_id;
			if (met)
				met->tier1_fast_pass++;
			return XDP_PASS;
		}

		if (decision == OG_LEAF_CLEAR_ATTACK) {
			__u32 eff_act = og_select_action(cfg, &key);

			/* Phase 7D-1 (K1): resolve the CURRENT configured
			 * action before latching/fast-dropping. ACTIVE and
			 * HARD_DROP keep the historical behaviour below
			 * (latch ever_flagged + promote + fast-drop in
			 * enforce mode; for ACTIVE the drop is a fast-drop,
			 * not an in-path RST -- the quarantine branch emits
			 * the RST on a later packet). SOFT_RATE_LIMIT must
			 * NOT latch ever_flagged or fast-drop here -- that
			 * was teardown-equivalent for TLS-port flows
			 * configured soft -- so escalate uncertain to tier2,
			 * which applies the per-flow soft bucket. SHADOW/PASS
			 * likewise escalate (tier2 shadow/passthrough passes
			 * the packet). Unknown values fail closed via the
			 * latched fast-drop path below. */
			if (eff_act == (__u32)OG_ACT_SOFT_RATE_LIMIT ||
			    eff_act == (__u32)OG_ACT_SHADOW_ALERT ||
			    eff_act == (__u32)OG_ACT_PASS) {
				st->tier_state =
					OG_TIER_STATE_SUSPECT_ESCALATED;
				if (bpf_map_update_elem(&suspect_flow_map, &key, st,
							BPF_ANY) == 0 &&
				    met)
					met->suspect_promotions++;
				return og_escalate_to_tier2(ctx, met, &key, feat, st, bank,
							    OG_TIER1_REASON_UNCERTAIN,
							    pkt_len, ts, 0);
			}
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