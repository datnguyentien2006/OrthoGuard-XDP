/*
 * OrthoGuard-XDP v2 shared ABI contract (ABI v2).
 *
 * SINGLE SOURCE OF TRUTH for the 30-feature integer contract compiled
 * identically by:
 *   - gcc -std=c11  (userspace extractor, Google Colab / WSL2, zero deps)
 *   - clang -target bpf (Linux kernel eBPF verifier, WSL2 kernel 6.18)
 *
 * Forking policy: #ifdef __BPF__ is allowed ONLY for fixed-width type
 * aliases and inline attributes. Feature math is NEVER forked.
 *
 * All structs are fixed-width and padding-explicit so the userspace and
 * BPF compilations share one byte layout.
 */
#ifndef OG_ABI_V2_H
#define OG_ABI_V2_H

#define OG_V2_ABI_VERSION 2
#define OG_V2_NUM_FEATURES 30
#define OG_V2_FEAT_PAD 32
#define OG_V2_TIER05_NUM_FEATURES 10

/* v1-preserved window constants (data_plane/og_common.h). */
#define OG_V2_WINDOW_PKTS 32
#define OG_V2_SMALL_PKT_MAX_BYTES 100
#define OG_V2_MIN_PKTS_EVAL 6
#define OG_V2_MAX_PKT_INSPECT 512
#define OG_V2_DNS_MAX_INSPECT 64
#define OG_V2_SRC_DPORT_BITS 64

#ifdef __BPF__
#include <linux/types.h>
typedef __u8 og_u8;
typedef __u16 og_u16;
typedef __u32 og_u32;
typedef __u64 og_u64;
typedef __s8 og_s8;
typedef __s16 og_s16;
typedef __s32 og_s32;
typedef __s64 og_s64;
#define OG_V2_INLINE static __attribute__((always_inline)) inline
#else
#include <stdint.h>
#include <stddef.h>
typedef uint8_t og_u8;
typedef uint16_t og_u16;
typedef uint32_t og_u32;
typedef uint64_t og_u64;
typedef int8_t og_s8;
typedef int16_t og_s16;
typedef int32_t og_s32;
typedef int64_t og_s64;
#define OG_V2_INLINE static inline
#endif

/* Feature index enum (canonical order; never renumber). */
enum og_v2_feature_id {
	OG_F_WIN_BYTES = 0,
	OG_F_EWMA_PKT_LEN = 1,
	OG_F_WIN_MIN_PKT_LEN = 2,
	OG_F_WIN_MAX_PKT_LEN = 3,
	OG_F_WIN_PKT_LEN_SPAN = 4,
	OG_F_WIN_SMALL_PKT_CNT = 5,
	OG_F_WIN_PKTS = 6,
	OG_F_WIN_DURATION_US = 7,
	OG_F_EWMA_IAT_US = 8,
	OG_F_WIN_MIN_IAT_US = 9,
	OG_F_WIN_MAX_IAT_US = 10,
	OG_F_WIN_IAT_SPAN_US = 11,
	OG_F_HANDSHAKE_RTT_US = 12,
	OG_F_WIN_PSH_CNT = 13,
	OG_F_WIN_ACK_CNT = 14,
	OG_F_WIN_SRV_PKTS = 15,
	OG_F_WIN_SRV_BYTES = 16,
	OG_F_WIN_ASYM_RATIO_X100 = 17,
	OG_F_EARLY_PKT1_PAYLOAD = 18,
	OG_F_EARLY_PKT2_PAYLOAD = 19,
	OG_F_EARLY_PKT3_PAYLOAD = 20,
	OG_F_TLS_CH_SNI_LEN = 21,
	OG_F_TLS_CH_CIPHER_CNT = 22,
	OG_F_DNS_QNAME_LEN = 23,
	OG_F_DNS_QNAME_ENTROPY_X100 = 24,
	OG_F_WIN_CTRL_FLAG_CNT = 25,
	OG_F_SRC_FLOW_RATE_1S = 26,
	OG_F_SRC_DPORT_FANOUT_1S = 27,
	OG_F_FLOW_CUM_CLIENT_BYTES = 28,
	OG_F_FLOW_CUM_UP_DOWN_X100 = 29,
};

/* Snapshot stages. */
enum og_v2_stage {
	OG_STAGE_NONE = 0,
	OG_STAGE_EARLY_PKT1 = 1,
	OG_STAGE_EARLY_PKT3 = 2,
	OG_STAGE_WINDOW_FIRST = 3,
	OG_STAGE_WINDOW_PERIODIC = 4,
};

#define OG_V2_STAGE_BIT_EARLY_PKT1 0x01u
#define OG_V2_STAGE_BIT_EARLY_PKT3 0x02u
#define OG_V2_STAGE_BIT_WINDOW_FIRST 0x04u
#define OG_V2_STAGE_BIT_WINDOW_PERIODIC 0x08u

/* One endpoint of a flow: IPv4/IPv6-ready (IPv4 in word 0). */
struct og_v2_endpoint {
	og_u32 ip[4];
	og_u16 port;
	og_u16 pad;
};

/*
 * Direction-independent canonical flow key: endpoints sorted
 * deterministically (og_v2_flow_key_build).  client/server direction
 * lives in og_v2_flow_state.client_is_a, never in the key.
 */
struct og_v2_flow_key {
	struct og_v2_endpoint a;
	struct og_v2_endpoint b;
	og_u8 proto;
	og_u8 af;
	og_u16 pad;
};

/* Cross-flow per-source 1-second sliding window state. */
struct og_v2_src_state {
	og_u64 epoch_sec;
	og_u32 new_flows_1s;
	og_u32 pad;
	og_u64 dport_bitmap;
};

/* Cleartext protocol metadata cached per flow. */
struct og_v2_tls_meta {
	og_u16 sni_len;
	og_u16 cipher_cnt;
};

struct og_v2_dns_meta {
	og_u16 qname_len;
	og_u16 entropy_x100;
};

/*
 * Per-flow state. Client-to-server packets drive the v1 sliding
 * window; server-to-client packets update only server counters.
 * Lifetime cumulative byte counters are never reset by window
 * rollover.
 */
struct og_v2_flow_state {
	og_u64 flow_id;
	og_u64 first_ts_ns;
	og_u64 last_seen_ns;
	og_u64 total_pkts;
	og_u64 client_pkts;
	og_u64 cum_client_bytes;
	og_u64 cum_srv_bytes;
	og_u8 client_is_a;
	og_u8 stage_emitted;
	og_u8 proto;
	og_u8 af;
	og_u16 pad0;
	og_u16 pad1;
	/* TCP handshake RTT. */
	og_u64 syn_ts_ns;
	og_u64 synack_ts_ns;
	og_u64 handshake_rtt_us;
	/* v1 sliding window (client->server). */
	og_u64 win_bytes;
	og_u64 win_min_pkt_len;
	og_u64 win_max_pkt_len;
	og_u64 win_small_pkt_cnt;
	og_u64 win_pkts;
	og_u64 win_start_ns;
	og_u64 ewma_pkt_len;
	og_u64 ewma_iat_us;
	og_u64 win_min_iat_us;
	og_u64 win_max_iat_us;
	og_u64 win_psh_cnt;
	og_u64 win_ack_cnt;
	og_u64 win_ctrl_cnt;
	og_u64 win_srv_pkts;
	og_u64 win_srv_bytes;
	og_u64 last_pkt_ns;
	/* Early client->server payload lengths. */
	og_u32 early_len[3];
	/* Cleartext protocol metadata. */
	og_u16 tls_sni_len;
	og_u16 tls_cipher_cnt;
	og_u16 dns_qname_len;
	og_u16 dns_entropy_x100;
};

/* Fixed-size feature vector: 32 x int32 = 128 bytes = 2 cache lines. */
struct og_v2_feature_vec {
	og_s32 f[OG_V2_FEAT_PAD];
};

#ifndef __BPF__
_Static_assert(sizeof(struct og_v2_feature_vec) == 128,
	       "og_v2_feature_vec must be 32 int32 (128 bytes)");
_Static_assert(OG_V2_NUM_FEATURES == 30, "30 features in ABI v2");
_Static_assert(OG_V2_TIER05_NUM_FEATURES == 10, "Tier-0.5 has 10 features");

__attribute__((unused))
static const char *const OG_V2_FEATURE_NAMES[OG_V2_NUM_FEATURES] = {
	"win_bytes", "ewma_pkt_len", "win_min_pkt_len", "win_max_pkt_len",
	"win_pkt_len_span", "win_small_pkt_cnt", "win_pkts",
	"win_duration_us", "ewma_iat_us", "win_min_iat_us",
	"win_max_iat_us", "win_iat_span_us", "handshake_rtt_us",
	"win_psh_cnt", "win_ack_cnt", "win_srv_pkts", "win_srv_bytes",
	"win_asym_ratio_x100", "early_pkt1_payload", "early_pkt2_payload",
	"early_pkt3_payload", "tls_ch_sni_len", "tls_ch_cipher_cnt",
	"dns_qname_len", "dns_qname_entropy_x100", "win_ctrl_flag_cnt",
	"src_flow_rate_1s", "src_dport_fanout_1s",
	"flow_cum_client_bytes", "flow_cum_up_down_x100",
};

__attribute__((unused))
static const int OG_V2_TIER05_INDICES[OG_V2_TIER05_NUM_FEATURES] = {
	18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
};
#endif /* !__BPF__ */

OG_V2_INLINE int og_v2_ep_cmp(const struct og_v2_endpoint *x,
			      const struct og_v2_endpoint *y)
{
	int i;

	for (i = 0; i < 4; i++) {
		if (x->ip[i] != y->ip[i])
			return x->ip[i] < y->ip[i] ? -1 : 1;
	}
	if (x->port != y->port)
		return x->port < y->port ? -1 : 1;
	return 0;
}

/*
 * Build the canonical key: endpoint a = min(x,y), b = max(x,y).
 * Returns 1 when x is endpoint a (client side), 0 otherwise.
 */
OG_V2_INLINE int og_v2_flow_key_build(struct og_v2_flow_key *k,
				     const struct og_v2_endpoint *x,
				     const struct og_v2_endpoint *y,
				     og_u8 proto, og_u8 af)
{
	int i;
	int x_is_a = og_v2_ep_cmp(x, y) <= 0;
	const struct og_v2_endpoint *lo = x_is_a ? x : y;
	const struct og_v2_endpoint *hi = x_is_a ? y : x;

	for (i = 0; i < 4; i++) {
		k->a.ip[i] = lo->ip[i];
		k->b.ip[i] = hi->ip[i];
	}
	k->a.port = lo->port;
	k->a.pad = 0;
	k->b.port = hi->port;
	k->b.pad = 0;
	k->proto = proto;
	k->af = af;
	k->pad = 0;
	return x_is_a;
}

#endif /* OG_ABI_V2_H */
