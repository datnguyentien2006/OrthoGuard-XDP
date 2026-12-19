/*
 * OrthoGuard-XDP v2 feature math: 30 pure-integer features.
 *
 * Compiled identically by gcc (userspace, Colab/WSL2) and clang
 * -target bpf (kernel verifier). No floats, no payload-disassembly
 * beyond cleartext TLS ClientHello / DNS QNAME parsers, no raw
 * IP/port/TTL features (dataset-shortcut leakage is forbidden).
 *
 * Group A (0..17) preserves the v1 sliding-window semantics exactly
 * (data_plane/og_common.h og_compute_features18 / og_update_flow_stats,
 * control_plane/pcap_v2_extractor.py):
 *   - window: 32 client->server packets, rollover when win_pkts > 32
 *     (the 33rd packet resets the window to itself)
 *   - EWMA: ewma' = (3*ewma + cur) >> 2, first sample seeded directly
 *   - small packet: pkt_len <= 100
 *   - asym ratio: win_pkts*100 / (win_srv_pkts+1)
 *   - duration: (last_pkt_ns - win_start_ns)/1000 when both valid
 * Group B/C add early-packet, cleartext-protocol, cross-flow and
 * lifetime-cumulative features with explicit clamps.
 */
#ifndef OG_FEATURES_V2_H
#define OG_FEATURES_V2_H

#include "og_abi_v2.h"

#define OG_V2_DNS_ALPHABET 40
#define OG_V2_INT32_MAX 2147483647LL
#define OG_V2_U64_MAX 18446744073709551615ULL
#define OG_V2_UP_DOWN_MAX 1000000ULL

/*
 * Opaque barrier: keeps a compiler-provable clamp visible to the eBPF
 * verifier, which tracks ranges less precisely across inlined branches.
 * Emits no instructions; no semantic effect.
 */
#define OG_V2_OPAQUE(x) __asm__ __volatile__("" : "+r"(x))

OG_V2_INLINE og_s32 og_v2_clamp_s32(og_s64 v)
{
	if (v < 0)
		return 0;
	if (v > OG_V2_INT32_MAX)
		return (og_s32)OG_V2_INT32_MAX;
	return (og_s32)v;
}

/* v1 og_ewma_u32: (3*ewma + cur) >> 2 with a u64 intermediate. */
OG_V2_INLINE og_u32 og_v2_ewma_u32(og_u32 ewma, og_u32 cur)
{
	og_u64 v = (og_u64)ewma * 3ULL + (og_u64)cur;

	return (og_u32)(v >> 2);
}

/* 256*log2(k), k=0..64, generated as floor(256*log2(k)+0.5). */
__attribute__((unused))
static const og_u16 OG_LOG2_X256[65] = {
	0, 0, 256, 406, 512, 594, 662, 719, 768, 812, 850, 886, 918,
	947, 975, 1000, 1024, 1046, 1068, 1087, 1106, 1124, 1142, 1158, 1174, 1189,
	1203, 1217, 1231, 1244, 1256, 1268, 1280, 1291, 1302, 1313, 1324, 1334, 1343,
	1353, 1362, 1372, 1380, 1389, 1398, 1406, 1414, 1422, 1430, 1437, 1445, 1452,
	1459, 1466, 1473, 1480, 1487, 1493, 1500, 1506, 1512, 1518, 1524, 1530, 1536,
};

/* Branchless SWAR popcount64 (no hardware popcnt requirement). */
OG_V2_INLINE og_u32 og_v2_swar_popcount64(og_u64 x)
{
	x = x - ((x >> 1) & 0x5555555555555555ULL);
	x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
	x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
	return (og_u32)((x * 0x0101010101010101ULL) >> 56);
}

/* Map a QNAME byte into the 40-bucket canonical alphabet. */
OG_V2_INLINE og_u32 og_v2_dns_bucket(og_u8 c)
{
	if (c >= (og_u8)'a' && c <= (og_u8)'z')
		return (og_u32)(c - (og_u8)'a');
	if (c >= (og_u8)'A' && c <= (og_u8)'Z')
		return (og_u32)(c - (og_u8)'A');
	if (c >= (og_u8)'0' && c <= (og_u8)'9')
		return 26u + (og_u32)(c - (og_u8)'0');
	if (c == (og_u8)'-')
		return 36;
	if (c == (og_u8)'.')
		return 37;
	if (c == (og_u8)'_')
		return 38;
	return 39;
}

/* Integer Shannon entropy x100 from a 40-bucket histogram (n <= 64). */
OG_V2_INLINE og_s32 og_v2_entropy_hist(const og_u8 cnt[OG_V2_DNS_ALPHABET],
				      og_u32 n)
{
	og_u32 sum = 0;
	og_u32 q;
	og_u32 h;
	og_u32 i;

	if (n == 0)
		return 0;
	if (n > 64)
		n = 64;
	for (i = 0; i < OG_V2_DNS_ALPHABET; i++) {
		og_u32 c = (og_u32)cnt[i];

		if (c > 64)
			c = 64; /* verifier bound: cnt sums to n <= 64 */
		if (c)
			sum += c * (og_u32)OG_LOG2_X256[c];
	}
	q = sum / n;
	if (q >= (og_u32)OG_LOG2_X256[n])
		return 0;
	h = (og_u32)OG_LOG2_X256[n] - q;
	return (og_s32)((h * 100u) >> 8);
}

/* Entropy over a raw QNAME byte string (labels joined by '.'). */
OG_V2_INLINE og_s32 og_v2_dns_entropy_x100(const og_u8 *qname, og_u32 len)
{
	og_u8 cnt[OG_V2_DNS_ALPHABET];
	og_u32 i;
	og_u32 n = len > OG_V2_DNS_MAX_INSPECT ? OG_V2_DNS_MAX_INSPECT : len;

	for (i = 0; i < OG_V2_DNS_ALPHABET; i++)
		cnt[i] = 0;
	for (i = 0; i < n; i++) {
		og_u32 b = og_v2_dns_bucket(qname[i]);

		OG_V2_OPAQUE(b);
		if (b >= OG_V2_DNS_ALPHABET)
			b = OG_V2_DNS_ALPHABET - 1; /* verifier bound */
		cnt[b] = (og_u8)((og_u32)cnt[b] + 1u);
	}
	return og_v2_entropy_hist(cnt, n);
}

/*
 * Verifier-safe cleartext TLS ClientHello parser.
 * p = first byte of the TCP payload, end = packet end.
 * Returns 1 when a ClientHello was parsed (SNI optional), 0 otherwise.
 * Every read is preceded by an explicit p+off+CONST <= end check and
 * the offset is capped; at most 16 extensions are walked.
 */
OG_V2_INLINE int og_v2_parse_tls_ch(const og_u8 *p, const og_u8 *end,
				   struct og_v2_tls_meta *m)
{
	og_u32 off;
	og_u32 cs_len;
	og_u32 comp_len;
	og_u32 sid_len;
	og_u32 i;

	m->sni_len = 0;
	m->cipher_cnt = 0;
	if (p + 6 > end)
		return 0;
	/* Record: Handshake, TLS 1.x; Handshake type ClientHello(1). */
	if (p[0] != 0x16 || p[1] != 0x03 || p[5] != 0x01)
		return 0;
	/* fixed prefix 5 record + 4 hs header + 2 version + 32 random. */
	if (p + 44 > end)
		return 0;
	sid_len = (og_u32)p[43];
	if (sid_len > 32)
		return 0;
	off = 44 + sid_len;
	if (off > OG_V2_MAX_PKT_INSPECT)
		return 0;
	if (p + off + 2 > end)
		return 0;
	cs_len = ((og_u32)p[off] << 8) | (og_u32)p[off + 1];
	m->cipher_cnt = (og_u16)((cs_len / 2u) > 255u ? 255u : (cs_len / 2u));
	off += 2 + cs_len;
	if (off > OG_V2_MAX_PKT_INSPECT)
		return 0;
	if (p + off + 1 > end)
		return 0;
	comp_len = (og_u32)p[off];
	if (comp_len > 32)
		return 0;
	off += 1 + comp_len;
	if (off > OG_V2_MAX_PKT_INSPECT)
		return 0;
	if (p + off + 2 > end)
		return 0;
	off += 2; /* extensions total length; walk bounded by end */
	for (i = 0; i < 16; i++) {
		og_u32 etype;
		og_u32 elen;

		if (off > OG_V2_MAX_PKT_INSPECT)
			break;
		if (p + off + 4 > end)
			break;
		etype = ((og_u32)p[off] << 8) | (og_u32)p[off + 1];
		elen = ((og_u32)p[off + 2] << 8) | (og_u32)p[off + 3];
		off += 4;
		if (elen > OG_V2_MAX_PKT_INSPECT)
			break;
		if (p + off + elen > end)
			break;
		if (etype == 0x0000u && elen >= 5u) {
			const og_u8 *sp = p + off;
			og_u32 name_len;
			og_u32 list_len;

			if (sp + 5 > end)
				break;
			list_len = ((og_u32)sp[0] << 8) | (og_u32)sp[1];
			if (list_len + 2u > elen)
				break;
			if (sp[2] != 0x00)
				break;
			name_len = ((og_u32)sp[3] << 8) | (og_u32)sp[4];
			m->sni_len = (og_u16)(name_len > 255u ? 255u :
					      name_len);
			break;
		}
		off += elen;
	}
	return 1;
}

/*
 * Verifier-safe DNS QNAME parser (UDP or TCP payload, dport 53).
 * Counts printable QNAME length (labels joined by '.', <=255) over a
 * strictly bounded 64-byte inspection window and fills the entropy.
 * Returns 1 when a valid query QNAME was seen.
 */
OG_V2_INLINE int og_v2_parse_dns_qname(const og_u8 *p, const og_u8 *end,
				      og_u16 dport, og_u8 proto,
				      struct og_v2_dns_meta *m)
{
	const og_u8 *q;
	const og_u8 *cur;
	og_u8 cnt[OG_V2_DNS_ALPHABET];
	og_u8 buf[OG_V2_DNS_MAX_INSPECT];
	og_u32 n = 0;
	og_u32 inspected = 0;
	og_u32 qlen = 0;
	og_u32 li = 0;
	og_u32 rem = 0;
	og_u32 i;

	m->qname_len = 0;
	m->entropy_x100 = 0;
	if (dport != 53)
		return 0;
	if (proto == 17)
		q = p;
	else if (proto == 6) {
		if (p + 2 > end)
			return 0;
		q = p + 2; /* TCP DNS length prefix */
	} else {
		return 0;
	}
	if (q + 12 > end)
		return 0;
	if ((q[2] & 0x80u) != 0) /* QR must be 0 (query) */
		return 0;
	if (q[4] == 0 && q[5] == 0) /* qdcount >= 1 */
		return 0;
	/*
	 * Copy at most 64 bytes of the QNAME region into a fixed stack
	 * buffer with one simple bounded loop; the protocol walk below
	 * then runs entirely on the stack buffer, which keeps the eBPF
	 * verifier state space linear.
	 */
	cur = q + 12;
	for (i = 0; i < OG_V2_DNS_MAX_INSPECT; i++) {
		if (cur + 1 > end)
			break;
		buf[i] = *cur;
		cur++;
		n++;
	}
	for (i = 0; i < OG_V2_DNS_ALPHABET; i++)
		cnt[i] = 0;
	for (i = 0; i < OG_V2_DNS_MAX_INSPECT; i++) {
		og_u32 b;
		og_u8 c;

		if (i >= n)
			break;
		if (rem == 0) {
			og_u32 l = (og_u32)buf[i];

			if (l == 0 || l >= 0xC0u || l > 63u)
				break;
			if (li > 0) {
				/* '.' separator between labels */
				cnt[37]++;
				inspected++;
				if (qlen < 255)
					qlen++;
			}
			if (inspected >= OG_V2_DNS_MAX_INSPECT)
				break;
			li++;
			rem = l;
			continue;
		}
		c = buf[i];
		rem--;
		b = og_v2_dns_bucket(c);
		OG_V2_OPAQUE(b);
		if (b >= OG_V2_DNS_ALPHABET)
			b = OG_V2_DNS_ALPHABET - 1; /* verifier bound */
		cnt[b]++;
		inspected++;
		if (qlen < 255)
			qlen++;
	}
	m->qname_len = (og_u16)qlen;
	m->entropy_x100 = (og_u16)og_v2_entropy_hist(cnt, inspected);
	return 1;
}

/* Update the v1 sliding window with one client->server packet. */
OG_V2_INLINE void og_v2_update_flow_window(struct og_v2_flow_state *st,
					  og_u64 frame_len,
					  og_u64 payload_len,
					  og_u64 ts_ns,
					  og_u8 tcp_flags)
{
	og_u64 win_before = st->win_pkts;
	og_u64 client_before = st->client_pkts;

	if (win_before == 0) {
		st->win_start_ns = ts_ns;
		st->win_min_pkt_len = frame_len;
		st->win_max_pkt_len = frame_len;
		st->ewma_pkt_len = frame_len;
	} else {
		st->ewma_pkt_len =
			(og_u64)og_v2_ewma_u32((og_u32)st->ewma_pkt_len,
					      (og_u32)frame_len);
		if (frame_len < st->win_min_pkt_len)
			st->win_min_pkt_len = frame_len;
		if (frame_len > st->win_max_pkt_len)
			st->win_max_pkt_len = frame_len;
	}
	st->win_bytes += frame_len;
	if (frame_len <= OG_V2_SMALL_PKT_MAX_BYTES)
		st->win_small_pkt_cnt++;
	if (client_before > 0 && st->last_pkt_ns != 0 &&
	    ts_ns >= st->last_pkt_ns) {
		og_u64 iat_us = (ts_ns - st->last_pkt_ns) / 1000u;

		if (client_before == 1)
			st->ewma_iat_us = iat_us;
		else
			st->ewma_iat_us =
				(og_u64)og_v2_ewma_u32(
					(og_u32)st->ewma_iat_us,
					(og_u32)iat_us);
		if (win_before <= 1) {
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
	if (tcp_flags & 0x08u) /* PSH */
		st->win_psh_cnt++;
	if (tcp_flags & 0x10u) /* ACK */
		st->win_ack_cnt++;
	if (tcp_flags & 0x2Bu) /* SYN|FIN|RST|URG */
		st->win_ctrl_cnt++;
	st->last_pkt_ns = ts_ns;
	st->client_pkts++;
	st->total_pkts++;
	st->cum_client_bytes += payload_len;
	/* v1 rollover: the 33rd window packet resets the window. */
	if (st->win_pkts > OG_V2_WINDOW_PKTS) {
		st->win_bytes = frame_len;
		st->win_min_pkt_len = frame_len;
		st->win_max_pkt_len = frame_len;
		st->win_small_pkt_cnt =
			frame_len <= OG_V2_SMALL_PKT_MAX_BYTES ? 1u : 0u;
		st->win_pkts = 1;
		st->win_start_ns = ts_ns;
		st->win_psh_cnt = (tcp_flags & 0x08u) ? 1u : 0u;
		st->win_ack_cnt = (tcp_flags & 0x10u) ? 1u : 0u;
		st->win_ctrl_cnt = (tcp_flags & 0x2Bu) ? 1u : 0u;
		st->win_min_iat_us = 0;
		st->win_max_iat_us = 0;
		st->win_srv_pkts = 0;
		st->win_srv_bytes = 0;
	}
}

/* Update server-side counters with one server->client packet. */
OG_V2_INLINE void og_v2_update_server(struct og_v2_flow_state *st,
				      og_u64 payload_len)
{
	st->total_pkts++;
	st->cum_srv_bytes += payload_len;
	st->win_srv_pkts++;
	st->win_srv_bytes += payload_len;
}

/*
 * Materialize the 30-feature vector. src_flow_rate / src_dport_fanout
 * come from the per-source 1-second state; all features are clamped.
 */
OG_V2_INLINE void og_v2_extract_features(
	const struct og_v2_flow_state *st, og_u32 src_flow_rate,
	og_u32 src_dport_fanout, struct og_v2_feature_vec *out)
{
	og_u64 wp = st->win_pkts;
	og_u64 srv = st->win_srv_pkts;
	og_u32 i;

	for (i = 0; i < OG_V2_FEAT_PAD; i++)
		out->f[i] = 0;

	out->f[OG_F_WIN_BYTES] = og_v2_clamp_s32((og_s64)st->win_bytes);
	out->f[OG_F_EWMA_PKT_LEN] =
		og_v2_clamp_s32((og_s64)st->ewma_pkt_len);
	out->f[OG_F_WIN_MIN_PKT_LEN] =
		og_v2_clamp_s32((og_s64)st->win_min_pkt_len);
	out->f[OG_F_WIN_MAX_PKT_LEN] =
		og_v2_clamp_s32((og_s64)st->win_max_pkt_len);
	if (wp > 0 && st->win_max_pkt_len >= st->win_min_pkt_len)
		out->f[OG_F_WIN_PKT_LEN_SPAN] = og_v2_clamp_s32(
			(og_s64)(st->win_max_pkt_len - st->win_min_pkt_len));
	out->f[OG_F_WIN_SMALL_PKT_CNT] =
		og_v2_clamp_s32((og_s64)st->win_small_pkt_cnt);
	out->f[OG_F_WIN_PKTS] = og_v2_clamp_s32((og_s64)wp);
	if (wp > 0 && st->win_start_ns != 0 && st->last_pkt_ns >= st->win_start_ns)
		out->f[OG_F_WIN_DURATION_US] = og_v2_clamp_s32(
			(og_s64)((st->last_pkt_ns - st->win_start_ns) / 1000u));
	out->f[OG_F_EWMA_IAT_US] =
		og_v2_clamp_s32((og_s64)st->ewma_iat_us);
	if (wp > 1) {
		out->f[OG_F_WIN_MIN_IAT_US] =
			og_v2_clamp_s32((og_s64)st->win_min_iat_us);
		out->f[OG_F_WIN_MAX_IAT_US] =
			og_v2_clamp_s32((og_s64)st->win_max_iat_us);
		if (st->win_max_iat_us >= st->win_min_iat_us)
			out->f[OG_F_WIN_IAT_SPAN_US] = og_v2_clamp_s32(
				(og_s64)(st->win_max_iat_us -
					 st->win_min_iat_us));
	}
	out->f[OG_F_HANDSHAKE_RTT_US] =
		og_v2_clamp_s32((og_s64)st->handshake_rtt_us);
	out->f[OG_F_WIN_PSH_CNT] =
		og_v2_clamp_s32((og_s64)st->win_psh_cnt);
	out->f[OG_F_WIN_ACK_CNT] =
		og_v2_clamp_s32((og_s64)st->win_ack_cnt);
	out->f[OG_F_WIN_SRV_PKTS] = og_v2_clamp_s32((og_s64)srv);
	out->f[OG_F_WIN_SRV_BYTES] =
		og_v2_clamp_s32((og_s64)st->win_srv_bytes);
	out->f[OG_F_WIN_ASYM_RATIO_X100] =
		og_v2_clamp_s32((og_s64)((wp * 100ULL) / (srv + 1ULL)));
	out->f[OG_F_EARLY_PKT1_PAYLOAD] =
		og_v2_clamp_s32((og_s64)st->early_len[0]);
	out->f[OG_F_EARLY_PKT2_PAYLOAD] =
		og_v2_clamp_s32((og_s64)st->early_len[1]);
	out->f[OG_F_EARLY_PKT3_PAYLOAD] =
		og_v2_clamp_s32((og_s64)st->early_len[2]);
	out->f[OG_F_TLS_CH_SNI_LEN] =
		og_v2_clamp_s32((og_s64)st->tls_sni_len);
	out->f[OG_F_TLS_CH_CIPHER_CNT] =
		og_v2_clamp_s32((og_s64)st->tls_cipher_cnt);
	out->f[OG_F_DNS_QNAME_LEN] =
		og_v2_clamp_s32((og_s64)st->dns_qname_len);
	out->f[OG_F_DNS_QNAME_ENTROPY_X100] =
		og_v2_clamp_s32((og_s64)st->dns_entropy_x100);
	out->f[OG_F_WIN_CTRL_FLAG_CNT] =
		og_v2_clamp_s32((og_s64)st->win_ctrl_cnt);
	out->f[OG_F_SRC_FLOW_RATE_1S] =
		og_v2_clamp_s32((og_s64)(src_flow_rate < 1u ? 1u :
					src_flow_rate));
	out->f[OG_F_SRC_DPORT_FANOUT_1S] =
		og_v2_clamp_s32((og_s64)(src_dport_fanout < 1u ? 1u :
					(src_dport_fanout > 64u ? 64u :
					 src_dport_fanout)));
	out->f[OG_F_FLOW_CUM_CLIENT_BYTES] =
		og_v2_clamp_s32((og_s64)st->cum_client_bytes);
	{
		og_u64 up = st->cum_client_bytes;
		og_u64 down = st->cum_srv_bytes;
		og_u64 ratio;

		if (up > OG_V2_U64_MAX / 100ULL)
			ratio = OG_V2_UP_DOWN_MAX;
		else
			ratio = (up * 100ULL) / (down + 1ULL);
		if (ratio > OG_V2_UP_DOWN_MAX)
			ratio = OG_V2_UP_DOWN_MAX;
		out->f[OG_F_FLOW_CUM_UP_DOWN_X100] =
			og_v2_clamp_s32((og_s64)ratio);
	}
}

#endif /* OG_FEATURES_V2_H */
