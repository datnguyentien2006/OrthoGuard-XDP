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

/* 256-byte canonical DNS alphabet LUT: no character-range branches. */
__attribute__((unused))
static const og_u8 OG_DNS_CHAR_CLASS[256] = {
#define OG_CC(c) (og_u8)(c)
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(36), OG_CC(37), OG_CC(39),
	OG_CC(26), OG_CC(27), OG_CC(28), OG_CC(29), OG_CC(30), OG_CC(31), OG_CC(32), OG_CC(33),
	OG_CC(34), OG_CC(35), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(0), OG_CC(1), OG_CC(2), OG_CC(3), OG_CC(4), OG_CC(5), OG_CC(6),
	OG_CC(7), OG_CC(8), OG_CC(9), OG_CC(10), OG_CC(11), OG_CC(12), OG_CC(13), OG_CC(14),
	OG_CC(15), OG_CC(16), OG_CC(17), OG_CC(18), OG_CC(19), OG_CC(20), OG_CC(21), OG_CC(22),
	OG_CC(23), OG_CC(24), OG_CC(25), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(38),
	OG_CC(39), OG_CC(0), OG_CC(1), OG_CC(2), OG_CC(3), OG_CC(4), OG_CC(5), OG_CC(6),
	OG_CC(7), OG_CC(8), OG_CC(9), OG_CC(10), OG_CC(11), OG_CC(12), OG_CC(13), OG_CC(14),
	OG_CC(15), OG_CC(16), OG_CC(17), OG_CC(18), OG_CC(19), OG_CC(20), OG_CC(21), OG_CC(22),
	OG_CC(23), OG_CC(24), OG_CC(25), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
	OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39), OG_CC(39),
#undef OG_CC
};

/* Map a QNAME byte into the 40-bucket canonical alphabet (LUT, no branches). */
OG_V2_INLINE og_u32 og_v2_dns_bucket(og_u8 c)
{
	return (og_u32)OG_DNS_CHAR_CLASS[c];
}

/*
 * Bounded DNS QNAME scan context (~128 bytes): 64-byte wire window,
 * 40-bucket histogram, and the scalar walk state. Step functions are
 * shared verbatim by the userspace loops and the kernel bpf_loop
 * callbacks, so both compilers execute the same single-step math.
 */
struct og_v2_dns_ctx {
	og_u8 qbuf[OG_V2_DNS_MAX_INSPECT];
	og_u8 cnt[OG_V2_DNS_ALPHABET];
	og_u32 qlen;
	og_u32 label_rem;
	og_u32 total_len;
	og_u32 scanned;
	og_u32 sum;
	og_u8 done;
	og_u8 pad[3];
};

OG_V2_INLINE void og_v2_dns_ctx_init(struct og_v2_dns_ctx *c)
{
	og_u32 i;

	for (i = 0; i < OG_V2_DNS_MAX_INSPECT; i++)
		c->qbuf[i] = 0;
	for (i = 0; i < OG_V2_DNS_ALPHABET; i++)
		c->cnt[i] = 0;
	c->qlen = 0;
	c->label_rem = 0;
	c->total_len = 0;
	c->scanned = 0;
	c->sum = 0;
	c->done = 0;
}

/* One wire byte of the QNAME walk. Returns 1 when the walk is finished. */
OG_V2_INLINE int og_v2_dns_scan_step(og_u32 i, struct og_v2_dns_ctx *c)
{
	og_u64 idx = (og_u64)i;
	og_u8 b;
	og_u64 cls;

	if (c->done || idx >= c->qlen)
		return 1;
	/* Bound applied after the qlen comparison: the verifier
	 * re-derives the index range from the compared operand and
	 * would otherwise forget the <= 63 bound before the qbuf read.
	 * 64-bit index locals keep the bound attached to the exact
	 * value used for addressing (32-bit zext shifts drop it). */
	if (idx >= OG_V2_DNS_MAX_INSPECT)
		return 1;
	b = c->qbuf[idx];
	if (c->label_rem == 0) {
		if (b == 0 || (b & 0xC0u) != 0 || b > 63u) {
			c->done = 1;
			return 1;
		}
		if (c->total_len > 0) { /* '.' separator between labels */
			c->cnt[37]++;
			c->total_len++;
			c->scanned++;
		}
		c->label_rem = (og_u32)b;
		return 0;
	}
	cls = (og_u64)OG_DNS_CHAR_CLASS[b];
	OG_V2_OPAQUE(cls);
	if (cls >= OG_V2_DNS_ALPHABET)
		cls = OG_V2_DNS_ALPHABET - 1; /* verifier bound */
	c->cnt[cls]++;
	c->total_len++;
	c->scanned++;
	c->label_rem--;
	return 0;
}

/* One histogram bucket of the integer Shannon entropy. Returns 1 at end. */
OG_V2_INLINE int og_v2_dns_ent_step(og_u32 i, struct og_v2_dns_ctx *c)
{
	og_u64 idx = (og_u64)i;
	og_u32 k;

	if (idx >= OG_V2_DNS_ALPHABET)
		return 1;
	k = (og_u32)c->cnt[idx];
	if (k > 64)
		k = 64; /* verifier bound: cnt sums to scanned <= 64 */
	c->sum += k * (og_u32)OG_LOG2_X256[k];
	return 0;
}

#ifdef __BPF__
/* bpf_loop helper (BPF_FUNC_loop = 181, same id as bpf_helper_defs.h). */
static long (*og_v2_bpf_loop)(og_u32, void *, void *, og_u64)
	__attribute__((unused)) = (void *)181;

static long og_v2_dns_scan_cb(og_u32 i, void *ctx)
{
	return (long)og_v2_dns_scan_step(i, (struct og_v2_dns_ctx *)ctx);
}

static long og_v2_dns_ent_cb(og_u32 i, void *ctx)
{
	return (long)og_v2_dns_ent_step(i, (struct og_v2_dns_ctx *)ctx);
}
#endif

/* Exact integer entropy finalization shared by both compilers. */
OG_V2_INLINE void og_v2_dns_finalize(struct og_v2_dns_ctx *c,
				    og_s32 *out_len, og_s32 *out_ent_x100)
{
	og_u32 l = c->scanned;
	og_u32 q;
	og_u32 h;

	if (l > 64)
		l = 64;
	if (l == 0) {
		*out_len = 0;
		*out_ent_x100 = 0;
		return;
	}
	q = c->sum / l;
	if (q >= (og_u32)OG_LOG2_X256[l]) {
		*out_ent_x100 = 0;
	} else {
		h = (og_u32)OG_LOG2_X256[l] - q;
		*out_ent_x100 = (og_s32)((h * 100u) >> 8);
	}
	*out_len = (og_s32)(c->total_len > 255u ? 255u : c->total_len);
}

/*
 * Driver: 64 scan steps then 40 entropy steps. In the kernel these run
 * through bpf_loop (verifier processes each callback once); in
 * userspace they run as plain bounded loops. Same step functions.
 */
OG_V2_INLINE void og_v2_dns_parse_and_entropy(struct og_v2_dns_ctx *c,
					     og_s32 *out_len,
					     og_s32 *out_ent_x100)
{
#ifdef __BPF__
	og_v2_bpf_loop(OG_V2_DNS_MAX_INSPECT, (void *)og_v2_dns_scan_cb, c, 0);
	og_v2_bpf_loop(OG_V2_DNS_ALPHABET, (void *)og_v2_dns_ent_cb, c, 0);
#else
	og_u32 i;

	for (i = 0; i < OG_V2_DNS_MAX_INSPECT; i++) {
		if (og_v2_dns_scan_step(i, c))
			break;
	}
	for (i = 0; i < OG_V2_DNS_ALPHABET; i++)
		(void)og_v2_dns_ent_step(i, c);
#endif
	og_v2_dns_finalize(c, out_len, out_ent_x100);
}


/*
 * TLS extension walk context (~48 bytes). The walk runs via bpf_loop in
 * the kernel (O(1) verifier cost) and as a plain bounded loop in
 * userspace, over the SAME step function.
 */
struct og_v2_tls_ext_ctx {
	const og_u8 *p;
	const og_u8 *end;
	og_u32 off;
	og_u32 sni_len;
	og_u32 done;
	og_u32 pad;
};

/* One extension of the ClientHello. Returns 1 when the walk is finished. */
OG_V2_INLINE int og_v2_tls_ext_step(og_u32 i, struct og_v2_tls_ext_ctx *c)
{
	const og_u8 *cur;
	og_u32 etype;
	og_u32 elen;
	og_u32 list_len;
	og_u32 name_len;

	if (c->done || i >= 16u)
		return 1;
	if (c->off >= OG_V2_MAX_PKT_INSPECT)
		return 1;
	cur = c->p + c->off;
	if (cur + 4 > c->end)
		return 1;
	etype = ((og_u32)cur[0] << 8) | (og_u32)cur[1];
	elen = ((og_u32)cur[2] << 8) | (og_u32)cur[3];
	if (elen > OG_V2_MAX_PKT_INSPECT)
		return 1;
	cur += 4;
	if (cur + elen > c->end)
		return 1;
	if (etype == 0x0000u && elen >= 5u) {
		if (cur + 5 > c->end)
			return 1;
		list_len = ((og_u32)cur[0] << 8) | (og_u32)cur[1];
		if (list_len + 2u > elen)
			return 1;
		if (cur[2] != 0x00)
			return 1;
		name_len = ((og_u32)cur[3] << 8) | (og_u32)cur[4];
		c->sni_len = name_len > 255u ? 255u : name_len;
		c->done = 1;
		return 1;
	}
	c->off += 4u + elen;
	return 0;
}

#ifdef __BPF__
static long og_v2_tls_ext_cb(og_u32 i, void *ctx)
{
	return (long)og_v2_tls_ext_step(i, (struct og_v2_tls_ext_ctx *)ctx);
}
#endif

OG_V2_INLINE void og_v2_tls_ext_walk(struct og_v2_tls_ext_ctx *c)
{
#ifdef __BPF__
	og_v2_bpf_loop(16, (void *)og_v2_tls_ext_cb, c, 0);
#else
	og_u32 i;

	for (i = 0; i < 16; i++) {
		if (og_v2_tls_ext_step(i, c))
			break;
	}
#endif
}

/*
 * Verifier-safe cleartext TLS ClientHello parser.
 * p = first byte of the TCP payload, end = packet end.
 * Returns 1 when a ClientHello was parsed (SNI optional), 0 otherwise.
 * Every read is preceded by an explicit p+off+CONST <= end check and
 * the offset is capped; the extension walk is delegated to the
 * bpf_loop step above.
 */
OG_V2_INLINE int og_v2_parse_tls_ch(const og_u8 *p, const og_u8 *end,
				   struct og_v2_tls_meta *m)
{
	struct og_v2_tls_ext_ctx ec;
	og_u32 off;
	og_u32 cs_len;
	og_u32 comp_len;
	og_u32 sid_len;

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
	off += 2; /* extensions total length; walk is bounded */
	ec.p = p;
	ec.end = end;
	ec.off = off;
	ec.sni_len = 0;
	ec.done = 0;
	ec.pad = 0;
	og_v2_tls_ext_walk(&ec);
	m->sni_len = (og_u16)ec.sni_len;
	return 1;
}

OG_V2_INLINE int og_v2_parse_dns_qname(const og_u8 *p, const og_u8 *end,
				      og_u16 dport, og_u8 proto,
				      struct og_v2_dns_meta *m)
{
	const og_u8 *q;
	const og_u8 *cur;
	struct og_v2_dns_ctx c;
	og_s32 out_len;
	og_s32 out_ent;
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
	og_v2_dns_ctx_init(&c);
	cur = q + 12;
	for (i = 0; i < OG_V2_DNS_MAX_INSPECT; i++) {
		if (cur + 1 > end)
			break;
		c.qbuf[i] = *cur;
		cur++;
		c.qlen++;
	}
	og_v2_dns_parse_and_entropy(&c, &out_len, &out_ent);
	m->qname_len = (og_u16)out_len;
	m->entropy_x100 = (og_u16)out_ent;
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
