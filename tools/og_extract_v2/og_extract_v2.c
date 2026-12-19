/*
 * og_extract_v2 - zero-dependency streaming PCAP/PCAPNG feature extractor
 * for the OrthoGuard-XDP ABI v2 (30 integer features).
 *
 * Pure C11 + libc only: no libpcap, no zlib, no glib. Builds on Google
 * Colab / Kaggle free tier and WSL2. Reads classic PCAP (LE/BE, us/ns)
 * and PCAPNG (SHB/IDB/EPB/SPB), linktypes EN10MB (+VLAN), RAW, LINUX_SLL,
 * LINUX_SLL2, IPv4/IPv6, TCP/UDP, and streams from stdin.
 *
 * Feature math lives exclusively in common/og_features_v2.h so the
 * kernel eBPF program and this userspace tool share one contract.
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "og_abi_v2.h"
#include "og_abi_v2_hash.h"
#include "og_features_v2.h"

#define DEFAULT_MAX_FLOWS 262144u
#define DEFAULT_MAX_SRCS 65536u
#define DEFAULT_IDLE_TIMEOUT_SEC 60u
#define DEFAULT_EMIT_PERIODIC 32u
#define DEFAULT_MAX_SNAPS 8u /* per flow; 0 = unlimited */
#define MAX_PCAPNG_IFACES 32u
#define MAX_BLOCK_BYTES (64u * 1024u * 1024u)
#define SRC_TOMBSTONE ((og_u32)0xFFFFFFFFu)

/* ------------------------------------------------------------------ */
/* Small utilities                                                     */
/* ------------------------------------------------------------------ */

static og_u64 now_ns_monotonic(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (og_u64)ts.tv_sec * 1000000000ULL + (og_u64)ts.tv_nsec;
}

static og_u32 peak_rss_kb(void)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];
	og_u32 kb = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "VmHWM:", 6) == 0) {
			kb = (og_u32)strtoul(line + 6, NULL, 10);
			break;
		}
	}
	fclose(f);
	return kb;
}

static og_u32 rd32(const og_u8 *p, int big_endian)
{
	return big_endian
		? (((og_u32)p[0] << 24) | ((og_u32)p[1] << 16) |
		   ((og_u32)p[2] << 8) | (og_u32)p[3])
		: (((og_u32)p[3] << 24) | ((og_u32)p[2] << 16) |
		   ((og_u32)p[1] << 8) | (og_u32)p[0]);
}

static og_u16 rd16(const og_u8 *p, int big_endian)
{
	return big_endian
		? (og_u16)(((og_u16)p[0] << 8) | (og_u16)p[1])
		: (og_u16)(((og_u16)p[1] << 8) | (og_u16)p[0]);
}

static og_u64 fnv1a64(const void *data, size_t len)
{
	const og_u8 *p = (const og_u8 *)data;
	og_u64 h = 1469598103934665603ULL;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= (og_u64)p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static int read_exact(FILE *f, void *buf, size_t n)
{
	og_u8 *p = (og_u8 *)buf;
	size_t got = 0;

	while (got < n) {
		size_t r = fread(p + got, 1, n - got, f);

		if (r == 0)
			return -1;
		got += r;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Configuration / stats                                               */
/* ------------------------------------------------------------------ */

struct options {
	const char *input;
	const char *output;
	long long label;
	const char *source_tag;
	og_u32 emit_periodic;
	og_u32 max_snaps_per_flow;
	const char *stats_json;
	og_u32 max_flows;
	og_u32 max_srcs;
	og_u32 idle_timeout_sec;
	int version_json;
};

struct stats {
	og_u64 total_packets;
	og_u64 ipv4_packets;
	og_u64 ipv6_packets;
	og_u64 tcp_packets;
	og_u64 udp_packets;
	og_u64 vlan_packets;
	og_u64 total_flows;
	og_u64 short_flows;
	og_u64 snapshots[5];
	og_u64 evicted_flows;
	og_u64 parse_errors;
	og_u64 unsupported_linktype_pkts;
	og_u64 src_table_resets;
	og_u64 input_bytes;
};

/* ------------------------------------------------------------------ */
/* Flow table (open addressing + tombstones + doubly linked LRU)       */
/* ------------------------------------------------------------------ */

struct flow_entry {
	struct og_v2_flow_key key;
	struct og_v2_flow_state st;
	og_u64 hash;
	int used;
	int prev;
	int next;
	og_u32 snaps; /* snapshots emitted for this flow (cap enforcement) */
};

struct flow_table {
	struct flow_entry *e;
	og_u32 *buckets; /* entry index + 1, 0 empty, SRC_TOMBSTONE deleted */
	og_u32 cap;
	og_u32 mask;
	og_u32 count;
	int head; /* most recently used */
	int tail; /* least recently used */
	int free_head; /* free-entry list threaded through e[].prev */
};

/* Per-source 1-second state table (bounded, deterministic reset). */
struct src_key {
	og_u32 ip[4];
	og_u8 af;
	og_u8 pad[3];
};

struct src_entry {
	struct src_key key;
	struct og_v2_src_state st;
	int used;
};

struct src_table {
	struct src_entry *e;
	og_u32 *buckets;
	og_u32 cap;
	og_u32 mask;
	og_u32 count;
};

static void *xcalloc(size_t n, size_t sz)
{
	void *p = calloc(n, sz);

	if (!p) {
		fprintf(stderr, "og-extract-v2: out of memory (%zu x %zu)\n", n, sz);
		exit(1);
	}
	return p;
}

static void flow_table_init(struct flow_table *t, og_u32 cap)
{
	og_u32 i;

	t->cap = cap;
	t->mask = cap - 1;
	t->count = 0;
	t->head = -1;
	t->tail = -1;
	t->free_head = 0;
	t->e = (struct flow_entry *)xcalloc(cap, sizeof(*t->e));
	t->buckets = (og_u32 *)xcalloc(cap, sizeof(*t->buckets));
	for (i = 0; i < cap; i++) {
		t->e[i].prev = (int)(i + 1u < cap ? i + 1u : 0xFFFFFFFFu);
		t->e[i].next = -1;
	}
}

static void flow_table_free(struct flow_table *t)
{
	free(t->e);
	free(t->buckets);
	t->e = NULL;
	t->buckets = NULL;
}

static void lru_unlink(struct flow_table *t, int idx)
{
	struct flow_entry *fe = &t->e[idx];

	if (fe->prev >= 0)
		t->e[fe->prev].next = fe->next;
	else
		t->head = fe->next;
	if (fe->next >= 0)
		t->e[fe->next].prev = fe->prev;
	else
		t->tail = fe->prev;
	fe->prev = -1;
	fe->next = -1;
}

static void lru_push_front(struct flow_table *t, int idx)
{
	struct flow_entry *fe = &t->e[idx];

	fe->prev = -1;
	fe->next = t->head;
	if (t->head >= 0)
		t->e[t->head].prev = idx;
	t->head = idx;
	if (t->tail < 0)
		t->tail = idx;
}

static void bucket_forget(struct flow_table *t, int idx)
{
	og_u32 slot = (og_u32)t->e[idx].hash & t->mask;
	og_u32 i;

	for (i = 0; i < t->cap; i++) {
		og_u32 b = t->buckets[(slot + i) & t->mask];

		if (b == 0)
			return;
		if (b == (og_u32)idx + 1u) {
			t->buckets[(slot + i) & t->mask] = SRC_TOMBSTONE;
			return;
		}
	}
}

/* Forward declaration: flushing needs the emitter (defined below). */
struct extractor;
static void flush_flow(struct extractor *ex, int idx);

static void flow_entry_remove(struct flow_table *t, int idx,
			      struct extractor *ex)
{
	flush_flow(ex, idx);
	bucket_forget(t, idx);
	lru_unlink(t, idx);
	t->e[idx].used = 0;
	t->e[idx].prev = t->free_head;
	t->free_head = idx;
	t->count--;
}

static int flow_table_get(struct flow_table *t, const struct og_v2_flow_key *k,
			  og_u64 hash)
{
	og_u32 slot = (og_u32)hash & t->mask;
	og_u32 i;

	for (i = 0; i < t->cap; i++) {
		og_u32 b = t->buckets[(slot + i) & t->mask];
		struct flow_entry *fe;

		if (b == 0)
			return -1;
		if (b == SRC_TOMBSTONE)
			continue;
		fe = &t->e[b - 1u];
		if (fe->used && fe->hash == hash &&
		    memcmp(&fe->key, k, sizeof(*k)) == 0)
			return (int)(b - 1u);
	}
	return -1;
}

static void flow_table_touch(struct flow_table *t, int idx)
{
	if (t->head == idx)
		return;
	lru_unlink(t, idx);
	lru_push_front(t, idx);
}

static int flow_table_insert(struct flow_table *t, const struct og_v2_flow_key *k,
			     og_u64 hash, struct extractor *ex)
{
	og_u32 slot = (og_u32)hash & t->mask;
	og_u32 i;
	og_u32 first_tomb = SRC_TOMBSTONE;
	int idx;

	/* Keep at most 3/4 occupancy; evict LRU tail first. */
	if (t->count >= (t->cap / 4u) * 3u && t->tail >= 0)
		flow_entry_remove(t, t->tail, ex);
	for (i = 0; i < t->cap; i++) {
		og_u32 b = t->buckets[(slot + i) & t->mask];

		if (b == SRC_TOMBSTONE && first_tomb == SRC_TOMBSTONE)
			first_tomb = (slot + i) & t->mask;
		if (b == 0)
			break;
	}
	if (t->free_head < 0)
		return -1;
	idx = t->free_head;
	t->free_head = t->e[idx].prev;
	t->e[idx].key = *k;
	t->e[idx].hash = hash;
	t->e[idx].used = 1;
	t->count++;
	lru_push_front(t, idx);
	if (first_tomb != SRC_TOMBSTONE)
		t->buckets[first_tomb] = (og_u32)idx + 1u;
	else {
		og_u32 s2 = slot;

		while (t->buckets[s2] != 0)
			s2 = (s2 + 1u) & t->mask;
		t->buckets[s2] = (og_u32)idx + 1u;
	}
	return idx;
}

/* ------------------------------------------------------------------ */
/* Source table                                                        */
/* ------------------------------------------------------------------ */

static void src_table_init(struct src_table *t, og_u32 cap)
{
	t->cap = cap;
	t->mask = cap - 1;
	t->count = 0;
	t->e = (struct src_entry *)xcalloc(cap, sizeof(*t->e));
	t->buckets = (og_u32 *)xcalloc(cap, sizeof(*t->buckets));
}

static void src_table_free(struct src_table *t)
{
	free(t->e);
	free(t->buckets);
}

static void src_table_reset(struct src_table *t, struct stats *st)
{
	memset(t->e, 0, (size_t)t->cap * sizeof(*t->e));
	memset(t->buckets, 0, (size_t)t->cap * sizeof(*t->buckets));
	t->count = 0;
	st->src_table_resets++;
}

static struct og_v2_src_state *src_table_get_or_create(
	struct src_table *t, const struct src_key *k, struct stats *st)
{
	og_u64 h = fnv1a64(k, sizeof(*k));
	og_u32 slot = (og_u32)h & t->mask;
	og_u32 i;

	for (i = 0; i < t->cap; i++) {
		og_u32 b = t->buckets[(slot + i) & t->mask];

		if (b == 0)
			break;
		if (memcmp(&t->e[b - 1u].key, k, sizeof(*k)) == 0)
			return &t->e[b - 1u].st;
	}
	if (t->count >= (t->cap / 8u) * 7u)
		src_table_reset(t, st);
	for (i = 0; i < t->cap; i++) {
		og_u32 s = (slot + i) & t->mask;

		if (t->buckets[s] == 0) {
			og_u32 idx = t->count;

			/* first free entry index = count (append-only) */
			t->e[idx].key = *k;
			memset(&t->e[idx].st, 0, sizeof(t->e[idx].st));
			t->e[idx].used = 1;
			t->buckets[s] = idx + 1u;
			t->count++;
			return &t->e[idx].st;
		}
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Extractor                                                           */
/* ------------------------------------------------------------------ */

struct extractor {
	struct options opt;
	struct stats stats;
	struct flow_table flows;
	struct src_table srcs;
	FILE *out;
	og_u64 next_flow_id;
	og_u64 start_ns;
	og_u64 abi_sha;
};

static void csv_escape(const char *s, char *dst, size_t cap)
{
	size_t i = 0;

	if (cap == 0)
		return;
	for (; s && *s && i + 1 < cap; s++) {
		char c = *s;

		if (c == ',' || c == '"' || c == '\n' || c == '\r')
			c = '_';
		dst[i++] = c;
	}
	dst[i] = '\0';
}

static void ip_text(og_u8 af, const og_u32 ip[4], char *buf, size_t cap)
{
	if (af == 4) {
		struct in_addr a;

		a.s_addr = ip[0];
		inet_ntop(AF_INET, &a, buf, (socklen_t)cap);
	} else if (af == 6) {
		inet_ntop(AF_INET6, ip, buf, (socklen_t)cap);
	} else {
		snprintf(buf, cap, "?");
	}
}

/* Raw integer appenders for the CSV row buffer (no printf overhead). */
static char *put_u64(char *p, unsigned long long v)
{
	char tmp[20];
	int n = 0;

	do {
		tmp[n++] = (char)('0' + v % 10u);
		v /= 10u;
	} while (v);
	while (n)
		*p++ = tmp[--n];
	return p;
}

static char *put_i64(char *p, long long v)
{
	if (v < 0) {
		*p++ = '-';
		return put_u64(p, (unsigned long long)(-(v + 1)) + 1ull);
	}
	return put_u64(p, (unsigned long long)v);
}

static char *put_str(char *p, const char *s)
{
	while (*s)
		*p++ = *s++;
	return p;
}

static void emit_row(struct extractor *ex, struct flow_entry *fe,
		     og_u32 stage)
{
	const struct og_v2_flow_key *k = &fe->key;
	struct og_v2_flow_state *st = &fe->st;
	struct og_v2_feature_vec fv;
	struct og_v2_src_state *src;
	og_u32 rate = 0;
	og_u32 fanout = 0;
	struct src_key sk;
	char src_ip[64];
	char dst_ip[64];
	char tag[128];
	og_u32 i;
	const struct og_v2_endpoint *cp = st->client_is_a ? &k->a : &k->b;
	const struct og_v2_endpoint *sp = st->client_is_a ? &k->b : &k->a;
	og_u64 now_s = st->last_seen_ns / 1000000000ULL;

	memset(&sk, 0, sizeof(sk));
	memcpy(sk.ip, cp->ip, sizeof(sk.ip));
	sk.af = k->af;
	src = src_table_get_or_create(&ex->srcs, &sk, &ex->stats);
	if (src && src->epoch_sec == now_s) {
		rate = src->new_flows_1s;
		fanout = og_v2_swar_popcount64(src->dport_bitmap);
	}
	og_v2_extract_features(st, rate, fanout, &fv);
	ip_text(k->af, cp->ip, src_ip, sizeof(src_ip));
	ip_text(k->af, sp->ip, dst_ip, sizeof(dst_ip));
	csv_escape(ex->opt.source_tag, tag, sizeof(tag));
	if (stage >= 1 && stage <= 4)
		ex->stats.snapshots[stage]++;
	fe->snaps++;
	{
		/* Row worst case ~750 B (tag 127 + 2 IPs + 30 int32
		 * features); 1024 is safe. One fwrite per snapshot. */
		char row[1024];
		char *p = row;

		p = put_str(p, tag);
		*p++ = ',';
		p = put_i64(p, ex->opt.label);
		*p++ = ',';
		p = put_u64(p, st->flow_id);
		*p++ = ',';
		p = put_str(p, src_ip);
		*p++ = ',';
		p = put_str(p, dst_ip);
		*p++ = ',';
		p = put_u64(p, cp->port);
		*p++ = ',';
		p = put_u64(p, sp->port);
		*p++ = ',';
		p = put_u64(p, k->proto);
		*p++ = ',';
		p = put_u64(p, st->first_ts_ns / 1000ULL);
		*p++ = ',';
		p = put_u64(p, st->last_seen_ns / 1000ULL);
		*p++ = ',';
		p = put_u64(p, st->total_pkts);
		*p++ = ',';
		p = put_u64(p, stage);
		*p++ = ',';
		*p++ = st->total_pkts < OG_V2_MIN_PKTS_EVAL ? '1' : '0';
		for (i = 0; i < OG_V2_NUM_FEATURES; i++) {
			*p++ = ',';
			p = put_i64(p, (long long)fv.f[i]);
		}
		*p++ = '\n';
		fwrite(row, 1, (size_t)(p - row), ex->out);
	}
}

static void set_stage_bit(struct og_v2_flow_state *st, og_u32 bit)
{
	st->stage_emitted |= (og_u8)bit;
}

static void maybe_emit(struct extractor *ex, struct flow_entry *fe,
		       og_u32 stage, og_u32 bit)
{
	if (fe->st.stage_emitted & bit)
		return;
	set_stage_bit(&fe->st, bit);
	emit_row(ex, fe, stage);
}

static void flush_flow(struct extractor *ex, int idx)
{
	struct flow_entry *fe = &ex->flows.e[idx];

	if (!fe->used)
		return;
	if (fe->st.total_pkts < 3 &&
	    !(fe->st.stage_emitted & OG_V2_STAGE_BIT_EARLY_PKT3)) {
		set_stage_bit(&fe->st, OG_V2_STAGE_BIT_EARLY_PKT3);
		emit_row(ex, fe, OG_STAGE_EARLY_PKT3);
	}
	if (fe->st.total_pkts < OG_V2_MIN_PKTS_EVAL)
		ex->stats.short_flows++;
}

/* ------------------------------------------------------------------ */
/* Frame parsing                                                       */
/* ------------------------------------------------------------------ */

struct parsed {
	int ok;
	int ip_claimed;
	og_u8 af;
	og_u8 proto;
	struct og_v2_endpoint src;
	struct og_v2_endpoint dst;
	const og_u8 *l4;
	og_u32 l4_len;
	og_u8 tcp_flags;
	og_u16 sport;
	og_u16 dport;
	og_u64 frame_len;
};

static int parse_ip(const og_u8 *p, const og_u8 *end, struct parsed *out)
{
	og_u8 ver;

	out->ok = 0;
	if (p + 1 > end)
		return 0;
	ver = (og_u8)(p[0] >> 4);
	if (ver == 4) {
		og_u32 ihl;
		og_u32 tot;
		og_u32 avail;

		if (p + 20 > end)
			return 0;
		ihl = (og_u32)(p[0] & 0x0Fu) * 4u;
		if (ihl < 20u || p + ihl > end)
			return 0;
		tot = ((og_u32)p[2] << 8) | (og_u32)p[3];
		avail = (og_u32)(end - p);
		if (tot == 0 || tot > avail)
			tot = avail;
		if (tot < ihl)
			return 0;
		out->af = 4;
		out->proto = p[9];
		memset(&out->src, 0, sizeof(out->src));
		memset(&out->dst, 0, sizeof(out->dst));
		memcpy(out->src.ip, p + 12, 4);
		memcpy(out->dst.ip, p + 16, 4);
		out->l4 = p + ihl;
		out->l4_len = tot - ihl;
		out->ok = 1;
		return 1;
	}
	if (ver == 6) {
		og_u32 plen;
		og_u32 avail;

		if (p + 40 > end)
			return 0;
		plen = ((og_u32)p[4] << 8) | (og_u32)p[5];
		avail = (og_u32)(end - p) - 40u;
		if (plen > avail)
			plen = avail;
		out->af = 6;
		out->proto = p[6];
		memset(&out->src, 0, sizeof(out->src));
		memset(&out->dst, 0, sizeof(out->dst));
		memcpy(out->src.ip, p + 8, 16);
		memcpy(out->dst.ip, p + 24, 16);
		out->l4 = p + 40;
		out->l4_len = plen;
		out->ok = 1;
		return 1;
	}
	return 0;
}

static int parse_frame(const og_u8 *frame, og_u32 caplen, og_u32 linktype,
		       struct parsed *out, struct stats *st)
{
	const og_u8 *p = frame;
	const og_u8 *end = frame + caplen;

	memset(out, 0, sizeof(*out));
	out->frame_len = caplen;
	if (linktype == 1) { /* DLT_EN10MB */
		og_u16 ethertype;
		og_u32 off = 14;
		int tags = 0;

		if (caplen < 14)
			return 0;
		ethertype = (og_u16)(((og_u16)frame[12] << 8) | frame[13]);
		while ((ethertype == 0x8100u || ethertype == 0x88a8u) &&
		       tags < 2) {
			if (off + 4 > caplen)
				return 0;
			ethertype = (og_u16)(((og_u16)frame[off + 2] << 8) |
					     frame[off + 3]);
			off += 4;
			tags++;
			st->vlan_packets++;
		}
		if (ethertype != 0x0800u && ethertype != 0x86ddu)
			return 0;
		out->ip_claimed = 1;
		p = frame + off;
	} else if (linktype == 101 || linktype == 12) { /* DLT_RAW */
		out->ip_claimed = 1;
		p = frame;
	} else if (linktype == 113) { /* DLT_LINUX_SLL */
		og_u16 proto;

		if (caplen < 16)
			return 0;
		proto = (og_u16)(((og_u16)frame[14] << 8) | frame[15]);
		if (proto != 0x0800u && proto != 0x86ddu)
			return 0;
		out->ip_claimed = 1;
		p = frame + 16;
	} else if (linktype == 276) { /* DLT_LINUX_SLL2 */
		og_u16 proto;

		if (caplen < 20)
			return 0;
		proto = (og_u16)(((og_u16)frame[0] << 8) | frame[1]);
		if (proto != 0x0800u && proto != 0x86ddu)
			return 0;
		out->ip_claimed = 1;
		p = frame + 20;
	} else {
		st->unsupported_linktype_pkts++;
		return 0;
	}
	if (!parse_ip(p, end, out))
		return 0;
	if (out->af == 4)
		st->ipv4_packets++;
	else
		st->ipv6_packets++;
	if (out->proto == 6) {
		og_u32 doff;
		const og_u8 *t = out->l4;

		st->tcp_packets++;
		if (t + 20 > end)
			return 0;
		doff = (og_u32)(t[12] >> 4) * 4u;
		if (doff < 20u || t + doff > end)
			return 0;
		out->tcp_flags = t[13];
		out->sport = (og_u16)(((og_u16)t[0] << 8) | t[1]);
		out->dport = (og_u16)(((og_u16)t[2] << 8) | t[3]);
		out->src.port = out->sport;
		out->dst.port = out->dport;
		out->l4 = t + doff;
		out->l4_len = (og_u32)(end - out->l4);
	} else if (out->proto == 17) {
		const og_u8 *u = out->l4;

		st->udp_packets++;
		if (u + 8 > end)
			return 0;
		out->sport = (og_u16)(((og_u16)u[0] << 8) | u[1]);
		out->dport = (og_u16)(((og_u16)u[2] << 8) | u[3]);
		out->src.port = out->sport;
		out->dst.port = out->dport;
		{
			og_u32 ulen = ((og_u32)u[4] << 8) | (og_u32)u[5];

			ulen = ulen < 8u ? 8u : ulen;
			if (u + ulen > end)
				ulen = (og_u32)(end - u);
			out->l4 = u + 8;
			out->l4_len = ulen - 8u;
		}
	} else {
		out->l4 = NULL;
		out->l4_len = 0;
	}
	return 1;
}

/* ------------------------------------------------------------------ */
/* Packet processing                                                   */
/* ------------------------------------------------------------------ */

static void process_packet(struct extractor *ex, const og_u8 *frame,
			   og_u32 caplen, og_u32 linktype, og_u64 ts_ns)
{
	struct parsed pk;
	struct og_v2_flow_key key;
	int x_is_a;
	og_u64 hash;
	int idx;
	struct flow_entry *fe;
	int is_client;
	og_u32 payload_len = 0;

	ex->stats.total_packets++;
	if (!parse_frame(frame, caplen, linktype, &pk, &ex->stats)) {
		if (pk.ip_claimed)
			ex->stats.parse_errors++;
		return;
	}
	if (pk.proto != 6 && pk.proto != 17)
		return; /* ICMP/other: counted, no flow */
	if (pk.l4)
		payload_len = pk.l4_len;

	memset(&key, 0, sizeof(key));
	x_is_a = og_v2_flow_key_build(&key, &pk.src, &pk.dst, pk.proto, pk.af);
	hash = fnv1a64(&key, sizeof(key));
	idx = flow_table_get(&ex->flows, &key, hash);
	if (idx >= 0) {
		fe = &ex->flows.e[idx];
		if (ex->opt.idle_timeout_sec > 0 &&
		    ts_ns > fe->st.last_seen_ns &&
		    ts_ns - fe->st.last_seen_ns >
			    (og_u64)ex->opt.idle_timeout_sec * 1000000000ULL) {
			flow_entry_remove(&ex->flows, idx, ex);
			ex->stats.evicted_flows++;
			idx = -1;
		}
	}
	if (idx < 0) {
		struct og_v2_endpoint cep;

		idx = flow_table_insert(&ex->flows, &key, hash, ex);
		if (idx < 0)
			return;
		fe = &ex->flows.e[idx];
		memset(&fe->st, 0, sizeof(fe->st));
		fe->snaps = 0;
		fe->st.flow_id = ex->next_flow_id++;
		fe->st.first_ts_ns = ts_ns;
		fe->st.proto = pk.proto;
		fe->st.af = pk.af;
		if (pk.proto == 6 && (pk.tcp_flags & 0x02u) &&
		    !(pk.tcp_flags & 0x10u))
			fe->st.client_is_a = (og_u8)x_is_a;
		else if (pk.proto == 6 && (pk.tcp_flags & 0x02u) &&
			 (pk.tcp_flags & 0x10u))
			fe->st.client_is_a = (og_u8)(x_is_a ? 0 : 1);
		else
			fe->st.client_is_a = (og_u8)x_is_a;
		ex->stats.total_flows++;
		{
			struct src_key sk;
			struct og_v2_src_state *ss;
			og_u64 sec = ts_ns / 1000000000ULL;
			og_u32 srv_port;

			cep = fe->st.client_is_a ? key.a : key.b;
			memset(&sk, 0, sizeof(sk));
			memcpy(sk.ip, cep.ip, sizeof(sk.ip));
			sk.af = key.af;
			ss = src_table_get_or_create(&ex->srcs, &sk, &ex->stats);
			if (ss) {
				if (ss->epoch_sec != sec) {
					ss->epoch_sec = sec;
					ss->new_flows_1s = 0;
					ss->dport_bitmap = 0;
				}
				ss->new_flows_1s++;
				srv_port = (og_u32)(
					(fe->st.client_is_a ? key.b.port :
					 key.a.port));
				ss->dport_bitmap |=
					1ULL << (((srv_port * 2654435761u)
						  >> 26) & 63u);
			}
		}
	} else {
		fe = &ex->flows.e[idx];
		flow_table_touch(&ex->flows, idx);
	}

	is_client = ((fe->st.client_is_a ? 1 : 0) == x_is_a);
	fe->st.last_seen_ns = ts_ns;

	if (is_client) {
		if (pk.proto == 6 && (pk.tcp_flags & 0x02u) &&
		    !(pk.tcp_flags & 0x10u) && fe->st.syn_ts_ns == 0)
			fe->st.syn_ts_ns = ts_ns;
		if (fe->st.client_pkts < 3)
			fe->st.early_len[fe->st.client_pkts] =
				payload_len > 65535u ? 65535u : payload_len;
		if (pk.l4 && payload_len > 0) {
			if (pk.proto == 6) {
				struct og_v2_tls_meta tm;

				if (og_v2_parse_tls_ch(pk.l4,
						       pk.l4 + payload_len,
						       &tm)) {
					fe->st.tls_sni_len = tm.sni_len;
					fe->st.tls_cipher_cnt = tm.cipher_cnt;
				}
			}
			if (pk.dport == 53) {
				struct og_v2_dns_meta dm;

				if (og_v2_parse_dns_qname(pk.l4,
							  pk.l4 + payload_len,
							  pk.dport,
							  pk.proto, &dm)) {
					fe->st.dns_qname_len = dm.qname_len;
					fe->st.dns_entropy_x100 =
						dm.entropy_x100;
				}
			}
		}
		og_v2_update_flow_window(&fe->st, pk.frame_len, payload_len,
					 ts_ns, pk.tcp_flags);
		if (fe->st.total_pkts == 1 &&
		    (fe->st.tls_sni_len || fe->st.tls_cipher_cnt ||
		     fe->st.dns_qname_len))
			maybe_emit(ex, fe, OG_STAGE_EARLY_PKT1,
				   OG_V2_STAGE_BIT_EARLY_PKT1);
		if (fe->st.total_pkts == 3)
			maybe_emit(ex, fe, OG_STAGE_EARLY_PKT3,
				   OG_V2_STAGE_BIT_EARLY_PKT3);
		if (fe->st.total_pkts == OG_V2_MIN_PKTS_EVAL)
			maybe_emit(ex, fe, OG_STAGE_WINDOW_FIRST,
				   OG_V2_STAGE_BIT_WINDOW_FIRST);
		if (fe->st.total_pkts > OG_V2_MIN_PKTS_EVAL &&
		    ex->opt.emit_periodic > 0 &&
		    ((fe->st.total_pkts - OG_V2_MIN_PKTS_EVAL) %
		     ex->opt.emit_periodic) == 0 &&
		    (ex->opt.max_snaps_per_flow == 0 ||
		     fe->snaps < ex->opt.max_snaps_per_flow)) {
			/* Periodic stage repeats every <period> packets. */
			fe->st.stage_emitted |= OG_V2_STAGE_BIT_WINDOW_PERIODIC;
			emit_row(ex, fe, OG_STAGE_WINDOW_PERIODIC);
		}
	} else {
		if (pk.proto == 6 && (pk.tcp_flags & 0x02u) &&
		    (pk.tcp_flags & 0x10u) && fe->st.synack_ts_ns == 0)
			fe->st.synack_ts_ns = ts_ns;
		if (fe->st.syn_ts_ns && fe->st.synack_ts_ns &&
		    fe->st.synack_ts_ns >= fe->st.syn_ts_ns)
			fe->st.handshake_rtt_us =
				(fe->st.synack_ts_ns - fe->st.syn_ts_ns) /
				1000ULL;
		og_v2_update_server(&fe->st, payload_len);
	}
}

/* ------------------------------------------------------------------ */
/* Capture readers                                                     */
/* ------------------------------------------------------------------ */

struct pcapng_iface {
	og_u32 linktype;
	og_u32 tsresol; /* raw option value: v<128 -> 10^-v, else 2^-(v&0x7f) */
	int have_tsresol;
};

struct capture_ctx {
	FILE *f;
	og_u8 *buf;
	size_t buf_cap;
	int big_endian;
	int is_pcapng;
	int pcap_ns;
};

static og_u64 pcapng_ts_to_ns(og_u64 raw, const struct pcapng_iface *ifc)
{
	og_u32 v = ifc->have_tsresol ? ifc->tsresol : 6u;
	__int128 ns;

	if (v == 0)
		return raw;
	if (v & 0x80u) {
		og_u32 sh = v & 0x7fu;

		if (sh >= 64)
			return raw;
		ns = ((__int128)raw * 1000000000) >> sh;
	} else {
		og_u32 div = 1;
		og_u32 i;

		if (v > 18)
			v = 18;
		for (i = 0; i < v; i++)
			div *= 10u;
		ns = ((__int128)raw * 1000000000) / div;
	}
	if (ns > (__int128)OG_V2_U64_MAX)
		return OG_V2_U64_MAX;
	return (og_u64)ns;
}

/* Returns 1 on record, 0 on EOF, -1 on error. */

int main(int argc, char **argv)
{
	struct extractor ex;
	struct capture_ctx cc;
	struct pcapng_iface ifaces[MAX_PCAPNG_IFACES];
	og_u32 n_ifaces = 0;
	og_u32 linktype = 0;
	int rc = 0;
	int i;

	memset(&ex, 0, sizeof(ex));
	memset(&cc, 0, sizeof(cc));
	ex.opt.input = "-";
	ex.opt.output = "-";
	ex.opt.label = -1;
	ex.opt.emit_periodic = DEFAULT_EMIT_PERIODIC;
	ex.opt.max_snaps_per_flow = DEFAULT_MAX_SNAPS;
	ex.opt.max_flows = DEFAULT_MAX_FLOWS;
	ex.opt.max_srcs = DEFAULT_MAX_SRCS;
	ex.opt.idle_timeout_sec = DEFAULT_IDLE_TIMEOUT_SEC;
	for (i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "--version-json") == 0) {
			ex.opt.version_json = 1;
		} else if (strcmp(a, "-i") == 0 && i + 1 < argc) {
			ex.opt.input = argv[++i];
		} else if (strcmp(a, "-o") == 0 && i + 1 < argc) {
			ex.opt.output = argv[++i];
		} else if (strcmp(a, "--label") == 0 && i + 1 < argc) {
			ex.opt.label = strtoll(argv[++i], NULL, 10);
		} else if (strcmp(a, "--source-tag") == 0 && i + 1 < argc) {
			ex.opt.source_tag = argv[++i];
		} else if (strcmp(a, "--emit-periodic") == 0 && i + 1 < argc) {
			ex.opt.emit_periodic = (og_u32)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(a, "--max-snaps-per-flow") == 0 && i + 1 < argc) {
			ex.opt.max_snaps_per_flow =
				(og_u32)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(a, "--stats-json") == 0 && i + 1 < argc) {
			ex.opt.stats_json = argv[++i];
		} else if (strcmp(a, "--max-flows") == 0 && i + 1 < argc) {
			ex.opt.max_flows = (og_u32)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(a, "--max-srcs") == 0 && i + 1 < argc) {
			ex.opt.max_srcs = (og_u32)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(a, "--idle-timeout-sec") == 0 && i + 1 < argc) {
			ex.opt.idle_timeout_sec =
				(og_u32)strtoul(argv[++i], NULL, 10);
		} else {
			fprintf(stderr,
				"usage: %s [-i in|-] [-o out|-] [--label N] "
				"[--source-tag S] [--emit-periodic N] "
				"[--max-snaps-per-flow N] "
				"[--stats-json P] [--max-flows N] "
				"[--max-srcs N] [--idle-timeout-sec N] "
				"[--version-json]\n", argv[0]);
			return 2;
		}
	}
	if (ex.opt.max_flows < 16)
		ex.opt.max_flows = 16;
	{
		og_u32 cap = 1;

		while (cap < ex.opt.max_flows)
			cap <<= 1;
		ex.opt.max_flows = cap;
	}
	if (ex.opt.max_srcs < 16)
		ex.opt.max_srcs = 16;
	{
		og_u32 cap = 1;

		while (cap < ex.opt.max_srcs)
			cap <<= 1;
		ex.opt.max_srcs = cap;
	}
	if (ex.opt.version_json) {
		printf("{\"abi_version\":%d,\"abi_sha256\":\"%s\","
		       "\"num_features\":%d,\"feature_names\":[",
		       OG_V2_ABI_VERSION, OG_ABI_V2_SHA256,
		       OG_V2_NUM_FEATURES);
		for (i = 0; i < OG_V2_NUM_FEATURES; i++)
			printf("%s\"%s\"", i ? "," : "",
			       OG_V2_FEATURE_NAMES[i]);
		printf("],\"sizeof_flow_state\":%zu,"
		       "\"max_flows_default\":%u}\n",
		       sizeof(struct og_v2_flow_state),
		       DEFAULT_MAX_FLOWS);
		return 0;
	}

	ex.out = strcmp(ex.opt.output, "-") == 0 ? stdout
						: fopen(ex.opt.output, "w");
	if (!ex.out) {
		fprintf(stderr, "og-extract-v2: cannot open output %s: %s\n",
			ex.opt.output, strerror(errno));
		return 1;
	}
	{
		/* 1 MB stdio buffer: large captures are dominated by
		 * per-record write syscalls otherwise. */
		static char out_io_buf[1u << 20];

		setvbuf(ex.out, out_io_buf, _IOFBF, sizeof(out_io_buf));
	}
	fprintf(ex.out, "source_tag,label,flow_id,src_ip,dst_ip,src_port,"
		"dst_port,proto,first_ts_us,snap_ts_us,pkt_idx,eval_stage,"
		"is_short_flow");
	for (i = 0; i < OG_V2_NUM_FEATURES; i++)
		fprintf(ex.out, ",f%d", i);
	fputc('\n', ex.out);
	cc.f = strcmp(ex.opt.input, "-") == 0 ? stdin
					     : fopen(ex.opt.input, "rb");
	if (!cc.f) {
		fprintf(stderr, "og-extract-v2: cannot open input %s: %s\n",
			ex.opt.input, strerror(errno));
		if (ex.out != stdout)
			fclose(ex.out);
		return 1;
	}
	{
		/* 1 MB stdio buffer on the input stream as well. */
		static char in_io_buf[1u << 20];

		setvbuf(cc.f, in_io_buf, _IOFBF, sizeof(in_io_buf));
	}
	ex.start_ns = now_ns_monotonic();
	flow_table_init(&ex.flows, ex.opt.max_flows);
	src_table_init(&ex.srcs, ex.opt.max_srcs);
	ex.next_flow_id = 1;

	/* Capture header detection. */
	{
		og_u8 magic[4];

		if (read_exact(cc.f, magic, 4) != 0) {
			fprintf(stderr, "og-extract-v2: empty capture\n");
			rc = 1;
			goto out;
		}
		ex.stats.input_bytes += 4;
		if (magic[0] == 0x0a && magic[1] == 0x0d &&
		    magic[2] == 0x0d && magic[3] == 0x0a)
			cc.is_pcapng = 1;
		else if ((magic[0] == 0xa1 && magic[1] == 0xb2 &&
			  magic[2] == 0xc3 && magic[3] == 0xd4) ||
			 (magic[0] == 0xa1 && magic[1] == 0xb2 &&
			  magic[2] == 0x3c && magic[3] == 0x4d) ||
			 (magic[0] == 0xd4 && magic[1] == 0xc3 &&
			  magic[2] == 0xb2 && magic[3] == 0xa1) ||
			 (magic[0] == 0x4d && magic[1] == 0x3c &&
			  magic[2] == 0xb2 && magic[3] == 0xa1)) {
			int be = (magic[0] == 0xa1); /* a1b2... / a1b2..3c4d = BE */
			og_u8 rest[20];

			cc.big_endian = be;
			cc.pcap_ns = (magic[0] == 0xa1 && magic[2] == 0x3c) ||
				     (magic[0] == 0x4d);
			if (read_exact(cc.f, rest, 20) != 0) {
				rc = 1;
				goto out;
			}
			ex.stats.input_bytes += 20;
			linktype = rd32(rest + 16, be);
		} else {
			fprintf(stderr,
				"og-extract-v2: unrecognized capture magic "
				"%02x%02x%02x%02x\n", magic[0], magic[1],
				magic[2], magic[3]);
			rc = 1;
			goto out;
		}
	}

	if (cc.is_pcapng) {
		og_u8 shb[8]; /* remaining first SHB words: total_len + BOM */
		og_u32 blen;

		if (read_exact(cc.f, shb, 8) != 0) {
			rc = 1;
			goto out;
		}
		ex.stats.input_bytes += 8;
		cc.big_endian = rd32(shb + 4, 0) == 0x1a2b3c4du ? 0 : 1;
		if (rd32(shb + 4, cc.big_endian) != 0x1a2b3c4du) {
			fprintf(stderr, "og-extract-v2: bad pcapng byte-order magic\n");
			rc = 1;
			goto out;
		}
		blen = rd32(shb, cc.big_endian);
		if (blen < 12u || blen > MAX_BLOCK_BYTES) {
			rc = 1;
			goto out;
		}
		{
			og_u32 rest = blen - 12u; /* after 12 consumed bytes */
			og_u8 *skip = (og_u8 *)malloc(rest ? rest : 1);

			if (!skip) {
				rc = 1;
				goto out;
			}
			if (rest && read_exact(cc.f, skip, rest) != 0) {
				free(skip);
				rc = 1;
				goto out;
			}
			free(skip);
			ex.stats.input_bytes += rest;
		}
		for (;;) {
			og_u8 bh[8];
			og_u32 btype;
			og_u32 blen;
			og_u8 *body;

			if (read_exact(cc.f, bh, 8) != 0)
				break;
			btype = rd32(bh, cc.big_endian);
			blen = rd32(bh + 4, cc.big_endian);
			if (blen < 12u || blen > MAX_BLOCK_BYTES)
				break;
			body = (og_u8 *)malloc(blen - 8u);
			if (!body) {
				rc = 1;
				goto out;
			}
			if (read_exact(cc.f, body, blen - 8u) != 0) {
				free(body);
				break;
			}
			ex.stats.input_bytes += blen;
			if (btype == 0x0a0d0d0au) {
				/* First SHB handled before the loop; later
				 * section headers are skipped (byte order
				 * assumed unchanged). */
			} else if (btype == 0x00000001u) {
				if (n_ifaces < MAX_PCAPNG_IFACES) {
					struct pcapng_iface *ifc =
						&ifaces[n_ifaces++];
					og_u32 opt_off = 8;
					og_u32 opt_end = blen - 12u;

					ifc->linktype = rd16(body, cc.big_endian);
					ifc->tsresol = 6;
					ifc->have_tsresol = 1;
					while (opt_off + 4 <= opt_end) {
						og_u16 code = rd16(body + opt_off,
								   cc.big_endian);
						og_u16 olen = rd16(body + opt_off + 2,
								   cc.big_endian);

						opt_off += 4;
						if (code == 0)
							break;
						if (opt_off + olen > opt_end)
							break;
						if (code == 9 && olen >= 1)
							ifc->tsresol =
								body[opt_off];
						opt_off += (olen + 3u) & ~3u;
					}
				}
			} else if (btype == 0x00000006u) { /* EPB */
				og_u32 iface = rd32(body, cc.big_endian);
				og_u32 tsh = rd32(body + 4, cc.big_endian);
				og_u32 tsl = rd32(body + 8, cc.big_endian);
				og_u32 caplen = rd32(body + 12, cc.big_endian);
				og_u32 origlen = rd32(body + 16, cc.big_endian);
				og_u64 raw = ((og_u64)tsh << 32) | tsl;
				og_u32 avail = blen - 12u - 20u;

				if (caplen > avail)
					caplen = avail;
				if (caplen > origlen)
					caplen = origlen;
				if (n_ifaces == 0) {
					free(body);
					break;
				}
				if (iface >= n_ifaces)
					iface = 0;
				process_packet(&ex, body + 20, caplen,
					       ifaces[iface].linktype,
					       pcapng_ts_to_ns(raw,
							       &ifaces[iface]));
			} else if (btype == 0x00000003u) { /* SPB */
				og_u32 origlen = rd32(body, cc.big_endian);
				og_u32 caplen = blen - 12u - 4u;

				if (caplen > origlen)
					caplen = origlen;
				if (n_ifaces > 0)
					process_packet(&ex, body + 4, caplen,
						       ifaces[0].linktype, 0);
			}
			free(body);
		}
	} else {
		struct capture_ctx rec_cc;
		og_u8 hdr[16];
		og_u8 *data_buf = NULL;
		size_t data_cap = 0;

		rec_cc = cc;
		rec_cc.buf = data_buf;
		rec_cc.buf_cap = data_cap;
		for (;;) {
			og_u32 ts_sec, ts_frac, incl, orig;

			if (read_exact(cc.f, hdr, 16) != 0)
				break;
			ts_sec = rd32(hdr, cc.big_endian);
			ts_frac = rd32(hdr + 4, cc.big_endian);
			incl = rd32(hdr + 8, cc.big_endian);
			orig = rd32(hdr + 12, cc.big_endian);
			(void)orig;
			if (incl > MAX_BLOCK_BYTES)
				break;
			if (incl > rec_cc.buf_cap) {
				og_u8 *nb = (og_u8 *)realloc(rec_cc.buf, incl);

				if (!nb) {
					rc = 1;
					goto out;
				}
				rec_cc.buf = nb;
				rec_cc.buf_cap = incl;
			}
			if (read_exact(cc.f, rec_cc.buf, incl) != 0)
				break;
			ex.stats.input_bytes += incl + 16u;
			{
				og_u64 ts_ns = cc.pcap_ns
					? (og_u64)ts_sec * 1000000000ULL +
					  (og_u64)ts_frac
					: (og_u64)ts_sec * 1000000000ULL +
					  (og_u64)ts_frac * 1000ULL;

				process_packet(&ex, rec_cc.buf, incl, linktype,
					       ts_ns);
			}
		}
		free(rec_cc.buf);
	}

	/* EOF: flush every live flow oldest -> newest. */
	while (ex.flows.tail >= 0) {
		int idx = ex.flows.tail;

		flow_entry_remove(&ex.flows, idx, &ex);
	}

out:
	{
		og_u64 elapsed_ns = now_ns_monotonic() - ex.start_ns;
		double secs = elapsed_ns ? (double)elapsed_ns / 1e9 : 0.0;

		if (ex.out)
			fflush(ex.out);
		if (ex.opt.stats_json) {
			FILE *sf = fopen(ex.opt.stats_json, "w");

			if (!sf)
				rc = 1;
			else {
				fprintf(sf,
					"{\"abi_sha256\":\"%s\","
					"\"total_packets\":%llu,"
					"\"ipv4_packets\":%llu,"
					"\"ipv6_packets\":%llu,"
					"\"tcp_packets\":%llu,"
					"\"udp_packets\":%llu,"
					"\"vlan_packets\":%llu,"
					"\"total_flows\":%llu,"
					"\"short_flows\":%llu,"
					"\"snapshots_per_stage\":{\"1\":%llu,"
					"\"2\":%llu,\"3\":%llu,\"4\":%llu},"
					"\"evicted_flows\":%llu,"
					"\"parse_errors\":%llu,"
					"\"unsupported_linktype_pkts\":%llu,"
					"\"src_table_resets\":%llu,"
					"\"input_bytes\":%llu,"
					"\"peak_rss_kb\":%u,"
					"\"throughput_pkts_per_sec\":%llu}\n",
					OG_ABI_V2_SHA256,
					(unsigned long long)ex.stats.total_packets,
					(unsigned long long)ex.stats.ipv4_packets,
					(unsigned long long)ex.stats.ipv6_packets,
					(unsigned long long)ex.stats.tcp_packets,
					(unsigned long long)ex.stats.udp_packets,
					(unsigned long long)ex.stats.vlan_packets,
					(unsigned long long)ex.stats.total_flows,
					(unsigned long long)ex.stats.short_flows,
					(unsigned long long)ex.stats.snapshots[1],
					(unsigned long long)ex.stats.snapshots[2],
					(unsigned long long)ex.stats.snapshots[3],
					(unsigned long long)ex.stats.snapshots[4],
					(unsigned long long)ex.stats.evicted_flows,
					(unsigned long long)ex.stats.parse_errors,
					(unsigned long long)ex.stats
						.unsupported_linktype_pkts,
					(unsigned long long)ex.stats.src_table_resets,
					(unsigned long long)ex.stats.input_bytes,
					peak_rss_kb(),
					(unsigned long long)(secs > 0.0
						? (double)ex.stats.total_packets / secs
						: 0.0));
				fclose(sf);
			}
		}
		flow_table_free(&ex.flows);
		src_table_free(&ex.srcs);
		if (cc.f && cc.f != stdin)
			fclose(cc.f);
		if (ex.out && ex.out != stdout)
			fclose(ex.out);
	}
	return rc;
}
