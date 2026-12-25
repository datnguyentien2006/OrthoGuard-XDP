// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP v2 data-plane test harness (Track A).
 *
 * libbpf loader (libbpf 1.3.0) + verifier-log capture + kernel/userspace
 * parity + hot-swap + BPF_PROG_TEST_RUN micro-benchmark.
 *
 *   1. Verifier: opens and loads data_plane/v2/og_xdp_v2.bpf.o and
 *      data_plane/v2/og_tc_egress_v2.bpf.o with BPF_LOG_LEVEL1, prints
 *      the verifier log and the verified instruction count per program,
 *      plus the static maximum r10 stack offset as a stack-depth proxy
 *      (the level-1 log does not expose the verifier's stack number).
 *   2. Populates og_models_map from common/og_models_v2_exported.h
 *      (flat OGM2 binaries parsed into the fixed og_v2_model_bundle),
 *      og_progs_map with the loaded program fds, and the scratch map.
 *   3. Parity: crafted TCP/TLS/UDP-DNS/ICMP/flood/keep-alive flows are
 *      replayed packet by packet through BPF_PROG_TEST_RUN; after every
 *      packet the kernel f0..f29 (read back from the per-CPU scratch
 *      map), stage scores, verdict and the whole flow record are
 *      compared against a userspace reference that reuses the frozen
 *      common/og_features_v2.h (non-__BPF__ path) and the exported model
 *      arrays. A deterministic timestamp override in the scratch record
 *      makes the time-derived features exactly comparable.
 *   4. Hot swap: tier2_active_slot and mtd_epoch_salt are changed in
 *      og_models_map without reloading anything; the next run must use
 *      the new tier-2 program / expert assignment.
 *   5. Unit checks: userspace DNS qname f23/f24 + reverse-tuple
 *      canonical-key parity, live DNS qname f23/f24, periodic re-eval
 *      after TC egress updates f28/f29, and egress_drop counting.
 *   6. Benchmark: BPF_PROG_TEST_RUN with repeat=100000 for the cached
 *      pass / cached drop / tier-0.5 / tier-1 clear-benign /
 *      tier-1->tier-2 GBDT-MTD / tier-1->tier-2 TinyMLP / TC egress paths.
 *
 * Honesty notes (project-memory Rules 3 and 9): every number printed
 * here comes from BPF_PROG_TEST_RUN on the running kernel; under WSL2
 * this is the generic path, labelled as such, and is never a native-XDP
 * line-rate claim. If a kernel privilege is missing, the exact errno is
 * printed and the affected section is skipped - nothing is faked.
 *
 * Build (WSL2 Ubuntu-24.04, gcc 13, libbpf 1.3.0):
 *   gcc -O2 -std=gnu11 -Wall -Wextra -Werror -I common -I data_plane/v2 \
 *       tools/og_v2_dataplane/og_v2_test_harness.c \
 *       -o /tmp/og_v2_test_harness -lbpf -lelf -lz
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <sched.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "og_abi_v2.h"
#include "og_features_v2.h"
#include "og_model_v2_abi.h"
#include "og_maps_v2.h"
#include "og_models_v2_exported.h"

/* The exported header is generated together with the calibrated operating
 * points. A stale header must fail the build instead of silently keeping
 * the uncalibrated OG_V2_DEFAULT_TAU_* placeholders. */
#if !defined(OG_EXPORTED_TAU_05) || !defined(OG_EXPORTED_TAU_2_GBDT) || \
	!defined(OG_EXPORTED_TAU_2_MLP)
#error "common/og_models_v2_exported.h lacks OG_EXPORTED_TAU_*; regenerate the exported models header"
#endif

/* ------------------------------------------------------------------ */
/* configuration                                                       */
/* ------------------------------------------------------------------ */
#define REF_MAX_FLOWS 256
#define REF_MAX_SRC 256
#define MAX_STEPS 160
#define PKT_MAX 512
#define LOG_CAP (4u << 20)

static const char *g_xdp_path = "data_plane/v2/og_xdp_v2.bpf.o";
static const char *g_tc_path = "data_plane/v2/og_tc_egress_v2.bpf.o";
static int g_bench_repeat = 100000;
static int g_no_bench;
static int g_ref_only;
static og_u32 g_cov_prog[8];
static og_u32 g_cov_stage[8];
static og_u32 g_cov_drop;
static og_u32 g_cov_pass;

static int g_failures;
static int g_checks;

static void check(int cond, const char *fmt, ...)
{
	va_list ap;

	g_checks++;
	if (cond)
		return;
	g_failures++;
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

/* ------------------------------------------------------------------ */
/* objects and maps                                                    */
/* ------------------------------------------------------------------ */
static struct bpf_object *g_xdp_obj;
static struct bpf_object *g_tc_obj;
static struct bpf_program *g_prog_entry;
static struct bpf_program *g_prog_t05;
static struct bpf_program *g_prog_tier1;
static struct bpf_program *g_prog_t2_gbdt;
static struct bpf_program *g_prog_t2_mlp;
static struct bpf_program *g_prog_tc;
static struct bpf_map *g_map_flow;
static struct bpf_map *g_map_src;
static struct bpf_map *g_map_models;
static struct bpf_map *g_map_scratch;
static struct bpf_map *g_map_progs;
static struct bpf_map *g_map_stats;
static int g_ncpus;
static unsigned char *g_percpu_buf;
static size_t g_percpu_vlen;

static int flow_fd(void)
{
	return bpf_map__fd(g_map_flow);
}

static int src_fd(void)
{
	return bpf_map__fd(g_map_src);
}

static int scratch_fd(void)
{
	return bpf_map__fd(g_map_scratch);
}

/* ------------------------------------------------------------------ */
/* verifier log capture                                                */
/* ------------------------------------------------------------------ */
static char g_log[LOG_CAP];
static size_t g_log_len;

static int log_print_cb(enum libbpf_print_level level, const char *fmt,
			va_list args)
{
	int n;

	(void)level;
	if (g_log_len + 1 >= sizeof(g_log))
		return 0;
	n = vsnprintf(g_log + g_log_len, sizeof(g_log) - g_log_len, fmt, args);
	if (n > 0) {
		size_t add = (size_t)n;

		if (add > sizeof(g_log) - g_log_len - 1)
			add = sizeof(g_log) - g_log_len - 1;
		g_log_len += add;
	}
	return 0;
}

static void print_verifier_summary(void)
{
	const char *p = g_log;
	int n = 0;

	printf("\n== verifier log (BPF_LOG_LEVEL1) ==\n%s\n", g_log);
	if (g_log_len + 1 >= sizeof(g_log))
		printf("(verifier log truncated at %zu bytes)\n",
		       sizeof(g_log));
	printf("== verifier summary ==\n");
	while ((p = strstr(p, "processed ")) != NULL) {
		unsigned long insns = 0;

		if (sscanf(p, "processed %lu insns", &insns) == 1)
			printf("  program[%d]: verified insns=%lu\n", n++,
			       insns);
		p += strlen("processed ");
	}
	if (n == 0)
		printf("  (no 'processed N insns' lines captured)\n");
}

static int prog_static_stack(const struct bpf_program *p)
{
	const struct bpf_insn *insns = bpf_program__insns(p);
	size_t n = bpf_program__insn_cnt(p);
	int max = 0;
	size_t i;

	for (i = 0; i < n; i++) {
		const struct bpf_insn *in = &insns[i];
		int cls = BPF_CLASS(in->code);
		int sz;
		int depth;

		if (cls != BPF_LDX && cls != BPF_ST && cls != BPF_STX)
			continue;
		if (in->dst_reg != BPF_REG_10 && in->src_reg != BPF_REG_10)
			continue;
		switch (BPF_SIZE(in->code)) {
		case BPF_W:
			sz = 4;
			break;
		case BPF_H:
			sz = 2;
			break;
		case BPF_B:
			sz = 1;
			break;
		case BPF_DW:
			sz = 8;
			break;
		default:
			continue;
		}
		depth = -(int)in->off + sz;
		if (depth > max)
			max = depth;
	}
	return max;
}

static void print_program_stacks(void)
{
	struct bpf_program *p;

	printf("== static stack proxy (max r10 offset, not the verifier "
	       "number) ==\n");
	if (g_xdp_obj)
		bpf_object__for_each_program(p, g_xdp_obj)
			printf("  xdp: %-20s %d bytes\n", bpf_program__name(p),
			       prog_static_stack(p));
	if (g_tc_obj)
		bpf_object__for_each_program(p, g_tc_obj)
			printf("  tc : %-20s %d bytes\n", bpf_program__name(p),
			       prog_static_stack(p));
}

/* ------------------------------------------------------------------ */
/* map helpers                                                         */
/* ------------------------------------------------------------------ */
static int map_update(int fd, const void *key, const void *val)
{
	return bpf_map_update_elem(fd, key, val, BPF_ANY);
}

static int percpu_lookup(int fd, const void *key, void *out, size_t vsize)
{
	size_t vlen = (vsize + 7u) & ~7u;
	int cpu;

	if (bpf_map_lookup_elem(fd, key, g_percpu_buf))
		return -1;
	cpu = sched_getcpu();
	if (cpu < 0 || cpu >= g_ncpus)
		cpu = 0;
	memcpy(out, g_percpu_buf + (size_t)cpu * vlen, vsize);
	return 0;
}

static int percpu_update(int fd, const void *key, const void *val, size_t vsize)
{
	size_t vlen = (vsize + 7u) & ~7u;
	int c;

	for (c = 0; c < g_ncpus; c++) {
		memset(g_percpu_buf + (size_t)c * vlen, 0, vlen);
		memcpy(g_percpu_buf + (size_t)c * vlen, val, vsize);
	}
	return bpf_map_update_elem(fd, key, g_percpu_buf, BPF_ANY);
}

/* ------------------------------------------------------------------ */
/* OGM2 binary parsing into the fixed bundle                           */
/* ------------------------------------------------------------------ */
struct reader {
	const unsigned char *b;
	size_t len;
	size_t off;
	int err;
};

static og_u32 rd_u32(struct reader *r)
{
	og_u32 v;

	if (r->err || r->off + 4 > r->len) {
		r->err = 1;
		return 0;
	}
	v = (og_u32)r->b[r->off] | ((og_u32)r->b[r->off + 1] << 8) |
	    ((og_u32)r->b[r->off + 2] << 16) | ((og_u32)r->b[r->off + 3] << 24);
	r->off += 4;
	return v;
}

static og_s32 rd_i32(struct reader *r)
{
	return (og_s32)rd_u32(r);
}

static og_s8 rd_i8(struct reader *r)
{
	if (r->err || r->off + 1 > r->len) {
		r->err = 1;
		return 0;
	}
	return (og_s8)r->b[r->off++];
}

static int rd_header(struct reader *r, og_u32 *kind, og_u32 *n_units,
		     og_u32 *shift)
{
	if (rd_u32(r) != OG_MODEL_MAGIC)
		return -1;
	*kind = rd_u32(r);
	*n_units = rd_u32(r);
	*shift = rd_u32(r);
	return r->err ? -1 : 0;
}

/*
 * Parse one exported OGM2 GBDT binary into a fixed tree array. Node wire
 * order is (feature, threshold, left, right, leaf_score); child indices
 * and feature ids are validated against the fixed capacities here so the
 * BPF side can rely on them being sane.
 */
#define DEFINE_PARSE_GBDT(fname, out_type, max_trees, max_nodes)               \
	static int fname(const unsigned char *buf, og_u32 len, out_type *out)   \
	{                                                                      \
		struct reader r = {buf, len, 0, 0};                             \
		og_u32 kind, n_units, shift, t, i;                              \
                                                                               \
		if (rd_header(&r, &kind, &n_units, &shift))                     \
			return -1;                                             \
		if (kind != OG_MODEL_KIND_GBDT || n_units > (max_trees))        \
			return -1;                                             \
		out->score_shift = shift;                                       \
		out->n_trees = n_units;                                         \
		for (t = 0; t < n_units; t++) {                                 \
			og_u32 nn = rd_u32(&r);                                \
                                                                               \
			if (r.err || nn > (max_nodes))                          \
				return -1;                                     \
			out->trees[t].n_nodes = nn;                             \
			out->trees[t].root = 0;                                 \
			for (i = 0; i < nn; i++) {                              \
				struct og_v2_tree_node *nd =                   \
					&out->trees[t].nodes[i];                \
				og_s32 feature = rd_i32(&r);                   \
				og_s32 threshold = rd_i32(&r);                 \
				og_s32 left = rd_i32(&r);                      \
				og_s32 right = rd_i32(&r);                     \
				og_s32 leaf = rd_i32(&r);                      \
                                                                               \
				if (r.err)                                     \
					return -1;                             \
				if (feature >= OG_V2_FEAT_PAD)                  \
					return -1;                             \
				if (feature >= 0 &&                            \
				    (left < 0 || (og_u32)left >= nn ||          \
				     right < 0 || (og_u32)right >= nn))         \
					return -1;                             \
				nd->threshold = threshold;                     \
				nd->leaf_score = leaf;                         \
				nd->feature = (og_s8)feature;                  \
				nd->left = feature >= 0 ? (og_u8)left : 0;     \
				nd->right = feature >= 0 ? (og_u8)right : 0;   \
				nd->pad = 0;                                   \
			}                                                      \
		}                                                              \
		return r.off == r.len ? 0 : -1;                                 \
	}

DEFINE_PARSE_GBDT(parse_gbdt_t05, struct og_v2_gbdt_t05, OG_V2_T05_MAX_TREES,
		  OG_V2_T05_MAX_NODES_PER_TREE)
DEFINE_PARSE_GBDT(parse_gbdt_t1, struct og_v2_gbdt_t1, OG_V2_T1_MAX_TREES,
		  OG_V2_T1_MAX_NODES_PER_TREE)
DEFINE_PARSE_GBDT(parse_gbdt_exp, struct og_v2_gbdt_expert, OG_V2_EXP_MAX_TREES,
		  OG_V2_EXP_MAX_NODES_PER_TREE)

static int parse_mlp(const unsigned char *buf, og_u32 len,
		     struct og_v2_mlp *out)
{
	struct reader r = {buf, len, 0, 0};
	og_u32 kind, n_units, shift, n_in, i, l, o;

	if (rd_header(&r, &kind, &n_units, &shift))
		return -1;
	if (kind != OG_MODEL_KIND_MLP || n_units != OG_V2_MLP_REQUIRED_LAYERS)
		return -1;
	n_in = rd_u32(&r);
	if (r.err || n_in > OG_V2_MLP_MAX_IN)
		return -1;
	out->n_layers = n_units;
	out->n_in = n_in;
	for (i = 0; i < n_in; i++)
		out->mean_q4[i] = rd_i32(&r);
	for (i = 0; i < n_in; i++)
		out->inv_std_q8[i] = rd_i32(&r);
	for (l = 0; l < n_units; l++) {
		struct og_v2_mlp_layer *ly = &out->layers[l];

		ly->in_dim = rd_u32(&r);
		ly->out_dim = rd_u32(&r);
		ly->shift = rd_i32(&r);
		if (r.err || ly->in_dim > OG_V2_MLP_MAX_IN ||
		    ly->out_dim > OG_V2_MLP_MAX_OUT)
			return -1;
		for (o = 0; o < ly->out_dim; o++)
			for (i = 0; i < ly->in_dim; i++)
				ly->weights[o][i] = rd_i8(&r);
		for (o = 0; o < ly->out_dim; o++)
			ly->bias[o] = rd_i32(&r);
	}
	return r.off == r.len ? 0 : -1;
}

/* Shipped tier-1 leaf classes as parsed from the exported sidecar,
 * saved so per-scenario forcing can restore them. */
static og_u8 g_shipped_tier1_leaf_class[OG_V2_T1_MAX_NODES_PER_TREE];

static struct og_v2_model_bundle g_bundle;

static int build_bundle(struct og_v2_model_bundle *b)
{
	memset(b, 0, sizeof(*b));
	b->magic = OG_V2_MODEL_BUNDLE_MAGIC;
	b->abi_version = OG_V2_ABI_VERSION;
	b->tau_05 = OG_EXPORTED_TAU_05;
	b->tau_2 = OG_EXPORTED_TAU_2_GBDT;
	b->tau_2_mlp = OG_EXPORTED_TAU_2_MLP;
	b->mtd_epoch_salt = OG_V2_DEFAULT_MTD_EPOCH_SALT;
	b->tier2_active_slot = OG_V2_DEFAULT_TIER2_ACTIVE_SLOT;
	if (parse_gbdt_t05(og_model_tier0_5, og_model_tier0_5_len,
			   &b->tier0_5))
		return -1;
	if (parse_gbdt_t1(og_model_tier1_eps05, og_model_tier1_eps05_len,
			  &b->tier1))
		return -1;
	/* Tier-1 exact leaf classes (sidecar in the exported header):
	 * copy defensively -- at most the fixed node capacity, unknown
	 * codes collapse to 0 (ESCALATE), and every node the sidecar
	 * does not cover keeps the memset 0 default. */
	{
		og_u32 i;
		og_u32 n = (og_u32)(sizeof(og_exported_tier1_leaf_class) /
				    sizeof(og_exported_tier1_leaf_class[0]));

		if (n > (og_u32)OG_V2_T1_MAX_NODES_PER_TREE)
			n = OG_V2_T1_MAX_NODES_PER_TREE;
		for (i = 0; i < n; i++) {
			og_u8 c = (og_u8)og_exported_tier1_leaf_class[i];

			b->tier1_leaf_class[i] =
				c <= OG_V2_T1_LEAF_CLEAR_ATTACK ? c
				: (og_u8)OG_V2_T1_LEAF_ESCALATE;
		}
		memcpy(g_shipped_tier1_leaf_class, b->tier1_leaf_class,
		       sizeof(g_shipped_tier1_leaf_class));
	}
	if (parse_gbdt_exp(og_model_expert_0, og_model_expert_0_len,
			   &b->expert[0]))
		return -1;
	if (parse_gbdt_exp(og_model_expert_1, og_model_expert_1_len,
			   &b->expert[1]))
		return -1;
	if (parse_gbdt_exp(og_model_expert_2, og_model_expert_2_len,
			   &b->expert[2]))
		return -1;
	if (parse_mlp(og_model_tiny_mlp_int8, og_model_tiny_mlp_int8_len,
		      &b->tiny_mlp))
		return -1;
	return 0;
}

static int update_models(void)
{
	og_u32 zero = 0;

	return map_update(bpf_map__fd(g_map_models), &zero, &g_bundle);
}

/* Keep every exported array referenced (they are file-static in the
 * generated header and -Wunused-const-variable is on). */
static unsigned long exported_inventory(void)
{
	unsigned long sum = 0;

	sum += og_model_tier0_5_len + og_model_tier1_eps0_len +
	       og_model_tier1_eps05_len + og_model_expert_0_len +
	       og_model_expert_1_len + og_model_expert_2_len +
	       og_model_tiny_mlp_int8_len + og_model_vanilla_len +
	       og_model_advtrain_len + og_model_static_gbdt_len;
	(void)og_model_tier1_eps0;
	(void)og_model_vanilla;
	(void)og_model_advtrain;
	(void)og_model_static_gbdt;
	return sum;
}

/* ------------------------------------------------------------------ */
/* packet construction                                                 */
/* ------------------------------------------------------------------ */
static void put_u16(og_u8 *p, og_u16 v)
{
	p[0] = (og_u8)(v >> 8);
	p[1] = (og_u8)v;
}

static void put_u32(og_u8 *p, og_u32 v)
{
	p[0] = (og_u8)(v >> 24);
	p[1] = (og_u8)(v >> 16);
	p[2] = (og_u8)(v >> 8);
	p[3] = (og_u8)v;
}

static og_u32 put_eth(og_u8 *b, og_u16 type)
{
	memset(b, 0, 12);
	b[0] = 0x02;
	b[1] = 0x11;
	b[2] = 0x22;
	b[3] = 0x33;
	b[4] = 0x44;
	b[5] = 0x55;
	b[6] = 0x66;
	b[7] = 0x77;
	b[8] = 0x88;
	b[9] = 0x99;
	b[10] = 0xaa;
	b[11] = 0xbb;
	put_u16(b + 12, type);
	return 14;
}

static og_u32 put_ip4(og_u8 *b, og_u32 off, og_u32 sip, og_u32 dip,
		      og_u8 proto, og_u32 l4_len)
{
	og_u32 tot = 20u + l4_len;

	b[off] = 0x45;
	b[off + 1] = 0;
	put_u16(b + off + 2, (og_u16)tot);
	put_u16(b + off + 4, 0);
	put_u16(b + off + 6, 0);
	b[off + 8] = 64;
	b[off + 9] = proto;
	put_u16(b + off + 10, 0);
	put_u32(b + off + 12, sip);
	put_u32(b + off + 16, dip);
	return off + 20;
}

static og_u32 build_tcp(og_u8 *b, og_u32 sip, og_u32 dip, og_u16 sp, og_u16 dp,
			og_u8 flags, const og_u8 *pl, og_u32 plen)
{
	og_u32 o = put_eth(b, 0x0800);
	og_u32 tcp_len = 20u + plen;

	o = put_ip4(b, o, sip, dip, 6, tcp_len);
	put_u16(b + o, sp);
	put_u16(b + o + 2, dp);
	put_u32(b + o + 4, 1);
	put_u32(b + o + 8, 0);
	b[o + 12] = 0x50;
	b[o + 13] = flags;
	put_u16(b + o + 14, 0xffff);
	put_u16(b + o + 16, 0);
	put_u16(b + o + 18, 0);
	o += 20;
	if (plen) {
		memcpy(b + o, pl, plen);
		o += plen;
	}
	return o;
}

static og_u32 build_udp(og_u8 *b, og_u32 sip, og_u32 dip, og_u16 sp, og_u16 dp,
			const og_u8 *pl, og_u32 plen)
{
	og_u32 o = put_eth(b, 0x0800);
	og_u32 udp_len = 8u + plen;

	o = put_ip4(b, o, sip, dip, 17, udp_len);
	put_u16(b + o, sp);
	put_u16(b + o + 2, dp);
	put_u16(b + o + 4, (og_u16)udp_len);
	put_u16(b + o + 6, 0);
	o += 8;
	if (plen) {
		memcpy(b + o, pl, plen);
		o += plen;
	}
	return o;
}

static og_u32 build_icmp(og_u8 *b, og_u32 sip, og_u32 dip, og_u8 type,
			 const og_u8 *pl, og_u32 plen)
{
	og_u32 o = put_eth(b, 0x0800);
	og_u32 icmp_len = 8u + plen;

	o = put_ip4(b, o, sip, dip, 1, icmp_len);
	b[o] = type;
	b[o + 1] = 0;
	put_u16(b + o + 2, 0);
	put_u16(b + o + 4, 0x1234);
	put_u16(b + o + 6, 1);
	o += 8;
	if (plen) {
		memcpy(b + o, pl, plen);
		o += plen;
	}
	return o;
}

static void put_u24(og_u8 *p, og_u32 v)
{
	p[0] = (og_u8)(v >> 16);
	p[1] = (og_u8)(v >> 8);
	p[2] = (og_u8)v;
}

/* Minimal TLS 1.2 ClientHello with an SNI extension. */
static og_u32 build_tls_ch(og_u8 *out, const char *sni)
{
	og_u32 o = 5;
	og_u32 hs_off;
	og_u32 cs_off;
	og_u32 ext_len_off;
	og_u32 elen_off;
	og_u32 nlen = (og_u32)strlen(sni);
	og_u32 i;

	out[0] = 0x16;
	out[1] = 0x03;
	out[2] = 0x01;
	o = 5;
	out[o++] = 0x01; /* ClientHello */
	hs_off = o;
	o += 3;
	out[o++] = 0x03; /* client version */
	out[o++] = 0x01;
	for (i = 0; i < 32; i++)
		out[o++] = (og_u8)(0x40u + i);
	out[o++] = 0; /* session id length */
	cs_off = o;
	o += 2;
	out[o++] = 0x13; /* two cipher suites */
	out[o++] = 0x01;
	out[o++] = 0x13;
	out[o++] = 0x02;
	put_u16(out + cs_off, 4);
	out[o++] = 1; /* compression methods */
	out[o++] = 0;
	ext_len_off = o;
	o += 2;
	out[o++] = 0; /* SNI extension type */
	out[o++] = 0;
	elen_off = o;
	o += 2;
	put_u16(out + o, (og_u16)(3u + nlen));
	o += 2;
	out[o++] = 0; /* host name */
	put_u16(out + o, (og_u16)nlen);
	o += 2;
	memcpy(out + o, sni, nlen);
	o += nlen;
	put_u16(out + elen_off, (og_u16)(3u + nlen));
	put_u16(out + ext_len_off, (og_u16)(o - (ext_len_off + 2)));
	put_u24(out + hs_off, o - (hs_off + 3));
	put_u16(out + 3, (og_u16)(o - 5));
	return o;
}

/* Minimal DNS query for a dotted name. */
static og_u32 build_dns_query(og_u8 *out, const char *name)
{
	og_u32 o = 12;
	const char *p = name;

	put_u16(out, 0x1234);
	put_u16(out + 2, 0x0100);
	put_u16(out + 4, 1);
	put_u16(out + 6, 0);
	put_u16(out + 8, 0);
	put_u16(out + 10, 0);
	while (*p) {
		const char *dot = strchr(p, '.');
		og_u32 l = dot ? (og_u32)(dot - p) : (og_u32)strlen(p);

		out[o++] = (og_u8)l;
		memcpy(out + o, p, l);
		o += l;
		p += l;
		if (*p == '.')
			p++;
	}
	out[o++] = 0;
	put_u16(out + o, 1); /* A */
	o += 2;
	put_u16(out + o, 1); /* IN */
	o += 2;
	return o;
}

/* ------------------------------------------------------------------ */
/* test-run wrappers                                                   */
/* ------------------------------------------------------------------ */
static int test_run_xdp(int fd, const void *pkt, og_u32 len, int repeat,
			og_u32 *retval, og_u32 *duration)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = pkt,
		    .data_size_in = len, .repeat = repeat);
	int err = bpf_prog_test_run_opts(fd, &opts);

	if (err)
		return err;
	*retval = opts.retval;
	if (duration)
		*duration = opts.duration;
	return 0;
}

static int test_run_tc(int fd, const void *pkt, og_u32 len, int repeat,
		       og_u32 *retval, og_u32 *duration)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = pkt,
		    .data_size_in = len, .repeat = repeat);
	int err = bpf_prog_test_run_opts(fd, &opts);

	if (err == -EINVAL) {
		struct __sk_buff skb;
		LIBBPF_OPTS(bpf_test_run_opts, o2, .data_in = pkt,
			    .data_size_in = len, .repeat = repeat,
			    .ctx_in = &skb, .ctx_size_in = sizeof(skb));

		memset(&skb, 0, sizeof(skb));
		err = bpf_prog_test_run_opts(fd, &o2);
		if (!err) {
			*retval = o2.retval;
			if (duration)
				*duration = o2.duration;
			return 0;
		}
	}
	if (err)
		return err;
	*retval = opts.retval;
	if (duration)
		*duration = opts.duration;
	return 0;
}

/* ------------------------------------------------------------------ */
/* userspace reference: independent model evaluators                   */
/* ------------------------------------------------------------------ */
static og_s32 ref_tree(const struct og_v2_tree_node *nodes, og_u32 n_nodes,
		       og_u32 root, const og_s32 *f)
{
	og_u32 idx = root;
	int guard;

	for (guard = 0; guard < 128; guard++) {
		if (idx >= n_nodes)
			return 0;
		if (nodes[idx].feature < 0)
			return nodes[idx].leaf_score;
		if ((og_u32)nodes[idx].feature >= OG_V2_FEAT_PAD)
			return 0;
		idx = f[(og_u32)nodes[idx].feature] <= nodes[idx].threshold
			      ? (og_u32)nodes[idx].left
			      : (og_u32)nodes[idx].right;
	}
	return 0;
}

static og_s32 ref_t05(const struct og_v2_gbdt_t05 *g, const og_s32 *f)
{
	og_s32 s = 0;
	og_u32 t;

	for (t = 0; t < OG_V2_T05_MAX_TREES; t++)
		s += ref_tree(g->trees[t].nodes, g->trees[t].n_nodes,
			      g->trees[t].root, f);
	return s;
}

static og_s32 ref_t1(const struct og_v2_gbdt_t1 *g, const og_s32 *f)
{
	og_s32 s = 0;
	og_u32 t;

	for (t = 0; t < OG_V2_T1_MAX_TREES; t++)
		s += ref_tree(g->trees[t].nodes, g->trees[t].n_nodes,
			      g->trees[t].root, f);
	return s;
}

/* Leaf-returning mirror of ref_tree: same traversal, but reports the
 * leaf node index that produced the score. The sentinel
 * OG_V2_T1_MAX_NODES_PER_TREE means no leaf was reached (out-of-range
 * index, invalid feature, or guard exhaustion), exactly like the
 * kernel leaf walker. */
static og_s32 ref_tree_leaf(const struct og_v2_tree_node *nodes,
			    og_u32 n_nodes, og_u32 root, const og_s32 *f,
			    og_u32 *leaf_idx_out)
{
	og_u32 idx = root;
	int guard;

	*leaf_idx_out = OG_V2_T1_MAX_NODES_PER_TREE;
	for (guard = 0; guard < 128; guard++) {
		if (idx >= OG_V2_T1_MAX_NODES_PER_TREE || idx >= n_nodes)
			return 0;
		if (nodes[idx].feature < 0) {
			*leaf_idx_out = idx;
			return nodes[idx].leaf_score;
		}
		if ((og_u32)nodes[idx].feature >= OG_V2_FEAT_PAD)
			return 0;
		idx = f[(og_u32)nodes[idx].feature] <= nodes[idx].threshold
			      ? (og_u32)nodes[idx].left
			      : (og_u32)nodes[idx].right;
	}
	return 0;
}

/* Tier-1 score + exact leaf class, mirroring xdp_og_v2_tier1: the
 * class table is read only for a leaf index proven inside both the
 * fixed capacity and the runtime node count; anything else (and any
 * code other than 1/2) is ESCALATE (0). The single tier-1 tree is
 * trees[0], the same tree ref_t1 sums over (OG_V2_T1_MAX_TREES == 1). */
static og_s32 ref_t1_leaf_class(const struct og_v2_model_bundle *b,
				const og_s32 *f, og_u8 *class_out)
{
	const struct og_v2_tree_t1 *tr = &b->tier1.trees[0];
	og_u32 leaf_idx;
	og_s32 score = ref_tree_leaf(tr->nodes, tr->n_nodes, tr->root, f,
				     &leaf_idx);

	*class_out = OG_V2_T1_LEAF_ESCALATE;
	if (leaf_idx < (og_u32)OG_V2_T1_MAX_NODES_PER_TREE &&
	    leaf_idx < tr->n_nodes)
		*class_out = b->tier1_leaf_class[leaf_idx];
	return score;
}

static og_s32 ref_exp(const struct og_v2_gbdt_expert *g, const og_s32 *f)
{
	og_s32 s = 0;
	og_u32 t;

	for (t = 0; t < OG_V2_EXP_MAX_TREES; t++)
		s += ref_tree(g->trees[t].nodes, g->trees[t].n_nodes,
			      g->trees[t].root, f);
	return s;
}

static og_s32 ref_weighted_score(og_s32 s0, og_s32 s1, og_s32 s2,
				 og_u32 primary)
{
	og_s32 num;
	og_s64 n;

	if (primary >= OG_V2_MAX_EXPERTS)
		primary = 0;
	if (primary == 0)
		num = 24 * s0 + 13 * s1 + 13 * s2;
	else if (primary == 1)
		num = 13 * s0 + 24 * s1 + 13 * s2;
	else
		num = 13 * s0 + 13 * s1 + 24 * s2;
	/* Python `//` (floor), not C truncation. */
	n = (og_s64)num;
	if (n >= 0)
		return (og_s32)(n / OG_V2_EXPERT_WEIGHT_DIV);
	return (og_s32)(-(((-n) + OG_V2_EXPERT_WEIGHT_DIV - 1) /
			  OG_V2_EXPERT_WEIGHT_DIV));
}

static og_s32 ref_t2_gbdt(const struct og_v2_model_bundle *b, og_u32 primary,
			  const og_s32 *f)
{
	og_s32 s0 = ref_exp(&b->expert[0], f);
	og_s32 s1 = ref_exp(&b->expert[1], f);
	og_s32 s2 = ref_exp(&b->expert[2], f);

	return ref_weighted_score(s0, s1, s2, primary);
}

static og_s32 ref_mlp(const struct og_v2_mlp *m, const og_s32 *f)
{
	int act[OG_V2_MLP_MAX_IN];
	int next[OG_V2_MLP_MAX_OUT];
	int i, o;
	og_u32 l;
	int n_in = (int)m->n_in;

	for (i = 0; i < n_in; i++) {
		int q = (((int)og_v2_ilog2_q4((unsigned int)f[i]) -
			  m->mean_q4[i]) *
			 m->inv_std_q8[i]) >>
			8;

		if (q < -127)
			q = -127;
		if (q > 127)
			q = 127;
		act[i] = q;
	}
	for (l = 0; l < m->n_layers; l++) {
		const struct og_v2_mlp_layer *ly = &m->layers[l];

		for (o = 0; o < (int)ly->out_dim; o++) {
			int acc = ly->bias[o];

			for (i = 0; i < (int)ly->in_dim; i++)
				acc += (int)ly->weights[o][i] * act[i];
			acc >>= ly->shift;
			if (l + 1 != m->n_layers && acc < 0)
				acc = 0;
			next[o] = acc;
		}
		for (o = 0; o < (int)ly->out_dim; o++)
			act[o] = next[o];
	}
	return act[0];
}

/* ------------------------------------------------------------------ */
/* unit cross-check: the exact shared evaluators (og_maps_v2.h)        */
/* compiled for userspace vs the independent reference above           */
/* ------------------------------------------------------------------ */
OG_V2_DEFINE_TREE_WALK(og_v2_walk_t05_u, OG_V2_T05_MAX_NODES_PER_TREE,
		      OG_V2_T05_MAX_DEPTH)
OG_V2_DEFINE_TREE_WALK(og_v2_walk_t1_u, OG_V2_T1_MAX_NODES_PER_TREE,
		      OG_V2_T1_MAX_DEPTH)
OG_V2_DEFINE_TREE_WALK_LEAF(og_v2_walk_t1_leaf_u, OG_V2_T1_MAX_NODES_PER_TREE,
		      OG_V2_T1_MAX_DEPTH)
OG_V2_DEFINE_TREE_WALK(og_v2_walk_exp_u, OG_V2_EXP_MAX_NODES_PER_TREE,
		      OG_V2_EXP_MAX_DEPTH)

static og_u32 g_rng = 0x12345678u;

static og_u32 rng_next(void)
{
	g_rng ^= g_rng << 13;
	g_rng ^= g_rng >> 17;
	g_rng ^= g_rng << 5;
	return g_rng;
}

static void crosscheck_unit(void)
{
	og_s32 f[OG_V2_FEAT_PAD];
	struct og_v2_model_bundle *b = &g_bundle;
	int v, t, i;

	for (v = 0; v < 64; v++) {
		for (i = 0; i < OG_V2_FEAT_PAD; i++) {
			og_u32 r = rng_next();

			f[i] = (r & 1u) ? (og_s32)(r % 4096u) - 2048
				       : (og_s32)(r >> 20);
		}
		for (t = 0; t < OG_V2_T05_MAX_TREES; t++) {
			const struct og_v2_tree_t05 *tr = &b->tier0_5.trees[t];
			og_s32 a = og_v2_walk_t05_u(tr->nodes, tr->n_nodes,
						   tr->root, f);
			og_s32 c = ref_tree(tr->nodes, tr->n_nodes, tr->root, f);

			check(a == c, "unit: t05 walker tree %d vec %d: %d != %d",
			      t, v, a, c);
		}
		for (t = 0; t < OG_V2_T1_MAX_TREES; t++) {
			const struct og_v2_tree_t1 *tr = &b->tier1.trees[t];
			og_s32 a = og_v2_walk_t1_u(tr->nodes, tr->n_nodes,
						  tr->root, f);
			og_s32 c = ref_tree(tr->nodes, tr->n_nodes, tr->root, f);
			og_u32 leaf_a = 9999u, leaf_c = 9999u;
			og_s32 al = og_v2_walk_t1_leaf_u(tr->nodes, tr->n_nodes,
							 tr->root, f,
							 &leaf_a);
			og_s32 cl = ref_tree_leaf(tr->nodes, tr->n_nodes,
						  tr->root, f, &leaf_c);

			check(a == c, "unit: t1 walker tree %d vec %d: %d != %d",
			      t, v, a, c);
			check(al == cl && leaf_a == leaf_c,
			      "unit: t1 leaf walker tree %d vec %d: "
			      "score %d/%d leaf %u/%u",
			      t, v, al, cl, leaf_a, leaf_c);
			/* Single-tree tier-1: summed score == leaf score. */
			check(ref_t1(&b->tier1, f) == al,
			      "unit: t1 summed score != leaf score vec %d", v);
		}
		for (t = 0; t < OG_V2_EXP_MAX_TREES; t++) {
			const struct og_v2_tree_exp *tr = &b->expert[0].trees[t];
			og_s32 a = og_v2_walk_exp_u(tr->nodes, tr->n_nodes,
						   tr->root, f);
			og_s32 c = ref_tree(tr->nodes, tr->n_nodes, tr->root, f);

			check(a == c, "unit: exp walker tree %d vec %d: %d != %d",
			      t, v, a, c);
		}
		{
			og_s32 act[OG_V2_MLP_MAX_IN];
			og_s32 next[OG_V2_MLP_MAX_OUT];
			og_s32 a = og_v2_mlp_forward(&b->tiny_mlp, f, act, next);
			og_s32 c = ref_mlp(&b->tiny_mlp, f);

			check(a == c, "unit: mlp vec %d: %d != %d", v, a, c);
		}
		{
			og_s32 s0 = (og_s32)(rng_next() % 20001u) - 10000;
			og_s32 s1 = (og_s32)(rng_next() % 20001u) - 10000;
			og_s32 s2 = (og_s32)(rng_next() % 20001u) - 10000;
			og_u32 primary = rng_next() % 5u;
			og_s32 a = og_v2_weighted_expert_score(s0, s1, s2,
							       primary);
			og_s32 c = ref_weighted_score(s0, s1, s2, primary);

			check(a == c, "unit: weighted vec %d: %d != %d", v, a,
			      c);
		}
	}
	{
		struct og_v2_tree_node nodes[4];
		og_s32 ff[OG_V2_FEAT_PAD];

		memset(nodes, 0, sizeof(nodes));
		memset(ff, 0, sizeof(ff));
		check(og_v2_walk_t05_u(nodes, 0, 0, ff) == 0,
		      "unit: empty tree must score 0");
		check(og_v2_walk_t05_u(nodes, 4, 9999, ff) == 0,
		      "unit: out-of-range root must score 0");
		nodes[0].feature = 40;
		nodes[0].left = 0;
		nodes[0].right = 0;
		check(og_v2_walk_t05_u(nodes, 4, 0, ff) == 0,
		      "unit: out-of-range feature must score 0");
		{
			og_u32 leaf = 9999u;

			/* No leaf reached -> sentinel, never a bogus leaf:
			 * tier-1 routing must fail safe to ESCALATE. */
			check(og_v2_walk_t1_leaf_u(nodes, 0, 0, ff, &leaf) ==
				      0 &&
				      leaf == OG_V2_T1_MAX_NODES_PER_TREE,
			      "unit: empty t1 tree leaf must be sentinel");
			leaf = 9999u;
			check(og_v2_walk_t1_leaf_u(nodes, 4, 9999, ff,
						   &leaf) == 0 &&
				      leaf == OG_V2_T1_MAX_NODES_PER_TREE,
			      "unit: out-of-range t1 root leaf must be "
			      "sentinel");
			leaf = 9999u;
			check(og_v2_walk_t1_leaf_u(nodes, 4, 0, ff, &leaf) ==
				      0 &&
				      leaf == OG_V2_T1_MAX_NODES_PER_TREE,
			      "unit: invalid-feature t1 leaf must be sentinel");
			memset(nodes, 0, sizeof(nodes));
			nodes[0].feature = -1;
			nodes[0].leaf_score = 777;
			leaf = 9999u;
			check(og_v2_walk_t1_leaf_u(nodes, 4, 0, ff, &leaf) ==
				      777 &&
				      leaf == 0,
			      "unit: root leaf must report leaf 0");
		}
	}
	/* Stage 1 parser / reverse-tuple unit checks (userspace branch of
	 * the shared helpers): DNS qname f23/f24 values and canonical key
	 * reconstruction for TC egress lookups. */
	{
		og_u8 dns[128], tcpdns[132], resp[128], qdz[128];
		og_u32 dlen = build_dns_query(
			dns, "a.very.long.subdomain.example.org");
		struct og_v2_dns_meta dm;

		memset(&dm, 0, sizeof(dm));
		check(og_v2_parse_dns_qname(dns, dns + dlen, 53, 17, &dm) ==
			      1,
		      "unit: UDP DNS query must parse");
		check(dm.qname_len == 33 && dm.entropy_x100 == 395,
		      "unit: UDP DNS qname f23/f24 = (%u,%u), expected "
		      "(33,395)",
		      (unsigned int)dm.qname_len,
		      (unsigned int)dm.entropy_x100);
		put_u16(tcpdns, (og_u16)dlen);
		memcpy(tcpdns + 2, dns, dlen);
		memset(&dm, 0, sizeof(dm));
		check(og_v2_parse_dns_qname(tcpdns, tcpdns + dlen + 2, 53, 6,
					    &dm) == 1,
		      "unit: TCP DNS query must parse");
		check(dm.qname_len == 33 && dm.entropy_x100 == 395,
		      "unit: TCP DNS qname f23/f24 = (%u,%u), expected "
		      "(33,395)",
		      (unsigned int)dm.qname_len,
		      (unsigned int)dm.entropy_x100);
		memcpy(resp, dns, dlen);
		resp[2] |= 0x80u; /* QR=1 response, not a query */
		check(og_v2_parse_dns_qname(resp, resp + dlen, 53, 17, &dm) ==
			      0,
		      "unit: DNS response (QR=1) must be rejected");
		memcpy(qdz, dns, dlen);
		qdz[4] = 0;
		qdz[5] = 0; /* qdcount=0 */
		check(og_v2_parse_dns_qname(qdz, qdz + dlen, 53, 17, &dm) ==
			      0,
		      "unit: DNS query with qdcount=0 must be rejected");
		check(og_v2_parse_dns_qname(dns, dns + dlen, 54, 17, &dm) ==
			      0,
		      "unit: non-port-53 DNS must be ignored");
	}
	{
		struct og_v2_endpoint cli, srv;
		struct og_v2_flow_key k_ing, k_reply_args, k_fwd_args;
		og_u32 cli_is_a, reply_is_a, srv_is_a;

		memset(&cli, 0, sizeof(cli));
		memset(&srv, 0, sizeof(srv));
		cli.ip[0] = 0x0A000001u;
		cli.port = 40000;
		srv.ip[0] = 0x0A000002u;
		srv.port = 443;
		cli_is_a = (og_u32)og_v2_flow_key_build(&k_ing, &cli, &srv,
							6, 4);
		/* Egress reply: parser sx=server, dx=client; TC builds
		 * the key from (dst=client, src=server). */
		reply_is_a = (og_u32)og_v2_flow_key_build(
			&k_reply_args, &cli, &srv, 6, 4);
		check(cli_is_a == 1u && reply_is_a == cli_is_a &&
			      memcmp(&k_ing, &k_reply_args,
				     sizeof(k_ing)) == 0,
		      "unit: reverse-tuple reply lookup must rebuild the "
		      "ingress key and dst_is_a == client_is_a");
		/* Forwarded request at egress: TC builds the key from
		 * (dst=server, src=client). */
		srv_is_a = (og_u32)og_v2_flow_key_build(&k_fwd_args, &srv,
							&cli, 6, 4);
		check(memcmp(&k_ing, &k_fwd_args, sizeof(k_ing)) == 0 &&
			      srv_is_a != cli_is_a,
		      "unit: forward-direction egress lookup must flip x_is_a "
		      "and be rejected as a reply");
	}
	printf("unit cross-check: %d checks so far, %d failures\n", g_checks,
	       g_failures);
}

/* ------------------------------------------------------------------ */
/* userspace reference: cascade state machine                          */
/* ------------------------------------------------------------------ */
struct ref_flow_slot {
	int used;
	struct og_v2_flow_key key;
	struct og_v2_flow_rec rec;
};

struct ref_src_slot {
	int used;
	og_u32 ip;
	struct og_v2_src_state st;
};

struct ref_eval {
	int evaluated;
	og_u32 prog_id;
	og_u32 stage;
	og_s32 scores[4];
	og_s32 final_score;
	struct og_v2_feature_vec fv;
};

struct ref_outcome {
	int action;
	struct ref_eval ev;
};

static struct ref_flow_slot R_flows[REF_MAX_FLOWS];
static int R_nflows;
static struct ref_src_slot R_src[REF_MAX_SRC];
static int R_nsrc;
static og_s32 R_last_t1_score;

/* Reference mirror of the new per-CPU og_v2_stats counters checked by the
 * dedicated live unit tests. */
struct ref_stats {
	og_u64 egress_pkts;
	og_u64 egress_bytes;
	og_u64 egress_drop;
	og_u64 stage_periodic;
};
static struct ref_stats R_stats;

static void ref_reset(void)
{
	memset(R_flows, 0, sizeof(R_flows));
	memset(R_src, 0, sizeof(R_src));
	memset(&R_stats, 0, sizeof(R_stats));
	R_nflows = 0;
	R_nsrc = 0;
	R_last_t1_score = 0;
}

static struct ref_flow_slot *ref_flow_find(const struct og_v2_flow_key *k)
{
	int i;

	for (i = 0; i < R_nflows; i++)
		if (R_flows[i].used &&
		    memcmp(&R_flows[i].key, k, sizeof(*k)) == 0)
			return &R_flows[i];
	return NULL;
}

static struct ref_flow_slot *ref_flow_create(const struct og_v2_flow_key *k)
{
	struct ref_flow_slot *s;

	if (R_nflows >= REF_MAX_FLOWS) {
		check(0, "harness: reference flow table full (%d)",
		      REF_MAX_FLOWS);
		return NULL;
	}
	s = &R_flows[R_nflows++];
	memset(s, 0, sizeof(*s));
	s->used = 1;
	s->key = *k;
	return s;
}

static struct ref_src_slot *ref_src_find(og_u32 ip)
{
	int i;

	for (i = 0; i < R_nsrc; i++)
		if (R_src[i].used && R_src[i].ip == ip)
			return &R_src[i];
	return NULL;
}

static struct ref_src_slot *ref_src_create(og_u32 ip)
{
	struct ref_src_slot *s;

	if (R_nsrc >= REF_MAX_SRC) {
		check(0, "harness: reference source table full (%d)",
		      REF_MAX_SRC);
		return NULL;
	}
	s = &R_src[R_nsrc++];
	memset(s, 0, sizeof(*s));
	s->used = 1;
	s->ip = ip;
	return s;
}

/* Parse a packet exactly like the kernel: header fields from a bounded
 * prefix copy, payload pointer from the live packet. */
static int parse_pkt_bytes(const og_u8 *pkt, og_u32 len,
			   struct og_v2_pkt_info *pi,
			   struct og_v2_endpoint *sx,
			   struct og_v2_endpoint *dx)
{
	memset(pi, 0, sizeof(*pi));
	if (og_v2_parse_packet(pkt, pkt + len, pi, sx, dx) != 0)
		return -1;
	og_v2_pkt_payload(pkt, pkt + len, pi);
	return 0;
}

static int ref_egress(const og_u8 *pkt, og_u32 len,
		      const struct og_v2_model_bundle *b)
{
	struct og_v2_pkt_info pi;
	struct og_v2_endpoint sx, dx;
	struct og_v2_flow_key key;
	struct ref_flow_slot *fs;
	og_u32 dst_is_a;

	(void)b;
	if (parse_pkt_bytes(pkt, len, &pi, &sx, &dx) != 0)
		return 0;
	dst_is_a = (og_u32)og_v2_flow_key_build(&key, &dx, &sx, pi.proto, 4);
	fs = ref_flow_find(&key);
	if (!fs)
		return 0;
	if (dst_is_a != (og_u32)fs->rec.st.client_is_a)
		return 0; /* not a genuine server->client reply */
	og_v2_update_server(&fs->rec.st, pi.payload_len);
	fs->rec.egress_bytes += pi.payload_len;
	fs->rec.egress_pkts++;
	R_stats.egress_pkts++;
	R_stats.egress_bytes += pi.payload_len;
	if (fs->rec.verdict == OG_VERDICT_BLOCK)
		R_stats.egress_drop++;
	return 1;
}

/*
 * Mirror of xdp_og_v2_entry + the stage programs. Every branch, counter
 * and map write of the BPF side is reproduced on the frozen ABI helpers
 * (userspace branch) so a mismatch pinpoints glue drift.
 */
static void ref_xdp(const og_u8 *pkt, og_u32 len, og_u64 ts,
		    struct og_v2_model_bundle *b, struct ref_outcome *out)
{
	struct og_v2_pkt_info pi;
	struct og_v2_endpoint sx, dx;
	struct og_v2_flow_key key;
	struct ref_flow_slot *fs;
	struct og_v2_flow_rec *rec;
	struct ref_src_slot *ss;
	struct og_v2_feature_vec fv;
	og_u32 is_a;
	og_u32 pkt_dir;
	og_u32 cip;
	og_u16 srvp;
	og_u64 sec;
	og_u64 now_s;
	og_u32 rate = 0;
	og_u32 fanout = 0;
	int periodic = 0;
	og_u32 i;

	memset(out, 0, sizeof(*out));
	out->action = XDP_PASS;
	memset(&pi, 0, sizeof(pi));
	if (parse_pkt_bytes(pkt, len, &pi, &sx, &dx) != 0)
		return;
	/* Extractor parity: ICMP/other never enters the flow table. */
	if (pi.proto != 6 && pi.proto != 17)
		return;
	is_a = (og_u32)og_v2_flow_key_build(&key, &sx, &dx, pi.proto, 4);
	fs = ref_flow_find(&key);
	if (!fs) {
		fs = ref_flow_create(&key);
		if (!fs)
			return;
		fs->rec.st.client_is_a = (og_u8)og_v2_initial_client_is_a(
			is_a, pi.proto, pi.tcp_flags);
		fs->rec.st.proto = pi.proto;
		fs->rec.st.af = 4;
		fs->rec.st.first_ts_ns = ts;
		fs->rec.expert_id = og_v2_hash_key(&key, b->mtd_epoch_salt) %
				    OG_V2_MAX_EXPERTS;
		/* Creation-time per-source accounting, keyed by the CLIENT
		 * endpoint (mirrors og_extract_v2.c). */
		cip = fs->rec.st.client_is_a ? key.a.ip[0] : key.b.ip[0];
		srvp = fs->rec.st.client_is_a ? key.b.port : key.a.port;
		sec = ts / OG_V2_NS_PER_SEC;
		ss = ref_src_find(cip);
		if (!ss)
			ss = ref_src_create(cip);
		if (ss) {
			if (ss->st.epoch_sec != sec) {
				ss->st.epoch_sec = sec;
				ss->st.new_flows_1s = 0;
				ss->st.dport_bitmap = 0;
			}
			ss->st.new_flows_1s++;
			ss->st.dport_bitmap |= og_v2_srv_port_bit(srvp);
		}
	}
	rec = &fs->rec;
	if (rec->verdict == OG_VERDICT_BLOCK) {
		out->action = XDP_DROP;
		return;
	}
	pkt_dir = is_a == (og_u32)rec->st.client_is_a ? 1u : 0u;
	if (pkt_dir) {
		if (pi.proto == 6 && (pi.tcp_flags & 0x02u) &&
		    !(pi.tcp_flags & 0x10u) && rec->st.syn_ts_ns == 0)
			rec->st.syn_ts_ns = ts;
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

			if (og_v2_parse_tls_ch(pi.payload,
					      pkt + len, &tm)) {
				rec->st.tls_sni_len = tm.sni_len;
				rec->st.tls_cipher_cnt = tm.cipher_cnt;
			}
		}
		if (pi.dport == 53 && pi.payload_len > 0) {
			struct og_v2_dns_meta dm;

			if (og_v2_parse_dns_qname(pi.payload,
						 pkt + len, pi.dport,
						 pi.proto, &dm)) {
				rec->st.dns_qname_len = dm.qname_len;
				rec->st.dns_entropy_x100 = dm.entropy_x100;
			}
		}
		og_v2_update_flow_window(&rec->st, pi.frame_len,
					 pi.payload_len, ts, pi.tcp_flags);
		if (rec->st.total_pkts > (og_u64)OG_V2_MIN_PKTS_EVAL &&
		    (rec->st.total_pkts - (og_u64)OG_V2_MIN_PKTS_EVAL) %
			    (og_u64)OG_V2_PERIODIC_PKTS == 0)
			periodic = 1;
		if (periodic) {
			rec->window_epoch++;
			R_stats.stage_periodic++;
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

	if (rec->verdict == OG_VERDICT_CLEAR_BENIGN && !periodic)
		return;
	if (!pkt_dir)
		return;

	/* f26/f27: client endpoint's per-CPU 1s window, only when the
	 * epoch matches the flow's last-seen second. */
	cip = rec->st.client_is_a ? key.a.ip[0] : key.b.ip[0];
	now_s = rec->st.last_seen_ns / OG_V2_NS_PER_SEC;
	ss = ref_src_find(cip);
	if (ss && ss->st.epoch_sec == now_s) {
		rate = ss->st.new_flows_1s;
		fanout = og_v2_swar_popcount64(ss->st.dport_bitmap);
	}

	og_v2_extract_features(&rec->st, rate, fanout, &fv);
	if (rec->st.total_pkts == 1 &&
	    (rec->st.tls_sni_len || rec->st.tls_cipher_cnt ||
	     rec->st.dns_qname_len))
		out->ev.stage = OG_STAGE_EARLY_PKT1;
	else if (rec->st.total_pkts == 3)
		out->ev.stage = OG_STAGE_EARLY_PKT3;
	else if (rec->st.total_pkts == (og_u64)OG_V2_MIN_PKTS_EVAL)
		out->ev.stage = OG_STAGE_WINDOW_FIRST;
	else if (periodic)
		out->ev.stage = OG_STAGE_WINDOW_PERIODIC;
	else
		return;
	out->ev.evaluated = 1;
	out->ev.fv = fv;
	if (out->ev.stage == OG_STAGE_EARLY_PKT1)
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_EARLY_PKT1;
	else if (out->ev.stage == OG_STAGE_EARLY_PKT3)
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_EARLY_PKT3;
	else if (out->ev.stage == OG_STAGE_WINDOW_PERIODIC)
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_WINDOW_PERIODIC;
	else
		rec->st.stage_emitted |= OG_V2_STAGE_BIT_WINDOW_FIRST;

	for (i = 0; i < 4; i++)
		out->ev.scores[i] = 0;
	if (out->ev.stage == OG_STAGE_EARLY_PKT1 ||
	    out->ev.stage == OG_STAGE_EARLY_PKT3) {
		og_s32 score = ref_t05(&b->tier0_5, fv.f);

		out->ev.prog_id = OG_V2_PROG_T05;
		out->ev.scores[0] = score;
		out->ev.final_score = score;
		if (score > b->tau_05) {
			rec->verdict = OG_VERDICT_BLOCK;
			rec->last_score_t05 = score;
			rec->last_eval_pkt = rec->st.total_pkts;
			out->action = XDP_DROP;
		}
		return;
	}
	{
		og_u8 leaf_class;
		og_s32 score = ref_t1_leaf_class(b, fv.f, &leaf_class);

		R_last_t1_score = score;
		out->ev.prog_id = OG_V2_PROG_TIER1;
		out->ev.scores[1] = score;
		out->ev.final_score = score;
		if (leaf_class == OG_V2_T1_LEAF_CLEAR_ATTACK) {
			rec->verdict = OG_VERDICT_BLOCK;
			rec->last_score_t1 = score;
			rec->last_eval_pkt = rec->st.total_pkts;
			out->action = XDP_DROP;
			return;
		}
		if (leaf_class == OG_V2_T1_LEAF_CLEAR_BENIGN) {
			rec->verdict = OG_VERDICT_CLEAR_BENIGN;
			rec->last_score_t1 = score;
			rec->last_eval_pkt = rec->st.total_pkts;
			return;
		}
		/* Any other leaf class escalates to the active tier-2. */
		rec->tier_hits++;
		if (b->tier2_active_slot == OG_V2_SLOT_TIER2_TINYMLP) {
			og_s32 s2 = ref_mlp(&b->tiny_mlp, fv.f);

			out->ev.prog_id = OG_V2_PROG_T2_MLP;
			out->ev.scores[3] = s2;
			out->ev.final_score = s2;
			if (s2 > b->tau_2_mlp) {
				rec->verdict = OG_VERDICT_BLOCK;
				rec->last_score_t2 = s2;
				rec->last_eval_pkt = rec->st.total_pkts;
				out->action = XDP_DROP;
			}
		} else {
			og_s32 s2 = ref_t2_gbdt(b, rec->expert_id, fv.f);

			out->ev.prog_id = OG_V2_PROG_T2_GBDT;
			out->ev.scores[2] = s2;
			out->ev.final_score = s2;
			if (s2 > b->tau_2) {
				rec->verdict = OG_VERDICT_BLOCK;
				rec->last_score_t2 = s2;
				rec->last_eval_pkt = rec->st.total_pkts;
				out->action = XDP_DROP;
			}
		}
	}
}

/* ------------------------------------------------------------------ */
/* parity comparison                                                   */
/* ------------------------------------------------------------------ */
static const char *flow_field_name(size_t off)
{
#define F(f)                                                                  \
	if (off < offsetof(struct og_v2_flow_rec, f) +                         \
			   sizeof(((struct og_v2_flow_rec *)0)->f))            \
		return #f;
	F(st.win_pkts)
	F(st.win_bytes)
	F(st.win_min_pkt_len)
	F(st.win_max_pkt_len)
	F(st.win_small_pkt_cnt)
	F(st.win_start_ns)
	F(st.ewma_pkt_len)
	F(st.ewma_iat_us)
	F(st.win_min_iat_us)
	F(st.win_max_iat_us)
	F(st.win_psh_cnt)
	F(st.win_ack_cnt)
	F(st.win_ctrl_cnt)
	F(st.win_srv_pkts)
	F(st.win_srv_bytes)
	F(st.last_pkt_ns)
	F(st.early_len)
	F(st.tls_sni_len)
	F(st.tls_cipher_cnt)
	F(st.dns_qname_len)
	F(st.dns_entropy_x100)
	F(st.handshake_rtt_us)
	F(st.cum_client_bytes)
	F(st.cum_srv_bytes)
	F(st.client_pkts)
	F(st.total_pkts)
	F(last_eval_pkt)
	F(window_epoch)
	F(egress_bytes)
	F(egress_pkts)
	F(last_score_t05)
	F(last_score_t1)
	F(last_score_t2)
	F(verdict)
	F(tier_hits)
	F(expert_id)
#undef F
	return "?";
}

static void cmp_flow_rec(const struct og_v2_flow_rec *k,
			 const struct og_v2_flow_rec *r, const char *where)
{
	size_t i;

	if (memcmp(k, r, sizeof(*k)) == 0)
		return;
	for (i = 0; i < sizeof(*k); i++)
		if (((const unsigned char *)k)[i] !=
		    ((const unsigned char *)r)[i])
			break;
	check(0, "%s: flow rec differs at byte %zu (%s) kernel=%02x ref=%02x",
	      where, i, flow_field_name(i), ((const unsigned char *)k)[i],
	      ((const unsigned char *)r)[i]);
}

struct step {
	og_u8 pkt[PKT_MAX];
	og_u32 len;
	og_u8 eg[PKT_MAX];
	og_u32 eg_len;
	int has_eg;
	og_u64 ts;
};

struct scenario {
	const char *name;
	struct og_v2_model_bundle *bundle;
	struct step steps[MAX_STEPS];
	int n_steps;
	int steer_at; /* step index whose tier-1 score sets tau_2; -1 = none */
	int steer_off;
	/* Force every tier-1 leaf to this class for the scenario
	 * (0=ESCALATE, 1=CLEAR_BENIGN, 2=CLEAR_ATTACK); -1 = shipped. */
	int leaf_force;
	og_s32 tau_05;
	og_u32 slot;
};

static int run_step(struct scenario *sc, int idx);

static int kernel_scratch(struct og_v2_scratch *out)
{
	og_u32 zero = OG_V2_SCRATCH_EVAL;

	return percpu_lookup(scratch_fd(), &zero, out, sizeof(*out));
}

static int stats_snapshot(struct og_v2_stats *out)
{
	og_u32 zero = 0;

	return percpu_lookup(bpf_map__fd(g_map_stats), &zero, out,
			     sizeof(*out));
}

static void cmp_src_rate(og_u32 sip, const char *where)
{
	struct og_v2_src_state kst;
	struct ref_src_slot *rs = ref_src_find(sip);

	if (percpu_lookup(src_fd(), &sip, &kst, sizeof(kst)) != 0) {
		check(rs == NULL, "%s: src rate present in kernel but not ref",
		      where);
		return;
	}
	check(rs != NULL, "%s: src rate present in ref but not kernel", where);
	if (!rs)
		return;
	check(kst.epoch_sec == rs->st.epoch_sec &&
		      kst.new_flows_1s == rs->st.new_flows_1s &&
		      kst.dport_bitmap == rs->st.dport_bitmap,
	      "%s: src rate kernel={%llu,%u,%llx} ref={%llu,%u,%llx}", where,
	      (unsigned long long)kst.epoch_sec, kst.new_flows_1s,
	      (unsigned long long)kst.dport_bitmap,
	      (unsigned long long)rs->st.epoch_sec, rs->st.new_flows_1s,
	      (unsigned long long)rs->st.dport_bitmap);
}

static int run_step(struct scenario *sc, int idx)
{
	struct step *st = &sc->steps[idx];
	struct ref_outcome ro;
	struct og_v2_scratch ksc;
	struct og_v2_scratch init;
	struct og_v2_flow_rec krec;
	struct og_v2_flow_key key;
	struct og_v2_endpoint sx, dx;
	struct og_v2_pkt_info pi;
	struct ref_flow_slot *rfs;
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	og_u32 retval = 0;
	char where[160];
	int rc;
	int f;

	snprintf(where, sizeof(where), "%s[%d]", sc->name, idx);
	if (g_ref_only) {
		struct ref_outcome ro;

		ref_xdp(st->pkt, st->len, st->ts, sc->bundle, &ro);
		if (st->has_eg)
			ref_egress(st->eg, st->eg_len, sc->bundle);
		g_cov_prog[ro.ev.prog_id & 7u]++;
		g_cov_stage[ro.ev.stage & 7u]++;
		if (ro.action == XDP_DROP)
			g_cov_drop++;
		else
			g_cov_pass++;
		return 0;
	}
	memset(&init, 0, sizeof(init));
	init.ts_override_ns = st->ts;
	if (percpu_update(scratch_fd(), &zero, &init, sizeof(init))) {
		check(0, "%s: scratch update failed: %s", where,
		      strerror(errno));
		return -1;
	}
	rc = test_run_xdp(bpf_program__fd(g_prog_entry), st->pkt, st->len, 1,
			  &retval, NULL);
	if (rc) {
		check(0, "%s: entry test_run failed: %s", where,
		      strerror(-rc));
		return -1;
	}
	ref_xdp(st->pkt, st->len, st->ts, sc->bundle, &ro);
	check((int)retval == ro.action, "%s: action kernel=%u ref=%d", where,
	      retval, ro.action);

	memset(&pi, 0, sizeof(pi));
	if (parse_pkt_bytes(st->pkt, st->len, &pi, &sx, &dx) != 0)
		return 0;
	(void)og_v2_flow_key_build(&key, &sx, &dx, pi.proto, 4);

	if (kernel_scratch(&ksc) == 0 && ro.ev.evaluated) {
		check(ksc.prog_id == ro.ev.prog_id,
		      "%s: prog_id kernel=%u ref=%u", where, ksc.prog_id,
		      ro.ev.prog_id);
		check(ksc.stage == ro.ev.stage, "%s: stage kernel=%u ref=%u",
		      where, ksc.stage, ro.ev.stage);
		for (f = 0; f < OG_V2_FEAT_PAD; f++)
			check(ksc.fv.f[f] == ro.ev.fv.f[f],
			      "%s: f[%d] kernel=%d ref=%d", where, f,
			      ksc.fv.f[f], ro.ev.fv.f[f]);
		for (f = 0; f < 4; f++)
			check(ksc.scores[f] == ro.ev.scores[f],
			      "%s: scores[%d] kernel=%d ref=%d", where, f,
			      ksc.scores[f], ro.ev.scores[f]);
		check(ksc.final_score == ro.ev.final_score,
		      "%s: final_score kernel=%d ref=%d", where,
		      ksc.final_score, ro.ev.final_score);
	}
	cmp_src_rate(sx.ip[0], where);

	rfs = ref_flow_find(&key);
	if (bpf_map_lookup_elem(flow_fd(), &key, &krec) == 0) {
		check(rfs != NULL, "%s: flow present in kernel only", where);
		if (rfs)
			cmp_flow_rec(&krec, &rfs->rec, where);
	} else {
		check(rfs == NULL, "%s: flow present in ref only", where);
	}

	if (st->has_eg) {
		og_u32 expect;
		int accounted;

		retval = 0;
		rc = test_run_tc(bpf_program__fd(g_prog_tc), st->eg, st->eg_len,
				 1, &retval, NULL);
		check(rc == 0, "%s: tc test_run failed: %s", where,
		      rc ? strerror(-rc) : "");
		accounted = ref_egress(st->eg, st->eg_len, sc->bundle);
		expect = (accounted && rfs &&
			  rfs->rec.verdict == OG_VERDICT_BLOCK)
				 ? 2u  /* TC_ACT_SHOT */
				 : 0u; /* TC_ACT_OK */
		if (rc == 0)
			check(retval == expect,
			      "%s: tc action kernel=%u expected=%u", where,
			      retval, expect);
		if (rfs && bpf_map_lookup_elem(flow_fd(), &key, &krec) == 0)
			cmp_flow_rec(&krec, &rfs->rec, where);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* scenarios                                                           */
/* ------------------------------------------------------------------ */
static struct scenario g_scen[12];
static int g_nscen;
static og_u64 g_ts_base;
static og_u64 g_ts_step = 250000;

static og_u64 step_ts(int i)
{
	return g_ts_base + (og_u64)i * g_ts_step +
	       (og_u64)(i % 7) * 13000ULL;
}

static og_u32 scen_client_ip(int s)
{
	return 0x0A000000u | ((og_u32)(s + 1) << 8) | 1u;
}

static og_u32 scen_server_ip(int s)
{
	return 0x0A000000u | ((og_u32)(s + 1) << 8) | 2u;
}

#define TAU_NEVER 2147483647
#define TAU_ALWAYS (-2147483647 - 1)

static struct scenario *scen_init(const char *name, int s, int steer_at,
				  int steer_off, og_s32 tau05, og_u32 slot)
{
	struct scenario *sc = &g_scen[g_nscen++];

	memset(sc, 0, sizeof(*sc));
	sc->name = name;
	sc->bundle = &g_bundle;
	sc->steer_at = steer_at;
	sc->steer_off = steer_off;
	sc->leaf_force = -1;
	sc->tau_05 = tau05;
	sc->slot = slot;
	g_ts_base = 1000000000ULL + (og_u64)(s + 1) * 1000000000ULL;
	g_ts_step = 250000;
	return sc;
}

static struct step *push_tcp(struct scenario *sc, og_u32 sip, og_u32 dip,
			     og_u16 sp, og_u16 dp, og_u8 flags,
			     const og_u8 *pl, og_u32 plen)
{
	struct step *st;

	if (sc->n_steps >= MAX_STEPS) {
		check(0, "harness: scenario %s step capacity exceeded",
		      sc->name);
		return NULL;
	}
	st = &sc->steps[sc->n_steps];
	st->ts = step_ts(sc->n_steps);
	st->len = build_tcp(st->pkt, sip, dip, sp, dp, flags, pl, plen);
	st->has_eg = 0;
	sc->n_steps++;
	return st;
}

static struct step *push_udp(struct scenario *sc, og_u32 sip, og_u32 dip,
			     og_u16 sp, og_u16 dp, const og_u8 *pl,
			     og_u32 plen)
{
	struct step *st;

	if (sc->n_steps >= MAX_STEPS) {
		check(0, "harness: scenario %s step capacity exceeded",
		      sc->name);
		return NULL;
	}
	st = &sc->steps[sc->n_steps];
	st->ts = step_ts(sc->n_steps);
	st->len = build_udp(st->pkt, sip, dip, sp, dp, pl, plen);
	st->has_eg = 0;
	sc->n_steps++;
	return st;
}

static struct step *push_icmp(struct scenario *sc, og_u32 sip, og_u32 dip,
			      og_u8 type, const og_u8 *pl, og_u32 plen)
{
	struct step *st;

	if (sc->n_steps >= MAX_STEPS) {
		check(0, "harness: scenario %s step capacity exceeded",
		      sc->name);
		return NULL;
	}
	st = &sc->steps[sc->n_steps];
	st->ts = step_ts(sc->n_steps);
	st->len = build_icmp(st->pkt, sip, dip, type, pl, plen);
	st->has_eg = 0;
	sc->n_steps++;
	return st;
}

static void set_eg_tcp(struct step *st, og_u32 sip, og_u32 dip, og_u16 sp,
		       og_u16 dp, og_u8 flags, const og_u8 *pl, og_u32 plen)
{
	if (!st)
		return;
	st->eg_len = build_tcp(st->eg, sip, dip, sp, dp, flags, pl, plen);
	st->has_eg = 1;
}

static void scenario_tls(const char *name, int s, og_u32 slot)
{
	struct scenario *sc = scen_init(name, s, 5, 0, TAU_NEVER, slot);

	sc->leaf_force = OG_V2_T1_LEAF_ESCALATE; /* tier-2 coverage */
	og_u8 tls[256];
	og_u32 tls_len = build_tls_ch(tls, "og.test.local");
	og_u32 cip = scen_client_ip(s);
	og_u32 sip = scen_server_ip(s);
	og_u16 cp = (og_u16)(40000 + s);
	const og_u8 req[] = "GET / HTTP/1.1\r\nHost: og.test.local\r\n\r\n";
	og_u8 reply[80];
	og_u32 i;
	struct step *st;

	memset(reply, 0x5a, sizeof(reply));
	push_tcp(sc, cip, sip, cp, 443, 0x02, NULL, 0); /* SYN */
	st = push_tcp(sc, sip, cip, 443, cp, 0x12, NULL, 0); /* SYN-ACK */
	push_tcp(sc, cip, sip, cp, 443, 0x10, NULL, 0); /* ACK */
	push_tcp(sc, cip, sip, cp, 443, 0x18, tls, tls_len); /* ClientHello */
	push_tcp(sc, cip, sip, cp, 443, 0x18, req, (og_u32)sizeof(req) - 1);
	push_tcp(sc, cip, sip, cp, 443, 0x18, req, (og_u32)sizeof(req) - 1);
	for (i = 0; i < 36; i++) {
		/* Ingress request through XDP; the reply leaves through
		 * TC egress (a distinct packet, never double counted). */
		st = push_tcp(sc, cip, sip, cp, 443, 0x18, req,
			      (og_u32)sizeof(req) - 1);
		if (i % 2 == 1)
			set_eg_tcp(st, sip, cip, 443, cp, 0x18, reply,
				   sizeof(reply));
	}
	(void)st;
}

static void scenario_tier05_block(void)
{
	struct scenario *sc =
		scen_init("tier05_block", 2, -1, 0, TAU_ALWAYS,
			  OG_V2_SLOT_TIER2_GBDT_MTD);
	og_u32 cip = scen_client_ip(2);
	og_u32 sip = scen_server_ip(2);
	const og_u8 pl[] = "0123456789abcdef";
	struct step *st;
	int i;

	for (i = 0; i < 8; i++)
		push_tcp(sc, cip, sip, 42100, 443, 0x18, pl,
			 (og_u32)sizeof(pl) - 1);
	/* Egress on the blocked flow: the reply must be TC_ACT_SHOT. */
	st = push_tcp(sc, cip, sip, 42100, 443, 0x18, pl,
		      (og_u32)sizeof(pl) - 1);
	set_eg_tcp(st, sip, cip, 443, 42100, 0x18, pl, (og_u32)sizeof(pl) - 1);
}

static void scenario_tier1_benign(void)
{
	struct scenario *sc =
		scen_init("tier1_clear_benign", 3, 5, 1000, TAU_NEVER,
			  OG_V2_SLOT_TIER2_GBDT_MTD);

	sc->leaf_force = OG_V2_T1_LEAF_CLEAR_BENIGN;
	og_u32 cip = scen_client_ip(3);
	og_u32 sip = scen_server_ip(3);
	const og_u8 pl[] = "hello-orthoguard";
	int i;

	for (i = 0; i < 40; i++)
		push_tcp(sc, cip, sip, 42300, 443, 0x18, pl,
			 (og_u32)sizeof(pl) - 1);
}

static void scenario_dns(void)
{
	struct scenario *sc =
		scen_init("udp_dns", 4, 5, 0, TAU_NEVER,
			  OG_V2_SLOT_TIER2_GBDT_MTD);

	sc->leaf_force = OG_V2_T1_LEAF_ESCALATE;
	og_u8 dns[128];
	og_u32 dns_len = build_dns_query(dns, "a.very.long.subdomain.example.org");
	og_u32 cip = scen_client_ip(4);
	og_u32 sip = scen_server_ip(4);
	int i;

	for (i = 0; i < 40; i++)
		push_udp(sc, cip, sip, (og_u16)(53000 + i), 53, dns, dns_len);
}

static void scenario_flood(void)
{
	struct scenario *sc =
		scen_init("tcp_small_flood", 5, 5, 0, TAU_NEVER,
			  OG_V2_SLOT_TIER2_GBDT_MTD);

	sc->leaf_force = OG_V2_T1_LEAF_ESCALATE;
	og_u32 cip = scen_client_ip(5);
	og_u32 sip = scen_server_ip(5);
	og_u8 pl[96];
	int i;

	for (i = 0; i < (int)sizeof(pl); i++)
		pl[i] = (og_u8)i;
	g_ts_step = 20000000; /* 20 ms: crosses the 1 s source window */
	for (i = 0; i < 70; i++)
		push_tcp(sc, cip, sip, 42500, 80, 0x18, pl, 16u + (og_u32)(i % 60));
}

static void scenario_keepalive(void)
{
	struct scenario *sc =
		scen_init("tcp_keepalive", 6, 5, 1000, TAU_NEVER,
			  OG_V2_SLOT_TIER2_GBDT_MTD);

	sc->leaf_force = OG_V2_T1_LEAF_CLEAR_BENIGN;
	og_u32 cip = scen_client_ip(6);
	og_u32 sip = scen_server_ip(6);
	int i;

	for (i = 0; i < 40; i++)
		push_tcp(sc, cip, sip, 42600, 443, 0x10, NULL, 0);
}

static void scenario_icmp(void)
{
	/* The entry gates ICMP exactly like the training extractor: the
	 * packets are parsed and passed, but never create a flow. */
	struct scenario *sc =
		scen_init("icmp_echo_gated", 7, -1, 0, TAU_NEVER,
			  OG_V2_SLOT_TIER2_GBDT_MTD);
	og_u32 cip = scen_client_ip(7);
	og_u32 sip = scen_server_ip(7);
	og_u8 pl[32];
	int i;

	memset(pl, 0x33, sizeof(pl));
	for (i = 0; i < 40; i++) {
		if (i % 2 == 0)
			push_icmp(sc, cip, sip, 8, pl, sizeof(pl));
		else
			push_icmp(sc, sip, cip, 0, pl, sizeof(pl));
	}
}

static void scenario_clear_attack(void)
{
	struct scenario *sc =
		scen_init("tier1_clear_attack", 8, 5, -1000, TAU_NEVER,
			  OG_V2_SLOT_TIER2_GBDT_MTD);

	sc->leaf_force = OG_V2_T1_LEAF_CLEAR_ATTACK;
	og_u32 cip = scen_client_ip(8);
	og_u32 sip = scen_server_ip(8);
	const og_u8 pl[] = "attack-ish payload";
	int i;

	for (i = 0; i < 20; i++)
		push_tcp(sc, cip, sip, 42800, 443, 0x18, pl,
			 (og_u32)sizeof(pl) - 1);
}

static void scenario_server_first(void)
{
	struct scenario *sc =
		scen_init("server_first_then_client", 9, 5, 0, TAU_NEVER,
			  OG_V2_SLOT_TIER2_GBDT_MTD);

	sc->leaf_force = OG_V2_T1_LEAF_ESCALATE;
	og_u32 cip = scen_client_ip(9);
	og_u32 sip = scen_server_ip(9);
	og_u8 pl[64];
	int i;

	memset(pl, 0x21, sizeof(pl));
	push_tcp(sc, sip, cip, 443, 42900, 0x18, pl, sizeof(pl));
	for (i = 0; i < 39; i++)
		push_tcp(sc, cip, sip, 42900, 443, 0x18, pl, sizeof(pl));
}

static void setup_scenarios(void)
{
	scenario_tls("tcp_tls_gbdt", 0, OG_V2_SLOT_TIER2_GBDT_MTD);
	scenario_tls("tcp_tls_mlp", 1, OG_V2_SLOT_TIER2_TINYMLP);
	scenario_tier05_block();
	scenario_tier1_benign();
	scenario_dns();
	scenario_flood();
	scenario_keepalive();
	scenario_icmp();
	scenario_clear_attack();
	scenario_server_first();
}

static void run_scenario(struct scenario *sc)
{
	int i;

	g_bundle.tau_05 = sc->tau_05;
	g_bundle.tier2_active_slot = sc->slot;
	/* Restore the shipped leaf classes, then apply any per-scenario
	 * forcing. Steering tau_2 no longer routes tier-1 (exact leaf
	 * classes do); tau_2 steering below only centers the tier-2
	 * GBDT threshold for escalated flows, as before. */
	memcpy(g_bundle.tier1_leaf_class, g_shipped_tier1_leaf_class,
	       sizeof(g_bundle.tier1_leaf_class));
	if (sc->leaf_force >= 0)
		memset(g_bundle.tier1_leaf_class, (og_u8)sc->leaf_force,
		       sizeof(g_bundle.tier1_leaf_class));
	if (sc->steer_at >= 0) {
		ref_reset();
		for (i = 0; i <= sc->steer_at; i++) {
			struct ref_outcome ro;

			ref_xdp(sc->steps[i].pkt, sc->steps[i].len,
				sc->steps[i].ts, sc->bundle, &ro);
			if (sc->steps[i].has_eg)
				ref_egress(sc->steps[i].eg,
					   sc->steps[i].eg_len, sc->bundle);
		}
		g_bundle.tau_2 = R_last_t1_score + sc->steer_off;
	}
	update_models();
	ref_reset();
	printf("\n-- scenario %-22s steps=%d tau_05=%d tau_2=%d slot=%u --\n",
	       sc->name, sc->n_steps, g_bundle.tau_05, g_bundle.tau_2,
	       g_bundle.tier2_active_slot);
	for (i = 0; i < sc->n_steps; i++)
		run_step(sc, i);
}

/* ------------------------------------------------------------------ */
/* hot swap (no reload)                                                */
/* ------------------------------------------------------------------ */
static int flow_get(const struct og_v2_flow_key *key,
		    struct og_v2_flow_rec *out)
{
	return bpf_map_lookup_elem(flow_fd(), key, out);
}

static int flow_put(const struct og_v2_flow_key *key,
		    const struct og_v2_flow_rec *in)
{
	return map_update(flow_fd(), key, in);
}

static int run_entry_pkt(const og_u8 *pkt, og_u32 len, og_u64 ts,
			 og_u32 *retval)
{
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	struct og_v2_scratch init;

	memset(&init, 0, sizeof(init));
	init.ts_override_ns = ts;
	if (percpu_update(scratch_fd(), &zero, &init, sizeof(init)))
		return -1;
	return test_run_xdp(bpf_program__fd(g_prog_entry), pkt, len, 1, retval,
			    NULL);
}

static int run_tc_pkt(const og_u8 *pkt, og_u32 len, og_u32 *retval)
{
	return test_run_tc(bpf_program__fd(g_prog_tc), pkt, len, 1, retval,
			   NULL);
}

static int key_of_pkt(const og_u8 *pkt, og_u32 len, struct og_v2_flow_key *key)
{
	struct og_v2_pkt_info pi;
	struct og_v2_endpoint sx, dx;

	memset(&pi, 0, sizeof(pi));
	if (parse_pkt_bytes(pkt, len, &pi, &sx, &dx) != 0)
		return -1;
	(void)og_v2_flow_key_build(key, &sx, &dx, pi.proto, 4);
	return 0;
}

/* Reference-only replay of the 6 packets that force a tier-1 evaluation
 * and return its score, so the caller can center the tier-2 tau_2 on
 * it. Tier-1 routing itself is by leaf class, so callers that need an
 * escalation force every leaf class to ESCALATE first. */
static og_s32 peek_escalation_score(og_u32 cip, og_u32 sip, og_u16 sport,
				    og_u64 ts)
{
	og_u8 pkt[PKT_MAX];
	struct ref_outcome ro;
	const og_u8 pl[] = "slot-switch-payload";
	int i;

	ref_reset();
	for (i = 0; i < 6; i++) {
		og_u32 len = build_tcp(pkt, cip, sip, sport, 443,
				       i == 0 ? 0x02 : 0x18, pl,
				       i == 0 ? 0 : (og_u32)sizeof(pl) - 1);

		ref_xdp(pkt, len, ts + (og_u64)i * 1000, &g_bundle, &ro);
	}
	return R_last_t1_score;
}

static void test_hot_swap(void)
{
	og_u8 pkt[PKT_MAX];
	og_u32 len;
	og_u32 retval = 0;
	og_u64 ts = 5000000000ULL;
	struct og_v2_flow_key key;
	struct og_v2_flow_key key1;
	struct og_v2_flow_rec rec;
	og_u32 e1;
	og_u32 salt2;
	og_u32 expect;
	int found = 0;

	printf("\n-- hot swap (no reload) --\n");
	memset(&rec, 0, sizeof(rec));
	g_bundle.tier2_active_slot = OG_V2_SLOT_TIER2_GBDT_MTD;
	g_bundle.tau_05 = TAU_NEVER;
	g_bundle.tau_2 = OG_EXPORTED_TAU_2_GBDT;
	update_models();

	len = build_tcp(pkt, 0x0A000A01u, 0x0A000A02u, 43001, 443, 0x02, NULL,
			0);
	check(run_entry_pkt(pkt, len, ts, &retval) == 0 &&
		      key_of_pkt(pkt, len, &key) == 0 &&
		      flow_get(&key, &rec) == 0,
	      "hot swap: failed to create first flow");
	e1 = rec.expert_id;
	key1 = key;
	check(e1 == og_v2_hash_key(&key, g_bundle.mtd_epoch_salt) %
			    OG_V2_MAX_EXPERTS,
	      "hot swap: initial expert %u != hash %% %d", e1,
	      OG_V2_MAX_EXPERTS);

	for (salt2 = g_bundle.mtd_epoch_salt + 1;
	     salt2 != g_bundle.mtd_epoch_salt; salt2++) {
		if (og_v2_hash_key(&key, salt2) % OG_V2_MAX_EXPERTS != e1) {
			found = 1;
			break;
		}
	}
	check(found, "hot swap: no salt changes the assignment (impossible)");
	{
		og_u32 salt1 = g_bundle.mtd_epoch_salt;

		g_bundle.mtd_epoch_salt = salt2;
		update_models();
		printf("   salt %08x -> %08x: key assignment %u -> %u\n",
		       salt1, salt2, e1,
		       og_v2_hash_key(&key, salt2) % OG_V2_MAX_EXPERTS);
	}

	len = build_tcp(pkt, 0x0A000A01u, 0x0A000A02u, 43002, 443, 0x02, NULL,
			0);
	check(run_entry_pkt(pkt, len, ts + 1000, &retval) == 0 &&
		      key_of_pkt(pkt, len, &key) == 0 &&
		      flow_get(&key, &rec) == 0,
	      "hot swap: failed to create second flow");
	expect = og_v2_hash_key(&key, salt2) % OG_V2_MAX_EXPERTS;
	check(rec.expert_id == expect,
	      "hot swap: new flow expert %u != new-salt assignment %u",
	      rec.expert_id, expect);
	check(flow_get(&key1, &rec) == 0 && rec.expert_id == e1,
	      "hot swap: existing flow assignment changed on salt rotation "
	      "(Rule 5 violation)");

	/* Slot switch: force ESCALATE leaves, then read the executed
	 * program. */
	memset(g_bundle.tier1_leaf_class, OG_V2_T1_LEAF_ESCALATE,
	       sizeof(g_bundle.tier1_leaf_class));
	g_bundle.tier2_active_slot = OG_V2_SLOT_TIER2_GBDT_MTD;
	update_models();
	{
		struct og_v2_scratch ksc;
		int i;
		og_u32 cip = 0x0A000B01u;
		og_u32 sip = 0x0A000B02u;
		const og_u8 pl[] = "slot-switch-payload";

		g_bundle.tau_2 = peek_escalation_score(cip, sip, 43100, ts + 2000);
		update_models();
		for (i = 0; i < 6; i++) {
			len = build_tcp(pkt, cip, sip, 43100, 443,
					i == 0 ? 0x02 : 0x18, pl,
					i == 0 ? 0 : (og_u32)sizeof(pl) - 1);
			check(run_entry_pkt(pkt, len,
					    ts + 2000 + (og_u64)i * 1000,
					    &retval) == 0,
			      "hot swap: slot flow pkt %d failed", i);
		}
		check(key_of_pkt(pkt, len, &key) == 0 &&
			      flow_get(&key, &rec) == 0 &&
			      kernel_scratch(&ksc) == 0,
		      "hot swap: slot flow state missing");
		printf("   slot flow tier1 score=%d tau_2=%d prog_id=%u\n",
		       rec.last_score_t1, g_bundle.tau_2, ksc.prog_id);
		check(ksc.prog_id == OG_V2_PROG_T2_GBDT,
		      "hot swap: expected GBDT-MTD, got prog_id %u",
		      ksc.prog_id);
	}
	memset(g_bundle.tier1_leaf_class, OG_V2_T1_LEAF_ESCALATE,
	       sizeof(g_bundle.tier1_leaf_class));
	g_bundle.tier2_active_slot = OG_V2_SLOT_TIER2_TINYMLP;
	update_models();
	{
		struct og_v2_scratch ksc;
		int i;
		og_u32 cip = 0x0A000C01u;
		og_u32 sip = 0x0A000C02u;
		const og_u8 pl[] = "slot-switch-payload";

		g_bundle.tau_2 = peek_escalation_score(cip, sip, 43200, ts + 3000);
		update_models();
		for (i = 0; i < 6; i++) {
			len = build_tcp(pkt, cip, sip, 43200, 443,
					i == 0 ? 0x02 : 0x18, pl,
					i == 0 ? 0 : (og_u32)sizeof(pl) - 1);
			check(run_entry_pkt(pkt, len,
					    ts + 3000 + (og_u64)i * 1000,
					    &retval) == 0,
			      "hot swap: mlp flow pkt %d failed", i);
		}
		check(key_of_pkt(pkt, len, &key) == 0 &&
			      flow_get(&key, &rec) == 0 &&
			      kernel_scratch(&ksc) == 0,
		      "hot swap: mlp flow state missing");
		printf("   slot flow tier1 score=%d tau_2=%d prog_id=%u\n",
		       rec.last_score_t1, g_bundle.tau_2, ksc.prog_id);
		check(ksc.prog_id == OG_V2_PROG_T2_MLP,
		      "hot swap: expected TinyMLP, got prog_id %u",
		      ksc.prog_id);
	}
}

/* ------------------------------------------------------------------ */
/* live unit checks: DNS f23/f24, periodic f28/f29, egress_drop         */
/* ------------------------------------------------------------------ */
static void live_unit_dns_one(const char *label, og_u8 proto, og_u16 sport,
			      og_u32 cip, og_u32 sip, og_u64 ts)
{
	struct og_v2_stats before, after;
	struct og_v2_flow_key key;
	struct og_v2_flow_rec rec;
	struct og_v2_scratch ksc;
	og_u8 pkt[PKT_MAX];
	og_u8 dns[128];
	og_u32 dns_len;
	og_u32 len;
	og_u32 retval = 0;
	const og_s32 exp_len = 33;
	const og_s32 exp_ent = 395;
	char where[160];

	snprintf(where, sizeof(where), "unit live dns %s", label);
	dns_len = build_dns_query(dns,
				  "a.very.long.subdomain.example.org");
	if (proto == 17) {
		len = build_udp(pkt, cip, sip, sport, 53, dns, dns_len);
	} else {
		og_u8 tcpdns[160];

		put_u16(tcpdns, (og_u16)dns_len);
		memcpy(tcpdns + 2, dns, dns_len);
		len = build_tcp(pkt, cip, sip, sport, 53, 0x18, tcpdns,
				dns_len + 2);
	}
	memset(&before, 0, sizeof(before));
	memset(&after, 0, sizeof(after));
	memset(&rec, 0, sizeof(rec));
	memset(&ksc, 0, sizeof(ksc));
	check(stats_snapshot(&before) == 0, "%s: stats snapshot failed",
	      where);
	check(run_entry_pkt(pkt, len, ts, &retval) == 0,
	      "%s: entry test_run failed", where);
	check(retval == XDP_PASS, "%s: action kernel=%u expected XDP_PASS",
	      where, retval);
	check(key_of_pkt(pkt, len, &key) == 0 && flow_get(&key, &rec) == 0,
	      "%s: flow rec missing", where);
	check(rec.st.dns_qname_len == (og_u16)exp_len,
	      "%s: flow dns_qname_len=%u expected %d", where,
	      (unsigned int)rec.st.dns_qname_len, (int)exp_len);
	check(rec.st.dns_entropy_x100 == (og_u16)exp_ent,
	      "%s: flow dns_entropy_x100=%u expected %d", where,
	      (unsigned int)rec.st.dns_entropy_x100, (int)exp_ent);
	check(kernel_scratch(&ksc) == 0, "%s: scratch read failed", where);
	check(ksc.stage == OG_STAGE_EARLY_PKT1,
	      "%s: stage=%u expected EARLY_PKT1", where, ksc.stage);
	check(ksc.fv.f[OG_F_DNS_QNAME_LEN] == exp_len,
	      "%s: f23=%d expected %d", where,
	      ksc.fv.f[OG_F_DNS_QNAME_LEN], (int)exp_len);
	check(ksc.fv.f[OG_F_DNS_QNAME_ENTROPY_X100] == exp_ent,
	      "%s: f24=%d expected %d", where,
	      ksc.fv.f[OG_F_DNS_QNAME_ENTROPY_X100], (int)exp_ent);
	check(ksc.fv.f[OG_F_DNS_QNAME_LEN] > 0 &&
		      ksc.fv.f[OG_F_DNS_QNAME_ENTROPY_X100] > 0,
	      "%s: DNS features must be non-zero", where);
	check(stats_snapshot(&after) == 0, "%s: stats snapshot failed",
	      where);
	check(after.stage_periodic == before.stage_periodic,
	      "%s: unexpected stage_periodic delta", where);
}

static void live_unit_dns(void)
{
	live_unit_dns_one("udp", 17, 45101, 0x0A00F101u, 0x0A00F102u,
			  12000000000ULL);
	live_unit_dns_one("tcp", 6, 45102, 0x0A00F103u, 0x0A00F104u,
			  12500000000ULL);
}

static void live_unit_periodic_after_egress(void)
{
	struct og_v2_stats before, after;
	struct og_v2_flow_key key;
	struct og_v2_flow_rec krec;
	struct og_v2_scratch ksc;
	struct ref_outcome ro;
	struct ref_flow_slot *rfs;
	og_u8 pkt[PKT_MAX];
	og_u8 eg[PKT_MAX];
	og_u8 cpl[100];
	og_u8 rpl[20];
	og_u32 len = 0;
	og_u32 elen;
	og_u32 retval = 0;
	og_u64 ts = 14000000000ULL;
	const og_u32 cip = 0x0A00F201u;
	const og_u32 sip = 0x0A00F202u;
	const og_u16 sport = 45201;
	const og_s32 exp_f28 = 700;
	const og_s32 exp_f29 = 116;
	const char *where = "unit periodic after tc egress";
	int i;
	int f;

	memset(cpl, 0x41, sizeof(cpl));
	memset(rpl, 0x5a, sizeof(rpl));
	memset(&before, 0, sizeof(before));
	memset(&after, 0, sizeof(after));
	memset(&ro, 0, sizeof(ro));
	memset(&ksc, 0, sizeof(ksc));
	ref_reset();
	check(stats_snapshot(&before) == 0, "%s: stats snapshot failed",
	      where);

	len = build_tcp(pkt, cip, sip, sport, 443, 0x02, NULL, 0);
	retval = 0;
	check(run_entry_pkt(pkt, len, ts, &retval) == 0 &&
		      retval == XDP_PASS,
	      "%s: initial SYN failed (act=%u)", where, retval);
	ref_xdp(pkt, len, ts, &g_bundle, &ro);

	for (i = 0; i < 30; i++) {
		elen = build_tcp(eg, sip, cip, 443, sport, 0x18, rpl,
				 (og_u32)sizeof(rpl));
		retval = 999;
		check(run_tc_pkt(eg, elen, &retval) == 0 && retval == 0u,
		      "%s: egress reply %d failed (act=%u)", where, i,
		      retval);
		check(ref_egress(eg, elen, &g_bundle) == 1,
		      "%s: ref egress reply %d not accounted", where, i);
	}
	for (i = 0; i < 7; i++) {
		og_u64 tsi = ts + 1000ULL + (og_u64)i * 1000ULL;

		len = build_tcp(pkt, cip, sip, sport, 443, 0x18, cpl,
				(og_u32)sizeof(cpl));
		retval = 999;
		check(run_entry_pkt(pkt, len, tsi, &retval) == 0 &&
			      retval == XDP_PASS,
		      "%s: client pkt %d failed (act=%u)", where, i,
		      retval);
		ref_xdp(pkt, len, tsi, &g_bundle, &ro);
	}
	check(ro.ev.evaluated == 1 &&
		      ro.ev.stage == OG_STAGE_WINDOW_PERIODIC,
	      "%s: ref final eval stage=%u evaluated=%d", where,
	      ro.ev.stage, ro.ev.evaluated);
	check(key_of_pkt(pkt, len, &key) == 0 &&
		      flow_get(&key, &krec) == 0,
	      "%s: flow rec missing", where);
	check(krec.st.total_pkts == 38,
	      "%s: total_pkts=%llu expected 38", where,
	      (unsigned long long)krec.st.total_pkts);
	check(krec.st.client_pkts == 8,
	      "%s: client_pkts=%llu expected 8", where,
	      (unsigned long long)krec.st.client_pkts);
	check(krec.st.cum_client_bytes == 700,
	      "%s: cum_client_bytes=%llu expected 700", where,
	      (unsigned long long)krec.st.cum_client_bytes);
	check(krec.st.cum_srv_bytes == 600,
	      "%s: cum_srv_bytes=%llu expected 600 (TC egress)",
	      where, (unsigned long long)krec.st.cum_srv_bytes);
	check(krec.egress_pkts == 30 && krec.egress_bytes == 600,
	      "%s: flow egress=%llu/%llu expected 30/600", where,
	      (unsigned long long)krec.egress_pkts,
	      (unsigned long long)krec.egress_bytes);
	check(kernel_scratch(&ksc) == 0, "%s: scratch read failed", where);
	check(ksc.stage == OG_STAGE_WINDOW_PERIODIC,
	      "%s: stage=%u expected WINDOW_PERIODIC", where, ksc.stage);
	check(ksc.pkt_idx == 38, "%s: pkt_idx=%llu expected 38", where,
	      (unsigned long long)ksc.pkt_idx);
	check(ksc.fv.f[OG_F_FLOW_CUM_CLIENT_BYTES] == exp_f28,
	      "%s: f28=%d expected %d", where,
	      ksc.fv.f[OG_F_FLOW_CUM_CLIENT_BYTES], (int)exp_f28);
	check(ksc.fv.f[OG_F_FLOW_CUM_UP_DOWN_X100] == exp_f29,
	      "%s: f29=%d expected %d", where,
	      ksc.fv.f[OG_F_FLOW_CUM_UP_DOWN_X100], (int)exp_f29);
	for (f = 0; f < OG_V2_FEAT_PAD; f++)
		check(ksc.fv.f[f] == ro.ev.fv.f[f],
		      "%s: f[%d] kernel=%d ref=%d", where, f, ksc.fv.f[f],
		      ro.ev.fv.f[f]);
	rfs = ref_flow_find(&key);
	check(rfs != NULL, "%s: ref flow missing", where);
	if (rfs)
		cmp_flow_rec(&krec, &rfs->rec, where);
	check(stats_snapshot(&after) == 0, "%s: stats snapshot failed",
	      where);
	check(after.stage_periodic - before.stage_periodic == 1,
	      "%s: kernel stage_periodic delta=%llu expected 1", where,
	      (unsigned long long)(after.stage_periodic -
				   before.stage_periodic));
	check(after.egress_pkts - before.egress_pkts == 30,
	      "%s: kernel egress_pkts delta=%llu expected 30", where,
	      (unsigned long long)(after.egress_pkts - before.egress_pkts));
	check(after.egress_bytes - before.egress_bytes == 600,
	      "%s: kernel egress_bytes delta=%llu expected 600", where,
	      (unsigned long long)(after.egress_bytes -
				   before.egress_bytes));
	check(after.egress_drop == before.egress_drop,
	      "%s: non-blocked egress must not increment egress_drop",
	      where);
	check(R_stats.stage_periodic == 1 && R_stats.egress_pkts == 30 &&
		      R_stats.egress_bytes == 600 &&
		      R_stats.egress_drop == 0,
	      "%s: ref stats mirror mismatch (periodic=%llu egress=%llu/%llu "
	      "drop=%llu)",
	      where, (unsigned long long)R_stats.stage_periodic,
	      (unsigned long long)R_stats.egress_pkts,
	      (unsigned long long)R_stats.egress_bytes,
	      (unsigned long long)R_stats.egress_drop);
}

static void live_unit_egress_drop(void)
{
	struct og_v2_stats before, after;
	struct og_v2_flow_key key;
	struct og_v2_flow_key key2;
	struct og_v2_flow_rec krec;
	struct ref_flow_slot *rfs;
	struct ref_outcome ro;
	og_u8 pkt[PKT_MAX];
	og_u8 eg[PKT_MAX];
	const og_u8 pl[] = "egress-drop-check";
	const og_u32 plen = (og_u32)sizeof(pl) - 1;
	const og_u32 cip = 0x0A00F301u;
	const og_u32 sip = 0x0A00F302u;
	const og_u32 cip2 = 0x0A00F401u;
	const og_u32 sip2 = 0x0A00F402u;
	const og_u16 sport = 45301;
	const og_u16 sport2 = 45302;
	const og_u64 ts = 16000000000ULL;
	const char *where = "unit egress_drop counting";
	og_u32 len;
	og_u32 elen;
	og_u32 retval;
	int i;

	memset(&before, 0, sizeof(before));
	memset(&after, 0, sizeof(after));
	memset(&krec, 0, sizeof(krec));
	memset(&ro, 0, sizeof(ro));

	/* Blocked flow: every accounted egress reply is TC_ACT_SHOT and
	 * increments the per-CPU egress_drop counter. */
	ref_reset();
	check(stats_snapshot(&before) == 0, "%s: stats snapshot failed",
	      where);
	len = build_tcp(pkt, cip, sip, sport, 443, 0x02, NULL, 0);
	retval = 0;
	check(run_entry_pkt(pkt, len, ts, &retval) == 0 &&
		      retval == XDP_PASS,
	      "%s: blocked flow setup failed (act=%u)", where, retval);
	ref_xdp(pkt, len, ts, &g_bundle, &ro);
	check(key_of_pkt(pkt, len, &key) == 0 &&
		      flow_get(&key, &krec) == 0,
	      "%s: blocked flow rec missing", where);
	krec.verdict = OG_VERDICT_BLOCK;
	check(flow_put(&key, &krec) == 0,
	      "%s: setting verdict BLOCK failed", where);
	rfs = ref_flow_find(&key);
	check(rfs != NULL, "%s: ref blocked flow missing", where);
	if (rfs)
		rfs->rec.verdict = OG_VERDICT_BLOCK;
	for (i = 0; i < 3; i++) {
		elen = build_tcp(eg, sip, cip, 443, sport, 0x18, pl, plen);
		retval = 999;
		check(run_tc_pkt(eg, elen, &retval) == 0 && retval == 2u,
		      "%s: blocked reply %d act=%u expected "
		      "TC_ACT_SHOT(2)",
		      where, i, retval);
		check(ref_egress(eg, elen, &g_bundle) == 1,
		      "%s: ref blocked reply %d not accounted", where, i);
	}
	check(stats_snapshot(&after) == 0, "%s: stats snapshot failed",
	      where);
	check(after.egress_drop - before.egress_drop == 3,
	      "%s: egress_drop delta=%llu expected 3", where,
	      (unsigned long long)(after.egress_drop - before.egress_drop));
	check(after.egress_pkts - before.egress_pkts == 3 &&
		      after.egress_bytes - before.egress_bytes == 3u * plen,
	      "%s: blocked egress counters=%llu/%llu expected %d/%u",
	      where,
	      (unsigned long long)(after.egress_pkts - before.egress_pkts),
	      (unsigned long long)(after.egress_bytes -
				   before.egress_bytes),
	      3, 3u * plen);
	check(R_stats.egress_drop == 3 && R_stats.egress_pkts == 3 &&
		      R_stats.egress_bytes == 3u * plen,
	      "%s: ref blocked stats mismatch (drop=%llu pkts=%llu "
	      "bytes=%llu)",
	      where, (unsigned long long)R_stats.egress_drop,
	      (unsigned long long)R_stats.egress_pkts,
	      (unsigned long long)R_stats.egress_bytes);
	check(flow_get(&key, &krec) == 0 && krec.egress_pkts == 3 &&
		      krec.egress_bytes == 3u * plen &&
		      krec.st.total_pkts == 4 &&
		      krec.st.cum_srv_bytes == 3u * plen,
	      "%s: blocked flow record not updated as expected", where);
	if (rfs)
		cmp_flow_rec(&krec, &rfs->rec, where);

	/* Non-blocked flow: accounted egress reply passes (TC_ACT_OK) and
	 * advances egress_pkts/bytes without touching egress_drop. */
	ref_reset();
	check(stats_snapshot(&before) == 0, "%s: stats snapshot failed",
	      where);
	len = build_tcp(pkt, cip2, sip2, sport2, 443, 0x02, NULL, 0);
	retval = 0;
	check(run_entry_pkt(pkt, len, ts + 1000ULL, &retval) == 0 &&
		      retval == XDP_PASS,
	      "%s: open flow setup failed (act=%u)", where, retval);
	ref_xdp(pkt, len, ts + 1000ULL, &g_bundle, &ro);
	check(key_of_pkt(pkt, len, &key2) == 0,
	      "%s: open flow key missing", where);
	elen = build_tcp(eg, sip2, cip2, 443, sport2, 0x18, pl, plen);
	retval = 999;
	check(run_tc_pkt(eg, elen, &retval) == 0 && retval == 0u,
	      "%s: open reply act=%u expected TC_ACT_OK(0)", where, retval);
	check(ref_egress(eg, elen, &g_bundle) == 1,
	      "%s: ref open reply not accounted", where);
	check(stats_snapshot(&after) == 0, "%s: stats snapshot failed",
	      where);
	check(after.egress_drop == before.egress_drop,
	      "%s: open reply must not increment egress_drop", where);
	check(after.egress_pkts - before.egress_pkts == 1 &&
		      after.egress_bytes - before.egress_bytes == plen,
	      "%s: open egress counters=%llu/%llu expected 1/%u", where,
	      (unsigned long long)(after.egress_pkts - before.egress_pkts),
	      (unsigned long long)(after.egress_bytes -
				   before.egress_bytes),
	      plen);
	check(R_stats.egress_drop == 0 && R_stats.egress_pkts == 1 &&
		      R_stats.egress_bytes == plen,
	      "%s: ref open stats mismatch", where);
	check(flow_get(&key2, &krec) == 0,
	      "%s: open flow rec missing after reply", where);
	rfs = ref_flow_find(&key2);
	check(rfs != NULL, "%s: ref open flow missing", where);
	if (rfs)
		cmp_flow_rec(&krec, &rfs->rec, where);

	/* Forward-direction (client->server) packet at TC egress is not a
	 * reply (reverse-tuple lookup rejects it) and touches no counter. */
	check(stats_snapshot(&before) == 0, "%s: stats snapshot failed",
	      where);
	elen = build_tcp(eg, cip2, sip2, sport2, 443, 0x18, pl, plen);
	retval = 999;
	check(run_tc_pkt(eg, elen, &retval) == 0 && retval == 0u,
	      "%s: forward egress act=%u expected TC_ACT_OK(0)", where,
	      retval);
	check(ref_egress(eg, elen, &g_bundle) == 0,
	      "%s: forward egress must be ignored by ref_egress", where);
	check(stats_snapshot(&after) == 0, "%s: stats snapshot failed",
	      where);
	check(after.egress_pkts == before.egress_pkts &&
		      after.egress_bytes == before.egress_bytes &&
		      after.egress_drop == before.egress_drop,
	      "%s: forward egress must not change egress counters", where);
}

static void test_live_units(void)
{
	printf("\n-- live unit checks (DNS f23/f24, periodic f28/f29, "
	       "egress_drop) --\n");
	g_bundle.tau_05 = TAU_NEVER;
	g_bundle.tau_2 = TAU_NEVER;
	g_bundle.tier2_active_slot = OG_V2_SLOT_TIER2_GBDT_MTD;
	memset(g_bundle.tier1_leaf_class, OG_V2_T1_LEAF_ESCALATE,
	       sizeof(g_bundle.tier1_leaf_class));
	check(update_models() == 0, "live unit: model update failed");
	live_unit_dns();
	live_unit_periodic_after_egress();
	live_unit_egress_drop();
}

/* ------------------------------------------------------------------ */
/* benchmark                                                           */
/* ------------------------------------------------------------------ */
static void bench_one(const char *name, int fd, const og_u8 *pkt, og_u32 len,
		      int is_tc)
{
	og_u32 retval = 0;
	og_u32 duration = 0;
	int rc;

	if (is_tc)
		rc = test_run_tc(fd, pkt, len, g_bench_repeat, &retval,
				 &duration);
	else
		rc = test_run_xdp(fd, pkt, len, g_bench_repeat, &retval,
				  &duration);
	if (rc) {
		printf("  %-28s ERROR %d (%s)\n", name, rc, strerror(-rc));
		g_failures++;
		return;
	}
	printf("  %-28s retval=%u repeat=%d  %u ns/pkt\n", name, retval,
	       g_bench_repeat, duration);
}

static void bench_all(void)
{
	og_u8 pkt[PKT_MAX];
	og_u8 eg[PKT_MAX];
	og_u32 len;
	og_u32 eg_len;
	og_u32 zero = OG_V2_SCRATCH_EVAL;
	og_u32 retval = 0;
	struct og_v2_scratch ksc;
	struct og_v2_flow_key key;
	struct og_v2_flow_rec rec;
	og_u32 cip = 0x0A000D01u;
	og_u32 sip = 0x0A000D02u;
	const og_u8 pl[] = "bench-payload-0123456789";
	int i;

	printf("\n-- BPF_PROG_TEST_RUN benchmark (generic XDP/TC path under "
	       "WSL2; NOT native line rate) --\n");
	g_bundle.tau_05 = TAU_NEVER;
	g_bundle.tau_2 = OG_EXPORTED_TAU_2_GBDT;
	g_bundle.tier2_active_slot = OG_V2_SLOT_TIER2_GBDT_MTD;
	update_models();

	/* Prime one flow with 6 client packets (tier1 evaluates at pkt 6). */
	for (i = 0; i < 6; i++) {
		len = build_tcp(pkt, cip, sip, 44000, 443, i == 0 ? 0x02 : 0x18,
				pl, i == 0 ? 0 : (og_u32)sizeof(pl) - 1);
		if (run_entry_pkt(pkt, len, 9000000000ULL + (og_u64)i * 1000,
				  &retval)) {
			printf("  bench setup failed\n");
			g_failures++;
			return;
		}
	}
	check(key_of_pkt(pkt, len, &key) == 0 && flow_get(&key, &rec) == 0 &&
		      kernel_scratch(&ksc) == 0,
	      "bench: flow/scratch setup failed");

	/* cached drop */
	rec.verdict = OG_VERDICT_BLOCK;
	flow_put(&key, &rec);
	bench_one("entry_cached_drop", bpf_program__fd(g_prog_entry), pkt,
		  len, 0);

	/* cached pass (amortized: periodic re-eval every 32 packets;
	 * leaf classes are forced CLEAR_BENIGN so the periodic tier-1
	 * re-eval stays on the cached-pass path) */
	memset(g_bundle.tier1_leaf_class, OG_V2_T1_LEAF_CLEAR_BENIGN,
	       sizeof(g_bundle.tier1_leaf_class));
	g_bundle.tau_2 = TAU_NEVER;
	update_models();
	flow_get(&key, &rec);
	rec.verdict = OG_VERDICT_CLEAR_BENIGN;
	flow_put(&key, &rec);
	bench_one("entry_cached_pass(amortized)",
		  bpf_program__fd(g_prog_entry), pkt, len, 0);

	/* tier-0.5 in isolation */
	bench_one("tier05", bpf_program__fd(g_prog_t05), pkt, len, 0);

	/* tier-1 clear-benign (leaf classes forced CLEAR_BENIGN; the
	 * tau_2 value no longer routes tier-1) */
	memset(g_bundle.tier1_leaf_class, OG_V2_T1_LEAF_CLEAR_BENIGN,
	       sizeof(g_bundle.tier1_leaf_class));
	g_bundle.tau_2 = ksc.scores[1] + 1000;
	update_models();
	bench_one("tier1_clear_benign", bpf_program__fd(g_prog_tier1), pkt,
		  len, 0);

	/* tier-1 -> tier-2 GBDT-MTD (ESCALATE leaves) */
	memset(g_bundle.tier1_leaf_class, OG_V2_T1_LEAF_ESCALATE,
	       sizeof(g_bundle.tier1_leaf_class));
	g_bundle.tau_2 = ksc.scores[1];
	g_bundle.tier2_active_slot = OG_V2_SLOT_TIER2_GBDT_MTD;
	update_models();
	bench_one("tier1_to_t2_gbdt_mtd", bpf_program__fd(g_prog_tier1), pkt,
		  len, 0);

	/* tier-1 -> tier-2 TinyMLP (ESCALATE leaves still in force) */
	g_bundle.tier2_active_slot = OG_V2_SLOT_TIER2_TINYMLP;
	update_models();
	bench_one("tier1_to_t2_tinymlp", bpf_program__fd(g_prog_tier1), pkt,
		  len, 0);

	/* TC egress on a reply packet of the same flow */
	eg_len = build_tcp(eg, sip, cip, 443, 44000, 0x18, pl,
			   (og_u32)sizeof(pl) - 1);
	bench_one("tc_egress", bpf_program__fd(g_prog_tc), eg, eg_len, 1);

	(void)zero;
}

/* ------------------------------------------------------------------ */
/* loading                                                             */
/* ------------------------------------------------------------------ */
static int reuse_tc_maps(void)
{
	struct bpf_map *m;

	bpf_object__for_each_map(m, g_tc_obj) {
		const char *name = bpf_map__name(m);
		struct bpf_map *src =
			bpf_object__find_map_by_name(g_xdp_obj, name);

		if (!src) {
			fprintf(stderr,
				"harness: tc map '%s' has no xdp counterpart\n",
				name);
			return -1;
		}
		if (bpf_map__reuse_fd(m, bpf_map__fd(src))) {
			fprintf(stderr,
				"harness: reuse_fd(%s) failed: %s\n", name,
				strerror(errno));
			return -1;
		}
	}
	return 0;
}

static int load_all(void)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_level = 1);
	int err;

	g_xdp_obj = bpf_object__open_file(g_xdp_path, &opts);
	if (!g_xdp_obj) {
		fprintf(stderr, "harness: open %s failed: %s\n", g_xdp_path,
			strerror(errno));
		return -1;
	}
	err = bpf_object__load(g_xdp_obj);
	if (err) {
		fprintf(stderr, "harness: load %s failed: %d (%s)\n",
			g_xdp_path, err, strerror(-err));
		return -1;
	}
	g_tc_obj = bpf_object__open_file(g_tc_path, &opts);
	if (!g_tc_obj) {
		fprintf(stderr, "harness: open %s failed: %s\n", g_tc_path,
			strerror(errno));
		return -1;
	}
	if (reuse_tc_maps())
		return -1;
	err = bpf_object__load(g_tc_obj);
	if (err) {
		fprintf(stderr, "harness: load %s failed: %d (%s)\n",
			g_tc_path, err, strerror(-err));
		return -1;
	}
	g_map_flow = bpf_object__find_map_by_name(g_xdp_obj, "og_flow_map");
	g_map_src = bpf_object__find_map_by_name(g_xdp_obj, "og_src_rate_map");
	g_map_models = bpf_object__find_map_by_name(g_xdp_obj, "og_models_map");
	g_map_scratch = bpf_object__find_map_by_name(g_xdp_obj, "og_scratch_map");
	g_map_progs = bpf_object__find_map_by_name(g_xdp_obj, "og_progs_map");
	g_map_stats = bpf_object__find_map_by_name(g_xdp_obj, "og_stats_map");
	if (!g_map_flow || !g_map_src || !g_map_models || !g_map_scratch ||
	    !g_map_progs || !g_map_stats) {
		fprintf(stderr, "harness: one or more maps missing\n");
		return -1;
	}
	g_prog_entry = bpf_object__find_program_by_name(g_xdp_obj,
						      "xdp_og_v2_entry");
	g_prog_t05 = bpf_object__find_program_by_name(g_xdp_obj,
						    "xdp_og_v2_t05");
	g_prog_tier1 = bpf_object__find_program_by_name(g_xdp_obj,
						      "xdp_og_v2_tier1");
	g_prog_t2_gbdt = bpf_object__find_program_by_name(g_xdp_obj,
							"xdp_og_v2_gbdt");
	g_prog_t2_mlp = bpf_object__find_program_by_name(g_xdp_obj,
						       "xdp_og_v2_mlp");
	g_prog_tc = bpf_object__find_program_by_name(g_tc_obj,
						   "tc_og_v2_egress");
	if (!g_prog_entry || !g_prog_t05 || !g_prog_tier1 || !g_prog_t2_gbdt ||
	    !g_prog_t2_mlp || !g_prog_tc) {
		fprintf(stderr, "harness: one or more programs missing\n");
		return -1;
	}
	return 0;
}

static int populate_progs(void)
{
	struct {
		og_u32 slot;
		struct bpf_program *p;
	} tab[4] = {
		{OG_V2_SLOT_TIER05, g_prog_t05},
		{OG_V2_SLOT_TIER1, g_prog_tier1},
		{OG_V2_SLOT_TIER2_GBDT_MTD, g_prog_t2_gbdt},
		{OG_V2_SLOT_TIER2_TINYMLP, g_prog_t2_mlp},
	};
	int i;

	for (i = 0; i < 4; i++) {
		og_u32 fd = (og_u32)bpf_program__fd(tab[i].p);

		if (map_update(bpf_map__fd(g_map_progs), &tab[i].slot, &fd)) {
			fprintf(stderr, "harness: progs map slot %u: %s\n",
				tab[i].slot, strerror(errno));
			return -1;
		}
	}
	return 0;
}

static void print_stats(void)
{
	struct og_v2_stats st;
	og_u32 zero = 0;

	if (percpu_lookup(bpf_map__fd(g_map_stats), &zero, &st, sizeof(st)))
		return;
	printf("\n== og_stats_map (CPU %d) ==\n", sched_getcpu());
	printf("  pkts_seen=%llu pkts_parsed=%llu malformed=%llu flows=%llu\n",
	       (unsigned long long)st.pkts_seen,
	       (unsigned long long)st.pkts_parsed,
	       (unsigned long long)st.pkts_malformed,
	       (unsigned long long)st.flows_created);
	printf("  stages t05=%llu t1=%llu t2g=%llu t2m=%llu periodic=%llu\n",
	       (unsigned long long)st.stage_tier05,
	       (unsigned long long)st.stage_tier1,
	       (unsigned long long)st.stage_tier2_gbdt,
	       (unsigned long long)st.stage_tier2_mlp,
	       (unsigned long long)st.stage_periodic);
	printf("  verdict_block=%llu verdict_pass=%llu cache_hits=%llu "
	       "tailcall_fail=%llu (t05=%llu t1=%llu t2=%llu)\n",
	       (unsigned long long)st.verdict_block,
	       (unsigned long long)st.verdict_pass,
	       (unsigned long long)st.cache_hits,
	       (unsigned long long)st.tailcall_fail,
	       (unsigned long long)st.tailcall_fail_t05,
	       (unsigned long long)st.tailcall_fail_t1,
	       (unsigned long long)st.tailcall_fail_t2);
	printf("  egress pkts=%llu bytes=%llu drop=%llu\n",
	       (unsigned long long)st.egress_pkts,
	       (unsigned long long)st.egress_bytes,
	       (unsigned long long)st.egress_drop);
	check(st.verdict_pass > 0,
	      "stats: verdict_pass is zero after the run");
	check(st.pkts_seen > 0, "stats: pkts_seen is zero after the run");
	check(st.stage_periodic > 0,
	      "stats: stage_periodic is zero after the run");
	check(st.egress_drop > 0,
	      "stats: egress_drop is zero after the run");
}

int main(int argc, char **argv)
{
	int i;

	/* Install the log capture before ANY libbpf call: verifier logs
	 * on a failed open/load must be visible. */
	libbpf_set_print(log_print_cb);
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--xdp") && i + 1 < argc) {
			g_xdp_path = argv[++i];
		} else if (!strcmp(argv[i], "--tc") && i + 1 < argc) {
			g_tc_path = argv[++i];
		} else if (!strcmp(argv[i], "--bench-repeat") && i + 1 < argc) {
			g_bench_repeat = atoi(argv[++i]);
		} else if (!strcmp(argv[i], "--no-bench")) {
			g_no_bench = 1;
		} else if (!strcmp(argv[i], "--ref-only")) {
			g_ref_only = 1;
		} else {
			fprintf(stderr,
				"usage: %s [--xdp FILE] [--tc FILE] "
				"[--bench-repeat N] [--no-bench] "
				"[--ref-only]\n",
				argv[0]);
			return 2;
		}
	}

	if (g_bench_repeat < 1)
		g_bench_repeat = 1;

	{
		cpu_set_t set;

		CPU_ZERO(&set);
		CPU_SET(0, &set);
		if (sched_setaffinity(0, sizeof(set), &set))
			fprintf(stderr,
				"harness: sched_setaffinity failed: %s "
				"(per-CPU readback uses sched_getcpu)\n",
				strerror(errno));
	}

	g_ncpus = libbpf_num_possible_cpus();
	if (g_ncpus <= 0) {
		fprintf(stderr, "harness: libbpf_num_possible_cpus failed\n");
		return 1;
	}
	g_percpu_vlen = (sizeof(struct og_v2_scratch) + 7u) & ~7u;
	g_percpu_buf = calloc((size_t)g_ncpus, g_percpu_vlen);
	if (!g_percpu_buf) {
		fprintf(stderr, "harness: out of memory\n");
		return 1;
	}
	printf("OrthoGuard-XDP v2 data-plane harness: possible CPUs=%d\n",
	       g_ncpus);
	printf("exported model inventory bytes=%lu\n", exported_inventory());

	if (g_ref_only) {
		if (build_bundle(&g_bundle)) {
			fprintf(stderr,
				"harness: model bundle parse failed\n");
			return 1;
		}
		crosscheck_unit();
		setup_scenarios();
		for (i = 0; i < g_nscen; i++)
			run_scenario(&g_scen[i]);
		printf("\n== reference-only coverage: t05=%u tier1=%u "
		       "t2_gbdt=%u t2_mlp=%u drop=%u pass=%u ==\n",
		       g_cov_prog[OG_V2_PROG_T05],
		       g_cov_prog[OG_V2_PROG_TIER1],
		       g_cov_prog[OG_V2_PROG_T2_GBDT],
		       g_cov_prog[OG_V2_PROG_T2_MLP], g_cov_drop, g_cov_pass);
		printf("REF-ONLY: %d checks, %d failures\n", g_checks,
		       g_failures);
		return g_failures ? 1 : 0;
	}

	if (load_all()) {
		print_verifier_summary();
		print_program_stacks();
		return 1;
	}
	print_verifier_summary();
	print_program_stacks();
	if (build_bundle(&g_bundle)) {
		fprintf(stderr, "harness: model bundle parse failed\n");
		return 1;
	}
	crosscheck_unit();
	if (update_models()) {
		fprintf(stderr, "harness: model map update failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (populate_progs())
		return 1;

	setup_scenarios();
	for (i = 0; i < g_nscen; i++)
		run_scenario(&g_scen[i]);
	test_live_units();
	test_hot_swap();
	if (!g_no_bench)
		bench_all();
	print_stats();

	printf("\n== summary: %d checks, %d failures ==\n", g_checks,
	       g_failures);
	printf("%s\n", g_failures ? "HARNESS: FAIL" : "HARNESS: PASS");
	printf("NOTE: BPF_PROG_TEST_RUN numbers are generic-path WSL2 "
	       "measurements, not native-XDP line rate (Rule 9).\n");
	return g_failures ? 1 : 0;
}
