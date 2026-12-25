// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP v2 data-plane control CLI (Track A).
 *
 * libbpf 1.3 driver for the v2 XDP ingress cascade
 * (data_plane/v2/og_xdp_v2.bpf.c) and the TC egress companion
 * (data_plane/v2/og_tc_egress_v2.bpf.c). The map ABI, the fixed model
 * bundle and the exported model arrays are shared with the data plane:
 *   - data_plane/v2/og_maps_v2.h      (map ABI + fixed bundle layout)
 *   - common/og_models_v2_exported.h  (flat OGM2 model binaries)
 *
 * Subcommands:
 *   attach --iface <ifname> --pin-dir <dir>
 *          [--xdp-mode generic|native|offload] [--xdp <obj>] [--tc <obj>]
 *          [--no-tc-egress]
 *          [--tau-05 N] [--tau-2 N] [--tau-2-mlp N]
 *     Root only. Loads both objects, parses the exported models into
 *     og_models_map, fills the og_progs_map tail-call slots, pins
 *     og_flow_map / og_models_map / og_stats_map / og_progs_map, and
 *     attaches the XDP entry program plus the clsact TC egress program on
 *     <ifname>. With --no-tc-egress the TC object is not loaded and only
 *     the XDP ingress program is attached (no clsact qdisc is created).
 *     og_progs_map must stay pinned while attached: the kernel
 *     clears PROG_ARRAY entries when its last user-space reference goes
 *     away (commit c9da161c6517), which would silently disable every tail
 *     call. The TC object reuses the XDP object's map instances, so
 *     ingress and egress share one og_flow_map (and one og_stats_map).
 *     The operating points default to the calibrated OG_EXPORTED_TAU_*
 *     values from common/og_models_v2_exported.h; the --tau-* flags are
 *     diagnostic overrides for this attach and are echoed in the JSON.
 *
 *   rotate-salt --pin-dir <dir> --salt <hex> [--tier2 gbdt|mlp]
 *     One read-modify-write of the pinned model bundle: updates
 *     mtd_epoch_salt (and optionally tier2_active_slot) with a single
 *     bpf_map_update_elem. No program is reloaded. Expert assignment is
 *     flow-sticky (project-memory Rule 5): existing flows keep their
 *     expert_id, only flows created after the update see the new salt.
 *
 *   stats --pin-dir <dir>
 *     Sums every per-CPU og_v2_stats counter and prints compact JSON
 *     (including the per-site tail-call failure counters, stage_periodic,
 *     egress_drop, and the effective tau_05 / tau_2 / tau_2_mlp read back
 *     from the pinned model bundle).
 *
 *   detach --iface <ifname> --pin-dir <dir>
 *     Detaches the XDP entry program and the TC egress filter, destroys
 *     the clsact hook, unpins og_progs_map together with the other maps,
 *     and removes the pin_dir. A missing TC filter/hook (e.g. an instance
 *     attached with --no-tc-egress) is treated as already detached.
 *
 * Build (WSL2 Ubuntu-24.04, gcc 13, libbpf 1.3.0):
 *   gcc -O2 -std=gnu11 -Wall -Wextra -Werror -I common -I data_plane/v2 \
 *       tools/og_v2_dataplane/og_v2_ctl.c -o og_v2_ctl -lbpf -lelf -lz
 *
 * Honesty notes (project-memory Rules 3 and 9): XDP sees ingress only;
 * the TC egress program accounts server replies, it does not give XDP an
 * egress hook. Generic (SKB) XDP under WSL2/veth is not native line rate
 * and this tool prints no performance numbers. It never creates network
 * namespaces or interfaces; it acts on whatever interface is visible in
 * the caller's namespace.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <net/if.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <linux/magic.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "og_maps_v2.h"
#include "og_models_v2_exported.h"

/* The exported header is generated together with the calibrated operating
 * points. A stale header must fail the build instead of silently keeping
 * the uncalibrated OG_V2_DEFAULT_TAU_* placeholders. */
#if !defined(OG_EXPORTED_TAU_05) || !defined(OG_EXPORTED_TAU_2_GBDT) || \
	!defined(OG_EXPORTED_TAU_2_MLP)
#error "common/og_models_v2_exported.h lacks OG_EXPORTED_TAU_*; regenerate the exported models header"
#endif

/* XDP attach flags (linux/if_link.h) spelled out like
 * data_plane/og_loader.c so this translation unit does not depend on
 * that header. */
#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE (1U << 1)
#endif
#ifndef XDP_FLAGS_DRV_MODE
#define XDP_FLAGS_DRV_MODE (1U << 2)
#endif
#ifndef XDP_FLAGS_HW_MODE
#define XDP_FLAGS_HW_MODE (1U << 3)
#endif
#ifndef XDP_FLAGS_UPDATE_IF_NOEXIST
#define XDP_FLAGS_UPDATE_IF_NOEXIST (1U << 0)
#endif

#define OG_V2_XDP_OBJ_DEFAULT "data_plane/v2/og_xdp_v2.bpf.o"
#define OG_V2_TC_OBJ_DEFAULT "data_plane/v2/og_tc_egress_v2.bpf.o"

/* Pinned map names (map pin paths are <pin_dir>/<name>). */
#define OG_V2_PIN_FLOW "og_flow_map"
#define OG_V2_PIN_MODELS "og_models_map"
#define OG_V2_PIN_STATS "og_stats_map"
/* The tail-call array MUST stay pinned while attached: the kernel clears
 * PROG_ARRAY entries once the last user-space reference to the map goes
 * away (commit c9da161c6517), which silently turns every bpf_tail_call
 * into a fall-through. */
#define OG_V2_PIN_PROGS "og_progs_map"

/* Explicit TC filter identity so a later `detach` (a different process,
 * with no program fd) can delete exactly the filter `attach` created. */
#define OG_V2_TC_HANDLE 1u
#define OG_V2_TC_PRIO 1u

/* ------------------------------------------------------------------ */
/* diagnostics and small utilities                                     */
/* ------------------------------------------------------------------ */

static void og_err(const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "og_v2_ctl: ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static void og_usage(const char *prog)
{
	fprintf(stderr,
		"usage:\n"
		"  %s attach --iface <ifname> --pin-dir <dir> "
		"[--xdp-mode generic|native|offload] [--xdp <obj>] [--tc <obj>] "
		"[--no-tc-egress] [--tau-05 N] [--tau-2 N] [--tau-2-mlp N]\n"
		"  %s rotate-salt --pin-dir <dir> --salt <hex> "
		"[--tier2 gbdt|mlp]\n"
		"  %s stats --pin-dir <dir>\n"
		"  %s detach --iface <ifname> --pin-dir <dir>\n",
		prog, prog, prog, prog);
}

static int og_usage_error(const char *prog)
{
	og_usage(prog);
	return 2;
}

static int og_join_path(char *out, size_t out_sz, const char *dir,
			const char *name)
{
	int n = snprintf(out, out_sz, "%s/%s", dir, name);

	if (n < 0 || (size_t)n >= out_sz)
		return -1;
	return 0;
}

static int og_mkdir_p(const char *path)
{
	char tmp[PATH_MAX];
	size_t len;
	char *p;

	if (!path || path[0] == '\0')
		return -1;
	len = strlen(path);
	if (len >= sizeof(tmp))
		return -1;
	memcpy(tmp, path, len + 1);

	for (p = tmp + 1; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
				return -1;
			*p = '/';
		}
	}
	if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

/* WSL2 may not auto-mount bpffs; same best-effort policy as
 * data_plane/og_loader.c: only when pin_dir lives under /sys/fs/bpf and
 * it is not bpffs already. A failure is a warning, not a hard error. */
static void og_ensure_bpffs(const char *pin_dir)
{
	if (strcmp(pin_dir, "/sys/fs/bpf") == 0 ||
	    strncmp(pin_dir, "/sys/fs/bpf/", strlen("/sys/fs/bpf/")) == 0) {
		struct statfs st;
		int already = statfs("/sys/fs/bpf", &st) == 0 &&
			      st.f_type == BPF_FS_MAGIC;

		if (!already &&
		    mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) != 0 &&
		    errno != EBUSY && errno != EINVAL)
			og_err("warning: cannot mount bpffs on /sys/fs/bpf: %s",
			       strerror(errno));
	}
}

static void og_json_string(FILE *out, const char *text)
{
	const unsigned char *p = (const unsigned char *)(text ? text : "");

	fputc('"', out);
	for (; *p != '\0'; p++) {
		if (*p == '"' || *p == '\\')
			fprintf(out, "\\%c", *p);
		else if (*p < 0x20U)
			fprintf(out, "\\u%04x", (unsigned int)*p);
		else
			fputc(*p, out);
	}
	fputc('"', out);
}

/* Parse an unsigned 32-bit value written in hexadecimal ("deadbeef" or
 * "0xdeadbeef"). */
static int og_parse_u32_hex(const char *text, og_u32 *out)
{
	char *end = NULL;
	unsigned long long v;

	if (!text || text[0] == '\0')
		return -1;
	errno = 0;
	v = strtoull(text, &end, 16);
	if (errno != 0 || end == text || end == NULL || *end != '\0')
		return -1;
	if (v > 0xffffffffULL)
		return -1;
	*out = (og_u32)v;
	return 0;
}

/* Parse a signed 32-bit decimal value (operating points are s32 scores). */
static int og_parse_s32_dec(const char *text, og_s32 *out)
{
	char *end = NULL;
	long long v;

	if (!text || text[0] == '\0')
		return -1;
	errno = 0;
	v = strtoll(text, &end, 10);
	if (errno != 0 || end == text || end == NULL || *end != '\0')
		return -1;
	if (v < INT32_MIN || v > INT32_MAX)
		return -1;
	*out = (og_s32)v;
	return 0;
}

/* Validate a pinned map fd against the layout this CLI was built with, so a
 * stale or foreign pin is rejected before anything is read or written. */
static int og_check_map_fd(int fd, const char *label, og_u32 value_size,
			   og_u32 type)
{
	struct bpf_map_info info;
	og_u32 len = sizeof(info);

	memset(&info, 0, sizeof(info));
	if (bpf_map_get_info_by_fd(fd, &info, &len) != 0) {
		og_err("cannot get info for %s: %s", label, strerror(errno));
		return -1;
	}
	if (info.type != type) {
		og_err("%s has map type %u, expected %u", label,
		       (unsigned int)info.type, (unsigned int)type);
		return -1;
	}
	if (info.value_size != value_size) {
		og_err("%s has value_size %u, expected %u (stale pin?)",
		       label, (unsigned int)info.value_size,
		       (unsigned int)value_size);
		return -1;
	}
	return 0;
}

static int og_open_pinned(const char *pin_dir, const char *name)
{
	char path[PATH_MAX];
	int fd;

	if (og_join_path(path, sizeof(path), pin_dir, name) != 0) {
		og_err("pin path too long under '%s'", pin_dir);
		return -1;
	}
	fd = bpf_obj_get(path);
	if (fd < 0) {
		og_err("cannot open pinned %s: %s", path, strerror(errno));
		return -1;
	}
	return fd;
}

/* ------------------------------------------------------------------ */
/* OGM2 exported-model parsing into the fixed bundle                   */
/* ------------------------------------------------------------------ */

struct og_reader {
	const unsigned char *buf;
	size_t len;
	size_t off;
	int err;
};

static og_u32 og_rd_u32(struct og_reader *r)
{
	og_u32 v;

	if (r->err || r->off + 4 > r->len) {
		r->err = 1;
		return 0;
	}
	v = (og_u32)r->buf[r->off] | ((og_u32)r->buf[r->off + 1] << 8) |
	    ((og_u32)r->buf[r->off + 2] << 16) |
	    ((og_u32)r->buf[r->off + 3] << 24);
	r->off += 4;
	return v;
}

static og_s32 og_rd_i32(struct og_reader *r)
{
	return (og_s32)og_rd_u32(r);
}

static og_s8 og_rd_i8(struct og_reader *r)
{
	if (r->err || r->off + 1 > r->len) {
		r->err = 1;
		return 0;
	}
	return (og_s8)r->buf[r->off++];
}

static int og_rd_header(struct og_reader *r, og_u32 *kind, og_u32 *n_units,
			og_u32 *shift)
{
	if (og_rd_u32(r) != OG_MODEL_MAGIC)
		return -1;
	*kind = og_rd_u32(r);
	*n_units = og_rd_u32(r);
	*shift = og_rd_u32(r);
	return r->err ? -1 : 0;
}

/*
 * Parse one exported OGM2 GBDT binary into a fixed tree array. Node wire
 * order is (feature, threshold, left, right, leaf_score); child indices
 * and feature ids are validated against the fixed capacities here so the
 * BPF side can rely on them being sane (same contract as the harness).
 */
#define OG_DEFINE_PARSE_GBDT(fname, out_type, max_trees, max_nodes)            \
	static int fname(const unsigned char *buf, og_u32 len, out_type *out)  \
	{                                                                      \
		struct og_reader r = {buf, len, 0, 0};                          \
		og_u32 kind, n_units, shift, t, i;                              \
                                                                               \
		if (og_rd_header(&r, &kind, &n_units, &shift))                  \
			return -1;                                             \
		if (kind != OG_MODEL_KIND_GBDT || n_units > (max_trees))        \
			return -1;                                             \
		out->score_shift = shift;                                      \
		out->n_trees = n_units;                                         \
		for (t = 0; t < n_units; t++) {                                 \
			og_u32 nn = og_rd_u32(&r);                              \
                                                                               \
			if (r.err || nn > (max_nodes))                          \
				return -1;                                     \
			out->trees[t].n_nodes = nn;                             \
			out->trees[t].root = 0;                                 \
			for (i = 0; i < nn; i++) {                              \
				struct og_v2_tree_node *nd =                   \
					&out->trees[t].nodes[i];                \
				og_s32 feature = og_rd_i32(&r);                 \
				og_s32 threshold = og_rd_i32(&r);               \
				og_s32 left = og_rd_i32(&r);                    \
				og_s32 right = og_rd_i32(&r);                   \
				og_s32 leaf = og_rd_i32(&r);                    \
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
				nd->feature = (og_s8)feature;                   \
				nd->left = feature >= 0 ? (og_u8)left : 0;     \
				nd->right = feature >= 0 ? (og_u8)right : 0;   \
				nd->pad = 0;                                   \
			}                                                      \
		}                                                              \
		return r.off == r.len ? 0 : -1;                                 \
	}

OG_DEFINE_PARSE_GBDT(og_parse_gbdt_t05, struct og_v2_gbdt_t05,
		     OG_V2_T05_MAX_TREES, OG_V2_T05_MAX_NODES_PER_TREE)
OG_DEFINE_PARSE_GBDT(og_parse_gbdt_t1, struct og_v2_gbdt_t1,
		     OG_V2_T1_MAX_TREES, OG_V2_T1_MAX_NODES_PER_TREE)
OG_DEFINE_PARSE_GBDT(og_parse_gbdt_exp, struct og_v2_gbdt_expert,
		     OG_V2_EXP_MAX_TREES, OG_V2_EXP_MAX_NODES_PER_TREE)

static int og_parse_mlp(const unsigned char *buf, og_u32 len,
			struct og_v2_mlp *out)
{
	struct og_reader r = {buf, len, 0, 0};
	og_u32 kind, n_units, shift, n_in, i, l, o;

	if (og_rd_header(&r, &kind, &n_units, &shift))
		return -1;
	if (kind != OG_MODEL_KIND_MLP ||
	    n_units != OG_V2_MLP_REQUIRED_LAYERS)
		return -1;
	n_in = og_rd_u32(&r);
	if (r.err || n_in > OG_V2_MLP_MAX_IN)
		return -1;
	out->n_layers = n_units;
	out->n_in = n_in;
	for (i = 0; i < n_in; i++)
		out->mean_q4[i] = og_rd_i32(&r);
	for (i = 0; i < n_in; i++)
		out->inv_std_q8[i] = og_rd_i32(&r);
	for (l = 0; l < n_units; l++) {
		struct og_v2_mlp_layer *ly = &out->layers[l];

		ly->in_dim = og_rd_u32(&r);
		ly->out_dim = og_rd_u32(&r);
		ly->shift = og_rd_i32(&r);
		if (r.err || ly->in_dim > OG_V2_MLP_MAX_IN ||
		    ly->out_dim > OG_V2_MLP_MAX_OUT)
			return -1;
		for (o = 0; o < ly->out_dim; o++)
			for (i = 0; i < ly->in_dim; i++)
				ly->weights[o][i] = og_rd_i8(&r);
		for (o = 0; o < ly->out_dim; o++)
			ly->bias[o] = og_rd_i32(&r);
	}
	return r.off == r.len ? 0 : -1;
}

/*
 * Effective operating points of one attach. They start at the calibrated
 * OG_EXPORTED_TAU_* values and only the diagnostic --tau-* flags of
 * `attach` can override them for this run.
 */
struct og_tau_cfg {
	og_s32 tau_05;
	og_s32 tau_2;
	og_s32 tau_2_mlp;
};

/*
 * Build the fixed model bundle the data plane reads from og_models_map.
 * The operating points come from the exported model header (never from
 * the uncalibrated OG_V2_DEFAULT_TAU_* placeholders); salt and active
 * tier-2 slot defaults match data_plane/v2/og_maps_v2.h and the control
 * plane can change them later through `rotate-salt` without a reload.
 */
static int og_build_bundle(struct og_v2_model_bundle *b)
{
	memset(b, 0, sizeof(*b));
	b->magic = OG_V2_MODEL_BUNDLE_MAGIC;
	b->abi_version = OG_V2_ABI_VERSION;
	b->tau_05 = OG_EXPORTED_TAU_05;
	b->tau_2 = OG_EXPORTED_TAU_2_GBDT;
	b->tau_2_mlp = OG_EXPORTED_TAU_2_MLP;
	b->mtd_epoch_salt = OG_V2_DEFAULT_MTD_EPOCH_SALT;
	b->tier2_active_slot = OG_V2_DEFAULT_TIER2_ACTIVE_SLOT;
	if (b->tier2_active_slot >= OG_V2_PROGS_MAP_MAX) {
		og_err("default tier2_active_slot %u is outside og_progs_map "
		       "(max_entries %u)",
		       (unsigned int)b->tier2_active_slot,
		       (unsigned int)OG_V2_PROGS_MAP_MAX);
		return -1;
	}

	if (og_parse_gbdt_t05(og_model_tier0_5, og_model_tier0_5_len,
			      &b->tier0_5)) {
		og_err("tier-0.5 model parse failed");
		return -1;
	}
	if (og_parse_gbdt_t1(og_model_tier1_eps05, og_model_tier1_eps05_len,
			     &b->tier1)) {
		og_err("tier-1 model parse failed");
		return -1;
	}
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
	}
	if (og_parse_gbdt_exp(og_model_expert_0, og_model_expert_0_len,
			      &b->expert[0]) ||
	    og_parse_gbdt_exp(og_model_expert_1, og_model_expert_1_len,
			      &b->expert[1]) ||
	    og_parse_gbdt_exp(og_model_expert_2, og_model_expert_2_len,
			      &b->expert[2])) {
		og_err("tier-2 expert model parse failed");
		return -1;
	}
	if (og_parse_mlp(og_model_tiny_mlp_int8, og_model_tiny_mlp_int8_len,
			 &b->tiny_mlp)) {
		og_err("tier-2 TinyMLP model parse failed");
		return -1;
	}

	/* The runtime bundle uses exactly the models above; reference the
	 * remaining generated arrays so the header stays clean under
	 * -Wunused-const-variable. */
	(void)og_model_tier1_eps0;
	(void)og_model_tier1_eps0_len;
	(void)og_model_vanilla;
	(void)og_model_vanilla_len;
	(void)og_model_advtrain;
	(void)og_model_advtrain_len;
	(void)og_model_static_gbdt;
	(void)og_model_static_gbdt_len;
	return 0;
}

/* ------------------------------------------------------------------ */
/* object loading and map helpers                                     */
/* ------------------------------------------------------------------ */

static struct bpf_object *og_object_open(const char *path)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_level = 1);
	struct bpf_object *obj;

	obj = bpf_object__open_file(path, &opts);
	if (!obj)
		og_err("cannot open BPF object '%s': %s", path,
		       strerror(errno));
	return obj;
}

static int og_object_load(const char *path, struct bpf_object *obj)
{
	int err = bpf_object__load(obj);

	if (err) {
		og_err("cannot load BPF object '%s': %s (%d)", path,
		       strerror(-err), err);
		return -1;
	}
	return 0;
}

static struct bpf_map *og_find_map(struct bpf_object *obj, const char *name)
{
	struct bpf_map *map = bpf_object__find_map_by_name(obj, name);

	if (!map)
		og_err("map '%s' not found in BPF object", name);
	return map;
}

static struct bpf_program *og_find_prog(struct bpf_object *obj,
				       const char *name)
{
	struct bpf_program *prog = bpf_object__find_program_by_name(obj, name);

	if (!prog)
		og_err("program '%s' not found in BPF object", name);
	return prog;
}

/* Reuse every map of `src` in the not-yet-loaded `dst` object by name.
 * The descriptor handed to libbpf is a dup(), so `src` keeps ownership of
 * its own fd regardless of libbpf's fd ownership rules. */
static int og_reuse_maps(struct bpf_object *dst, struct bpf_object *src)
{
	struct bpf_map *map;

	bpf_object__for_each_map(map, dst) {
		const char *name = bpf_map__name(map);
		struct bpf_map *shared = bpf_object__find_map_by_name(src, name);
		int fd;

		if (!shared) {
			og_err("map '%s' has no counterpart in the source object",
			       name);
			return -1;
		}
		fd = bpf_map__fd(shared);
		if (fd < 0) {
			og_err("source map '%s' has no fd", name);
			return -1;
		}
		fd = dup(fd);
		if (fd < 0) {
			og_err("cannot dup fd for map '%s': %s", name,
			       strerror(errno));
			return -1;
		}
		if (bpf_map__reuse_fd(map, fd) != 0) {
			og_err("cannot reuse map '%s': %s", name,
			       strerror(errno));
			close(fd);
			return -1;
		}
	}
	return 0;
}

static int og_pin_map(struct bpf_map *map, const char *pin_dir,
		      const char *name)
{
	char path[PATH_MAX];

	if (og_join_path(path, sizeof(path), pin_dir, name) != 0) {
		og_err("pin path too long under '%s'", pin_dir);
		return -1;
	}
	if (access(path, F_OK) == 0) {
		og_err("pin %s already exists; run detach first", path);
		return -1;
	}
	if (bpf_map__pin(map, path) != 0) {
		og_err("cannot pin %s: %s", path, strerror(errno));
		return -1;
	}
	return 0;
}

static int og_update_models(struct bpf_map *models_map,
			    const struct og_tau_cfg *tau)
{
	static struct og_v2_model_bundle bundle;
	og_u32 zero = 0;

	if (og_build_bundle(&bundle) != 0)
		return -1;
	bundle.tau_05 = tau->tau_05;
	bundle.tau_2 = tau->tau_2;
	bundle.tau_2_mlp = tau->tau_2_mlp;
	if (bpf_map_update_elem(bpf_map__fd(models_map), &zero, &bundle,
				BPF_ANY) != 0) {
		og_err("cannot populate og_models_map: %s", strerror(errno));
		return -1;
	}
	return 0;
}

/* Fill the tail-call slots with the loaded XDP stage programs. */
static int og_populate_progs(struct bpf_map *progs_map, struct bpf_object *obj)
{	static const struct {
		og_u32 slot;
		const char *name;
	} tab[] = {
		{OG_V2_SLOT_TIER05, "xdp_og_v2_t05"},
		{OG_V2_SLOT_TIER1, "xdp_og_v2_tier1"},
		{OG_V2_SLOT_TIER2_GBDT_MTD, "xdp_og_v2_gbdt"},
		{OG_V2_SLOT_TIER2_TINYMLP, "xdp_og_v2_mlp"},
	};
	size_t i;

	for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
		struct bpf_program *prog =
			og_find_prog(obj, tab[i].name);
		og_u32 fd;
		int prog_fd;

		if (!prog)
			return -1;
		prog_fd = bpf_program__fd(prog);
		if (prog_fd < 0) {
			og_err("program '%s' has no fd", tab[i].name);
			return -1;
		}
		fd = (og_u32)prog_fd;
		if (bpf_map_update_elem(bpf_map__fd(progs_map), &tab[i].slot,
					&fd, BPF_ANY) != 0) {
			og_err("cannot set og_progs_map[%u]: %s",
			       (unsigned int)tab[i].slot, strerror(errno));
			return -1;
		}
	}
	return 0;
}

/* Read back every tail-call slot after attach. An empty PROG_ARRAY slot
 * makes bpf_tail_call fail at runtime: the packet is passed instead of
 * being evaluated and the only trace is a nonzero tailcall_fail counter.
 * Refuse to leave an attached-but-dead cascade behind. */
static int og_validate_progs(struct bpf_map *progs_map)
{
	static const struct {
		og_u32 slot;
		const char *name;
	} tab[] = {
		{OG_V2_SLOT_TIER05, "SLOT_TIER05"},
		{OG_V2_SLOT_TIER1, "SLOT_TIER1"},
		{OG_V2_SLOT_TIER2_GBDT_MTD, "SLOT_TIER2_GBDT_MTD"},
		{OG_V2_SLOT_TIER2_TINYMLP, "SLOT_TIER2_TINYMLP"},
	};
	size_t i;

	for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
		og_u32 prog_id = 0;

		if (bpf_map_lookup_elem(bpf_map__fd(progs_map), &tab[i].slot,
				       &prog_id) != 0 ||
		    prog_id == 0) {
			og_err("og_progs_map[%u] (%s) is EMPTY after attach: "
			       "the cascade tail call would fail at runtime",
			       (unsigned int)tab[i].slot, tab[i].name);
			return -1;
		}
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* attach / detach plumbing                                           */
/* ------------------------------------------------------------------ */

static int og_parse_xdp_mode(const char *mode, unsigned int *flags)
{
	if (strcmp(mode, "generic") == 0) {
		*flags = XDP_FLAGS_SKB_MODE;
		return 0;
	}
	if (strcmp(mode, "native") == 0) {
		*flags = XDP_FLAGS_DRV_MODE;
		return 0;
	}
	if (strcmp(mode, "offload") == 0) {
		*flags = XDP_FLAGS_HW_MODE;
		return 0;
	}
	return -1;
}

static int og_xdp_detach(unsigned int ifindex, unsigned int flags)
{
	LIBBPF_OPTS(bpf_xdp_attach_opts, opts);
	int ret;

	ret = bpf_xdp_detach((int)ifindex, flags, &opts);
	if (ret < 0)
		ret = bpf_xdp_detach((int)ifindex, 0, &opts);
	return ret;
}

static void og_tc_hook_init(struct bpf_tc_hook *hook, unsigned int ifindex)
{
	memset(hook, 0, sizeof(*hook));
	hook->sz = sizeof(*hook);
	hook->ifindex = (int)ifindex;
	hook->attach_point = BPF_TC_EGRESS;
}

static void og_tc_opts_init(struct bpf_tc_opts *opts, int prog_fd)
{
	memset(opts, 0, sizeof(*opts));
	opts->sz = sizeof(*opts);
	opts->prog_fd = prog_fd;
	opts->handle = OG_V2_TC_HANDLE;
	opts->priority = OG_V2_TC_PRIO;
}

/* ------------------------------------------------------------------ */
/* attach                                                             */
/* ------------------------------------------------------------------ */

static int og_cmd_attach(int argc, char **argv)
{
	const char *iface = NULL;
	const char *pin_dir = NULL;
	const char *mode = "generic";
	const char *xdp_path = OG_V2_XDP_OBJ_DEFAULT;
	const char *tc_path = OG_V2_TC_OBJ_DEFAULT;
	const char *pinned[4] = {NULL, NULL, NULL, NULL};
	int no_tc_egress = 0;
	struct og_tau_cfg tau = {
		.tau_05 = OG_EXPORTED_TAU_05,
		.tau_2 = OG_EXPORTED_TAU_2_GBDT,
		.tau_2_mlp = OG_EXPORTED_TAU_2_MLP,
	};
	int npinned = 0;
	unsigned int ifindex = 0;
	unsigned int xdp_flags = 0;
	struct bpf_object *xdp_obj = NULL;
	struct bpf_object *tc_obj = NULL;
	struct bpf_program *entry_prog = NULL;
	struct bpf_program *tc_prog = NULL;
	struct bpf_map *map_flow = NULL;
	struct bpf_map *map_models = NULL;
	struct bpf_map *map_progs = NULL;
	struct bpf_map *map_stats = NULL;
	struct bpf_tc_hook tc_hook;
	struct bpf_tc_opts tc_opts;
	int xdp_attached = 0;
	int tc_hook_created = 0;
	int tc_attached = 0;
	int retcode = 0;
	int i;
	int ret;

	for (i = 2; i < argc; i++) {
		const char *arg = argv[i];

		if (strcmp(arg, "--iface") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			iface = argv[++i];
		} else if (strcmp(arg, "--pin-dir") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			pin_dir = argv[++i];
		} else if (strcmp(arg, "--xdp-mode") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			mode = argv[++i];
		} else if (strcmp(arg, "--xdp") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			xdp_path = argv[++i];
		} else if (strcmp(arg, "--tc") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			tc_path = argv[++i];
		} else if (strcmp(arg, "--no-tc-egress") == 0) {
			no_tc_egress = 1;
		} else if (strcmp(arg, "--tau-05") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			if (og_parse_s32_dec(argv[++i], &tau.tau_05) != 0) {
				og_err("invalid --tau-05 '%s' (signed 32-bit "
				       "integer)", argv[i]);
				return 2;
			}
		} else if (strcmp(arg, "--tau-2") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			if (og_parse_s32_dec(argv[++i], &tau.tau_2) != 0) {
				og_err("invalid --tau-2 '%s' (signed 32-bit "
				       "integer)", argv[i]);
				return 2;
			}
		} else if (strcmp(arg, "--tau-2-mlp") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			if (og_parse_s32_dec(argv[++i], &tau.tau_2_mlp) != 0) {
				og_err("invalid --tau-2-mlp '%s' (signed "
				       "32-bit integer)", argv[i]);
				return 2;
			}
		} else {
			return og_usage_error(argv[0]);
		}
	}
	if (!iface || !pin_dir)
		return og_usage_error(argv[0]);
	if (og_parse_xdp_mode(mode, &xdp_flags) != 0) {
		og_err("invalid --xdp-mode '%s' (generic|native|offload)",
		       mode);
		return 2;
	}
	if (geteuid() != 0) {
		og_err("attach must run as root (needs CAP_BPF and CAP_NET_ADMIN)");
		return 1;
	}

	ifindex = if_nametoindex(iface);
	if (ifindex == 0) {
		og_err("interface '%s' not found: %s", iface, strerror(errno));
		return 1;
	}

	og_ensure_bpffs(pin_dir);
	if (og_mkdir_p(pin_dir) != 0) {
		og_err("cannot create pin dir '%s': %s", pin_dir,
		       strerror(errno));
		return 1;
	}

	/* 1) XDP object: the owner of every map instance. */
	xdp_obj = og_object_open(xdp_path);
	if (!xdp_obj) {
		retcode = 1;
		goto out;
	}
	if (og_object_load(xdp_path, xdp_obj) != 0) {
		retcode = 1;
		goto out;
	}

	map_flow = og_find_map(xdp_obj, OG_V2_PIN_FLOW);
	map_models = og_find_map(xdp_obj, OG_V2_PIN_MODELS);
	map_progs = og_find_map(xdp_obj, "og_progs_map");
	map_stats = og_find_map(xdp_obj, OG_V2_PIN_STATS);
	entry_prog = og_find_prog(xdp_obj, "xdp_og_v2_entry");
	if (!map_flow || !map_models || !map_progs || !map_stats ||
	    !entry_prog) {
		retcode = 1;
		goto out;
	}

	if (og_update_models(map_models, &tau) != 0) {
		retcode = 1;
		goto out;
	}
	if (og_populate_progs(map_progs, xdp_obj) != 0) {
		retcode = 1;
		goto out;
	}

	/* 2) Pin the maps the control plane needs later (stats,
	 * rotate-salt, inspection). The remaining maps stay alive
	 * through the attached programs' references. */
	if (og_pin_map(map_flow, pin_dir, OG_V2_PIN_FLOW) != 0) {
		retcode = 1;
		goto out;
	}
	pinned[npinned++] = OG_V2_PIN_FLOW;
	if (og_pin_map(map_models, pin_dir, OG_V2_PIN_MODELS) != 0) {
		retcode = 1;
		goto out;
	}
	pinned[npinned++] = OG_V2_PIN_MODELS;
	if (og_pin_map(map_stats, pin_dir, OG_V2_PIN_STATS) != 0) {
		retcode = 1;
		goto out;
	}
	pinned[npinned++] = OG_V2_PIN_STATS;
	if (og_pin_map(map_progs, pin_dir, OG_V2_PIN_PROGS) != 0) {
		retcode = 1;
		goto out;
	}
	pinned[npinned++] = OG_V2_PIN_PROGS;

	/* 3) TC egress object: reuses the XDP object's maps (notably
	 * og_flow_map) so both hooks share one flow table. Skipped entirely
	 * (no load, no clsact qdisc) with --no-tc-egress. */
	if (!no_tc_egress) {
		tc_obj = og_object_open(tc_path);
		if (!tc_obj) {
			retcode = 1;
			goto out;
		}
		if (og_reuse_maps(tc_obj, xdp_obj) != 0) {
			retcode = 1;
			goto out;
		}
		if (og_object_load(tc_path, tc_obj) != 0) {
			retcode = 1;
			goto out;
		}
		tc_prog = og_find_prog(tc_obj, "tc_og_v2_egress");
		if (!tc_prog) {
			retcode = 1;
			goto out;
		}
	}

	/* 4) Attach XDP entry, then (unless --no-tc-egress) the clsact TC
	 * egress filter. */
	{
		LIBBPF_OPTS(bpf_xdp_attach_opts, xopts);

		ret = bpf_xdp_attach((int)ifindex,
				    bpf_program__fd(entry_prog),
				    xdp_flags | XDP_FLAGS_UPDATE_IF_NOEXIST,
				    &xopts);
		if (ret < 0) {
			og_err("cannot attach XDP (%s) to '%s' (another XDP "
			       "program may already be attached): %s (%d)",
			       mode, iface, strerror(-ret), ret);
			retcode = 1;
			goto out;
		}
		xdp_attached = 1;
	}

	if (!no_tc_egress) {
		og_tc_hook_init(&tc_hook, ifindex);
		ret = bpf_tc_hook_create(&tc_hook);
		if (ret == 0) {
			tc_hook_created = 1;
		} else if (ret != -EEXIST) {
			og_err("cannot create TC egress hook on '%s': %s (%d)",
			       iface, strerror(-ret), ret);
			retcode = 1;
			goto out;
		}
		og_tc_opts_init(&tc_opts, bpf_program__fd(tc_prog));
		ret = bpf_tc_attach(&tc_hook, &tc_opts);
		if (ret < 0) {
			og_err("cannot attach egress TC to '%s': %s (%d)",
			       iface, strerror(-ret), ret);
			retcode = 1;
			goto out;
		}
		tc_attached = 1;
	}

	if (og_validate_progs(map_progs) != 0) {
		retcode = 1;
		goto out;
	}

	printf("{\"iface\":");
	og_json_string(stdout, iface);
	printf(",\"pin_dir\":");
	og_json_string(stdout, pin_dir);
	printf(",\"xdp_mode\":");
	og_json_string(stdout, mode);
	printf(",\"xdp_attached\":true,\"tc_attached\":%s,"
	       "\"tc_egress_mode\":\"%s\","
	       "\"tau_05\":%d,\"tau_2\":%d,\"tau_2_mlp\":%d,\"pinned\":[",
	       no_tc_egress ? "false" : "true",
	       no_tc_egress ? "xdp-only" : "xdp+tc-egress",
	       (int)tau.tau_05, (int)tau.tau_2, (int)tau.tau_2_mlp);
	for (i = 0; i < npinned; i++) {
		if (i)
			fputc(',', stdout);
		og_json_string(stdout, pinned[i]);
	}
	printf("]}\n");

out:
	if (retcode != 0) {
		int cleanup_ok = 1;

		if (tc_attached) {
			struct bpf_tc_opts dopts;

			og_tc_opts_init(&dopts, 0);
			if (bpf_tc_detach(&tc_hook, &dopts) < 0) {
				og_err("warning: TC detach on cleanup failed");
				cleanup_ok = 0;
			}
		}
		if (tc_hook_created && bpf_tc_hook_destroy(&tc_hook) < 0)
			og_err("warning: TC hook destroy on cleanup failed");
		if (xdp_attached) {
			int rc = og_xdp_detach(ifindex, xdp_flags);

			if (rc != 0 && rc != -ENOENT) {
				og_err("warning: XDP detach on cleanup "
				       "failed: %s (%d)",
				       strerror(-rc), rc);
				cleanup_ok = 0;
			}
		}
		if (cleanup_ok) {
			for (i = 0; i < npinned; i++) {
				char path[PATH_MAX];

				if (og_join_path(path, sizeof(path), pin_dir,
						 pinned[i]) == 0)
					unlink(path);
			}
		} else {
			/* og_progs_map must keep a user-space reference
			 * while any program is still attached. */
			og_err("keeping pins under '%s': cleanup could not "
			       "detach every program", pin_dir);
		}
	}
	if (tc_obj)
		bpf_object__close(tc_obj);
	if (xdp_obj)
		bpf_object__close(xdp_obj);
	return retcode;
}

/* ------------------------------------------------------------------ */
/* detach                                                             */
/* ------------------------------------------------------------------ */

static int og_cmd_detach(int argc, char **argv)
{
	const char *iface = NULL;
	const char *pin_dir = NULL;
	static const char *const pins[] = {
		OG_V2_PIN_FLOW,
		OG_V2_PIN_MODELS,
		OG_V2_PIN_STATS,
		OG_V2_PIN_PROGS,
	};
	const char *removed[4] = {NULL, NULL, NULL, NULL};
	int nremoved = 0;
	unsigned int ifindex = 0;
	struct bpf_tc_hook tc_hook;
	struct bpf_tc_opts tc_opts;
	int xdp_detached = 0;
	int tc_detached = 0;
	int tc_hook_destroyed = 0;
	int netdev_gone = 0;
	int xdp_confirmed = 0;
	int tc_confirmed = 0;
	int failures = 0;
	int i;
	int ret;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--iface") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			iface = argv[++i];
		} else if (strcmp(argv[i], "--pin-dir") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			pin_dir = argv[++i];
		} else {
			return og_usage_error(argv[0]);
		}
	}
	if (!iface || !pin_dir)
		return og_usage_error(argv[0]);

	ifindex = if_nametoindex(iface);
	if (ifindex == 0) {
		og_err("warning: interface '%s' not found, skipping program "
		       "detach (the netdev is gone, so are its programs)",
		       iface);
		netdev_gone = 1;
	}

	if (ifindex != 0) {
		ret = og_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE);
		if (ret == 0) {
			xdp_detached = 1;
			xdp_confirmed = 1;
		} else if (ret == -ENOENT) {
			xdp_confirmed = 1; /* nothing attached */
		} else {
			og_err("warning: XDP detach on '%s' failed: %s (%d)",
			       iface, strerror(-ret), ret);
			failures++;
		}

		og_tc_hook_init(&tc_hook, ifindex);
		og_tc_opts_init(&tc_opts, 0);
		ret = bpf_tc_detach(&tc_hook, &tc_opts);
		if (ret == 0) {
			tc_detached = 1;
			tc_confirmed = 1;
		} else if (ret == -ENOENT || ret == -EINVAL) {
			/* Nothing attached, or the clsact qdisc was never
			 * created (attach --no-tc-egress): different kernels
			 * report the missing parent as ENOENT or EINVAL. */
			tc_confirmed = 1;
		} else {
			og_err("warning: TC egress detach failed: %s (%d)",
			       strerror(-ret), ret);
			failures++;
		}

		ret = bpf_tc_hook_destroy(&tc_hook);
		if (ret == 0) {
			tc_hook_destroyed = 1;
		} else if (ret != -ENOENT && ret != -EINVAL) {
			og_err("warning: TC hook destroy failed: %s (%d)",
			       strerror(-ret), ret);
			failures++;
		}
	}

	/*
	 * Pins are unlinked only when every program is confirmed detached
	 * (or the netdev is gone). The kernel empties a PROG_ARRAY when its
	 * last user-space reference disappears (commit c9da161c6517), so
	 * unpinning og_progs_map under a still-attached cascade would
	 * silently kill every tail call.
	 */
	if (netdev_gone || (xdp_confirmed && tc_confirmed)) {
		for (i = 0; i < (int)(sizeof(pins) / sizeof(pins[0])); i++) {
			char path[PATH_MAX];

			if (og_join_path(path, sizeof(path), pin_dir,
					 pins[i]) != 0) {
				og_err("pin path too long under '%s'", pin_dir);
				failures++;
				continue;
			}
			if (unlink(path) == 0)
				removed[nremoved++] = pins[i];
			else if (errno != ENOENT) {
				og_err("cannot remove pin %s: %s", path,
				       strerror(errno));
				failures++;
			}
		}
		/* Best effort: only succeeds when the directory is empty. */
		rmdir(pin_dir);
	} else {
		og_err("keeping pins under '%s' (og_progs_map included): "
		       "programs are still attached; unpinning would empty the "
		       "tail-call array",
		       pin_dir);
		failures++;
	}

	printf("{\"iface\":");
	og_json_string(stdout, iface);
	printf(",\"pin_dir\":");
	og_json_string(stdout, pin_dir);
	printf(",\"xdp_detached\":%s,\"tc_detached\":%s,"
	       "\"tc_hook_destroyed\":%s,\"pins_removed\":[",
	       xdp_detached ? "true" : "false",
	       tc_detached ? "true" : "false",
	       tc_hook_destroyed ? "true" : "false");
	for (i = 0; i < nremoved; i++) {
		if (i)
			fputc(',', stdout);
		og_json_string(stdout, removed[i]);
	}
	printf("]}\n");

	return failures != 0 ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* rotate-salt                                                        */
/* ------------------------------------------------------------------ */

static int og_cmd_rotate_salt(int argc, char **argv)
{
	const char *pin_dir = NULL;
	const char *salt_text = NULL;
	const char *tier2_text = NULL;
	static struct og_v2_model_bundle bundle;
	og_u32 salt = 0;
	og_u32 tier2_slot = 0;
	int tier2_set = 0;
	og_u32 old_salt;
	og_u32 old_slot;
	og_u32 zero = 0;
	int fd;
	int i;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--pin-dir") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			pin_dir = argv[++i];
		} else if (strcmp(argv[i], "--salt") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			salt_text = argv[++i];
		} else if (strcmp(argv[i], "--tier2") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			tier2_text = argv[++i];
		} else {
			return og_usage_error(argv[0]);
		}
	}
	if (!pin_dir || !salt_text)
		return og_usage_error(argv[0]);
	if (og_parse_u32_hex(salt_text, &salt) != 0) {
		og_err("invalid --salt '%s' (hex u32, e.g. deadbeef)",
		       salt_text);
		return 2;
	}
	if (tier2_text) {
		if (strcmp(tier2_text, "gbdt") == 0)
			tier2_slot = OG_V2_SLOT_TIER2_GBDT_MTD;
		else if (strcmp(tier2_text, "mlp") == 0)
			tier2_slot = OG_V2_SLOT_TIER2_TINYMLP;
		else {
			og_err("invalid --tier2 '%s' (gbdt|mlp)", tier2_text);
			return 2;
		}
		tier2_set = 1;
	}

	fd = og_open_pinned(pin_dir, OG_V2_PIN_MODELS);
	if (fd < 0)
		return 1;
	if (og_check_map_fd(fd, OG_V2_PIN_MODELS, sizeof(bundle),
			    BPF_MAP_TYPE_ARRAY) != 0) {
		close(fd);
		return 1;
	}
	if (bpf_map_lookup_elem(fd, &zero, &bundle) != 0) {
		og_err("cannot read %s: %s", OG_V2_PIN_MODELS,
		       strerror(errno));
		close(fd);
		return 1;
	}
	if (bundle.magic != OG_V2_MODEL_BUNDLE_MAGIC ||
	    bundle.abi_version != OG_V2_ABI_VERSION) {
		og_err("%s is not an ABI v%d model bundle (magic 0x%08x, abi %u)",
		       OG_V2_PIN_MODELS, OG_V2_ABI_VERSION,
		       (unsigned int)bundle.magic,
		       (unsigned int)bundle.abi_version);
		close(fd);
		return 1;
	}

	old_salt = bundle.mtd_epoch_salt;
	old_slot = bundle.tier2_active_slot;
	bundle.mtd_epoch_salt = salt;
	if (tier2_set)
		bundle.tier2_active_slot = tier2_slot;

	/* One array-element update: the data plane picks the new bundle up on
	 * its next lookup, with no program reload. Existing flows keep their
	 * flow-sticky expert_id (Rule 5); only new flows see the new salt. */
	if (bpf_map_update_elem(fd, &zero, &bundle, BPF_ANY) != 0) {
		og_err("cannot update %s: %s", OG_V2_PIN_MODELS,
		       strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);

	printf("{\"mtd_epoch_salt\":%u,\"old_mtd_epoch_salt\":%u,"
	       "\"tier2_active_slot\":%u,\"old_tier2_active_slot\":%u,"
	       "\"reload\":false}\n",
	       (unsigned int)bundle.mtd_epoch_salt, (unsigned int)old_salt,
	       (unsigned int)bundle.tier2_active_slot, (unsigned int)old_slot);
	return 0;
}

/* ------------------------------------------------------------------ */
/* stats                                                              */
/* ------------------------------------------------------------------ */

/* Effective operating points of the running instance: whatever the
 * pinned model bundle holds (attach defaults or its --tau-* overrides). */
static int og_read_tau(const char *pin_dir, struct og_tau_cfg *tau)
{
	struct og_v2_model_bundle bundle;
	og_u32 zero = 0;
	int fd;

	fd = og_open_pinned(pin_dir, OG_V2_PIN_MODELS);
	if (fd < 0)
		return -1;
	if (og_check_map_fd(fd, OG_V2_PIN_MODELS, sizeof(bundle),
			    BPF_MAP_TYPE_ARRAY) != 0) {
		close(fd);
		return -1;
	}
	if (bpf_map_lookup_elem(fd, &zero, &bundle) != 0) {
		og_err("cannot read %s: %s", OG_V2_PIN_MODELS, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	tau->tau_05 = bundle.tau_05;
	tau->tau_2 = bundle.tau_2;
	tau->tau_2_mlp = bundle.tau_2_mlp;
	return 0;
}

static int og_cmd_stats(int argc, char **argv)
{
	const char *pin_dir = NULL;
	struct og_v2_stats total;
	struct og_tau_cfg tau;
	unsigned char *buf;
	size_t stride = (sizeof(struct og_v2_stats) + 7u) & ~(size_t)7u;
	size_t vlen;
	og_u32 zero = 0;
	int ncpus;
	int fd;
	int cpu;
	int i;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--pin-dir") == 0) {
			if (i + 1 >= argc)
				return og_usage_error(argv[0]);
			pin_dir = argv[++i];
		} else {
			return og_usage_error(argv[0]);
		}
	}
	if (!pin_dir)
		return og_usage_error(argv[0]);

	if (og_read_tau(pin_dir, &tau) != 0)
		return 1;

	fd = og_open_pinned(pin_dir, OG_V2_PIN_STATS);
	if (fd < 0)
		return 1;
	if (og_check_map_fd(fd, OG_V2_PIN_STATS, sizeof(total),
			    BPF_MAP_TYPE_PERCPU_ARRAY) != 0) {
		close(fd);
		return 1;
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		og_err("cannot determine CPU count");
		close(fd);
		return 1;
	}
	vlen = stride * (size_t)ncpus;
	buf = calloc(1, vlen);
	if (!buf) {
		og_err("out of memory");
		close(fd);
		return 1;
	}
	if (bpf_map_lookup_elem(fd, &zero, buf) != 0) {
		og_err("cannot read %s: %s", OG_V2_PIN_STATS,
		       strerror(errno));
		free(buf);
		close(fd);
		return 1;
	}
	close(fd);

	memset(&total, 0, sizeof(total));
	for (cpu = 0; cpu < ncpus; cpu++) {
		const struct og_v2_stats *s =
			(const struct og_v2_stats *)(buf +
						     (size_t)cpu * stride);

		total.pkts_seen += s->pkts_seen;
		total.pkts_parsed += s->pkts_parsed;
		total.pkts_malformed += s->pkts_malformed;
		total.flows_created += s->flows_created;
		total.stage_tier05 += s->stage_tier05;
		total.stage_tier1 += s->stage_tier1;
		total.stage_tier2_gbdt += s->stage_tier2_gbdt;
		total.stage_tier2_mlp += s->stage_tier2_mlp;
		total.stage_periodic += s->stage_periodic;
		total.verdict_block += s->verdict_block;
		total.verdict_pass += s->verdict_pass;
		total.cache_hits += s->cache_hits;
		total.tailcall_fail += s->tailcall_fail;
		total.tailcall_fail_t05 += s->tailcall_fail_t05;
		total.tailcall_fail_t1 += s->tailcall_fail_t1;
		total.tailcall_fail_t2 += s->tailcall_fail_t2;
		total.egress_pkts += s->egress_pkts;
		total.egress_bytes += s->egress_bytes;
		total.egress_drop += s->egress_drop;
	}
	free(buf);

	printf("{\"tau_05\":%d,\"tau_2\":%d,\"tau_2_mlp\":%d,"
	       "\"pkts_seen\":%llu,\"pkts_parsed\":%llu,"
	       "\"pkts_malformed\":%llu,\"flows_created\":%llu,"
	       "\"stage_tier05\":%llu,\"stage_tier1\":%llu,"
	       "\"stage_tier2_gbdt\":%llu,\"stage_tier2_mlp\":%llu,"
	       "\"stage_periodic\":%llu,"
	       "\"verdict_block\":%llu,\"verdict_pass\":%llu,"
	       "\"cache_hits\":%llu,\"tailcall_fail\":%llu,"
	       "\"tailcall_fail_t05\":%llu,\"tailcall_fail_t1\":%llu,"
	       "\"tailcall_fail_t2\":%llu,"
	       "\"egress_pkts\":%llu,\"egress_bytes\":%llu,"
	       "\"egress_drop\":%llu}\n",
	       (int)tau.tau_05, (int)tau.tau_2, (int)tau.tau_2_mlp,
	       (unsigned long long)total.pkts_seen,
	       (unsigned long long)total.pkts_parsed,
	       (unsigned long long)total.pkts_malformed,
	       (unsigned long long)total.flows_created,
	       (unsigned long long)total.stage_tier05,
	       (unsigned long long)total.stage_tier1,
	       (unsigned long long)total.stage_tier2_gbdt,
	       (unsigned long long)total.stage_tier2_mlp,
	       (unsigned long long)total.stage_periodic,
	       (unsigned long long)total.verdict_block,
	       (unsigned long long)total.verdict_pass,
	       (unsigned long long)total.cache_hits,
	       (unsigned long long)total.tailcall_fail,
	       (unsigned long long)total.tailcall_fail_t05,
	       (unsigned long long)total.tailcall_fail_t1,
	       (unsigned long long)total.tailcall_fail_t2,
	       (unsigned long long)total.egress_pkts,
	       (unsigned long long)total.egress_bytes,
	       (unsigned long long)total.egress_drop);
	return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
	if (argc < 2) {
		og_usage(argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "attach") == 0)
		return og_cmd_attach(argc, argv);
	if (strcmp(argv[1], "rotate-salt") == 0)
		return og_cmd_rotate_salt(argc, argv);
	if (strcmp(argv[1], "stats") == 0)
		return og_cmd_stats(argc, argv);
	if (strcmp(argv[1], "detach") == 0)
		return og_cmd_detach(argc, argv);
	og_usage(argv[0]);
	return 2;
}
