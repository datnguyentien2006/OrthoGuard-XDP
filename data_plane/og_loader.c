#define _GNU_SOURCE 1

/*
 * OrthoGuard-XDP userspace loader / inspector / benchmark driver.
 *
 * Subcommands (Phase 1):
 *   attach <ifname> <bpf_obj> <pin_dir> [--enforce 0|1] [--min-pkts N]
 *          [--victim-ip A.B.C.D] [--frag-policy 0|1|2]
 *          [--lan-drop-pct 0..100] [--model model.csv]
 *          [--netns name-or-path]
 *   detach <ifname> <pin_dir> [--netns name-or-path]
 *   load-model <pin_dir> <model.csv> [--enforce 0|1] [--min-pkts N]
 *   clear-flows <pin_dir>
 *   stats <pin_dir>
 *   dump-flows <pin_dir> <out_csv>
 *   bench <bpf_obj> [--model model.csv] [--repeats N]
 *
 * Subcommands (Phase 2, og- prefixed; stats/dump-flows/clear-flows
 * auto-detect the pinned stack as described per command):
 *   og-attach <wan_if> <lan_if|-> <tier1_obj> <tier2_obj> <lan_obj>
 *             <pin_dir> [--enforce 0|1] [--bidir 0|1] [--ringbuf 0|1]
 *             [--force-t2 0|1] [--capture-horizons 0|1] [--min-pkts N]
 *             [--victim-ip A.B.C.D] [--frag-policy 0|1|2]
 *             [--lan-drop-pct 0..100]
 *             [--tier1-model csv] [--tier2-model csv]
 *             [--netns name-or-path] [--lan-if name]
 *   og-detach <wan_if> <lan_if|-> <pin_dir> [--netns name-or-path]
 *   og-attach-host <iface> <tier1_obj> <tier2_obj> <egress_obj> <pin_dir>
 *             [og-attach knobs] [--tcp-action N] [--tls-action N]
 *             [--tls-port N] [--soft-rl-pps N] [--soft-rl-burst N]
 *             [--sticky-weight N] [--other-weight N] [--audit-mask N]
 *             [--quarantine-s N] [--subnet-rate N] [--subnet-burst N]
 *             [--unsol-ack N] [--syn-gate N] [--netns name-or-path]
 *     Phase 7B v2 single-host attach: tier1 XDP ingress on <iface>,
 *     tier2 via prog_array tail call, and the TC egress program on
 *     the same iface sharing the pinned og_config_map /
 *     og_metrics_map / egress_reply_map instances. Pinned program
 *     filenames under <pin_dir>: "xdp_link" (tier1 prog, legacy
 *     name) and "orthoguard_egress_tc" (egress TC prog).
 *   og-attach-vanilla-host <iface> <vanilla_obj> <egress_obj> <pin_dir>
 *             [--enforce 0|1] [--bidir 0|1] [--min-pkts N]
 *             [--victim-ip A.B.C.D] [--frag-policy 0|1|2]
 *             [--lan-drop-pct 0..100] [--model model.csv]
 *             [v2 knobs as og-attach-host] [--netns name-or-path]
 *     Phase 7D-1 v2 vanilla single-host attach: vanilla XDP ingress
 *     on <iface> plus the same TC egress program on the same iface,
 *     sharing the pinned flow_table / og_config_map /
 *     og_metrics_map / vanilla_nodes / egress_reply_map instances.
 *     The vanilla model is the legacy 16-byte dt_node CSV loaded
 *     into vanilla_nodes. og-detach-host removes this attach too.
 *   og-detach-host <iface> <pin_dir> [--netns name-or-path]
 *     Tolerant/idempotent v2 host detach: TC detach (prog fd from
 *     the "orthoguard_egress_tc" pin) + TC hook destroy, XDP detach
 *     by ifindex, then unpin every known map/program name. One
 *     JSON line reports tc_detached/tc_hook_destroyed (false when
 *     the piece was absent).
 *   og-set-config <pin_dir> [--enforce 0|1] [--bidir 0|1] [--bank 0|1]
 *             [--salt N] [--ringbuf 0|1] [--rate N] [--burst N]
 *             [--cooldown-ms N] [--force-t2 0|1] [--admission N]
 *             [--sticky-weight-x10 N] [--tier2-threshold N]
 *             [--capture-horizons 0|1] [--min-pkts N]
 *             [--frag-policy 0|1|2] [--lan-drop-pct 0..100]
 *             [--victim-ip A.B.C.D]
 *   og-rotate-cms <pin_dir>
 *   og-load-models <pin_dir> --bank 0|1 [--tier1 csv] [--tier2 csv]
 *             [--pace-us N]
 *   og-hot-swap <pin_dir> --shadow-bank 0|1 --tier1 <csv> --tier2 <csv>
 *             [--tier2-thr <int>] [--sticky-weight <u32>]
 *             [--sticky-weight-x10 <int>] [--other-weight <u32>]
 *             [--new-salt <u32>] [--pace-us N]
 *             --sticky-weight writes the v2 cfg.sticky_weight;
 *             --sticky-weight-x10 writes legacy cfg.sticky_weight_x10.
 *   og-flip-bank <pin_dir> --bank 0|1 [--sticky-weight <u32>]
 *             [--other-weight <u32>] [--tier2-thr <int>]
 *             Read-modify-write of og_config_map active bank;
 *             idempotent (same bank succeeds with flipped:false).
 *   og-clear-state <pin_dir>
 *     Explicit full reset with JSON deleted/zeroed summary;
 *     legacy clear-flows is unchanged (its existing OG-map
 *     clearing stays, without the ringbuf_rl reset).
 *   og-stats <pin_dir>
 *     (og-stats JSON appends the Phase 4.5A ipv4_frag_pkts,
 *     ipv4_frag_dropped, and lan_reply_dropped_asym totals)
 *   dump-flows <pin_dir> <out_csv> [--table flow|suspect|lan|combined]
 *   og-bench <tier1_obj> <tier2_obj> [--tier1-model csv]
 *             [--tier2-model csv] [--repeats N] [--mode name]
 *             [--force-t2 0|1] [--input-flows csv] [--seed-pkt-count N]
 *             [--seed-srv-pkts M] [--seed-srv-bytes B] [--seed-pkt-len L]
 *             [--reseed-every K] [--batches B] [--audit-mask M]
 *             [--seed-win-pkts W] [--seed-epoch E]
 *             [--seed-cached-epoch C] [--seed-ewma-iat-us U]
 *   og-read-ringbuf <pin_dir> --duration <seconds> [--out <jsonl>]
 *             [--out-csv <csv>]
 *
 * The loader is meant to be run inside the target network namespace
 * (e.g. og_mid): ifindex lookup and XDP attach happen in whatever
 * namespace the caller provides. This program never creates network
 * namespaces or interfaces itself.
 *
 * libbpf 1.3 API notes (verified against the installed 1.3 headers):
 *  - bpf_object_open_opts.kernel_log_level exists (used below), as
 *    does bpf_program__set_log_level; the open-opts field is used.
 *  - There is no bpf_program__attach_xdp_opts in 1.3. The declared
 *    SKB-mode entry point is bpf_xdp_attach(ifindex, prog_fd,
 *    XDP_FLAGS_SKB_MODE, struct bpf_xdp_attach_opts *), paired with
 *    bpf_xdp_detach for removal. XDP_FLAGS_SKB_MODE is (1U << 1) in
 *    <linux/if_link.h>; it is spelled out below to avoid pulling that
 *    header into this translation unit.
 *  - bpf_link__pin / bpf_link__open / bpf_link__destroy are declared,
 *    but bpf_xdp_attach returns no link object to pin (it is a legacy
 *    netlink attach held by the device). The loader therefore pins
 *    the program fd at <pin_dir>/xdp_link as the recorded attachment
 *    handle, and detach first tries the pinned-link open/destroy path
 *    (for link pins created by other tools) before falling back to
 *    bpf_xdp_detach by ifindex.
 *  - The pinned-object getter in 1.3 is bpf_obj_get() (<bpf/bpf.h>),
 *    not bpf_obj_get_fd_by_path.
 *  - Instruction count comes from bpf_program__insn_cnt(); jited and
 *    xlated lengths come from bpf_prog_get_info_by_fd with
 *    struct bpf_prog_info. Unavailable values are printed honestly
 *    (-1 for info lengths, 0 for the instruction count) and verifier
 *    "processed N insns" is parsed from the captured libbpf log.
 *  - bpf_prog_test_run_opts is declared in <bpf/bpf.h> and exposes a
 *    kernel-reported per-repetition duration; bench reports it only
 *    when the kernel returns a non-zero value, otherwise null.
 */

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sched.h>
#include <linux/magic.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "common_defs.h"
/* Phase 2 contracts; must follow common_defs.h (see og_common.h). */
#include "og_common.h"

#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE (1U << 1)
#endif

#define OG_PIN_XDP_LINK "xdp_link"
/* Phase 7B v2 (A4): pinned egress TC program filename under pin_dir.
 * og-attach-host pins the egress program here (after reusing the
 * tier1-pinned shared maps) so og-detach-host can recover its fd
 * with bpf_obj_get for bpf_tc_detach. */
#define OG_PIN_EGRESS_PROG "orthoguard_egress_tc"
#define OG_DEFAULT_MIN_PKTS 4
#define OG_BENCH_DEFAULT_REPEATS 100000LL
#define OG_LOG_CAPTURE_BYTES (4U * 1024U * 1024U)

static const char *const og_map_names[] = {
	"flow_table",
	"tree_nodes",
	"config_map",
	"metrics_map",
	/* Phase 7D-1 v2 vanilla maps, pinned by legacy attach when the
	 * object defines them (absent names are skipped, so pre-v2
	 * objects and the noop object are unaffected). */
	"vanilla_nodes",
	"og_config_map",
	"og_metrics_map",
	"egress_reply_map",
};

/* Phase 2 maps pinned by og-attach from the tier1 object, plus the
 * Phase 7B v2 maps (egress_reply_map, syn_cache_map, subnet_rl_map)
 * pinned by og-attach-host. The list includes maps the tier1 program
 * itself does not touch (tier2_nodes, ringbuf_rl_map, suspect_ringbuf)
 * so tier2 can reuse the same pinned instances. lan_reply_map is
 * pinned only when the loaded object defines it (the pin loop skips
 * absent maps), matching its unreferenced-in-v2 status. NULL-
 * terminated for the reuse/pin helpers. */
static const char *const og_tier1_pin_map_names[] = {
	"flow_table",
	"suspect_flow_map",
	"lan_reply_map",
	"egress_reply_map",
	"syn_cache_map",
	"subnet_rl_map",
	"admission_cms",
	"tier1_nodes",
	"tier2_nodes",
	"tier2_scratchpad",
	"prog_array",
	"og_config_map",
	"og_metrics_map",
	"ringbuf_rl_map",
	"suspect_ringbuf",
	NULL,
};

/* Maps shared between the tier1 and tier2 objects. */
static const char *const og_tier2_shared_map_names[] = {
	"tier2_nodes",
	"tier2_scratchpad",
	"suspect_flow_map",
	"og_config_map",
	"og_metrics_map",
	"ringbuf_rl_map",
	"suspect_ringbuf",
	NULL,
};

/* Maps shared between the tier1 and LAN-RX objects. */
static const char *const og_lan_shared_map_names[] = {
	"lan_reply_map",
	"og_config_map",
	"og_metrics_map",
	NULL,
};

/* Phase 7B v2 (A4): maps shared between the tier1 (XDP) and egress
 * TC objects. og-attach-host loads the egress object reusing these
 * pinned instances (per-map pin paths <pin_dir>/<name> via
 * og_reuse_pinned_maps, the libbpf 1.3 mechanism; there is no
 * object-level pin-path setter in 1.3), so config, metrics and
 * egress reply accounting stay single-instance across both
 * programs. Load order: tier1 (creates the pins) and the prog_array
 * tail-call fill first, then the egress object. */
static const char *const og_egress_shared_map_names[] = {
	"og_config_map",
	"og_metrics_map",
	"egress_reply_map",
	NULL,
};

/* Phase 7D-1 (K2): maps pinned by og-attach-vanilla-host from the
 * vanilla object. flow_table / og_config_map / og_metrics_map and
 * egress_reply_map carry the v2 shared layouts (the last three are
 * the same instances the egress TC program reuses); vanilla_nodes
 * is the 512-entry ARRAY of legacy 16-byte dt_node values. Absent
 * names are skipped by the pin loop (og_config_map is then caught
 * at config-write time). */
static const char *const og_vanilla_pin_map_names[] = {
	"flow_table",
	"og_config_map",
	"og_metrics_map",
	"vanilla_nodes",
	"egress_reply_map",
	NULL,
};

/* Every pin name og-detach is allowed to unlink (known names only). */
static const char *const og_all_pin_names[] = {
	"flow_table",
	"tree_nodes",
	"vanilla_nodes",
	"config_map",
	"metrics_map",
	"suspect_flow_map",
	"lan_reply_map",
	"admission_cms",
	"tier1_nodes",
	"tier2_nodes",
	"tier2_scratchpad",
	"prog_array",
	"og_config_map",
	"og_metrics_map",
	"ringbuf_rl_map",
	"suspect_ringbuf",
	"egress_reply_map",
	"syn_cache_map",
	"subnet_rl_map",
	"orthoguard_egress_tc",
	"xdp_link",
	"lan_xdp_link",
	NULL,
};

/* ------------------------------------------------------------------ */
/* libbpf log capture: forward to stderr and keep a copy for parsing  */
/* ------------------------------------------------------------------ */

static char og_log_capture[OG_LOG_CAPTURE_BYTES];
static size_t og_log_capture_len;

static int og_libbpf_print(enum libbpf_print_level level, const char *format,
			   va_list ap)
{
	char tmp[8192];
	va_list capture_ap;
	size_t used;
	size_t avail;
	size_t copy_len;
	int n;

	(void)level;
	if (!format)
		return 0;

	/* Forwarding guarantee: every libbpf chunk is written to
	 * stderr in full via vfprintf here, unconditionally and
	 * regardless of capture-buffer state or size. The capture
	 * copy below is best-effort only (appends are skipped when
	 * the capture is full) and only feeds the processed-insns
	 * parse; it can never gate or truncate forwarding. */
	va_copy(capture_ap, ap);
	vfprintf(stderr, format, ap);

	n = vsnprintf(tmp, sizeof(tmp), format, capture_ap);
	va_end(capture_ap);
	if (n < 0)
		return 0;
	tmp[sizeof(tmp) - 1] = '\0';

	used = strlen(tmp);
	if (og_log_capture_len < sizeof(og_log_capture) - 1) {
		avail = (sizeof(og_log_capture) - 1) - og_log_capture_len;
		copy_len = used < avail ? used : avail;
		memcpy(og_log_capture + og_log_capture_len, tmp, copy_len);
		og_log_capture_len += copy_len;
		og_log_capture[og_log_capture_len] = '\0';
	}
	return 0;
}

static long long og_parse_processed_insns(int *found)
{
	const char *p = og_log_capture;
	const char *hit;
	long long best = -1;

	*found = 0;
	while ((hit = strstr(p, "processed ")) != NULL) {
		const char *num = hit + strlen("processed ");
		char *end = NULL;
		long long v;

		errno = 0;
		v = strtoll(num, &end, 10);
		if (errno == 0 && end != num && end != NULL &&
		    strncmp(end, " insns", 6) == 0) {
			best = v;
			*found = 1;
		}
		p = hit + 1;
	}
	return best;
}

/* Reset the capture before each object load so the parsed verifier
 * count belongs to that load alone (last "processed N insns" hit). */
static void og_reset_log_capture(void)
{
	og_log_capture_len = 0;
	og_log_capture[0] = '\0';
}

/* ------------------------------------------------------------------ */
/* Small utilities                                                    */
/* ------------------------------------------------------------------ */

static void og_usage(const char *prog)
{
	fprintf(stderr,
		"usage:\n"
		"  %s attach <ifname> <bpf_obj> <pin_dir> [--enforce 0|1] [--min-pkts N] [--victim-ip A.B.C.D] [--frag-policy 0|1|2] [--lan-drop-pct 0..100] [--model model.csv] [--netns name-or-path]\n"
		"  %s detach <ifname> <pin_dir> [--netns name-or-path]\n"
		"  %s load-model <pin_dir> <model.csv> [--enforce 0|1] [--min-pkts N]\n"
		"  %s clear-flows <pin_dir>\n"
		"  %s og-clear-state <pin_dir>\n"
		"  %s stats <pin_dir> | og-stats <pin_dir>\n"
		"  %s dump-flows <pin_dir> <out_csv> [--table flow|suspect|lan|combined]\n"
		"  %s bench <bpf_obj> [--model model.csv] [--repeats N]\n"
		"  %s og-attach <wan> <lan|-> <tier1_obj> <tier2_obj> <lan_obj> <pin_dir> [--enforce 0|1] [--bidir 0|1] [--ringbuf 0|1] [--force-t2 0|1] [--capture-horizons 0|1] [--min-pkts N] [--victim-ip A.B.C.D] [--frag-policy 0|1|2] [--lan-drop-pct 0..100] [--tier1-model csv] [--tier2-model csv] [--netns name-or-path]\n"
		"  %s og-detach <wan> <lan|-> <pin_dir> [--netns name-or-path]\n"
		"  %s og-attach-host <iface> <tier1_obj> <tier2_obj> <egress_obj> <pin_dir> [--enforce 0|1] [--bidir 0|1] [--ringbuf 0|1] [--force-t2 0|1] [--capture-horizons 0|1] [--min-pkts N] [--victim-ip A.B.C.D] [--frag-policy 0|1|2] [--lan-drop-pct 0..100] [--tcp-action 0..4] [--tls-action 0..4] [--tls-port N] [--soft-rl-pps N] [--soft-rl-burst N] [--sticky-weight N] [--other-weight N] [--audit-mask N] [--quarantine-s N] [--subnet-rate N] [--subnet-burst N] [--unsol-ack N] [--syn-gate N] [--tier1-model csv] [--tier2-model csv] [--netns name-or-path]\n"
		"  %s og-attach-vanilla-host <iface> <vanilla_obj> <egress_obj> <pin_dir> [--enforce 0|1] [--bidir 0|1] [--min-pkts N] [--victim-ip A.B.C.D] [--frag-policy 0|1|2] [--lan-drop-pct 0..100] [--model model.csv] [--tcp-action 0..4] [--tls-action 0..4] [--tls-port N] [--soft-rl-pps N] [--soft-rl-burst N] [--sticky-weight N] [--other-weight N] [--audit-mask N] [--quarantine-s N] [--subnet-rate N] [--subnet-burst N] [--unsol-ack N] [--syn-gate N] [--netns name-or-path]\n"
		"  %s og-detach-host <iface> <pin_dir> [--netns name-or-path]\n"
		"  %s og-set-config <pin_dir> [--enforce 0|1] [--bidir 0|1] [--bank 0|1] [--salt N] [--ringbuf 0|1] [--rate N] [--burst N] [--cooldown-ms N] [--force-t2 0|1] [--admission N] [--sticky-weight-x10 N] [--tier2-threshold N] [--capture-horizons 0|1] [--min-pkts N] [--victim-ip A.B.C.D] [--frag-policy 0|1|2] [--lan-drop-pct 0..100]\n"
		"  %s og-rotate-cms <pin_dir>\n"
		"  %s og-load-models <pin_dir> --bank 0|1 [--tier1 csv] [--tier2 csv] [--pace-us N]\n"
		"  %s og-hot-swap <pin_dir> --shadow-bank 0|1 --tier1 <csv> --tier2 <csv> [--tier2-thr <int>] [--sticky-weight <u32>] [--sticky-weight-x10 <int>] [--other-weight <u32>] [--new-salt <u32>] [--pace-us N]\n"
		"  %s og-flip-bank <pin_dir> --bank 0|1 [--sticky-weight <u32>] [--other-weight <u32>] [--tier2-thr <int>]\n"
		"  %s og-bench <tier1_obj> <tier2_obj> [--tier1-model csv] [--tier2-model csv] [--repeats N] [--mode name] [--force-t2 0|1] [--input-flows csv] [--seed-pkt-count N] [--seed-srv-pkts M] [--seed-srv-bytes B] [--seed-pkt-len L] [--reseed-every K] [--batches B] [--audit-mask M] [--seed-win-pkts W] [--seed-epoch E] [--seed-cached-epoch C] [--seed-ewma-iat-us U]\n"
		"  %s og-read-ringbuf <pin_dir> --duration <seconds> [--out <jsonl>] [--out-csv <csv>]\n",
		prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
		prog, prog, prog, prog, prog, prog, prog, prog, prog, prog);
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

static int og_parse_ll(const char *text, long long *out)
{
	char *end = NULL;
	long long v;

	if (!text || text[0] == '\0')
		return -1;
	errno = 0;
	v = strtoll(text, &end, 10);
	if (errno != 0 || end == text || end == NULL)
		return -1;
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end != '\0')
		return -1;
	*out = v;
	return 0;
}

static int og_parse_be32_ipv4(const char *text, __u32 *out_be)
{
	struct in_addr addr;

	if (!text || !out_be)
		return -1;
	/* Phase 4.5A: "0.0.0.0" is the wildcard victim (victim_ip_be
	 * == 0 matches every destination/source in the BPF programs).
	 * inet_pton would accept it too; spell it out so the sentinel
	 * meaning is explicit at every --victim-ip call site. */
	if (strcmp(text, "0.0.0.0") == 0) {
		*out_be = 0;
		return 0;
	}
	if (inet_pton(AF_INET, text, &addr) != 1)
		return -1;
	memcpy(out_be, &addr, sizeof(addr));
	return 0;
}

/* Phase 4.5A vanilla-local mirrors: byte-identical to the
 * og_vanilla_*_ext definitions in vanilla_xdp.bpf.c (which cannot
 * extend the Phase 1 common_defs.h layouts). The vanilla
 * config_map value grows from struct og_config (16 bytes) to
 * 32 bytes and metrics_map from struct xdp_metrics (72 bytes) to
 * 96 bytes; every pre-existing field keeps its offset, so the
 * vanilla stats summation below still reads the prefix fields
 * through struct xdp_metrics at the new stride. */
struct og_vanilla_config_ext {
	__u32 enforce_mode;
	__u32 min_pkts_to_eval;
	__u32 victim_ip_be;
	__u32 tree_loaded;
	__u32 frag_policy;
	__u32 lan_drop_prob_pct;
	__u32 cms_bank_idx;
	__u32 pad;
};

struct og_vanilla_metrics_ext {
	__u64 rx_pkts;
	__u64 pass_pkts;
	__u64 drop_pkts;
	__u64 flow_creates;
	__u64 flow_evals;
	__u64 bypass_pkts;
	__u64 unique_flows_eval;
	__u64 unique_flows_flagged;
	__u64 flow_flag_latched;
	__u64 ipv4_frag_pkts;
	__u64 ipv4_frag_dropped;
	__u64 lan_reply_dropped_asym;
};

static size_t og_percpu_stride(void)
{
	size_t sz = sizeof(struct og_vanilla_metrics_ext);

	return (sz + 7U) & ~(size_t)7U;
}

static void og_format_ip_be32(__u32 ip_be, char *buf, size_t buf_sz)
{
	__u32 host_ip = ntohl(ip_be);

	snprintf(buf, buf_sz, "%u.%u.%u.%u",
		 (unsigned int)((host_ip >> 24) & 0xffU),
		 (unsigned int)((host_ip >> 16) & 0xffU),
		 (unsigned int)((host_ip >> 8) & 0xffU),
		 (unsigned int)(host_ip & 0xffU));
}

/* Phase 7B v2 (A4) flow-key address formatting. family is
 * OG_AF_INET (2) or OG_AF_INET6 (10). IPv4 uses word 0 only (raw
 * network-order bytes, via og_format_ip_be32); IPv6 formats all 16
 * raw wire bytes with inet_ntop(AF_INET6, ...). */
static void og_format_flow_ip(const __u32 ip[4], __u8 family,
			      char *buf, size_t buf_sz)
{
	if (family == OG_AF_INET6) {
		unsigned char addr[16];

		memcpy(addr, ip, sizeof(addr));
		if (!buf || buf_sz == 0)
			return;
		if (inet_ntop(AF_INET6, addr, buf, buf_sz) == NULL)
			snprintf(buf, buf_sz, "?");
		return;
	}
	og_format_ip_be32(ip[0], buf, buf_sz);
}

/* v2 dump family column: 4 for AF_INET, 6 for AF_INET6, the raw
 * stored value otherwise. */
static unsigned int og_flow_family_print(__u8 family)
{
	if (family == OG_AF_INET)
		return 4U;
	if (family == OG_AF_INET6)
		return 6U;
	return (unsigned int)family;
}

static size_t og_og_percpu_stride(void)
{
	size_t sz = sizeof(struct og_metrics);

	return (sz + 7U) & ~(size_t)7U;
}

static void og_strip_eol(char *line)
{
	size_t len = strlen(line);

	while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
			  line[len - 1] == ' ' || line[len - 1] == '\t'))
		line[--len] = '\0';
}

/*
 * Split a CSV line in place; returns the field count or -1 on
 * overflow. Manual comma split so empty fields are preserved:
 * every comma starts a new field, including a trailing empty one.
 * An empty numeric field is then rejected by og_parse_ll instead
 * of silently shifting later values left.
 */
static int og_split_csv(char *line, char **fields, int max_fields)
{
	int n = 0;
	char *start = line;
	char *p;

	if (max_fields <= 0)
		return -1;

	for (p = line; ; p++) {
		if (*p == ',' || *p == '\0') {
			int last = (*p == '\0');

			*p = '\0';
			if (n >= max_fields)
				return -1;
			fields[n++] = start;
			if (last)
				break;
			start = p + 1;
		}
	}
	return n;
}

/*
 * Boolean option with an optional 0|1 value: consumes the next
 * argument only when it is exactly "0" or "1", otherwise treats the
 * flag itself as 1. *index points at the option token on entry and
 * is advanced past any consumed value. Returns 0 on success.
 */
static int og_parse_bool_opt(int argc, char **argv, int *index,
			     long long *out)
{
	if (*index + 1 < argc &&
	    (strcmp(argv[*index + 1], "0") == 0 ||
	     strcmp(argv[*index + 1], "1") == 0)) {
		*index += 1;
		*out = argv[*index][0] - '0';
	} else {
		*out = 1;
	}
	return 0;
}

/* Print a JSON string literal (with escaping) to out. */
static void og_print_json_string(FILE *out, const char *text)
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

/* ------------------------------------------------------------------ */
/* model.csv parsing (shared by attach, load-model and bench)         */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Phase 7B v2 (A4) runtime knobs                                     */
/* ------------------------------------------------------------------ */

/* v2 knobs parsed by og-attach, og-attach-host and og-set-config
 * into the appended og_rt_config fields. *_set marks presence so
 * og-set-config preserves untouched fields and attach paths can
 * layer user values over og_default_rt_config(). */
struct og_v2_knobs {
	long long tcp_action;
	long long tls_action;
	long long tls_port;
	long long soft_rl_pps;
	long long soft_rl_burst;
	long long sticky_weight;
	long long other_weight;
	long long audit_mask;
	long long quarantine_s;
	long long subnet_rate;
	long long subnet_burst;
	long long unsol_ack;
	long long syn_gate;
	int tcp_action_set;
	int tls_action_set;
	int tls_port_set;
	int soft_rl_pps_set;
	int soft_rl_burst_set;
	int sticky_weight_set;
	int other_weight_set;
	int audit_mask_set;
	int quarantine_s_set;
	int subnet_rate_set;
	int subnet_burst_set;
	int unsol_ack_set;
	int syn_gate_set;
};

/* Consume argv[*index + 1] as a bounded integer knob value. */
static int og_take_v2_value(int argc, char **argv, int *index,
			    long long lo, long long hi, long long *out)
{
	if (*index + 1 >= argc ||
	    og_parse_ll(argv[*index + 1], out) != 0 ||
	    *out < lo || *out > hi)
		return -1;
	*index += 1;
	return 0;
}

/* If argv[*index] is a v2 knob, consume its value into knobs and
 * return 1; return 0 when it is not a v2 knob and -1 on a missing
 * or out-of-range value (callers print usage and exit 2). Ranges:
 * actions are OG_ACT_* (0..4); --tls-port is a host-order port
 * (stored htons); --quarantine-s is seconds (stored x1e9 ns, the
 * bound keeps the product inside __u64); every other knob is a
 * plain __u32 field value. tier1 tests syn_admission_mode and
 * unsolicited_ack_policy against 1, so any other value reads as
 * off there. */
static int og_parse_v2_knob(int argc, char **argv, int *index,
			    struct og_v2_knobs *knobs)
{
	const char *opt = argv[*index];
	long long v;

	if (strcmp(opt, "--tcp-action") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4, &v) != 0)
			return -1;
		knobs->tcp_action = v;
		knobs->tcp_action_set = 1;
	} else if (strcmp(opt, "--tls-action") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4, &v) != 0)
			return -1;
		knobs->tls_action = v;
		knobs->tls_action_set = 1;
	} else if (strcmp(opt, "--tls-port") == 0) {
		if (og_take_v2_value(argc, argv, index, 1, 65535, &v) != 0)
			return -1;
		knobs->tls_port = v;
		knobs->tls_port_set = 1;
	} else if (strcmp(opt, "--soft-rl-pps") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->soft_rl_pps = v;
		knobs->soft_rl_pps_set = 1;
	} else if (strcmp(opt, "--soft-rl-burst") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->soft_rl_burst = v;
		knobs->soft_rl_burst_set = 1;
	} else if (strcmp(opt, "--sticky-weight") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->sticky_weight = v;
		knobs->sticky_weight_set = 1;
	} else if (strcmp(opt, "--other-weight") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->other_weight = v;
		knobs->other_weight_set = 1;
	} else if (strcmp(opt, "--audit-mask") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->audit_mask = v;
		knobs->audit_mask_set = 1;
	} else if (strcmp(opt, "--quarantine-s") == 0) {
		if (og_take_v2_value(argc, argv, index, 0,
				     18446744073LL, &v) != 0)
			return -1;
		knobs->quarantine_s = v;
		knobs->quarantine_s_set = 1;
	} else if (strcmp(opt, "--subnet-rate") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->subnet_rate = v;
		knobs->subnet_rate_set = 1;
	} else if (strcmp(opt, "--subnet-burst") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->subnet_burst = v;
		knobs->subnet_burst_set = 1;
	} else if (strcmp(opt, "--unsol-ack") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->unsol_ack = v;
		knobs->unsol_ack_set = 1;
	} else if (strcmp(opt, "--syn-gate") == 0) {
		if (og_take_v2_value(argc, argv, index, 0, 4294967295LL, &v) != 0)
			return -1;
		knobs->syn_gate = v;
		knobs->syn_gate_set = 1;
	} else {
		return 0;
	}
	return 1;
}

/* Apply only the knobs the user actually set (attach paths layer
 * this over og_default_rt_config; og-set-config over the live
 * config read back from the pinned map). */
static void og_apply_v2_knobs(struct og_rt_config *cfg,
			      const struct og_v2_knobs *knobs)
{
	if (knobs->tcp_action_set)
		cfg->tcp_mitigation_action = (__u32)knobs->tcp_action;
	if (knobs->tls_action_set)
		cfg->tls_port_action = (__u32)knobs->tls_action;
	if (knobs->tls_port_set) {
		cfg->tls_shared_port_be = htons((__u16)knobs->tls_port);
		cfg->pad_tls_port = 0;
	}
	if (knobs->soft_rl_pps_set)
		cfg->soft_rl_pps = (__u32)knobs->soft_rl_pps;
	if (knobs->soft_rl_burst_set)
		cfg->soft_rl_burst = (__u32)knobs->soft_rl_burst;
	if (knobs->quarantine_s_set)
		cfg->quarantine_ttl_ns =
			(__u64)knobs->quarantine_s * 1000000000ULL;
	if (knobs->audit_mask_set)
		cfg->fast_path_audit_mask = (__u32)knobs->audit_mask;
	if (knobs->sticky_weight_set)
		cfg->sticky_weight = (__u32)knobs->sticky_weight;
	if (knobs->other_weight_set)
		cfg->other_weight = (__u32)knobs->other_weight;
	if (knobs->subnet_rate_set)
		cfg->subnet_rl_rate = (__u32)knobs->subnet_rate;
	if (knobs->subnet_burst_set)
		cfg->subnet_rl_burst = (__u32)knobs->subnet_burst;
	if (knobs->unsol_ack_set)
		cfg->unsolicited_ack_policy = (__u32)knobs->unsol_ack;
	if (knobs->syn_gate_set)
		cfg->syn_admission_mode = (__u32)knobs->syn_gate;
}

static int og_parse_model_csv(const char *path, struct dt_node *nodes,
			      int max_nodes, int *out_num)
{
	FILE *f;
	char line[1024];
	int lineno = 0;
	int num = 0;
	int first_line = 1;

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "og_loader: cannot open model '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	while (fgets(line, sizeof(line), f) != NULL) {
		char *fields[7];
		long long vals[7];
		int nfields;
		int fi;

		lineno++;
		og_strip_eol(line);
		if (line[0] == '\0')
			continue;

		if (first_line && strncmp(line, "node_id", 7) == 0) {
			first_line = 0;
			continue;
		}
		first_line = 0;

		nfields = og_split_csv(line, fields, 7);
		if (nfields != 7) {
			fprintf(stderr,
				"og_loader: %s:%d: expected 7 fields, got %d\n",
				path, lineno, nfields);
			fclose(f);
			return -1;
		}
		for (fi = 0; fi < 7; fi++) {
			if (og_parse_ll(fields[fi], &vals[fi]) != 0) {
				fprintf(stderr,
					"og_loader: %s:%d: bad integer field '%s'\n",
					path, lineno, fields[fi]);
				fclose(f);
				return -1;
			}
		}
		if (num >= max_nodes) {
			fprintf(stderr,
				"og_loader: %s:%d: more than %d tree nodes\n",
				path, lineno, max_nodes);
			fclose(f);
			return -1;
		}
		if (vals[1] < 0 || vals[1] > 65535 || vals[2] < 0 ||
		    vals[2] > 255 || vals[3] < 0 || vals[3] > 255 ||
		    vals[4] < 0 || vals[4] > 65535 || vals[5] < 0 ||
		    vals[5] > 65535) {
			fprintf(stderr,
				"og_loader: %s:%d: field out of range\n",
				path, lineno);
			fclose(f);
			return -1;
		}

		/* vals[0] (node_id) is ignored except for row ordering. */
		nodes[num].feature_id = (__u16)vals[1];
		nodes[num].is_leaf = (__u8)vals[2];
		nodes[num].leaf_class = (__u8)vals[3];
		nodes[num].left_child = (__u16)vals[4];
		nodes[num].right_child = (__u16)vals[5];
		nodes[num].threshold = (__s64)vals[6];
		num++;
	}

	if (ferror(f)) {
		fprintf(stderr, "og_loader: error reading model '%s': %s\n",
			path, strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);

	if (num == 0) {
		fprintf(stderr, "og_loader: model '%s' has no node rows\n", path);
		return -1;
	}

	*out_num = num;
	return 0;
}

/* Write a parsed model into a tree_nodes map fd: zero all slots first. */
static int og_write_tree_fd(int fd, const struct dt_node *nodes, int num)
{
	struct dt_node zero_node;
	__u32 k;
	int i;

	memset(&zero_node, 0, sizeof(zero_node));
	for (k = 0; k < (__u32)OG_MAX_TREE_NODES; k++) {
		if (bpf_map_update_elem(fd, &k, &zero_node, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot zero tree_nodes[%u]: %s\n",
				(unsigned int)k, strerror(errno));
			return -1;
		}
	}
	for (i = 0; i < num; i++) {
		k = (__u32)i;
		if (bpf_map_update_elem(fd, &k, &nodes[i], 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot write tree_nodes[%d]: %s\n",
				i, strerror(errno));
			return -1;
		}
	}
	return 0;
}

static int og_write_config_fd(int fd,
			      const struct og_vanilla_config_ext *cfg)
{
	__u32 k = 0;

	if (bpf_map_update_elem(fd, &k, cfg, 0) != 0) {
		fprintf(stderr, "og_loader: cannot write config_map: %s\n",
			strerror(errno));
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Phase 2 model.csv parsing and bank writes (og_dt_node layout)      */
/* ------------------------------------------------------------------ */

/* Tier1 Phase 2 model (header node_id,feature_id,is_leaf,leaf_class,
 * left_child,right_child,threshold), at most OG_TIER1_MAX_NODES
 * rows. leaf_score/pad are stored as 0. */
static int og_parse_tier1_csv(const char *path, struct og_dt_node *nodes,
			      int max_nodes, int *out_num)
{
	FILE *f;
	char line[1024];
	int lineno = 0;
	int num = 0;
	int first_line = 1;

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "og_loader: cannot open tier1 model '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	while (fgets(line, sizeof(line), f) != NULL) {
		char *fields[7];
		long long vals[7];
		int nfields;
		int fi;

		lineno++;
		og_strip_eol(line);
		if (line[0] == '\0')
			continue;
		if (first_line && strncmp(line, "node_id", 7) == 0) {
			first_line = 0;
			continue;
		}
		first_line = 0;

		nfields = og_split_csv(line, fields, 7);
		if (nfields != 7) {
			fprintf(stderr,
				"og_loader: %s:%d: expected 7 tier1 fields, got %d\n",
				path, lineno, nfields);
			fclose(f);
			return -1;
		}
		for (fi = 0; fi < 7; fi++) {
			if (og_parse_ll(fields[fi], &vals[fi]) != 0) {
				fprintf(stderr,
					"og_loader: %s:%d: bad integer field '%s'\n",
					path, lineno, fields[fi]);
				fclose(f);
				return -1;
			}
		}
		if (num >= max_nodes) {
			fprintf(stderr,
				"og_loader: %s:%d: more than %d tier1 nodes\n",
				path, lineno, max_nodes);
			fclose(f);
			return -1;
		}
		if (vals[1] < 0 || vals[1] > 65535 || vals[2] < 0 ||
		    vals[2] > 255 || vals[3] < 0 || vals[3] > 255 ||
		    vals[4] < 0 || vals[4] > 65535 || vals[5] < 0 ||
		    vals[5] > 65535) {
			fprintf(stderr,
				"og_loader: %s:%d: tier1 field out of range\n",
				path, lineno);
			fclose(f);
			return -1;
		}

		memset(&nodes[num], 0, sizeof(nodes[num]));
		nodes[num].feature_id = (__u16)vals[1];
		nodes[num].is_leaf = (__u8)vals[2];
		nodes[num].leaf_class = (__u8)vals[3];
		nodes[num].left_child = (__u16)vals[4];
		nodes[num].right_child = (__u16)vals[5];
		nodes[num].leaf_score = 0;
		nodes[num].pad = 0;
		nodes[num].threshold = (__s64)vals[6];
		num++;
	}

	if (ferror(f)) {
		fprintf(stderr, "og_loader: error reading tier1 model '%s': %s\n",
			path, strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);

	if (num == 0) {
		fprintf(stderr, "og_loader: tier1 model '%s' has no node rows\n",
			path);
		return -1;
	}

	*out_num = num;
	return 0;
}

/* Tier2 Phase 2 model (header expert_id,node_id,feature_id,is_leaf,
 * leaf_class,leaf_score,left_child,right_child,threshold), rows
 * grouped by expert with node_id sequential within each expert, at
 * most OG_TIER2_MAX_NODES_PER_EXPERT rows per expert. leaf_score
 * outside [-100, 100] is rejected. */
static int og_parse_tier2_csv(const char *path,
			      struct og_dt_node nodes[OG_NUM_EXPERTS]
						      [OG_TIER2_MAX_NODES_PER_EXPERT],
			      int counts[OG_NUM_EXPERTS])
{
	FILE *f;
	char line[1024];
	int lineno = 0;
	int first_line = 1;
	int total = 0;
	int e;

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "og_loader: cannot open tier2 model '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	for (e = 0; e < OG_NUM_EXPERTS; e++)
		counts[e] = 0;

	while (fgets(line, sizeof(line), f) != NULL) {
		char *fields[9];
		long long vals[9];
		int nfields;
		int fi;
		int expert;
		int slot;

		lineno++;
		og_strip_eol(line);
		if (line[0] == '\0')
			continue;
		if (first_line && strncmp(line, "expert_id", 9) == 0) {
			first_line = 0;
			continue;
		}
		first_line = 0;

		nfields = og_split_csv(line, fields, 9);
		if (nfields != 9) {
			fprintf(stderr,
				"og_loader: %s:%d: expected 9 tier2 fields, got %d\n",
				path, lineno, nfields);
			fclose(f);
			return -1;
		}
		for (fi = 0; fi < 9; fi++) {
			if (og_parse_ll(fields[fi], &vals[fi]) != 0) {
				fprintf(stderr,
					"og_loader: %s:%d: bad integer field '%s'\n",
					path, lineno, fields[fi]);
				fclose(f);
				return -1;
			}
		}
		if (vals[0] < 0 || vals[0] >= OG_NUM_EXPERTS) {
			fprintf(stderr, "og_loader: %s:%d: expert_id out of range\n",
				path, lineno);
			fclose(f);
			return -1;
		}
		if (vals[2] < 0 || vals[2] > 65535 || vals[3] < 0 ||
		    vals[3] > 255 || vals[4] < 0 || vals[4] > 255 ||
		    vals[5] < -100 || vals[5] > 100 || vals[6] < 0 ||
		    vals[6] > 65535 || vals[7] < 0 || vals[7] > 65535) {
			fprintf(stderr,
				"og_loader: %s:%d: tier2 field out of range\n",
				path, lineno);
			fclose(f);
			return -1;
		}

		expert = (int)vals[0];
		slot = counts[expert];
		if (slot >= OG_TIER2_MAX_NODES_PER_EXPERT) {
			fprintf(stderr,
				"og_loader: %s:%d: more than %d nodes for expert %d\n",
				path, lineno, OG_TIER2_MAX_NODES_PER_EXPERT,
				expert);
			fclose(f);
			return -1;
		}

		memset(&nodes[expert][slot], 0, sizeof(nodes[expert][slot]));
		nodes[expert][slot].feature_id = (__u16)vals[2];
		nodes[expert][slot].is_leaf = (__u8)vals[3];
		nodes[expert][slot].leaf_class = (__u8)vals[4];
		nodes[expert][slot].left_child = (__u16)vals[6];
		nodes[expert][slot].right_child = (__u16)vals[7];
		nodes[expert][slot].leaf_score = (__s16)vals[5];
		nodes[expert][slot].pad = 0;
		nodes[expert][slot].threshold = (__s64)vals[8];
		counts[expert]++;
		total++;
	}

	if (ferror(f)) {
		fprintf(stderr, "og_loader: error reading tier2 model '%s': %s\n",
			path, strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);

	if (total == 0) {
		fprintf(stderr, "og_loader: tier2 model '%s' has no node rows\n",
			path);
		return -1;
	}

	return 0;
}

/* Pace helper for the tier bank writers below: after every 16
 * successful bpf_map_update_elem calls, sleep pace_us microseconds
 * (when pace_us > 0) and reset the counter. Callers keep one counter
 * across the zero-fill and node-write loops of a single bank write,
 * so the pause is taken every 16 updates overall, not per loop.
 * pace_us == 0 (the default) never sleeps and preserves the
 * previous unpaced timing exactly. */
static void og_pace_after_update(unsigned int *updates_since_pace,
				 unsigned int pace_us)
{
	(*updates_since_pace)++;
	if (*updates_since_pace >= 16U) {
		*updates_since_pace = 0;
		if (pace_us > 0)
			(void)usleep((useconds_t)pace_us);
	}
}

/* Zero one bank slice of tier1_nodes, then write the parsed rows.
 * Bank layout: base = bank * OG_TIER1_MAX_NODES. pace_us is applied
 * after every 16 updates (zero-fill and node writes share one
 * counter); 0 means unpaced. */
static int og_write_tier1_bank_fd(int fd, __u32 bank,
				  const struct og_dt_node *nodes, int num,
				  unsigned int pace_us)
{
	struct og_dt_node zero_node;
	__u32 base = bank * OG_TIER1_MAX_NODES;
	__u32 k;
	int i;
	unsigned int updates_since_pace = 0;

	memset(&zero_node, 0, sizeof(zero_node));
	for (k = 0; k < (__u32)OG_TIER1_MAX_NODES; k++) {
		__u32 idx = base + k;

		if (bpf_map_update_elem(fd, &idx, &zero_node, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot zero tier1_nodes[%u]: %s\n",
				(unsigned int)idx, strerror(errno));
			return -1;
		}
		og_pace_after_update(&updates_since_pace, pace_us);
	}
	for (i = 0; i < num; i++) {
		__u32 idx = base + (__u32)i;

		if (bpf_map_update_elem(fd, &idx, &nodes[i], 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot write tier1_nodes[%u]: %s\n",
				(unsigned int)idx, strerror(errno));
			return -1;
		}
		og_pace_after_update(&updates_since_pace, pace_us);
	}
	return 0;
}

/* Zero one bank slice of tier2_nodes (3 experts x 1024), then write.
 * Bank layout: base = bank * (OG_NUM_EXPERTS *
 * OG_TIER2_MAX_NODES_PER_EXPERT), per-expert slice at base +
 * expert * OG_TIER2_MAX_NODES_PER_EXPERT. pace_us is applied after
 * every 16 updates (zero-fill and node writes share one counter,
 * carried across experts); 0 means unpaced. */
static int og_write_tier2_bank_fd(
	int fd, __u32 bank,
	const struct og_dt_node nodes[OG_NUM_EXPERTS]
				      [OG_TIER2_MAX_NODES_PER_EXPERT],
	const int counts[OG_NUM_EXPERTS], unsigned int pace_us)
{
	struct og_dt_node zero_node;
	__u32 base = bank * (OG_NUM_EXPERTS * OG_TIER2_MAX_NODES_PER_EXPERT);
	__u32 total = OG_NUM_EXPERTS * OG_TIER2_MAX_NODES_PER_EXPERT;
	__u32 k;
	int e;
	int i;
	unsigned int updates_since_pace = 0;

	memset(&zero_node, 0, sizeof(zero_node));
	for (k = 0; k < total; k++) {
		__u32 idx = base + k;

		if (bpf_map_update_elem(fd, &idx, &zero_node, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot zero tier2_nodes[%u]: %s\n",
				(unsigned int)idx, strerror(errno));
			return -1;
		}
		og_pace_after_update(&updates_since_pace, pace_us);
	}
	for (e = 0; e < OG_NUM_EXPERTS; e++) {
		for (i = 0; i < counts[e]; i++) {
			__u32 idx = base +
				    (__u32)e * OG_TIER2_MAX_NODES_PER_EXPERT +
				    (__u32)i;

			if (bpf_map_update_elem(fd, &idx, &nodes[e][i],
						0) != 0) {
				fprintf(stderr,
					"og_loader: cannot write tier2_nodes[%u]: %s\n",
					(unsigned int)idx, strerror(errno));
				return -1;
			}
			og_pace_after_update(&updates_since_pace, pace_us);
		}
	}
	return 0;
}

static int og_write_rt_config_fd(int fd, const struct og_rt_config *cfg)
{
	__u32 k = 0;

	if (bpf_map_update_elem(fd, &k, cfg, 0) != 0) {
		fprintf(stderr, "og_loader: cannot write og_config_map: %s\n",
			strerror(errno));
		return -1;
	}
	return 0;
}

/* Verify a pinned og_config_map value_size matches struct
 * og_rt_config before any lookup/write (precedent: bpf_map_get_info_by_fd
 * in og_dump_legacy). A mismatch means a stale/foreign map layout;
 * callers must fail before staging or flipping anything. */
static int og_rt_config_check_size(int fd)
{
	struct bpf_map_info info;
	__u32 info_len = sizeof(info);

	memset(&info, 0, sizeof(info));
	if (bpf_map_get_info_by_fd(fd, &info, &info_len) != 0) {
		fprintf(stderr,
			"og_loader: cannot get info for pinned og_config_map: %s\n",
			strerror(errno));
		return -1;
	}
	if (info.value_size != sizeof(struct og_rt_config)) {
		fprintf(stderr,
			"og_loader: pinned og_config_map value_size %u != expected %zu (sizeof struct og_rt_config); refusing to read/write config\n",
			(unsigned int)info.value_size,
			sizeof(struct og_rt_config));
		return -1;
	}
	return 0;
}

/* Phase 2 config defaults for og-attach/og-bench: enforce/bidir off,
 * salt 0, min_pkts 4, admission threshold 2, victim 10.10.2.2,
 * ringbuf on at 300/s burst 32 cooldown 5 s, sticky weight 20,
 * tier2 threshold 0, active bank 0. Callers apply flag overrides. */
static void og_default_rt_config(struct og_rt_config *cfg)
{
	__u32 victim_ip_be = 0;

	memset(cfg, 0, sizeof(*cfg));
	cfg->enforce_mode = 0;
	cfg->bidirectional_mode = 0;
	cfg->active_bank_idx = 0;
	cfg->epoch_salt = 0;
	cfg->min_pkts_to_eval = OG_DEFAULT_MIN_PKTS;
	cfg->admission_threshold = 2;
	if (og_parse_be32_ipv4("10.10.2.2", &victim_ip_be) == 0)
		cfg->victim_ip_be = victim_ip_be;
	cfg->ringbuf_enabled = 1;
	cfg->ringbuf_rate_per_sec = 300;
	cfg->ringbuf_burst = 32;
	cfg->ringbuf_cooldown_ns = 5000000000ULL;
	cfg->force_tier2_mode = 0;
	cfg->sticky_weight_x10 = 20;
	/* Phase 7B v2: tier2_vote_threshold is on the v2 [-1000, 1000]
	 * consensus scale; the pre-v2 default value 0 is retained (an
	 * old x10-scale 800 would now read as 800/1000). Verify
	 * scripts set the threshold explicitly. */
	cfg->tier2_vote_threshold = 0;
	cfg->capture_horizons_mode = 0;
	/* Phase 4.5A defaults: CMS bank 0, pass non-initial
	 * fragments, no LAN asymmetric drop. */
	cfg->cms_bank_idx = 0;
	cfg->frag_policy = 0;
	cfg->lan_drop_prob_pct = 0;
	/* Phase 7B v2 defaults (A4), applied unless the caller layers
	 * --tcp-action/--tls-action/... knobs over them: TCP flows get
	 * ACTIVE_TEARDOWN (2), the shared TLS port gets
	 * SOFT_RATE_LIMIT (3) at port 8443, tier2 consensus weights
	 * 30/10, full fast-path audit mask 31, 30 s quarantine TTL,
	 * subnet bucket 200/s burst 100, unsolicited-ACK filtering
	 * and stateless SYN admission on, per-flow soft limit
	 * 20/s burst 10. */
	cfg->tcp_mitigation_action = OG_ACT_ACTIVE_TEARDOWN;
	cfg->tls_port_action = OG_ACT_SOFT_RATE_LIMIT;
	cfg->tls_shared_port_be = htons(8443);
	cfg->pad_tls_port = 0;
	cfg->soft_rl_pps = 20;
	cfg->soft_rl_burst = 10;
	cfg->quarantine_ttl_ns = 30ULL * 1000000000ULL;
	cfg->fast_path_audit_mask = 31;
	cfg->sticky_weight = 30;
	cfg->other_weight = 10;
	cfg->subnet_rl_rate = 200;
	cfg->subnet_rl_burst = 100;
	cfg->unsolicited_ack_policy = 1;
	cfg->syn_admission_mode = 1;
	cfg->pad_tail_v2 = 0;
}

static int og_open_pinned(const char *pin_dir, const char *name)
{
	char path[PATH_MAX];
	int fd;

	if (og_join_path(path, sizeof(path), pin_dir, name) != 0) {
		fprintf(stderr, "og_loader: pin path too long under '%s'\n",
			pin_dir);
		return -1;
	}
	fd = bpf_obj_get(path);
	if (fd < 0) {
		fprintf(stderr, "og_loader: cannot open pinned %s: %s\n",
			path, strerror(errno));
		return -1;
	}
	return fd;
}

/* Quiet variant for optional pins (auto-detection and best-effort
 * clears): returns -1 with no message when the pin does not open. */
static int og_open_pinned_quiet(const char *pin_dir, const char *name)
{
	char path[PATH_MAX];

	if (og_join_path(path, sizeof(path), pin_dir, name) != 0)
		return -1;
	return bpf_obj_get(path);
}

/*
 * Ensure /sys/fs/bpf is bpffs when pin_dir lives under it: if it is
 * already bpffs (statfs magic match), skip mount() entirely so pins
 * stay on the shared instance; otherwise mount bpffs first.
 * EBUSY/EINVAL mean it is already mounted.
 */
static void og_ensure_bpffs(const char *pin_dir)
{
	if (strcmp(pin_dir, "/sys/fs/bpf") == 0 ||
	    strncmp(pin_dir, "/sys/fs/bpf/", strlen("/sys/fs/bpf/")) == 0) {
		struct statfs st;
		int already_bpffs = statfs("/sys/fs/bpf", &st) == 0 &&
				    st.f_type == BPF_FS_MAGIC;

		if (!already_bpffs) {
			int mret = mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL);

			if (mret != 0) {
				int saved_errno = errno;

				if (saved_errno != EBUSY &&
				    saved_errno != EINVAL)
					fprintf(stderr,
						"og_loader: warning: cannot mount bpffs on /sys/fs/bpf: %s (%d); continuing\n",
						strerror(saved_errno),
						saved_errno);
			}
		}
	}
}

/*
 * Enter a network namespace by name (resolved under /run/netns) or by
 * path, using setns(CLONE_NEWNET) only. The mount namespace is left
 * untouched on purpose: bpffs pins under the bpffs mount must stay on
 * the shared, host-visible instance, unlike running under
 * `ip netns exec`, whose private mount namespace would strand pins
 * in a fresh sysfs that dies with this process.
 */
static int og_enter_netns(const char *netns_arg)
{
	char path[PATH_MAX];
	int fd;
	int n;

	if (strchr(netns_arg, '/') != NULL)
		n = snprintf(path, sizeof(path), "%s", netns_arg);
	else
		n = snprintf(path, sizeof(path), "/run/netns/%s", netns_arg);
	if (n < 0 || (size_t)n >= sizeof(path)) {
		fprintf(stderr, "og_loader: netns path too long: '%s'\n",
			netns_arg);
		return -1;
	}

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "og_loader: cannot open netns '%s': %s\n",
			path, strerror(errno));
		return -1;
	}
	if (setns(fd, CLONE_NEWNET) != 0) {
		fprintf(stderr, "og_loader: cannot enter netns '%s': %s\n",
			path, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Object loading                                                     */
/* ------------------------------------------------------------------ */

struct og_loaded {
	struct bpf_object *obj;
	struct bpf_program *prog;
	int prog_fd;
	long long jited_prog_len;
	long long xlated_prog_len;
	unsigned long long nr_prog_insns;
	long long verifier_processed_insns;
	int verifier_found;
};

/* Open (parse) an object without loading it, so callers can reuse
 * existing map fds into it before bpf_object__load. */
static int og_open_object(const char *path, struct og_loaded *ld)
{
	struct bpf_object_open_opts opts;

	memset(ld, 0, sizeof(*ld));
	ld->prog_fd = -1;
	ld->jited_prog_len = -1;
	ld->xlated_prog_len = -1;
	ld->verifier_processed_insns = -1;
	ld->verifier_found = 0;

	memset(&opts, 0, sizeof(opts));
	opts.sz = sizeof(opts);
	opts.kernel_log_level = 1;

	og_reset_log_capture();
	ld->obj = bpf_object__open_file(path, &opts);
	if (!ld->obj) {
		fprintf(stderr, "og_loader: cannot open BPF object '%s': %s\n",
			path, strerror(errno));
		return -1;
	}
	return 0;
}

static void og_close_loaded_failed(struct og_loaded *ld)
{
	if (ld->obj) {
		bpf_object__close(ld->obj);
		ld->obj = NULL;
	}
}

/* Load a previously opened object and capture program info plus the
 * verifier count for this load (capture reset inside, so the parsed
 * value belongs to this load alone). */
static int og_finish_loaded_object(const char *path, struct og_loaded *ld)
{
	struct bpf_prog_info info;
	__u32 info_len;
	int found = 0;
	long long processed;
	int ret;

	og_reset_log_capture();
	ret = bpf_object__load(ld->obj);
	if (ret != 0) {
		fprintf(stderr, "og_loader: cannot load BPF object '%s': %s (%d)\n",
			path, ret < 0 ? strerror(-ret) : "unknown error", ret);
		og_close_loaded_failed(ld);
		return -1;
	}

	processed = og_parse_processed_insns(&found);
	ld->verifier_processed_insns = found ? processed : -1;
	ld->verifier_found = found;

	bpf_object__for_each_program(ld->prog, ld->obj) {
		break;
	}
	if (!ld->prog) {
		fprintf(stderr, "og_loader: BPF object '%s' has no programs\n",
			path);
		og_close_loaded_failed(ld);
		return -1;
	}

	ld->prog_fd = bpf_program__fd(ld->prog);
	if (ld->prog_fd < 0) {
		fprintf(stderr, "og_loader: program has no fd in '%s'\n", path);
		og_close_loaded_failed(ld);
		return -1;
	}

	ld->nr_prog_insns =
		(unsigned long long)bpf_program__insn_cnt(ld->prog);

	memset(&info, 0, sizeof(info));
	info_len = sizeof(info);
	if (bpf_prog_get_info_by_fd(ld->prog_fd, &info, &info_len) == 0) {
		ld->jited_prog_len = (long long)info.jited_prog_len;
		ld->xlated_prog_len = (long long)info.xlated_prog_len;
	}

	return 0;
}

static int og_load_object(const char *path, struct og_loaded *ld)
{
	if (og_open_object(path, ld) != 0)
		return -1;
	return og_finish_loaded_object(path, ld);
}

/*
 * Point an opened object's map at an existing fd. A dup() of the
 * source fd is handed over, so the source owner keeps its own fd
 * whether or not libbpf takes ownership of the dup. On failure the
 * dup is closed here.
 */
static int og_reuse_fd_into_map(struct bpf_map *map, int fd, const char *name)
{
	int dup_fd = dup(fd);
	int ret;

	if (dup_fd < 0) {
		fprintf(stderr, "og_loader: cannot dup fd for map %s: %s\n",
			name, strerror(errno));
		return -1;
	}
	ret = bpf_map__reuse_fd(map, dup_fd);
	if (ret != 0) {
		fprintf(stderr, "og_loader: cannot reuse fd for map %s: %s (%d)\n",
			name, ret < 0 ? strerror(-ret) : "unknown error", ret);
		close(dup_fd);
		return -1;
	}
	return 0;
}

/* Reuse pinned map fds under pin_dir for every named map present in
 * obj. A named map whose pin does not open is an error (the caller
 * pinned the tier1 object first); a name absent from obj is skipped. */
static int og_reuse_pinned_maps(struct bpf_object *obj, const char *pin_dir,
				const char *const *names)
{
	size_t i;

	for (i = 0; names[i] != NULL; i++) {
		struct bpf_map *map = bpf_object__find_map_by_name(obj, names[i]);
		int fd;

		if (!map)
			continue;
		fd = og_open_pinned(pin_dir, names[i]);
		if (fd < 0)
			return -1;
		if (og_reuse_fd_into_map(map, fd, names[i]) != 0) {
			close(fd);
			return -1;
		}
		close(fd);
	}
	return 0;
}

/* Reuse map fds from an already loaded source object (bench path:
 * no pins exist yet). */
static int og_reuse_maps_from_object(struct bpf_object *dst_obj,
				     struct bpf_object *src_obj,
				     const char *const *names)
{
	size_t i;

	for (i = 0; names[i] != NULL; i++) {
		struct bpf_map *dst_map =
			bpf_object__find_map_by_name(dst_obj, names[i]);
		struct bpf_map *src_map;
		int fd;

		if (!dst_map)
			continue;
		src_map = bpf_object__find_map_by_name(src_obj, names[i]);
		if (!src_map) {
			fprintf(stderr,
				"og_loader: source object has no map %s to reuse\n",
				names[i]);
			return -1;
		}
		fd = bpf_map__fd(src_map);
		if (fd < 0) {
			fprintf(stderr,
				"og_loader: source map %s has no fd\n", names[i]);
			return -1;
		}
		if (og_reuse_fd_into_map(dst_map, fd, names[i]) != 0)
			return -1;
	}
	return 0;
}

/* Open + reuse pinned maps + load (tier2 / lan objects in og-attach). */
static int og_load_object_reuse_pinned(const char *path, struct og_loaded *ld,
				       const char *pin_dir,
				       const char *const *names)
{
	if (og_open_object(path, ld) != 0)
		return -1;
	if (og_reuse_pinned_maps(ld->obj, pin_dir, names) != 0) {
		og_close_loaded_failed(ld);
		return -1;
	}
	return og_finish_loaded_object(path, ld);
}

static void og_unload_object(struct og_loaded *ld)
{
	if (ld->obj) {
		bpf_object__close(ld->obj);
		ld->obj = NULL;
	}
}

static void og_print_load_summary(const struct og_loaded *ld, FILE *out)
{
	const char *name = ld->prog ? bpf_program__name(ld->prog) : NULL;

	fprintf(out,
		"loaded prog=%s jited_prog_len=%lld xlated_prog_len=%lld nr_prog_insns=%llu verifier_processed_insns=%lld\n",
		name ? name : "?",
		ld->jited_prog_len, ld->xlated_prog_len, ld->nr_prog_insns,
		ld->verifier_found ? ld->verifier_processed_insns : -1LL);
}

/* One per-program info object for the og-attach/og-bench JSON. */
static void og_print_obj_json(FILE *out, const char *key,
			      const struct og_loaded *ld)
{
	fprintf(out, "\"%s\":{\"verifier_processed_insns\":", key);
	if (ld->verifier_found)
		fprintf(out, "%lld", ld->verifier_processed_insns);
	else
		fprintf(out, "null");
	fprintf(out,
		",\"jited_prog_len\":%lld,\"xlated_prog_len\":%lld,\"nr_prog_insns\":%llu}",
		ld->jited_prog_len, ld->xlated_prog_len, ld->nr_prog_insns);
}

/* ------------------------------------------------------------------ */
/* attach                                                             */
/* ------------------------------------------------------------------ */

static int og_cmd_attach(int argc, char **argv)
{
	const char *ifname;
	const char *obj_path;
	const char *pin_dir;
	const char *model_path = NULL;
	const char *victim_text = NULL;
	const char *netns_arg = NULL;
	long long enforce = 0;
	long long min_pkts = OG_DEFAULT_MIN_PKTS;
	long long frag_policy = 0;
	long long lan_drop_pct = 0;
	__u32 victim_ip_be = 0;
	struct dt_node nodes[OG_MAX_TREE_NODES];
	int num_nodes = 0;
	struct og_loaded ld;
	unsigned int ifindex;
	struct bpf_map *map;
	size_t i;
	int tree_fd;
	int config_fd;
	struct og_vanilla_config_ext cfg;
	/* Phase 7D-1 v2 vanilla config (og_config_map branch). */
	struct og_rt_config rt_cfg;
	struct bpf_xdp_attach_opts xopts;
	char path[PATH_MAX];
	int ret;
	int j;

	if (argc < 5) {
		og_usage(argv[0]);
		return 2;
	}
	ifname = argv[2];
	obj_path = argv[3];
	pin_dir = argv[4];

	for (j = 5; j < argc; j++) {
		if (strcmp(argv[j], "--enforce") == 0) {
			if (j + 1 >= argc ||
			    og_parse_ll(argv[++j], &enforce) != 0 ||
			    (enforce != 0 && enforce != 1)) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[j], "--min-pkts") == 0) {
			if (j + 1 >= argc ||
			    og_parse_ll(argv[++j], &min_pkts) != 0 ||
			    min_pkts < 0 || min_pkts > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[j], "--victim-ip") == 0) {
			if (j + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			victim_text = argv[++j];
		} else if (strcmp(argv[j], "--frag-policy") == 0) {
			if (j + 1 >= argc ||
			    og_parse_ll(argv[++j], &frag_policy) != 0 ||
			    frag_policy < 0 || frag_policy > 2) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[j], "--lan-drop-pct") == 0) {
			if (j + 1 >= argc ||
			    og_parse_ll(argv[++j], &lan_drop_pct) != 0 ||
			    lan_drop_pct < 0 || lan_drop_pct > 100) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[j], "--model") == 0) {
			if (j + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			model_path = argv[++j];
		} else if (strcmp(argv[j], "--netns") == 0) {
			if (j + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			netns_arg = argv[++j];
		} else {
			og_usage(argv[0]);
			return 2;
		}
	}

	if (victim_text != NULL &&
	    og_parse_be32_ipv4(victim_text, &victim_ip_be) != 0) {
		fprintf(stderr, "og_loader: invalid --victim-ip '%s'\n",
			victim_text);
		return 2;
	}

	if (model_path != NULL &&
	    og_parse_model_csv(model_path, nodes, OG_MAX_TREE_NODES,
			       &num_nodes) != 0)
		return 1;

	/* WSL2 may not auto-mount bpffs; see og_ensure_bpffs(). */
	og_ensure_bpffs(pin_dir);

	if (og_mkdir_p(pin_dir) != 0) {
		fprintf(stderr, "og_loader: cannot create pin dir '%s': %s\n",
			pin_dir, strerror(errno));
		return 1;
	}

	if (netns_arg != NULL && og_enter_netns(netns_arg) != 0)
		return 1;

	ifindex = if_nametoindex(ifname);
	if (ifindex == 0) {
		fprintf(stderr, "og_loader: interface '%s' not found: %s\n",
			ifname, strerror(errno));
		return 1;
	}

	if (og_load_object(obj_path, &ld) != 0)
		return 1;
	og_print_load_summary(&ld, stdout);
	fflush(stdout);

	/* Pin every map that exists in the object (noop object: none). */
	for (i = 0; i < sizeof(og_map_names) / sizeof(og_map_names[0]); i++) {
		map = bpf_object__find_map_by_name(ld.obj, og_map_names[i]);
		if (!map)
			continue;
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_map_names[i]) != 0) {
			fprintf(stderr, "og_loader: pin path too long\n");
			og_unload_object(&ld);
			return 1;
		}
		unlink(path);
		if (bpf_map__pin(map, path) != 0) {
			fprintf(stderr, "og_loader: cannot pin %s: %s\n",
				path, strerror(errno));
			og_unload_object(&ld);
			return 1;
		}
	}

	memset(&cfg, 0, sizeof(cfg));
	cfg.enforce_mode = (__u32)enforce;
	cfg.min_pkts_to_eval = (__u32)min_pkts;
	cfg.victim_ip_be = victim_ip_be;
	cfg.tree_loaded = 0;
	/* Phase 4.5A vanilla extensions (lan_drop_prob_pct is stored
	 * for config symmetry; the single-direction vanilla program
	 * applies frag_policy only). */
	cfg.frag_policy = (__u32)frag_policy;
	cfg.lan_drop_prob_pct = (__u32)lan_drop_pct;
	cfg.cms_bank_idx = 0;
	cfg.pad = 0;

	if (model_path != NULL) {
		map = bpf_object__find_map_by_name(ld.obj, "tree_nodes");
		if (!map)
			map = bpf_object__find_map_by_name(ld.obj,
							   "vanilla_nodes");
		if (!map) {
			fprintf(stderr,
				"og_loader: --model given but object has no tree_nodes/vanilla_nodes map\n");
			og_unload_object(&ld);
			return 1;
		}
		tree_fd = bpf_map__fd(map);
		if (tree_fd < 0 ||
		    og_write_tree_fd(tree_fd, nodes, num_nodes) != 0) {
			og_unload_object(&ld);
			return 1;
		}
		/* tree_loaded flips on only after the nodes are in place. */
		cfg.tree_loaded = 1;
	}

	map = bpf_object__find_map_by_name(ld.obj, "config_map");
	if (map) {
		config_fd = bpf_map__fd(map);
		if (config_fd < 0 || og_write_config_fd(config_fd, &cfg) != 0) {
			og_unload_object(&ld);
			return 1;
		}
	} else {
		/* Phase 7D-1 v2 vanilla (legacy attach compat): write
		 * the shared 136-byte og_rt_config from the legacy
		 * knob values. Defaults stay legacy here (zeroed
		 * config, wildcard victim unless --victim-ip);
		 * og-attach-vanilla-host is the v2-default path.
		 * There is no tree_loaded field to set. */
		map = bpf_object__find_map_by_name(ld.obj, "og_config_map");
		if (map) {
			memset(&rt_cfg, 0, sizeof(rt_cfg));
			rt_cfg.enforce_mode = cfg.enforce_mode;
			rt_cfg.min_pkts_to_eval = cfg.min_pkts_to_eval;
			rt_cfg.victim_ip_be = cfg.victim_ip_be;
			rt_cfg.frag_policy = cfg.frag_policy;
			rt_cfg.lan_drop_prob_pct = cfg.lan_drop_prob_pct;
			config_fd = bpf_map__fd(map);
			if (config_fd < 0 ||
			    og_write_rt_config_fd(config_fd, &rt_cfg) != 0) {
				og_unload_object(&ld);
				return 1;
			}
		}
	}

	/*
	 * Generic SKB-mode XDP attach (must be honest about the mode):
	 * bpf_program__attach_xdp_opts does not exist in libbpf 1.3, so
	 * the declared bpf_xdp_attach opts API is used instead.
	 */
	memset(&xopts, 0, sizeof(xopts));
	xopts.sz = sizeof(xopts);
	ret = bpf_xdp_attach((int)ifindex, ld.prog_fd, XDP_FLAGS_SKB_MODE,
			     &xopts);
	if (ret < 0) {
		fprintf(stderr,
			"og_loader: cannot attach XDP (SKB mode) to '%s': %s (%d)\n",
			ifname, ret < 0 ? strerror(-ret) : "unknown error", ret);
		og_unload_object(&ld);
		return 1;
	}

	/*
	 * Record the attachment handle at <pin_dir>/xdp_link. A legacy
	 * SKB attach has no pinnable link object, so the program fd is
	 * pinned with bpf_obj_pin; detach removes the device attach by
	 * ifindex as well as unlinking this pin. Failure here is a
	 * warning only: the device attach and map pins already persist.
	 */
	if (og_join_path(path, sizeof(path), pin_dir, OG_PIN_XDP_LINK) == 0) {
		unlink(path);
		if (bpf_obj_pin(ld.prog_fd, path) != 0)
			fprintf(stderr,
				"og_loader: warning: cannot pin %s: %s\n",
				path, strerror(errno));
	} else {
		fprintf(stderr, "og_loader: warning: xdp_link pin path too long\n");
	}

	og_unload_object(&ld);
	return 0;
}

/* ------------------------------------------------------------------ */
/* detach                                                             */
/* ------------------------------------------------------------------ */

static int og_cmd_detach(int argc, char **argv)
{
	const char *ifname;
	const char *pin_dir;
	const char *netns_arg = NULL;
	unsigned int ifindex;
	char path[PATH_MAX];
	struct bpf_link *link = NULL;
	int detached = 0;
	size_t i;
	int j;

	if (argc < 4) {
		og_usage(argv[0]);
		return 2;
	}
	ifname = argv[2];
	pin_dir = argv[3];

	for (j = 4; j < argc; j++) {
		if (strcmp(argv[j], "--netns") == 0) {
			if (j + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			netns_arg = argv[++j];
		} else {
			og_usage(argv[0]);
			return 2;
		}
	}

	if (netns_arg != NULL && og_enter_netns(netns_arg) != 0)
		return 1;

	ifindex = if_nametoindex(ifname);
	if (ifindex == 0)
		fprintf(stderr, "og_loader: warning: interface '%s' not found\n",
			ifname);

	/* Pinned-link path (for link pins created by other tools). */
	if (og_join_path(path, sizeof(path), pin_dir, OG_PIN_XDP_LINK) == 0) {
		link = bpf_link__open(path);
		if (link) {
			if (bpf_link__destroy(link) == 0)
				detached = 1;
			else
				fprintf(stderr,
					"og_loader: warning: cannot destroy pinned link %s: %s\n",
					path, strerror(errno));
		} else {
			/* Fallback: a pinned program fd; close our handle. */
			int fd = bpf_obj_get(path);

			if (fd >= 0)
				close(fd);
		}
	}

	/* Device attach removal (declared 1.3 API; SKB first, then any). */
	if (!detached && ifindex > 0) {
		struct bpf_xdp_attach_opts opts;
		int ret;

		memset(&opts, 0, sizeof(opts));
		opts.sz = sizeof(opts);
		ret = bpf_xdp_detach((int)ifindex, XDP_FLAGS_SKB_MODE, &opts);
		if (ret < 0)
			ret = bpf_xdp_detach((int)ifindex, 0, &opts);
		if (ret < 0)
			fprintf(stderr,
				"og_loader: warning: XDP detach on '%s' reported %s (%d); pins are still cleaned up\n",
				ifname, ret < 0 ? strerror(-ret) : "unknown error",
				ret);
	}

	/* Unlink only the known pin names inside pin_dir (Phase 1 and
	 * Phase 2 names; absent names are ignored). */
	for (i = 0; og_all_pin_names[i] != NULL; i++) {
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_all_pin_names[i]) == 0)
			unlink(path);
	}
	if (rmdir(pin_dir) != 0) {
		/* Best effort only: a non-empty or non-bpffs dir is fine. */
	}

	return 0;
}

/* ------------------------------------------------------------------ */
/* load-model                                                         */
/* ------------------------------------------------------------------ */

static int og_cmd_load_model(int argc, char **argv)
{
	const char *pin_dir;
	const char *model_path;
	struct dt_node nodes[OG_MAX_TREE_NODES];
	int num_nodes = 0;
	long long enforce = 0;
	long long min_pkts = OG_DEFAULT_MIN_PKTS;
	int enforce_set = 0;
	int min_pkts_set = 0;
	struct og_vanilla_config_ext cfg;
	__u32 k = 0;
	int tree_fd;
	int config_fd;
	int j;

	if (argc < 4) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = argv[2];
	model_path = argv[3];

	for (j = 4; j < argc; j++) {
		if (strcmp(argv[j], "--enforce") == 0) {
			if (j + 1 >= argc ||
			    og_parse_ll(argv[++j], &enforce) != 0 ||
			    (enforce != 0 && enforce != 1)) {
				og_usage(argv[0]);
				return 2;
			}
			enforce_set = 1;
		} else if (strcmp(argv[j], "--min-pkts") == 0) {
			if (j + 1 >= argc ||
			    og_parse_ll(argv[++j], &min_pkts) != 0 ||
			    min_pkts < 0 || min_pkts > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			min_pkts_set = 1;
		} else {
			og_usage(argv[0]);
			return 2;
		}
	}

	if (og_parse_model_csv(model_path, nodes, OG_MAX_TREE_NODES,
			       &num_nodes) != 0)
		return 1;

	/* Phase 7D-1 v2 vanilla pins: when the pre-v2 pins are absent
	 * but vanilla_nodes/og_config_map pins exist (an
	 * og-attach-vanilla-host pin_dir), load into those instead:
	 * same 16-byte dt_node tree values, config read/written as
	 * the full 136-byte og_rt_config with untouched fields
	 * preserved. When neither pin set opens, fall through to the
	 * pre-v2 path below, which reports the missing pin. */
	{
		int old_tree_fd = og_open_pinned_quiet(pin_dir, "tree_nodes");
		int old_cfg_fd = og_open_pinned_quiet(pin_dir, "config_map");
		int has_old_pins = old_tree_fd >= 0 && old_cfg_fd >= 0;

		if (old_tree_fd >= 0)
			close(old_tree_fd);
		if (old_cfg_fd >= 0)
			close(old_cfg_fd);
		if (!has_old_pins) {
			int new_tree_fd =
				og_open_pinned_quiet(pin_dir, "vanilla_nodes");
			int new_cfg_fd =
				og_open_pinned_quiet(pin_dir, "og_config_map");

			if (new_tree_fd >= 0 && new_cfg_fd >= 0) {
				struct og_rt_config rt_cfg;
				__u32 kk = 0;

				if (og_write_tree_fd(new_tree_fd, nodes,
						     num_nodes) != 0) {
					close(new_tree_fd);
					close(new_cfg_fd);
					return 1;
				}
				if (bpf_map_lookup_elem(new_cfg_fd, &kk,
							&rt_cfg) != 0) {
					fprintf(stderr,
						"og_loader: cannot read og_config_map: %s\n",
						strerror(errno));
					close(new_tree_fd);
					close(new_cfg_fd);
					return 1;
				}
				if (enforce_set)
					rt_cfg.enforce_mode = (__u32)enforce;
				if (min_pkts_set)
					rt_cfg.min_pkts_to_eval =
						(__u32)min_pkts;
				if (og_write_rt_config_fd(new_cfg_fd,
							  &rt_cfg) != 0) {
					close(new_tree_fd);
					close(new_cfg_fd);
					return 1;
				}
				close(new_tree_fd);
				close(new_cfg_fd);
				return 0;
			}
			if (new_tree_fd >= 0)
				close(new_tree_fd);
			if (new_cfg_fd >= 0)
				close(new_cfg_fd);
		}
	}

	tree_fd = og_open_pinned(pin_dir, "tree_nodes");
	if (tree_fd < 0)
		return 1;
	config_fd = og_open_pinned(pin_dir, "config_map");
	if (config_fd < 0) {
		close(tree_fd);
		return 1;
	}

	if (og_write_tree_fd(tree_fd, nodes, num_nodes) != 0) {
		close(tree_fd);
		close(config_fd);
		return 1;
	}

	/* Preserve untouched fields (notably victim_ip_be). */
	if (bpf_map_lookup_elem(config_fd, &k, &cfg) != 0) {
		fprintf(stderr, "og_loader: cannot read config_map: %s\n",
			strerror(errno));
		close(tree_fd);
		close(config_fd);
		return 1;
	}
	if (enforce_set)
		cfg.enforce_mode = (__u32)enforce;
	if (min_pkts_set)
		cfg.min_pkts_to_eval = (__u32)min_pkts;
	cfg.tree_loaded = 1;

	if (og_write_config_fd(config_fd, &cfg) != 0) {
		close(tree_fd);
		close(config_fd);
		return 1;
	}

	close(tree_fd);
	close(config_fd);
	return 0;
}

/* ------------------------------------------------------------------ */
/* clear-flows                                                        */
/* ------------------------------------------------------------------ */

/* Collect-then-delete every key of a hash map whose key is the
 * 16-byte flow key (vanilla flow_table and the Phase 2 hash maps
 * share that key layout). Returns the failure count;
 * when deleted_out is non-NULL it receives the successful
 * deletion count. */
static int og_clear_hash16_fd_counted(int fd, const char *label,
		long long *deleted_out)
{
	struct og_flow_key *keys = NULL;
	struct og_flow_key cur;
	struct og_flow_key nxt;
	size_t nkeys = 0;
	size_t cap = 0;
	int have_cur = 0;
	size_t i;
	int failures = 0;

	if (deleted_out)
		*deleted_out = 0;

	for (;;) {
		int r = bpf_map_get_next_key(fd,
					     have_cur ? (void *)&cur : NULL,
					     &nxt);
		if (r != 0)
			break;
		if (nkeys == cap) {
			size_t new_cap = cap == 0 ? 64 : cap * 2;
			struct og_flow_key *grown =
				realloc(keys, new_cap * sizeof(*keys));

			if (!grown) {
				fprintf(stderr, "og_loader: out of memory\n");
				free(keys);
				return 1;
			}
			keys = grown;
			cap = new_cap;
		}
		keys[nkeys++] = nxt;
		cur = nxt;
		have_cur = 1;
	}

	for (i = 0; i < nkeys; i++) {
		if (bpf_map_delete_elem(fd, &keys[i]) != 0) {
			fprintf(stderr, "og_loader: cannot delete %s entry: %s\n",
					label, strerror(errno));
			failures++;
		} else if (deleted_out) {
			(*deleted_out)++;
		}
	}
	free(keys);
	return failures;
}

/* Original clear-flows entry point: same collect-then-delete
 * behaviour, discarding the successful-deletion count. */
static int og_clear_hash16_fd(int fd, const char *label)
{
	long long deleted = 0;

	return og_clear_hash16_fd_counted(fd, label, &deleted);
}

/* Zero a single-entry percpu map at key 0 (one all-zero update
 * covers every CPU slot). Returns 0 on success, 1 on failure. */
static int og_zero_percpu_fd(int fd, size_t elem_size, const char *label)
{
	int ncpus = libbpf_num_possible_cpus();
	size_t val_sz;
	unsigned char *vals;
	__u32 k = 0;

	if (ncpus <= 0) {
		fprintf(stderr, "og_loader: cannot determine CPU count\n");
		return 1;
	}
	val_sz = elem_size * (size_t)ncpus;
	vals = calloc(1, val_sz);
	if (!vals) {
		fprintf(stderr, "og_loader: out of memory\n");
		return 1;
	}
	if (bpf_map_update_elem(fd, &k, vals, 0) != 0) {
		fprintf(stderr, "og_loader: cannot zero %s: %s\n", label,
			strerror(errno));
		free(vals);
		return 1;
	}
	free(vals);
	return 0;
}

static int og_zero_admission_cms_fd(int fd)
{
	__u32 zero_val = 0;
	__u32 k;
	int failures = 0;

	for (k = 0; k < (__u32)(2 * OG_CMS_ROWS * OG_CMS_BUCKETS); k++) {
		if (bpf_map_update_elem(fd, &k, &zero_val, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot zero admission_cms[%u]: %s\n",
				(unsigned int)k, strerror(errno));
			failures++;
		}
	}
	return failures;
}

/* Reset ringbuf_rl_map: one percpu update whose every slot is
 * the zero og_rl_state {last_refill_ns=0, tokens=0, pad=0}.
 * Returns 0 on success, 1 on failure. */
static int og_reset_ringbuf_rl_fd(int fd)
{
	int ncpus = libbpf_num_possible_cpus();
	struct og_rl_state zero_state;
	struct og_rl_state *vals;
	__u32 k = 0;
	int i;

	if (ncpus <= 0) {
		fprintf(stderr, "og_loader: cannot determine CPU count\n");
		return 1;
	}
	vals = calloc((size_t)ncpus, sizeof(*vals));
	if (!vals) {
		fprintf(stderr, "og_loader: out of memory\n");
		return 1;
	}
	memset(&zero_state, 0, sizeof(zero_state));
	for (i = 0; i < ncpus; i++)
		vals[i] = zero_state;
	if (bpf_map_update_elem(fd, &k, vals, 0) != 0) {
		fprintf(stderr,
				"og_loader: cannot reset ringbuf_rl_map: %s\n",
				strerror(errno));
		free(vals);
		return 1;
	}
	free(vals);
	return 0;
}

static int og_cmd_clear_flows(int argc, char **argv)
{
	const char *pin_dir;
	int fd;
	int any_opened = 0;
	int failures = 0;

	if (argc != 3) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = argv[2];

	/*
	 * Each known map is cleared only when its pin opens; missing
	 * pins are skipped silently so vanilla-only and Phase 2
	 * deployments both work (Phase 2 has no metrics_map pin and
	 * vanilla has no og_* pins). Only when no known pin opens at
	 * all is this an error.
	 */
	fd = og_open_pinned_quiet(pin_dir, "flow_table");
	if (fd >= 0) {
		any_opened = 1;
		failures += og_clear_hash16_fd(fd, "flow_table");
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "suspect_flow_map");
	if (fd >= 0) {
		any_opened = 1;
		failures += og_clear_hash16_fd(fd, "suspect_flow_map");
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "lan_reply_map");
	if (fd >= 0) {
		any_opened = 1;
		failures += og_clear_hash16_fd(fd, "lan_reply_map");
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "admission_cms");
	if (fd >= 0) {
		any_opened = 1;
		failures += og_zero_admission_cms_fd(fd);
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "metrics_map");
	if (fd >= 0) {
		any_opened = 1;
		failures += og_zero_percpu_fd(fd, og_percpu_stride(),
					     "metrics_map");
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "og_metrics_map");
	if (fd >= 0) {
		any_opened = 1;
		failures += og_zero_percpu_fd(fd, og_og_percpu_stride(),
					     "og_metrics_map");
		close(fd);
	}

	if (!any_opened) {
		fprintf(stderr,
			"og_loader: no known flow/metrics pins under '%s'\n",
			pin_dir);
		return 1;
	}
	return failures != 0 ? 1 : 0;
}

/*
 * og-clear-state (Phase 3): explicit full reset with a JSON summary.
 * Legacy clear-flows is unchanged and intentionally overlaps: it
 * already best-effort clears flow_table/suspect_flow_map/
 * lan_reply_map, zeroes admission_cms and both metrics maps when
 * their pins open. og-clear-state is the explicit full reset on
 * top of that: it reports per-map deleted counts (null when the
 * pin is absent), zeroes admission_cms and og_metrics_map
 * (booleans, false when the pin is absent or the zero failed),
 * and additionally resets ringbuf_rl_map on every CPU. Each map
 * is attempted only when its pin opens, so vanilla-only pin sets
 * are unaffected. rc is 1 when any attempted map fails.
 */
static int og_cmd_clear_state(int argc, char **argv)
{
	const char *pin_dir;
	long long flow_deleted = 0;
	long long suspect_deleted = 0;
	long long lan_deleted = 0;
	int flow_present = 0;
	int suspect_present = 0;
	int lan_present = 0;
	int cms_zeroed = 0;
	int metrics_zeroed = 0;
	int rl_reset = 0;
	int failures = 0;
	int fd;
	int r;

	if (argc != 3) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = argv[2];

	fd = og_open_pinned_quiet(pin_dir, "flow_table");
	if (fd >= 0) {
		flow_present = 1;
		failures += og_clear_hash16_fd_counted(fd, "flow_table",
											   &flow_deleted);
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "suspect_flow_map");
	if (fd >= 0) {
		suspect_present = 1;
		failures += og_clear_hash16_fd_counted(fd, "suspect_flow_map",
											   &suspect_deleted);
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "lan_reply_map");
	if (fd >= 0) {
		lan_present = 1;
		failures += og_clear_hash16_fd_counted(fd, "lan_reply_map",
											   &lan_deleted);
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "admission_cms");
	if (fd >= 0) {
		r = og_zero_admission_cms_fd(fd);
		failures += r;
		cms_zeroed = (r == 0);
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "og_metrics_map");
	if (fd >= 0) {
		/* One all-zero percpu update sized num_cpus *
		 * sizeof(struct og_metrics), as clear-flows does. */
		r = og_zero_percpu_fd(fd, sizeof(struct og_metrics),
							  "og_metrics_map");
		failures += r;
		metrics_zeroed = (r == 0);
		close(fd);
	}
	fd = og_open_pinned_quiet(pin_dir, "ringbuf_rl_map");
	if (fd >= 0) {
		r = og_reset_ringbuf_rl_fd(fd);
		failures += r;
		rl_reset = (r == 0);
		close(fd);
	}

	printf("{\"cleared\": {\"flow_table\": ");
	if (flow_present)
		printf("%lld", flow_deleted);
	else
		printf("null");
	printf(", \"suspect_flow_map\": ");
	if (suspect_present)
		printf("%lld", suspect_deleted);
	else
		printf("null");
	printf(", \"lan_reply_map\": ");
	if (lan_present)
		printf("%lld", lan_deleted);
	else
		printf("null");
	printf(", \"admission_cms_zeroed\": %s", cms_zeroed ? "true" : "false");
	printf(", \"og_metrics_zeroed\": %s", metrics_zeroed ? "true" : "false");
	printf(", \"ringbuf_rl_reset\": %s}}", rl_reset ? "true" : "false");
	printf("\n");
	return failures != 0 ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* og-rotate-cms (Phase 4.5A)                                         */
/* ------------------------------------------------------------------ */

/* Flip the admission CMS to the other bank: zero every bucket of
 * the currently inactive bank first, then publish the new bank
 * index with a single og_config_map[0] update. In-flight packets
 * keep using the old bank until the flip lands; the just-zeroed
 * bank is therefore clean when it becomes active. On any zero
 * failure the config is left untouched and the command exits 1
 * without printing the JSON summary. */
static int og_cmd_og_rotate_cms(int argc, char **argv)
{
	const char *pin_dir;
	int cms_fd;
	int cfg_fd;
	__u32 k = 0;
	struct og_rt_config cfg;
	__u32 old_bank;
	__u32 new_bank;
	__u32 bank_size = (__u32)(OG_CMS_ROWS * OG_CMS_BUCKETS);
	__u32 start;
	__u32 idx;
	__u32 zero_val = 0;
	__u32 cleared = 0;
	int failures = 0;

	if (argc != 3) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = argv[2];

	cms_fd = og_open_pinned(pin_dir, "admission_cms");
	if (cms_fd < 0)
		return 1;
	cfg_fd = og_open_pinned(pin_dir, "og_config_map");
	if (cfg_fd < 0) {
		close(cms_fd);
		return 1;
	}

	if (bpf_map_lookup_elem(cfg_fd, &k, &cfg) != 0) {
		fprintf(stderr,
			"og_loader: cannot read og_config_map: %s\n",
			strerror(errno));
		close(cms_fd);
		close(cfg_fd);
		return 1;
	}

	old_bank = cfg.cms_bank_idx & 1U;
	new_bank = 1U - old_bank;
	start = new_bank * bank_size;
	for (idx = start; idx < start + bank_size; idx++) {
		if (bpf_map_update_elem(cms_fd, &idx, &zero_val, 0) == 0) {
			cleared++;
		} else {
			fprintf(stderr,
				"og_loader: cannot zero admission_cms[%u]: %s\n",
				(unsigned int)idx, strerror(errno));
			failures++;
		}
	}
	if (failures != 0) {
		fprintf(stderr,
			"og_loader: og-rotate-cms: %d bucket(s) failed to zero under '%s'; cms_bank_idx left at %u\n",
			failures, pin_dir, (unsigned int)old_bank);
		close(cms_fd);
		close(cfg_fd);
		return 1;
	}

	cfg.cms_bank_idx = new_bank;
	if (og_write_rt_config_fd(cfg_fd, &cfg) != 0) {
		close(cms_fd);
		close(cfg_fd);
		return 1;
	}

	printf("{\"old_cms_bank\": %u, \"new_cms_bank\": %u, \"cleared_buckets\": %u}\n",
	       (unsigned int)old_bank, (unsigned int)new_bank,
	       (unsigned int)cleared);
	close(cms_fd);
	close(cfg_fd);
	return 0;
}

/* ------------------------------------------------------------------ */
/* stats                                                              */
/* ------------------------------------------------------------------ */

/* Sum a percpu og_metrics map fd over all CPUs. */
static int og_read_og_metrics_sum(int fd, struct og_metrics *total)
{
	int ncpus = libbpf_num_possible_cpus();
	size_t stride = og_og_percpu_stride();
	size_t val_sz;
	unsigned char *vals;
	__u32 k = 0;
	int i;

	if (ncpus <= 0) {
		fprintf(stderr, "og_loader: cannot determine CPU count\n");
		return -1;
	}
	val_sz = stride * (size_t)ncpus;
	vals = calloc(1, val_sz);
	if (!vals) {
		fprintf(stderr, "og_loader: out of memory\n");
		return -1;
	}
	if (bpf_map_lookup_elem(fd, &k, vals) != 0) {
		fprintf(stderr, "og_loader: cannot read og_metrics_map: %s\n",
			strerror(errno));
		free(vals);
		return -1;
	}

	memset(total, 0, sizeof(*total));
	for (i = 0; i < ncpus; i++) {
		const struct og_metrics *m =
			(const struct og_metrics *)(vals + (size_t)i * stride);

		total->rx_pkts += m->rx_pkts;
		total->bypass_pkts += m->bypass_pkts;
		total->admission_syn_filtered += m->admission_syn_filtered;
		total->admission_admitted += m->admission_admitted;
		total->flow_creates += m->flow_creates;
		total->suspect_promotions += m->suspect_promotions;
		total->suspect_hits += m->suspect_hits;
		total->unique_flows_eval += m->unique_flows_eval;
		total->unique_flows_flagged += m->unique_flows_flagged;
		total->flow_flag_latched += m->flow_flag_latched;
		total->tier1_fast_pass += m->tier1_fast_pass;
		total->tier1_fast_drop += m->tier1_fast_drop;
		total->tier1_escalate_t2 += m->tier1_escalate_t2;
		total->tier2_execs += m->tier2_execs;
		total->tier2_pass += m->tier2_pass;
		total->tier2_drop += m->tier2_drop;
		total->tail_call_failures += m->tail_call_failures;
		total->ringbuf_emitted += m->ringbuf_emitted;
		total->ringbuf_cooldown_suppressed +=
			m->ringbuf_cooldown_suppressed;
		total->ringbuf_rate_limited += m->ringbuf_rate_limited;
		total->ringbuf_reserve_failed += m->ringbuf_reserve_failed;
		total->lan_reply_updates += m->lan_reply_updates;
		total->sub_threshold_pass += m->sub_threshold_pass;
		total->ipv4_frag_pkts += m->ipv4_frag_pkts;
		total->ipv4_frag_dropped += m->ipv4_frag_dropped;
		total->lan_reply_dropped_asym +=
			m->lan_reply_dropped_asym;
		/* Phase 7B v2 appended counters (A4). */
		total->ipv6_pkts += m->ipv6_pkts;
		total->vlan_pkts += m->vlan_pkts;
		total->syn_stateless_passed += m->syn_stateless_passed;
		total->unsolicited_ack_filtered +=
			m->unsolicited_ack_filtered;
		total->subnet_rl_dropped += m->subnet_rl_dropped;
		total->active_teardown_rst_injected +=
			m->active_teardown_rst_injected;
		total->soft_rl_throttled += m->soft_rl_throttled;
		total->fast_path_cache_hits += m->fast_path_cache_hits;
		total->probabilistic_audits += m->probabilistic_audits;
		total->quarantine_expired += m->quarantine_expired;
		total->egress_reply_updates += m->egress_reply_updates;
	}
	free(vals);
	return 0;
}

/* og-stats: exact og_metrics keys in contract order. */
static int og_print_og_stats(const char *pin_dir)
{
	struct og_metrics total;
	int fd = og_open_pinned(pin_dir, "og_metrics_map");

	if (fd < 0)
		return 1;
	if (og_read_og_metrics_sum(fd, &total) != 0) {
		close(fd);
		return 1;
	}
	close(fd);

	printf("{\"rx_pkts\":%llu,\"bypass_pkts\":%llu,\"admission_syn_filtered\":%llu,\"admission_admitted\":%llu,\"flow_creates\":%llu,\"suspect_promotions\":%llu,\"suspect_hits\":%llu,\"unique_flows_eval\":%llu,\"unique_flows_flagged\":%llu,\"flow_flag_latched\":%llu,\"tier1_fast_pass\":%llu,\"tier1_fast_drop\":%llu,\"tier1_escalate_t2\":%llu,\"tier2_execs\":%llu,\"tier2_pass\":%llu,\"tier2_drop\":%llu,\"tail_call_failures\":%llu,\"ringbuf_emitted\":%llu,\"ringbuf_cooldown_suppressed\":%llu,\"ringbuf_rate_limited\":%llu,\"ringbuf_reserve_failed\":%llu,\"lan_reply_updates\":%llu,\"sub_threshold_pass\":%llu,\"ipv4_frag_pkts\":%llu,\"ipv4_frag_dropped\":%llu,\"lan_reply_dropped_asym\":%llu,\"ipv6_pkts\":%llu,\"vlan_pkts\":%llu,\"syn_stateless_passed\":%llu,\"unsolicited_ack_filtered\":%llu,\"subnet_rl_dropped\":%llu,\"active_teardown_rst_injected\":%llu,\"soft_rl_throttled\":%llu,\"fast_path_cache_hits\":%llu,\"probabilistic_audits\":%llu,\"quarantine_expired\":%llu,\"egress_reply_updates\":%llu}\n",
	       (unsigned long long)total.rx_pkts,
	       (unsigned long long)total.bypass_pkts,
	       (unsigned long long)total.admission_syn_filtered,
	       (unsigned long long)total.admission_admitted,
	       (unsigned long long)total.flow_creates,
	       (unsigned long long)total.suspect_promotions,
	       (unsigned long long)total.suspect_hits,
	       (unsigned long long)total.unique_flows_eval,
	       (unsigned long long)total.unique_flows_flagged,
	       (unsigned long long)total.flow_flag_latched,
	       (unsigned long long)total.tier1_fast_pass,
	       (unsigned long long)total.tier1_fast_drop,
	       (unsigned long long)total.tier1_escalate_t2,
	       (unsigned long long)total.tier2_execs,
	       (unsigned long long)total.tier2_pass,
	       (unsigned long long)total.tier2_drop,
	       (unsigned long long)total.tail_call_failures,
	       (unsigned long long)total.ringbuf_emitted,
	       (unsigned long long)total.ringbuf_cooldown_suppressed,
	       (unsigned long long)total.ringbuf_rate_limited,
	       (unsigned long long)total.ringbuf_reserve_failed,
	       (unsigned long long)total.lan_reply_updates,
	       (unsigned long long)total.sub_threshold_pass,
	       (unsigned long long)total.ipv4_frag_pkts,
	       (unsigned long long)total.ipv4_frag_dropped,
	       (unsigned long long)total.lan_reply_dropped_asym,
	       (unsigned long long)total.ipv6_pkts,
	       (unsigned long long)total.vlan_pkts,
	       (unsigned long long)total.syn_stateless_passed,
	       (unsigned long long)total.unsolicited_ack_filtered,
	       (unsigned long long)total.subnet_rl_dropped,
	       (unsigned long long)total.active_teardown_rst_injected,
	       (unsigned long long)total.soft_rl_throttled,
	       (unsigned long long)total.fast_path_cache_hits,
	       (unsigned long long)total.probabilistic_audits,
	       (unsigned long long)total.quarantine_expired,
	       (unsigned long long)total.egress_reply_updates);
	return 0;
}

static int og_cmd_og_stats(int argc, char **argv)
{
	if (argc != 3) {
		og_usage(argv[0]);
		return 2;
	}
	return og_print_og_stats(argv[2]);
}

static int og_cmd_stats(int argc, char **argv)
{
	const char *pin_dir;
	int metrics_fd;
	int ncpus;
	size_t stride;
	size_t val_sz;
	unsigned char *vals;
	__u32 k = 0;
	struct xdp_metrics total;
	int i;

	if (argc != 3) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = argv[2];

	/* Auto-detect: a Phase 2 deployment pins og_metrics_map and
	 * gets the og-stats JSON; vanilla-only pins fall through. If
	 * BOTH metrics pins exist the pin_dir is ambiguous: refuse
	 * instead of silently preferring one stack. */
	{
		int og_fd = og_open_pinned_quiet(pin_dir, "og_metrics_map");
		int vanilla_fd =
			og_open_pinned_quiet(pin_dir, "metrics_map");

		if (og_fd >= 0 && vanilla_fd >= 0) {
			fprintf(stderr,
				"og_loader: both metrics_map and og_metrics_map pins exist under '%s' (ambiguous pin_dir): use og-stats for OG metrics or detach one stack\n",
				pin_dir);
			close(og_fd);
			close(vanilla_fd);
			return 1;
		}
		if (vanilla_fd >= 0)
			close(vanilla_fd);
		if (og_fd >= 0) {
			close(og_fd);
			return og_print_og_stats(pin_dir);
		}
	}

	metrics_fd = og_open_pinned(pin_dir, "metrics_map");
	if (metrics_fd < 0)
		return 1;

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "og_loader: cannot determine CPU count\n");
		close(metrics_fd);
		return 1;
	}
	stride = og_percpu_stride();
	val_sz = stride * (size_t)ncpus;
	vals = calloc(1, val_sz);
	if (!vals) {
		fprintf(stderr, "og_loader: out of memory\n");
		close(metrics_fd);
		return 1;
	}

	if (bpf_map_lookup_elem(metrics_fd, &k, vals) != 0) {
		fprintf(stderr, "og_loader: cannot read metrics_map: %s\n",
			strerror(errno));
		free(vals);
		close(metrics_fd);
		return 1;
	}

	memset(&total, 0, sizeof(total));
	for (i = 0; i < ncpus; i++) {
		const struct xdp_metrics *cpu_met =
			(const struct xdp_metrics *)(vals + (size_t)i * stride);

		total.rx_pkts += cpu_met->rx_pkts;
		total.pass_pkts += cpu_met->pass_pkts;
		total.drop_pkts += cpu_met->drop_pkts;
		total.flow_creates += cpu_met->flow_creates;
		total.flow_evals += cpu_met->flow_evals;
		total.bypass_pkts += cpu_met->bypass_pkts;
		total.unique_flows_eval += cpu_met->unique_flows_eval;
		total.unique_flows_flagged += cpu_met->unique_flows_flagged;
		total.flow_flag_latched += cpu_met->flow_flag_latched;
	}

	printf("{\"rx_pkts\":%llu,\"pass_pkts\":%llu,\"drop_pkts\":%llu,\"flow_creates\":%llu,\"flow_evals\":%llu,\"bypass_pkts\":%llu,\"unique_flows_eval\":%llu,\"unique_flows_flagged\":%llu,\"flow_flag_latched\":%llu}\n",
	       (unsigned long long)total.rx_pkts,
	       (unsigned long long)total.pass_pkts,
	       (unsigned long long)total.drop_pkts,
	       (unsigned long long)total.flow_creates,
	       (unsigned long long)total.flow_evals,
	       (unsigned long long)total.bypass_pkts,
	       (unsigned long long)total.unique_flows_eval,
	       (unsigned long long)total.unique_flows_flagged,
	       (unsigned long long)total.flow_flag_latched);

	free(vals);
	close(metrics_fd);
	return 0;
}

/* ------------------------------------------------------------------ */
/* dump-flows                                                         */
/* ------------------------------------------------------------------ */

/* Collect every key of a 16-byte-key hash map before any lookup,
 * so iteration is never mutated underneath the reader. Returns 0
 * on success (*keys_out may be NULL when the map is empty). */
static int og_collect_flow_keys(int fd, struct og_flow_key **keys_out,
				size_t *n_out)
{
	struct og_flow_key *keys = NULL;
	struct og_flow_key cur;
	struct og_flow_key nxt;
	size_t nkeys = 0;
	size_t cap = 0;
	int have_cur = 0;

	for (;;) {
		int r = bpf_map_get_next_key(fd,
					     have_cur ? (void *)&cur : NULL,
					     &nxt);
		if (r != 0)
			break;
		if (nkeys == cap) {
			size_t new_cap = cap == 0 ? 64 : cap * 2;
			struct og_flow_key *grown =
				realloc(keys, new_cap * sizeof(*keys));

			if (!grown) {
				fprintf(stderr, "og_loader: out of memory\n");
				free(keys);
				return -1;
			}
			keys = grown;
			cap = new_cap;
		}
		keys[nkeys++] = nxt;
		cur = nxt;
		have_cur = 1;
	}

	*keys_out = keys;
	*n_out = nkeys;
	return 0;
}

/* Phase 1 vanilla dump: original header prefix unchanged, with
 * ever_evaluated and ever_flagged appended at the end. */
static int og_dump_vanilla(const char *pin_dir, const char *out_path)
{
	int flow_fd;
	FILE *out;
	struct flow_key cur;
	struct flow_key nxt;
	int have_cur = 0;
	int lookup_failures = 0;

	flow_fd = og_open_pinned(pin_dir, "flow_table");
	if (flow_fd < 0)
		return 1;

	out = fopen(out_path, "w");
	if (!out) {
		fprintf(stderr, "og_loader: cannot open flows output '%s': %s\n",
			out_path, strerror(errno));
		close(flow_fd);
		return 1;
	}

	fprintf(out,
		"src_ip,dst_ip,src_port,dst_port,proto,pkt_count,byte_count,mean_pkt_len,min_pkt_len,max_pkt_len,duration_us,mean_iat_us,min_iat_us,max_iat_us,syn_cnt,psh_cnt,ack_cnt,verdict,eval_count,ever_evaluated,ever_flagged\n");

	for (;;) {
		int r = bpf_map_get_next_key(flow_fd,
					     have_cur ? (void *)&cur : NULL,
					     &nxt);
		struct flow_state st;
		__s64 feat[12];
		char src_ip[64];
		char dst_ip[64];

		if (r != 0)
			break;
		cur = nxt;
		have_cur = 1;

		if (bpf_map_lookup_elem(flow_fd, &cur, &st) != 0) {
			lookup_failures++;
			continue;
		}

		og_compute_features(&st, feat);
		og_format_ip_be32(cur.src_ip, src_ip, sizeof(src_ip));
		og_format_ip_be32(cur.dst_ip, dst_ip, sizeof(dst_ip));

		fprintf(out,
			"%s,%s,%u,%u,%u,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%u,%u,%u,%u\n",
			src_ip, dst_ip,
			(unsigned int)cur.src_port,
			(unsigned int)cur.dst_port,
			(unsigned int)cur.proto,
			(long long)feat[OG_FEATURE_PKT_COUNT],
			(long long)feat[OG_FEATURE_BYTE_COUNT],
			(long long)feat[OG_FEATURE_MEAN_PKT_LEN],
			(long long)feat[OG_FEATURE_MIN_PKT_LEN],
			(long long)feat[OG_FEATURE_MAX_PKT_LEN],
			(long long)feat[OG_FEATURE_DURATION_US],
			(long long)feat[OG_FEATURE_MEAN_IAT_US],
			(long long)feat[OG_FEATURE_MIN_IAT_US],
			(long long)feat[OG_FEATURE_MAX_IAT_US],
			(long long)feat[OG_FEATURE_SYN_CNT],
			(long long)feat[OG_FEATURE_PSH_CNT],
			(long long)feat[OG_FEATURE_ACK_CNT],
			(unsigned int)st.verdict,
			(unsigned int)st.eval_count,
			(unsigned int)st.ever_evaluated,
			(unsigned int)st.ever_flagged);
	}

	if (lookup_failures > 0)
		fprintf(stderr,
			"og_loader: warning: %d flow_table lookup(s) failed for collected keys under '%s'\n",
			lookup_failures, pin_dir);

	if (fclose(out) != 0) {
		fprintf(stderr, "og_loader: cannot finish flows output '%s': %s\n",
			out_path, strerror(errno));
		close(flow_fd);
		return 1;
	}
	close(flow_fd);
	return lookup_failures > 0 ? 1 : 0;
}

/* Phase 2 dumps, v2 key/columns (A4). kind: 0 = flow_table,
 * 1 = suspect_flow_map, 2 = lan_reply_map. Flow/suspect rows print
 * the v2 canonical key (family 4/6, proto, src/dst endpoints),
 * keep every legacy column (cumulative counters; verdict column
 * is ever_flagged), and append the v2 flow fields (epoch_id,
 * win_*, ewma_*, handshake_rtt_us, quarantine_until_ns,
 * teardown_rst_sent, action_taken, fast_pass_cached_epoch,
 * win_srv_pkts/win_srv_bytes from egress_reply_map minus
 * base_srv_*). Legacy srv columns come from lan_reply_map when
 * bidir == 1 (pre-v2 compat), else from egress_reply_map. */
static int og_dump_og_table(const char *pin_dir, const char *out_path,
			    int kind)
{
	const char *map_name = kind == 0 ? "flow_table" :
			       (kind == 1 ? "suspect_flow_map" :
					    "lan_reply_map");
	struct og_flow_key *keys = NULL;
	size_t nkeys = 0;
	size_t i;
	int table_fd;
	int config_fd = -1;
	int lan_fd = -1;
	int egress_fd = -1;
	int lookup_failures = 0;
	__u32 bidir = 0;
	FILE *out;

	table_fd = og_open_pinned(pin_dir, map_name);
	if (table_fd < 0)
		return 1;

	if (kind != 2) {
		__u32 k0 = 0;
		struct og_rt_config cfg;

		config_fd = og_open_pinned_quiet(pin_dir, "og_config_map");
		if (config_fd >= 0 &&
		    bpf_map_lookup_elem(config_fd, &k0, &cfg) == 0)
			bidir = cfg.bidirectional_mode;
		if (bidir == 1)
			lan_fd = og_open_pinned_quiet(pin_dir, "lan_reply_map");
		/* v2: egress replies (TC-written) feed the srv/window
		 * columns regardless of the legacy bidir flag; an
		 * absent pin or entry means zero server features. */
		egress_fd = og_open_pinned_quiet(pin_dir, "egress_reply_map");
	}

	if (og_collect_flow_keys(table_fd, &keys, &nkeys) != 0) {
		close(table_fd);
		if (config_fd >= 0)
			close(config_fd);
		if (lan_fd >= 0)
			close(lan_fd);
		if (egress_fd >= 0)
			close(egress_fd);
		return 1;
	}

	out = fopen(out_path, "w");
	if (!out) {
		fprintf(stderr, "og_loader: cannot open flows output '%s': %s\n",
			out_path, strerror(errno));
		free(keys);
		close(table_fd);
		if (config_fd >= 0)
			close(config_fd);
		if (lan_fd >= 0)
			close(lan_fd);
		if (egress_fd >= 0)
			close(egress_fd);
		return 1;
	}

	if (kind == 2) {
		fprintf(out,
			"family,proto,src_ip,src_port,dst_ip,dst_port,src,dst,srv_pkts,srv_bytes,srv_ack_seen,srv_rst_seen\n");
		for (i = 0; i < nkeys; i++) {
			struct og_lan_reply_state ls;
			char src_ip[64];
			char dst_ip[64];
			char src_ep[128];
			char dst_ep[128];

			if (bpf_map_lookup_elem(table_fd, &keys[i], &ls) != 0) {
				lookup_failures++;
				continue;
			}
			og_format_flow_ip(keys[i].src_ip, keys[i].family,
					  src_ip, sizeof(src_ip));
			og_format_flow_ip(keys[i].dst_ip, keys[i].family,
					  dst_ip, sizeof(dst_ip));
			snprintf(src_ep, sizeof(src_ep), "%s:%u", src_ip,
				 (unsigned int)ntohs(keys[i].src_port));
			snprintf(dst_ep, sizeof(dst_ep), "%s:%u", dst_ip,
				 (unsigned int)ntohs(keys[i].dst_port));
			fprintf(out, "%u,%u,%s,%u,%s,%u,%s,%s,%llu,%llu,%u,%u\n",
				og_flow_family_print(keys[i].family),
				(unsigned int)keys[i].proto,
				src_ip,
				(unsigned int)ntohs(keys[i].src_port),
				dst_ip,
				(unsigned int)ntohs(keys[i].dst_port),
				src_ep, dst_ep,
				(unsigned long long)ls.srv_pkts,
				(unsigned long long)ls.srv_bytes,
				(unsigned int)ls.srv_ack_seen,
				(unsigned int)ls.srv_rst_seen);
		}
	} else {
		fprintf(out,
			"family,proto,src_ip,src_port,dst_ip,dst_port,src,dst,expert_id,model_gen_id,tier_state,ever_evaluated,ever_flagged,pkt_count,byte_count,mean_pkt_len,min_pkt_len,max_pkt_len,duration_us,mean_iat_us,min_iat_us,max_iat_us,syn_cnt,psh_cnt,ack_cnt,fin_cnt,rst_cnt,small_pkt_cnt,pkt_len_span,iat_span_us,srv_pkts,srv_bytes,asym_ratio_x100,verdict,eval_count,epoch_id,win_pkts,win_bytes,ewma_pkt_len,ewma_iat_us,handshake_rtt_us,quarantine_until_ns,teardown_rst_sent,action_taken,fast_pass_cached_epoch,win_srv_pkts,win_srv_bytes\n");
		for (i = 0; i < nkeys; i++) {
			struct og_flow_state st;
			struct og_lan_reply_state lan_val;
			struct og_egress_reply egress_val;
			const struct og_lan_reply_state *lan_ptr = NULL;
			const struct og_egress_reply *egress_ptr = NULL;
			__s64 feat[18];
			__u64 mean_pkt_len = 0;
			__u64 duration_us = 0;
			__u64 mean_iat_us = 0;
			__u64 pkt_len_span = 0;
			__u64 iat_span_us = 0;
			__u64 srv_pkts_cum = 0;
			__u64 srv_bytes_cum = 0;
			__u64 asym_ratio_x100 = 0;
			char src_ip[64];
			char dst_ip[64];
			char src_ep[128];
			char dst_ep[128];

			memset(&st, 0, sizeof(st));
			if (bpf_map_lookup_elem(table_fd, &keys[i], &st) != 0) {
				lookup_failures++;
				continue;
			}

			/* lan_reply_map is keyed by the canonical
			 * client->victim key, which is exactly this
			 * dump row's key: look it up directly. */
			if (bidir == 1 && lan_fd >= 0) {
				if (bpf_map_lookup_elem(lan_fd, &keys[i],
							&lan_val) == 0)
					lan_ptr = &lan_val;
			}
			/* v2: egress_reply_map (TC-written) under the same
			 * canonical key. og_compute_features18 derives
			 * win_srv_* as srv_* - base_srv_* clamped >= 0
			 * (absent pin/entry -> 0). */
			if (egress_fd >= 0) {
				if (bpf_map_lookup_elem(egress_fd, &keys[i],
							&egress_val) == 0)
					egress_ptr = &egress_val;
			}
			og_compute_features18(&st, egress_ptr,
					      egress_ptr ? 1 : 0, feat);
			/* Legacy cumulative columns from the still-maintained
			 * legacy counters (v2 features are window-based).
			 * srv columns fall back to cumulative egress totals
			 * when no LAN reply entry was found. */
			if (st.pkt_count > 0) {
				mean_pkt_len = st.byte_count / st.pkt_count;
				if (st.max_pkt_len >= st.min_pkt_len)
					pkt_len_span =
						st.max_pkt_len - st.min_pkt_len;
			}
			if (st.last_ts_ns >= st.first_ts_ns)
				duration_us = (st.last_ts_ns - st.first_ts_ns) / 1000;
			if (st.pkt_count > 1) {
				mean_iat_us = st.sum_iat_us / (st.pkt_count - 1);
				if (st.max_iat_us >= st.min_iat_us)
					iat_span_us = st.max_iat_us - st.min_iat_us;
			}
			if (lan_ptr) {
				srv_pkts_cum = lan_ptr->srv_pkts;
				srv_bytes_cum = lan_ptr->srv_bytes;
			} else if (egress_ptr) {
				srv_pkts_cum = egress_ptr->srv_pkts;
				srv_bytes_cum = egress_ptr->srv_bytes;
			}
			if (lan_ptr || egress_ptr)
				asym_ratio_x100 = (st.pkt_count * 100ULL) /
						      (srv_pkts_cum + 1ULL);
			og_format_flow_ip(keys[i].src_ip, keys[i].family,
					  src_ip, sizeof(src_ip));
			og_format_flow_ip(keys[i].dst_ip, keys[i].family,
					  dst_ip, sizeof(dst_ip));
			snprintf(src_ep, sizeof(src_ep), "%s:%u", src_ip,
				 (unsigned int)ntohs(keys[i].src_port));
			snprintf(dst_ep, sizeof(dst_ep), "%s:%u", dst_ip,
				 (unsigned int)ntohs(keys[i].dst_port));

			fprintf(out,
				"%u,%u,%s,%u,%s,%u,%s,%s,%u,%u,%u,%u,%u,%llu,%llu,%llu,%lld,%lld,%llu,%llu,%lld,%lld,%lld,%lld,%lld,%llu,%llu,%lld,%llu,%llu,%lld,%lld,%lld,%u,%u,%u,%llu,%llu,%llu,%llu,%llu,%llu,%u,%u,%u,%lld,%lld\n",
				og_flow_family_print(keys[i].family),
				(unsigned int)keys[i].proto,
				src_ip,
				(unsigned int)ntohs(keys[i].src_port),
				dst_ip,
				(unsigned int)ntohs(keys[i].dst_port),
				src_ep, dst_ep,
				(unsigned int)st.expert_id,
				(unsigned int)st.model_gen_id,
				(unsigned int)st.tier_state,
				(unsigned int)st.ever_evaluated,
				(unsigned int)st.ever_flagged,
				(unsigned long long)st.pkt_count,
				(unsigned long long)st.byte_count,
				(unsigned long long)mean_pkt_len,
				(long long)st.min_pkt_len,
				(long long)st.max_pkt_len,
				(unsigned long long)duration_us,
				(unsigned long long)mean_iat_us,
				(long long)st.min_iat_us,
				(long long)st.max_iat_us,
				(long long)st.syn_cnt,
				(long long)st.psh_cnt,
				(long long)st.ack_cnt,
				(unsigned long long)st.fin_cnt,
				(unsigned long long)st.rst_cnt,
				(long long)st.small_pkt_cnt,
				(unsigned long long)pkt_len_span,
				(unsigned long long)iat_span_us,
				(long long)srv_pkts_cum,
				(long long)srv_bytes_cum,
				(long long)asym_ratio_x100,
				(unsigned int)st.ever_flagged,
				(unsigned int)st.eval_count,
				(unsigned int)st.epoch_id,
				(unsigned long long)st.win_pkts,
				(unsigned long long)st.win_bytes,
				(unsigned long long)st.ewma_pkt_len,
				(unsigned long long)st.ewma_iat_us,
				(unsigned long long)st.handshake_rtt_us,
				(unsigned long long)st.quarantine_until_ns,
				(unsigned int)st.teardown_rst_sent,
				(unsigned int)st.action_taken,
				(unsigned int)st.fast_pass_cached_epoch,
				(long long)feat[OG18_WIN_SRV_PKTS],
				(long long)feat[OG18_WIN_SRV_BYTES]);
		}
	}

	free(keys);
	if (lookup_failures > 0)
		fprintf(stderr,
			"og_loader: warning: %d %s lookup(s) failed for collected keys under '%s'\n",
			lookup_failures, map_name, pin_dir);
	if (fclose(out) != 0) {
		fprintf(stderr, "og_loader: cannot finish flows output '%s': %s\n",
			out_path, strerror(errno));
		close(table_fd);
		if (config_fd >= 0)
			close(config_fd);
		if (lan_fd >= 0)
			close(lan_fd);
		if (egress_fd >= 0)
			close(egress_fd);
		return 1;
	}
	close(table_fd);
	if (config_fd >= 0)
		close(config_fd);
	if (lan_fd >= 0)
		close(lan_fd);
	if (egress_fd >= 0)
		close(egress_fd);
	return lookup_failures > 0 ? 1 : 0;
}

/*
 * Phase 3 combined dump (--table combined): union of flow_table
 * and suspect_flow_map rows, deduplicated by og_flow_key byte
 * equality (memcmp over the 16-byte struct). On a duplicate key
 * the suspect row wins, as it holds the live escalated state.
 * Header and feature computation match the flow/suspect tables,
 * including the lan_reply_map lookup by the row key when the
 * pinned og_config_map says bidir == 1. A map whose pin does not
 * open contributes no rows; both absent is an error. Lookup
 * failures are counted per source map, warned after writing,
 * and make the command return 1 (as in the single-table dumps).
 */
static int og_dump_og_combined(const char *pin_dir, const char *out_path)
{
	struct og_flow_key *flow_keys = NULL;
	struct og_flow_key *suspect_keys = NULL;
	struct og_flow_key *keys = NULL;
	unsigned char *from_suspect = NULL;
	size_t n_flow = 0;
	size_t n_suspect = 0;
	size_t nkeys = 0;
	size_t total = 0;
	size_t i;
	size_t j;
	int flow_fd = -1;
	int suspect_fd = -1;
	int config_fd = -1;
	int lan_fd = -1;
	int egress_fd = -1;
	__u32 bidir = 0;
	int flow_lookup_failures = 0;
	int suspect_lookup_failures = 0;
	int retcode = 0;
	FILE *out = NULL;

	flow_fd = og_open_pinned_quiet(pin_dir, "flow_table");
	suspect_fd = og_open_pinned_quiet(pin_dir, "suspect_flow_map");
	if (flow_fd < 0 && suspect_fd < 0) {
		fprintf(stderr,
				"og_loader: cannot open pinned flow_table or suspect_flow_map under '%s'\n",
				pin_dir);
		return 1;
	}

	config_fd = og_open_pinned_quiet(pin_dir, "og_config_map");
	if (config_fd >= 0) {
		__u32 k0 = 0;
		struct og_rt_config cfg;

		if (bpf_map_lookup_elem(config_fd, &k0, &cfg) == 0)
			bidir = cfg.bidirectional_mode;
	}
	if (bidir == 1)
		lan_fd = og_open_pinned_quiet(pin_dir, "lan_reply_map");
	/* v2: see og_dump_og_table (egress pin is best-effort). */
	egress_fd = og_open_pinned_quiet(pin_dir, "egress_reply_map");

	if (flow_fd >= 0 &&
		og_collect_flow_keys(flow_fd, &flow_keys, &n_flow) != 0) {
		retcode = 1;
		goto out;
	}
	if (suspect_fd >= 0 &&
		og_collect_flow_keys(suspect_fd, &suspect_keys,
							 &n_suspect) != 0) {
		retcode = 1;
		goto out;
	}

	total = n_flow + n_suspect;
	if (total > 0) {
		keys = calloc(total, sizeof(*keys));
		from_suspect = calloc(total, sizeof(*from_suspect));
		if (!keys || !from_suspect) {
			fprintf(stderr, "og_loader: out of memory\n");
			retcode = 1;
			goto out;
		}
	}
	for (i = 0; i < n_flow; i++) {
		keys[nkeys] = flow_keys[i];
		from_suspect[nkeys] = 0;
		nkeys++;
	}
	for (i = 0; i < n_suspect; i++) {
		int found = 0;

		for (j = 0; j < nkeys; j++) {
			if (memcmp(&keys[j], &suspect_keys[i],
					   sizeof(struct og_flow_key)) == 0) {
				from_suspect[j] = 1;
				found = 1;
				break;
			}
		}
		if (!found) {
			keys[nkeys] = suspect_keys[i];
			from_suspect[nkeys] = 1;
			nkeys++;
		}
	}

	out = fopen(out_path, "w");
	if (!out) {
		fprintf(stderr, "og_loader: cannot open flows output '%s': %s\n",
				out_path, strerror(errno));
		retcode = 1;
		goto out;
	}

	fprintf(out,
			"family,proto,src_ip,src_port,dst_ip,dst_port,src,dst,expert_id,model_gen_id,tier_state,ever_evaluated,ever_flagged,pkt_count,byte_count,mean_pkt_len,min_pkt_len,max_pkt_len,duration_us,mean_iat_us,min_iat_us,max_iat_us,syn_cnt,psh_cnt,ack_cnt,fin_cnt,rst_cnt,small_pkt_cnt,pkt_len_span,iat_span_us,srv_pkts,srv_bytes,asym_ratio_x100,verdict,eval_count,epoch_id,win_pkts,win_bytes,ewma_pkt_len,ewma_iat_us,handshake_rtt_us,quarantine_until_ns,teardown_rst_sent,action_taken,fast_pass_cached_epoch,win_srv_pkts,win_srv_bytes\n");
	for (i = 0; i < nkeys; i++) {
		struct og_flow_state st;
		struct og_lan_reply_state lan_val;
		struct og_egress_reply egress_val;
		const struct og_lan_reply_state *lan_ptr = NULL;
		const struct og_egress_reply *egress_ptr = NULL;
		__s64 feat[18];
		__u64 mean_pkt_len = 0;
		__u64 duration_us = 0;
		__u64 mean_iat_us = 0;
		__u64 pkt_len_span = 0;
		__u64 iat_span_us = 0;
		__u64 srv_pkts_cum = 0;
		__u64 srv_bytes_cum = 0;
		__u64 asym_ratio_x100 = 0;
		char src_ip[64];
		char dst_ip[64];
		char src_ep[128];
		char dst_ep[128];
		int table_fd = from_suspect[i] ? suspect_fd : flow_fd;

		memset(&st, 0, sizeof(st));
		if (bpf_map_lookup_elem(table_fd, &keys[i], &st) != 0) {
			if (from_suspect[i])
				suspect_lookup_failures++;
			else
				flow_lookup_failures++;
			continue;
		}

		/* lan_reply_map is keyed by the canonical
		 * client->victim key, which is exactly this
		 * dump row's key: look it up directly (same
		 * as the flow/suspect dumps). */
		if (bidir == 1 && lan_fd >= 0) {
			if (bpf_map_lookup_elem(lan_fd, &keys[i],
									&lan_val) == 0)
				lan_ptr = &lan_val;
		}
		/* v2 egress lookup: see og_dump_og_table. */
		if (egress_fd >= 0) {
			if (bpf_map_lookup_elem(egress_fd, &keys[i],
									&egress_val) == 0)
				egress_ptr = &egress_val;
		}
		og_compute_features18(&st, egress_ptr,
				      egress_ptr ? 1 : 0, feat);
		/* Legacy cumulative columns: see og_dump_og_table. */
		if (st.pkt_count > 0) {
			mean_pkt_len = st.byte_count / st.pkt_count;
			if (st.max_pkt_len >= st.min_pkt_len)
				pkt_len_span =
					st.max_pkt_len - st.min_pkt_len;
		}
		if (st.last_ts_ns >= st.first_ts_ns)
			duration_us = (st.last_ts_ns - st.first_ts_ns) / 1000;
		if (st.pkt_count > 1) {
			mean_iat_us = st.sum_iat_us / (st.pkt_count - 1);
			if (st.max_iat_us >= st.min_iat_us)
				iat_span_us = st.max_iat_us - st.min_iat_us;
		}
		if (lan_ptr) {
			srv_pkts_cum = lan_ptr->srv_pkts;
			srv_bytes_cum = lan_ptr->srv_bytes;
		} else if (egress_ptr) {
			srv_pkts_cum = egress_ptr->srv_pkts;
			srv_bytes_cum = egress_ptr->srv_bytes;
		}
		if (lan_ptr || egress_ptr)
			asym_ratio_x100 = (st.pkt_count * 100ULL) /
					      (srv_pkts_cum + 1ULL);
		og_format_flow_ip(keys[i].src_ip, keys[i].family,
					  src_ip, sizeof(src_ip));
		og_format_flow_ip(keys[i].dst_ip, keys[i].family,
					  dst_ip, sizeof(dst_ip));
		snprintf(src_ep, sizeof(src_ep), "%s:%u", src_ip,
			 (unsigned int)ntohs(keys[i].src_port));
		snprintf(dst_ep, sizeof(dst_ep), "%s:%u", dst_ip,
			 (unsigned int)ntohs(keys[i].dst_port));

		fprintf(out,
				"%u,%u,%s,%u,%s,%u,%s,%s,%u,%u,%u,%u,%u,%llu,%llu,%llu,%lld,%lld,%llu,%llu,%lld,%lld,%lld,%lld,%lld,%llu,%llu,%lld,%llu,%llu,%lld,%lld,%lld,%u,%u,%u,%llu,%llu,%llu,%llu,%llu,%llu,%u,%u,%u,%lld,%lld\n",
				og_flow_family_print(keys[i].family),
				(unsigned int)keys[i].proto,
				src_ip,
				(unsigned int)ntohs(keys[i].src_port),
				dst_ip,
				(unsigned int)ntohs(keys[i].dst_port),
				src_ep, dst_ep,
				(unsigned int)st.expert_id,
				(unsigned int)st.model_gen_id,
				(unsigned int)st.tier_state,
				(unsigned int)st.ever_evaluated,
				(unsigned int)st.ever_flagged,
				(unsigned long long)st.pkt_count,
				(unsigned long long)st.byte_count,
				(unsigned long long)mean_pkt_len,
				(long long)st.min_pkt_len,
				(long long)st.max_pkt_len,
				(unsigned long long)duration_us,
				(unsigned long long)mean_iat_us,
				(long long)st.min_iat_us,
				(long long)st.max_iat_us,
				(long long)st.syn_cnt,
				(long long)st.psh_cnt,
				(long long)st.ack_cnt,
				(unsigned long long)st.fin_cnt,
				(unsigned long long)st.rst_cnt,
				(long long)st.small_pkt_cnt,
				(unsigned long long)pkt_len_span,
				(unsigned long long)iat_span_us,
				(long long)srv_pkts_cum,
				(long long)srv_bytes_cum,
				(long long)asym_ratio_x100,
				(unsigned int)st.ever_flagged,
				(unsigned int)st.eval_count,
				(unsigned int)st.epoch_id,
				(unsigned long long)st.win_pkts,
				(unsigned long long)st.win_bytes,
				(unsigned long long)st.ewma_pkt_len,
				(unsigned long long)st.ewma_iat_us,
				(unsigned long long)st.handshake_rtt_us,
				(unsigned long long)st.quarantine_until_ns,
				(unsigned int)st.teardown_rst_sent,
				(unsigned int)st.action_taken,
				(unsigned int)st.fast_pass_cached_epoch,
				(long long)feat[OG18_WIN_SRV_PKTS],
				(long long)feat[OG18_WIN_SRV_BYTES]);
	}

	if (flow_lookup_failures > 0)
		fprintf(stderr,
				"og_loader: warning: %d flow_table lookup(s) failed for collected keys under '%s'\n",
				flow_lookup_failures, pin_dir);
	if (suspect_lookup_failures > 0)
		fprintf(stderr,
				"og_loader: warning: %d suspect_flow_map lookup(s) failed for collected keys under '%s'\n",
				suspect_lookup_failures, pin_dir);

	if (fclose(out) != 0) {
		fprintf(stderr, "og_loader: cannot finish flows output '%s': %s\n",
				out_path, strerror(errno));
		out = NULL;
		retcode = 1;
		goto out;
	}
	out = NULL;
	if (flow_lookup_failures > 0 || suspect_lookup_failures > 0)
		retcode = 1;

out:
	free(keys);
	free(from_suspect);
	free(flow_keys);
	free(suspect_keys);
	if (out)
		fclose(out);
	if (flow_fd >= 0)
		close(flow_fd);
	if (suspect_fd >= 0)
		close(suspect_fd);
	if (config_fd >= 0)
		close(config_fd);
	if (lan_fd >= 0)
		close(lan_fd);
	if (egress_fd >= 0)
		close(egress_fd);
	return retcode;
}

/* Legacy dump-flows dispatch (no --table): choose the dump path
 * by the pinned flow_table value size (128 = vanilla layout,
 * 160 = pre-v2 OG layout,
 * 328 = v2 OG layout) so OG values are never read into the
 * 128-byte vanilla struct. Other sizes are an error. */
static int og_dump_legacy(const char *pin_dir, const char *out_path)
{
	struct bpf_map_info info;
	__u32 info_len = sizeof(info);
	int fd = og_open_pinned(pin_dir, "flow_table");

	if (fd < 0)
		return 1;
	memset(&info, 0, sizeof(info));
	if (bpf_map_get_info_by_fd(fd, &info, &info_len) != 0) {
		fprintf(stderr,
			"og_loader: cannot get info for pinned flow_table: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);

	if (info.value_size == 128)
		return og_dump_vanilla(pin_dir, out_path);
	if (info.value_size == 160 ||
	    info.value_size == sizeof(struct og_flow_state))
		return og_dump_og_table(pin_dir, out_path, 0);

	fprintf(stderr,
		"og_loader: pinned flow_table value_size %u is neither vanilla (128), OG (160), nor v2 OG (328)\n",
		(unsigned int)info.value_size);
	return 1;
}

static int og_cmd_dump_flows(int argc, char **argv)
{
	const char *positionals[4];
	const char *table = NULL;
	const char *out_opt = NULL;
	const char *pin_dir;
	const char *out_path;
	int npos = 0;
	int i;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--table") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			table = argv[++i];
		} else if (strcmp(argv[i], "--out") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			out_opt = argv[++i];
		} else if (strncmp(argv[i], "--", 2) == 0) {
			og_usage(argv[0]);
			return 2;
		} else {
			if (npos >= 4) {
				og_usage(argv[0]);
				return 2;
			}
			positionals[npos++] = argv[i];
		}
	}

	if (npos < 1 || (out_opt == NULL && npos < 2) ||
	    (out_opt != NULL && npos > 1) ||
	    (out_opt == NULL && npos > 2)) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = positionals[0];
	out_path = out_opt != NULL ? out_opt : positionals[1];

	if (table == NULL)
		return og_dump_legacy(pin_dir, out_path);
	if (strcmp(table, "flow") == 0 || strcmp(table, "flow_table") == 0)
		return og_dump_og_table(pin_dir, out_path, 0);
	if (strcmp(table, "suspect") == 0 ||
	    strcmp(table, "suspect_flow_map") == 0)
		return og_dump_og_table(pin_dir, out_path, 1);
	if (strcmp(table, "lan") == 0 ||
	    strcmp(table, "lan_reply_map") == 0)
		return og_dump_og_table(pin_dir, out_path, 2);
	if (strcmp(table, "combined") == 0)
		return og_dump_og_combined(pin_dir, out_path);

	og_usage(argv[0]);
	return 2;
}

/* ------------------------------------------------------------------ */
/* bench                                                              */
/* ------------------------------------------------------------------ */

static void og_put16be(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)((v >> 8) & 0xffU);
	p[1] = (unsigned char)(v & 0xffU);
}

static void og_put32be(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)((v >> 24) & 0xffU);
	p[1] = (unsigned char)((v >> 16) & 0xffU);
	p[2] = (unsigned char)((v >> 8) & 0xffU);
	p[3] = (unsigned char)(v & 0xffU);
}

static uint32_t og_csum_add(const unsigned char *p, size_t len)
{
	uint32_t sum = 0;

	while (len >= 2) {
		sum += (uint32_t)(((uint32_t)p[0] << 8) | (uint32_t)p[1]);
		p += 2;
		len -= 2;
	}
	if (len == 1)
		sum += (uint32_t)p[0] << 8;
	return sum;
}

static uint16_t og_csum_fold(uint32_t sum)
{
	while ((sum >> 16) != 0)
		sum = (sum & 0xffffU) + (sum >> 16);
	return (uint16_t)~sum;
}

#define OG_BENCH_TCP_SYN 0x02U
#define OG_BENCH_TCP_PSH 0x08U
#define OG_BENCH_TCP_ACK 0x10U

/* Packet profile for og-bench: from --input-flows when given,
 * otherwise the legacy synthetic packet (port 8080, 54 bytes,
 * SYN|ACK). */
struct og_bench_profile {
	uint16_t dst_port;
	int pkt_len;
	unsigned char tcp_flags;
};

static void og_bench_profile_default(struct og_bench_profile *profile)
{
	profile->dst_port = 8080U;
	profile->pkt_len = 54;
	profile->tcp_flags = OG_BENCH_TCP_SYN | OG_BENCH_TCP_ACK;
}

/*
 * Parse an --input-flows CSV for og-bench by header name (manual
 * empty-field-safe splitter, no positional assumptions). Accepted
 * headers carry the Phase 1 flows12 feature names or the Phase 2
 * flows18 feature names plus expert_id (dump-flows headers, which
 * add key/meta columns around those features, also map by name).
 * From the first data row: dst_port when that column is present
 * (else 8080), mean_pkt_len clamped to [54,1500] as the total
 * packet length (else 54), and TCP flags SYN/ACK/PSH set when
 * syn_cnt/ack_cnt/psh_cnt are > 0 (a missing syn_cnt or ack_cnt
 * column defaults to the flag set, matching the synthetic
 * packet; a missing psh_cnt defaults to PSH clear). Every known
 * integer column present in the header is validated with
 * og_parse_ll, so a bad integer anywhere in a known column is
 * malformed. Missing file, no header row, no recognized bench
 * column, no data rows, a field-count mismatch, or a bad
 * integer prints to stderr and returns -1.
 */
static int og_parse_input_flows_csv(const char *path,
		struct og_bench_profile *profile)
{
	static const char *const feature_names[] = {
		"pkt_count", "byte_count", "mean_pkt_len", "min_pkt_len",
		"max_pkt_len", "duration_us", "mean_iat_us", "min_iat_us",
		"max_iat_us", "syn_cnt", "psh_cnt", "ack_cnt",
		"pkt_len_span", "iat_span_us", "small_pkt_cnt", "srv_pkts",
		"srv_bytes", "asym_ratio_x100",
	};
	static const char *const int_key_names[] = {
		"src_port", "dst_port", "proto", "expert_id",
	};
	FILE *f;
	char line[4096];
	char *fields[64];
	int is_int_col[64] = { 0 };
	int n_header = -1;
	int idx_dst_port = -1;
	int idx_mean_pkt_len = -1;
	int idx_syn_cnt = -1;
	int idx_psh_cnt = -1;
	int idx_ack_cnt = -1;
	int relevant = 0;
	int found_data = 0;
	int lineno = 0;
	long long dst_port_val = 8080;
	long long mean_pkt_len_val = 54;
	long long syn_cnt_val = 0;
	long long psh_cnt_val = 0;
	long long ack_cnt_val = 0;
	int has_dst_port = 0;
	int has_mean_pkt_len = 0;
	int has_syn_cnt = 0;
	int has_psh_cnt = 0;
	int has_ack_cnt = 0;
	long long clamped_len;
	unsigned char flags = 0;
	int i;
	int j;

	if (!path || !profile)
		return -1;
	og_bench_profile_default(profile);

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr,
				"og_loader: cannot open input flows '%s': %s\n",
				path, strerror(errno));
		return -1;
	}

	while (fgets(line, sizeof(line), f) != NULL) {
		lineno++;
		og_strip_eol(line);
		if (line[0] == '\0')
			continue;
		n_header = og_split_csv(line, fields, 64);
		if (n_header < 0) {
			fprintf(stderr,
					"og_loader: %s:%d: too many header fields\n",
					path, lineno);
			fclose(f);
			return -1;
		}
		for (i = 0; i < n_header; i++) {
			char *name = fields[i];
			size_t name_len;
			int is_integer = 0;

			while (*name == ' ' || *name == '\t')
				name++;
			name_len = strlen(name);
			while (name_len > 0 &&
				   (name[name_len - 1] == ' ' ||
					name[name_len - 1] == '\t'))
				name[--name_len] = '\0';
			for (j = 0;
				 j < (int)(sizeof(feature_names) /
						   sizeof(feature_names[0]));
				 j++) {
				if (strcmp(name, feature_names[j]) == 0)
					is_integer = 1;
			}
			for (j = 0;
				 j < (int)(sizeof(int_key_names) /
						   sizeof(int_key_names[0]));
				 j++) {
				if (strcmp(name, int_key_names[j]) == 0)
					is_integer = 1;
			}
			is_int_col[i] = is_integer;
			if (strcmp(name, "dst_port") == 0) {
				idx_dst_port = i;
				relevant++;
			} else if (strcmp(name, "mean_pkt_len") == 0) {
				idx_mean_pkt_len = i;
				relevant++;
			} else if (strcmp(name, "syn_cnt") == 0) {
				idx_syn_cnt = i;
				relevant++;
			} else if (strcmp(name, "psh_cnt") == 0) {
				idx_psh_cnt = i;
				relevant++;
			} else if (strcmp(name, "ack_cnt") == 0) {
				idx_ack_cnt = i;
				relevant++;
			}
		}
		break;
	}
	if (n_header < 0) {
		if (ferror(f))
			fprintf(stderr,
					"og_loader: error reading input flows '%s': %s\n",
					path, strerror(errno));
		else
			fprintf(stderr,
					"og_loader: input flows '%s' has no header row\n",
					path);
		fclose(f);
		return -1;
	}
	if (relevant == 0) {
		fprintf(stderr,
				"og_loader: %s: no recognized bench columns (dst_port, mean_pkt_len, syn_cnt, psh_cnt, ack_cnt) in header\n",
				path);
		fclose(f);
		return -1;
	}

	while (fgets(line, sizeof(line), f) != NULL) {
		int nfields;

		lineno++;
		og_strip_eol(line);
		if (line[0] == '\0')
			continue;
		nfields = og_split_csv(line, fields, 64);
		if (nfields != n_header) {
			fprintf(stderr,
					"og_loader: %s:%d: expected %d fields, got %d\n",
					path, lineno, n_header, nfields);
			fclose(f);
			return -1;
		}
		for (i = 0; i < n_header; i++) {
			long long v;

			if (!is_int_col[i])
				continue;
			if (og_parse_ll(fields[i], &v) != 0) {
				fprintf(stderr,
						"og_loader: %s:%d: bad integer field '%s'\n",
						path, lineno, fields[i]);
				fclose(f);
				return -1;
			}
			if (i == idx_dst_port) {
				if (v < 0 || v > 65535) {
					fprintf(stderr,
							"og_loader: %s:%d: dst_port out of range\n",
							path, lineno);
					fclose(f);
					return -1;
				}
				dst_port_val = v;
				has_dst_port = 1;
			} else if (i == idx_mean_pkt_len) {
				mean_pkt_len_val = v;
				has_mean_pkt_len = 1;
			} else if (i == idx_syn_cnt) {
				syn_cnt_val = v;
				has_syn_cnt = 1;
			} else if (i == idx_psh_cnt) {
				psh_cnt_val = v;
				has_psh_cnt = 1;
			} else if (i == idx_ack_cnt) {
				ack_cnt_val = v;
				has_ack_cnt = 1;
			}
		}
		found_data = 1;
		break;
	}
	if (!found_data) {
		if (ferror(f))
			fprintf(stderr,
					"og_loader: error reading input flows '%s': %s\n",
					path, strerror(errno));
		else
			fprintf(stderr,
					"og_loader: input flows '%s' has no data rows\n",
					path);
		fclose(f);
		return -1;
	}
	fclose(f);

	if (has_dst_port)
		profile->dst_port = (uint16_t)dst_port_val;
	clamped_len = has_mean_pkt_len ? mean_pkt_len_val : 54;
	if (clamped_len < 54)
		clamped_len = 54;
	if (clamped_len > 1500)
		clamped_len = 1500;
	profile->pkt_len = (int)clamped_len;
	if (!has_syn_cnt || syn_cnt_val > 0)
		flags |= OG_BENCH_TCP_SYN;
	if (!has_ack_cnt || ack_cnt_val > 0)
		flags |= OG_BENCH_TCP_ACK;
	if (has_psh_cnt && psh_cnt_val > 0)
		flags |= OG_BENCH_TCP_PSH;
	profile->tcp_flags = flags;
	return 0;
}

/* Build a bench packet of pkt_len bytes (54..1500): Ethernet +
 * IPv4 + TCP header, then zero padding (the TCP payload area)
 * after the TCP header. pkt must hold at least pkt_len bytes.
 * Checksums are computed over the actual pkt_len. */
static void og_build_bench_packet_sized(unsigned char pkt[], size_t pkt_len,
		uint16_t dst_port, unsigned char tcp_flags)
{
	unsigned char pseudo[12];
	uint32_t sum;

	if (!pkt || pkt_len < 54)
		return;
	memset(pkt, 0, pkt_len);

	/* Ethernet: dst 00:11:22:33:44:55, src 66:77:88:99:aa:bb. */
	pkt[0] = 0x00; pkt[1] = 0x11; pkt[2] = 0x22;
	pkt[3] = 0x33; pkt[4] = 0x44; pkt[5] = 0x55;
	pkt[6] = 0x66; pkt[7] = 0x77; pkt[8] = 0x88;
	pkt[9] = 0x99; pkt[10] = 0xaa; pkt[11] = 0xbb;
	og_put16be(pkt + 12, 0x0800U);

	/* IPv4 header at offset 14: 10.10.1.2 -> 10.10.2.2, proto TCP. */
	pkt[14] = 0x45;
	pkt[15] = 0x00;
	og_put16be(pkt + 16, (uint16_t)(pkt_len - 14U));
	og_put16be(pkt + 18, 0x1234U);
	og_put16be(pkt + 20, 0U);
	pkt[22] = 64;
	pkt[23] = 6;
	pkt[24] = 0; pkt[25] = 0;
	pkt[26] = 10; pkt[27] = 10; pkt[28] = 1; pkt[29] = 2;
	pkt[30] = 10; pkt[31] = 10; pkt[32] = 2; pkt[33] = 2;
	sum = og_csum_add(pkt + 14, 20);
	og_put16be(pkt + 24, og_csum_fold(sum));

	/* TCP header at offset 34: 49152 -> dst_port, tcp_flags, seq=ack=1. */
	og_put16be(pkt + 34, 49152U);
	og_put16be(pkt + 36, dst_port);
	og_put32be(pkt + 38, 1U);
	og_put32be(pkt + 42, 1U);
	pkt[46] = 0x50;
	pkt[47] = tcp_flags;
	og_put16be(pkt + 48, 65535U);
	pkt[50] = 0; pkt[51] = 0;
	pkt[52] = 0; pkt[53] = 0;

	memcpy(pseudo, pkt + 26, 8);
	pseudo[8] = 0;
	pseudo[9] = 6;
	og_put16be(pseudo + 10, (uint16_t)(pkt_len - 34U));
	sum = og_csum_add(pseudo, sizeof(pseudo));
	sum += og_csum_add(pkt + 34, pkt_len - 34U);
	og_put16be(pkt + 50, og_csum_fold(sum));
}

/* Legacy synthetic packet: exactly 54 bytes, port 8080,
 * SYN|ACK, as before Phase 3. */
static void og_build_bench_packet(unsigned char pkt[54])
{
	og_build_bench_packet_sized(pkt, 54, 8080U,
								OG_BENCH_TCP_SYN | OG_BENCH_TCP_ACK);
}

static int og_cmd_bench(int argc, char **argv)
{
	const char *obj_path;
	const char *model_path = NULL;
	long long repeats = OG_BENCH_DEFAULT_REPEATS;
	struct dt_node nodes[OG_MAX_TREE_NODES];
	int num_nodes = 0;
	struct og_loaded ld;
	struct bpf_map *tree_map;
	struct bpf_map *config_map;
	int model_loaded = 0;
	struct og_vanilla_config_ext cfg;
	/* Phase 7D-1 v2 vanilla: og_config_map is a 136-byte
	 * og_rt_config (no tree_loaded field); selected when the
	 * object carries og_config_map instead of config_map. */
	struct og_rt_config rt_cfg;
	int config_is_v2 = 0;
	__u32 victim_ip_be = 0;
	unsigned char pkt[54];
	unsigned char pkt_out[54];
	struct bpf_test_run_opts opts;
	struct timespec t0;
	struct timespec t1;
	long long total_wall_ns;
	long long wall_ns_per_pkt;
	unsigned int kernel_duration = 0;
	unsigned int ret_val = 0;
	const char *prog_name;
	int found = 0;
	long long processed;
	int ret;
	int j;

	if (argc < 3) {
		og_usage(argv[0]);
		return 2;
	}
	obj_path = argv[2];

	for (j = 3; j < argc; j++) {
		if (strcmp(argv[j], "--model") == 0) {
			if (j + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			model_path = argv[++j];
		} else if (strcmp(argv[j], "--repeats") == 0) {
			if (j + 1 >= argc ||
			    og_parse_ll(argv[++j], &repeats) != 0 ||
			    repeats <= 0 || repeats > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
		} else {
			og_usage(argv[0]);
			return 2;
		}
	}

	if (model_path != NULL &&
	    og_parse_model_csv(model_path, nodes, OG_MAX_TREE_NODES,
			       &num_nodes) != 0)
		return 1;

	if (og_load_object(obj_path, &ld) != 0)
		return 1;
	/* Verifier summary goes to stderr: bench stdout stays pure JSON. */
	og_print_load_summary(&ld, stderr);

	/* Phase 7D-1: prefer the v2 vanilla map names
	 * (vanilla_nodes / og_config_map); fall back to the pre-v2
	 * names so the noop and any pre-v2 object bench unchanged.
	 * The tree value layout is the same 16-byte dt_node in both. */
	tree_map = bpf_object__find_map_by_name(ld.obj, "vanilla_nodes");
	if (!tree_map)
		tree_map = bpf_object__find_map_by_name(ld.obj, "tree_nodes");
	config_map = bpf_object__find_map_by_name(ld.obj, "og_config_map");
	config_is_v2 = config_map != NULL;
	if (!config_map)
		config_map = bpf_object__find_map_by_name(ld.obj, "config_map");

	if (model_path != NULL) {
		if (tree_map) {
			int tree_fd = bpf_map__fd(tree_map);

			if (tree_fd < 0 ||
			    og_write_tree_fd(tree_fd, nodes, num_nodes) != 0) {
				og_unload_object(&ld);
				return 1;
			}
			model_loaded = 1;
		} else {
			fprintf(stderr,
				"og_loader: warning: --model ignored, object has no vanilla_nodes/tree_nodes map\n");
		}
	}

	if (config_map) {
		int config_fd = bpf_map__fd(config_map);

		if (config_is_v2) {
			/* v2 vanilla bench packet is 10.10.2.2-destined
			 * (og_build_bench_packet), matching the victim
			 * below. No tree_loaded gate exists in
			 * og_rt_config; the walk defaults to leaf 0 on
			 * an unloaded (all-zero) tree. */
			og_default_rt_config(&rt_cfg);
			rt_cfg.enforce_mode = 0;
			rt_cfg.bidirectional_mode = 0;
			rt_cfg.min_pkts_to_eval = OG_DEFAULT_MIN_PKTS;
			if (og_parse_be32_ipv4("10.10.2.2",
					       &victim_ip_be) == 0)
				rt_cfg.victim_ip_be = victim_ip_be;
			if (config_fd < 0 ||
			    og_write_rt_config_fd(config_fd, &rt_cfg) != 0) {
				og_unload_object(&ld);
				return 1;
			}
		} else {
			memset(&cfg, 0, sizeof(cfg));
			cfg.enforce_mode = 0;
			cfg.min_pkts_to_eval = OG_DEFAULT_MIN_PKTS;
			if (og_parse_be32_ipv4("10.10.2.2",
					       &victim_ip_be) == 0)
				cfg.victim_ip_be = victim_ip_be;
			cfg.tree_loaded = model_loaded ? 1 : 0;
			if (config_fd < 0 ||
			    og_write_config_fd(config_fd, &cfg) != 0) {
				og_unload_object(&ld);
				return 1;
			}
		}
	}

	og_build_bench_packet(pkt);

	memset(&opts, 0, sizeof(opts));
	opts.sz = sizeof(opts);
	opts.data_in = pkt;
	opts.data_size_in = sizeof(pkt);
	opts.data_out = pkt_out;
	opts.data_size_out = sizeof(pkt_out);
	opts.repeat = 1;
	ret = bpf_prog_test_run_opts(ld.prog_fd, &opts);
	if (ret != 0) {
		fprintf(stderr, "og_loader: bench warmup test run failed: %s (%d)\n",
			ret < 0 ? strerror(-ret) : "unknown error", ret);
		og_unload_object(&ld);
		return 1;
	}

	memset(&opts, 0, sizeof(opts));
	opts.sz = sizeof(opts);
	opts.data_in = pkt;
	opts.data_size_in = sizeof(pkt);
	opts.data_out = pkt_out;
	opts.data_size_out = sizeof(pkt_out);
	opts.repeat = (int)repeats;

	if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
		fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
			strerror(errno));
		og_unload_object(&ld);
		return 1;
	}
	ret = bpf_prog_test_run_opts(ld.prog_fd, &opts);
	if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
		fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
			strerror(errno));
		og_unload_object(&ld);
		return 1;
	}
	if (ret != 0) {
		fprintf(stderr, "og_loader: bench test run failed: %s (%d)\n",
			ret < 0 ? strerror(-ret) : "unknown error", ret);
		og_unload_object(&ld);
		return 1;
	}

	ret_val = opts.retval;
	kernel_duration = opts.duration;
	total_wall_ns = (long long)(t1.tv_sec - t0.tv_sec) * 1000000000LL +
			(long long)(t1.tv_nsec - t0.tv_nsec);
	if (total_wall_ns < 0)
		total_wall_ns = 0;
	wall_ns_per_pkt = (total_wall_ns + repeats / 2) / repeats;

	processed = og_parse_processed_insns(&found);
	prog_name = bpf_program__name(ld.prog);
	if (!prog_name)
		prog_name = "?";

	printf("{\"prog\":\"%s\",\"repeats\":%lld,\"duration_ns_per_pkt\":%lld,\"wall_ns_per_pkt\":%lld,\"kernel_duration_ns_per_pkt\":",
	       prog_name, repeats, wall_ns_per_pkt, wall_ns_per_pkt);
	if (kernel_duration > 0)
		printf("%u", kernel_duration);
	else
		printf("null");
	printf(",\"total_wall_ns\":%lld,\"ret_val\":%u,\"jited_prog_len\":%lld,\"xlated_prog_len\":%lld,\"nr_prog_insns\":%llu,\"verifier_processed_insns\":",
	       total_wall_ns, ret_val, ld.jited_prog_len, ld.xlated_prog_len,
	       ld.nr_prog_insns);
	if (found)
		printf("%lld", processed);
	else
		printf("null");
	printf(",\"model_loaded\":%s}\n", model_loaded ? "true" : "false");

	og_unload_object(&ld);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Phase 2 commands                                                   */
/* ------------------------------------------------------------------ */

/* Best-effort legacy SKB detach by ifindex in the current (possibly
 * entered) network namespace. */
static void og_detach_ifindex(const char *ifname)
{
	unsigned int ifindex = if_nametoindex(ifname);
	struct bpf_xdp_attach_opts opts;
	int ret;

	if (ifindex == 0) {
		fprintf(stderr, "og_loader: warning: interface '%s' not found\n",
			ifname);
		return;
	}
	memset(&opts, 0, sizeof(opts));
	opts.sz = sizeof(opts);
	ret = bpf_xdp_detach((int)ifindex, XDP_FLAGS_SKB_MODE, &opts);
	if (ret < 0)
		fprintf(stderr,
			"og_loader: warning: XDP detach on '%s' reported %s (%d)\n",
			ifname, ret < 0 ? strerror(-ret) : "unknown error", ret);
}

/* Handle one pinned program/link name defensively: a real link pin
 * is destroyed through the link object; a program pin is only
 * opened and closed (never passed to link destroy). */
static void og_handle_pinned_prog(const char *pin_dir, const char *name)
{
	char path[PATH_MAX];
	struct stat st;
	struct bpf_link *link;
	int fd;

	if (og_join_path(path, sizeof(path), pin_dir, name) != 0)
		return;
	if (stat(path, &st) != 0)
		return;

	link = bpf_link__open(path);
	if (link) {
		if (bpf_link__destroy(link) != 0)
			fprintf(stderr,
				"og_loader: warning: cannot destroy pinned link %s: %s\n",
				path, strerror(errno));
		return;
	}
	fd = bpf_obj_get(path);
	if (fd >= 0)
		close(fd);
}

/* Phase 7B v2 (A4) single-host attach: XDP tier1 ingress + tier2
 * tail call + TC egress accounting on one interface (the victim
 * host's own iface), replacing the pre-v2 WAN/LAN middlebox split.
 * Load order: tier1 first (its maps are pinned under pin_dir,
 * including egress_reply_map / syn_cache_map / subnet_rl_map;
 * lan_reply_map is pinned only when the object defines it), then
 * tier2 into prog_array[0], then the egress TC object reusing the
 * pinned og_config_map / og_metrics_map / egress_reply_map
 * instances via their per-map pin paths (og_reuse_pinned_maps;
 * libbpf 1.3 has no object-level pin-path setter). The egress
 * program is pinned as <pin_dir>/orthoguard_egress_tc so
 * og-detach-host can recover its fd for bpf_tc_detach. On any
 * failure after an attach point: TC detach/hook-destroy (when this
 * invocation created the hook), XDP detach, object close, nonzero
 * exit with the reason on stderr. */
static int og_cmd_og_attach_host(int argc, char **argv)
{
	const char *positionals[16];
	const char *netns_arg = NULL;
	const char *tier1_model_path = NULL;
	const char *tier2_model_path = NULL;
	const char *victim_text = NULL;
	const char *iface_name;
	const char *tier1_obj_path;
	const char *tier2_obj_path;
	const char *egress_obj_path;
	const char *pin_dir;
	long long enforce = 0;
	long long bidir = 0;
	long long ringbuf_enabled = 1;
	long long force_t2 = 0;
	long long capture_horizons = 0;
	long long min_pkts = OG_DEFAULT_MIN_PKTS;
	long long salt = 0;
	long long admission = 2;
	long long rate = 300;
	long long burst = 32;
	long long cooldown_ms = 5000;
	long long sticky = 20;
	long long threshold = 0;
	long long frag_policy = 0;
	long long lan_drop_pct = 0;
	__u32 victim_ip_be = 0;
	int victim_set = 0;
	int npos = 0;
	int i;
	struct og_dt_node tier1_nodes[OG_TIER1_MAX_NODES];
	static struct og_dt_node tier2_nodes[OG_NUM_EXPERTS]
					       [OG_TIER2_MAX_NODES_PER_EXPERT];
	int tier2_counts[OG_NUM_EXPERTS];
	int num_tier1 = 0;
	unsigned int ifindex;
	struct og_loaded ld1;
	struct og_loaded ld2;
	struct og_loaded ldeg;
	struct og_rt_config cfg;
	struct og_v2_knobs v2knobs;
	struct bpf_map *map;
	int fd;
	int xdp_attached = 0;
	int tc_hook_created = 0;
	int tc_attached = 0;
	int retcode = 0;
	int ret;
	char path[PATH_MAX];
	size_t name_i;
	struct bpf_tc_hook tc_hook;
	struct bpf_tc_opts tc_opts;

	memset(&ld1, 0, sizeof(ld1));
	memset(&ld2, 0, sizeof(ld2));
	memset(&ldeg, 0, sizeof(ldeg));
	memset(&v2knobs, 0, sizeof(v2knobs));
	memset(&tc_hook, 0, sizeof(tc_hook));
	memset(&tc_opts, 0, sizeof(tc_opts));
	for (i = 0; i < OG_NUM_EXPERTS; i++)
		tier2_counts[i] = 0;

	for (i = 2; i < argc; i++) {
		int v2r = og_parse_v2_knob(argc, argv, &i, &v2knobs);

		if (v2r < 0) {
			og_usage(argv[0]);
			return 2;
		}
		if (v2r > 0)
			continue;
		if (strcmp(argv[i], "--netns") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			netns_arg = argv[++i];
		} else if (strcmp(argv[i], "--enforce") == 0) {
			og_parse_bool_opt(argc, argv, &i, &enforce);
		} else if (strcmp(argv[i], "--bidir") == 0) {
			og_parse_bool_opt(argc, argv, &i, &bidir);
		} else if (strcmp(argv[i], "--ringbuf") == 0) {
			og_parse_bool_opt(argc, argv, &i, &ringbuf_enabled);
		} else if (strcmp(argv[i], "--force-t2") == 0 ||
			   strcmp(argv[i], "--force-tier2") == 0) {
			og_parse_bool_opt(argc, argv, &i, &force_t2);
		} else if (strcmp(argv[i], "--capture-horizons") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &capture_horizons) != 0 ||
			    capture_horizons < 0 || capture_horizons > 1) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--tier1-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier1_model_path = argv[++i];
		} else if (strcmp(argv[i], "--tier2-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_model_path = argv[++i];
		} else if (strcmp(argv[i], "--victim-ip") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			victim_text = argv[++i];
			victim_set = 1;
		} else if (strcmp(argv[i], "--min-pkts") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &min_pkts) != 0 ||
			    min_pkts < 1 || min_pkts > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--salt") == 0 ||
			   strcmp(argv[i], "--epoch-salt") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &salt) != 0 ||
			    salt < 0 || salt > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--admission") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &admission) != 0 ||
			    admission < 0 || admission > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--rate") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &rate) != 0 ||
			    rate < 0 || rate > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--burst") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &burst) != 0 ||
			    burst < 0 || burst > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--cooldown-ms") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &cooldown_ms) != 0 ||
			    cooldown_ms < 0 ||
			    (unsigned long long)cooldown_ms >
				    18446744073709551615ULL / 1000000ULL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--sticky-weight-x10") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &sticky) != 0 ||
			    sticky < -1000 || sticky > 1000) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--tier2-threshold") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &threshold) != 0 ||
			    threshold < INT_MIN || threshold > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--frag-policy") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &frag_policy) != 0 ||
			    frag_policy < 0 || frag_policy > 2) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--lan-drop-pct") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &lan_drop_pct) != 0 ||
			    lan_drop_pct < 0 || lan_drop_pct > 100) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strncmp(argv[i], "--", 2) == 0) {
			og_usage(argv[0]);
			return 2;
		} else {
			if (npos >= 16) {
				og_usage(argv[0]);
				return 2;
			}
			positionals[npos++] = argv[i];
		}
	}

	if (npos != 5) {
		og_usage(argv[0]);
		return 2;
	}
	iface_name = positionals[0];
	tier1_obj_path = positionals[1];
	tier2_obj_path = positionals[2];
	egress_obj_path = positionals[3];
	pin_dir = positionals[4];

	if (victim_set &&
	    og_parse_be32_ipv4(victim_text, &victim_ip_be) != 0) {
		fprintf(stderr, "og_loader: invalid --victim-ip '%s'\n",
			victim_text);
		return 2;
	}

	if (tier1_model_path != NULL &&
	    og_parse_tier1_csv(tier1_model_path, tier1_nodes,
			       OG_TIER1_MAX_NODES, &num_tier1) != 0)
		return 1;
	if (tier2_model_path != NULL &&
	    og_parse_tier2_csv(tier2_model_path, tier2_nodes,
			       tier2_counts) != 0)
		return 1;

	og_ensure_bpffs(pin_dir);
	if (og_mkdir_p(pin_dir) != 0) {
		fprintf(stderr, "og_loader: cannot create pin dir '%s': %s\n",
			pin_dir, strerror(errno));
		return 1;
	}

	if (netns_arg != NULL && og_enter_netns(netns_arg) != 0)
		return 1;

	ifindex = if_nametoindex(iface_name);
	if (ifindex == 0) {
		fprintf(stderr, "og_loader: interface '%s' not found: %s\n",
			iface_name, strerror(errno));
		return 1;
	}

	if (og_load_object(tier1_obj_path, &ld1) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ld1, stderr);

	for (name_i = 0; og_tier1_pin_map_names[name_i] != NULL; name_i++) {
		map = bpf_object__find_map_by_name(ld1.obj,
						   og_tier1_pin_map_names[name_i]);
		if (!map)
			continue;
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_tier1_pin_map_names[name_i]) != 0) {
			fprintf(stderr, "og_loader: pin path too long\n");
			retcode = 1;
			goto out;
		}
		unlink(path);
		if (bpf_map__pin(map, path) != 0) {
			fprintf(stderr, "og_loader: cannot pin %s: %s\n", path,
				strerror(errno));
			retcode = 1;
			goto out;
		}
	}

	/* Record the tier1 program handle like the legacy attach. */
	if (og_join_path(path, sizeof(path), pin_dir, OG_PIN_XDP_LINK) == 0) {
		unlink(path);
		if (bpf_obj_pin(ld1.prog_fd, path) != 0)
			fprintf(stderr,
				"og_loader: warning: cannot pin %s: %s\n", path,
				strerror(errno));
	}

	if (og_load_object_reuse_pinned(tier2_obj_path, &ld2, pin_dir,
					og_tier2_shared_map_names) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ld2, stderr);

	map = bpf_object__find_map_by_name(ld1.obj, "prog_array");
	fd = map ? bpf_map__fd(map) : -1;
	{
		__u32 zero = 0;

		if (fd < 0 ||
		    bpf_map_update_elem(fd, &zero, &ld2.prog_fd, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot insert tier2 prog into prog_array: %s\n",
				strerror(errno));
			retcode = 1;
			goto out;
		}
	}

	/* Egress TC object last (after the pins and prog_array fill),
	 * reusing the pinned shared map instances. */
	if (og_load_object_reuse_pinned(egress_obj_path, &ldeg, pin_dir,
					og_egress_shared_map_names) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ldeg, stderr);

	/* Pin the egress program so og-detach-host can recover its fd
	 * with bpf_obj_get for bpf_tc_detach. Fatal here (before any
	 * attach) because a detachable handle is part of the contract. */
	if (og_join_path(path, sizeof(path), pin_dir,
			 OG_PIN_EGRESS_PROG) != 0) {
		fprintf(stderr, "og_loader: pin path too long\n");
		retcode = 1;
		goto out;
	}
	unlink(path);
	if (bpf_obj_pin(ldeg.prog_fd, path) != 0) {
		fprintf(stderr, "og_loader: cannot pin %s: %s\n", path,
			strerror(errno));
		retcode = 1;
		goto out;
	}

	og_default_rt_config(&cfg);
	cfg.enforce_mode = (__u32)enforce;
	cfg.bidirectional_mode = (__u32)bidir;
	cfg.ringbuf_enabled = (__u32)ringbuf_enabled;
	cfg.force_tier2_mode = (__u32)force_t2;
	cfg.capture_horizons_mode = (__u32)capture_horizons;
	cfg.min_pkts_to_eval = (__u32)min_pkts;
	cfg.epoch_salt = (__u32)salt;
	cfg.admission_threshold = (__u32)admission;
	cfg.ringbuf_rate_per_sec = (__u32)rate;
	cfg.ringbuf_burst = (__u32)burst;
	cfg.ringbuf_cooldown_ns = (__u64)cooldown_ms * 1000000ULL;
	cfg.sticky_weight_x10 = (__u32)(__s32)sticky;
	cfg.tier2_vote_threshold = (__u32)(__s32)threshold;
	cfg.frag_policy = (__u32)frag_policy;
	cfg.lan_drop_prob_pct = (__u32)lan_drop_pct;
	og_apply_v2_knobs(&cfg, &v2knobs);
	if (victim_set)
		cfg.victim_ip_be = victim_ip_be;

	map = bpf_object__find_map_by_name(ld1.obj, "og_config_map");
	fd = map ? bpf_map__fd(map) : -1;
	if (fd < 0 || og_write_rt_config_fd(fd, &cfg) != 0) {
		retcode = 1;
		goto out;
	}

	if (tier1_model_path != NULL) {
		map = bpf_object__find_map_by_name(ld1.obj, "tier1_nodes");
		fd = map ? bpf_map__fd(map) : -1;
		if (fd < 0 ||
		    og_write_tier1_bank_fd(fd, 0, tier1_nodes, num_tier1, 0) != 0) {
			retcode = 1;
			goto out;
		}
	}
	if (tier2_model_path != NULL) {
		map = bpf_object__find_map_by_name(ld1.obj, "tier2_nodes");
		fd = map ? bpf_map__fd(map) : -1;
		if (fd < 0 ||
		    og_write_tier2_bank_fd(fd, 0, tier2_nodes,
					   tier2_counts, 0) != 0) {
			retcode = 1;
			goto out;
		}
	}

	{
		struct bpf_xdp_attach_opts xopts;

		memset(&xopts, 0, sizeof(xopts));
		xopts.sz = sizeof(xopts);
		ret = bpf_xdp_attach((int)ifindex, ld1.prog_fd,
				     XDP_FLAGS_SKB_MODE, &xopts);
		if (ret < 0) {
			fprintf(stderr,
				"og_loader: cannot attach tier1 XDP (SKB mode) to '%s': %s (%d)\n",
				iface_name, strerror(-ret), ret);
			retcode = 1;
			goto out;
		}
		xdp_attached = 1;
	}

	/* TC egress hook on the same iface (libbpf 1.3 TC API; hook and
	 * opts are sz-initialised). -EEXIST from hook creation means
	 * the clsact hook already exists and is tolerated. */
	memset(&tc_hook, 0, sizeof(tc_hook));
	tc_hook.sz = sizeof(tc_hook);
	tc_hook.ifindex = (int)ifindex;
	tc_hook.attach_point = BPF_TC_EGRESS;
	ret = bpf_tc_hook_create(&tc_hook);
	if (ret == 0) {
		tc_hook_created = 1;
	} else if (ret != -EEXIST) {
		fprintf(stderr,
			"og_loader: cannot create TC egress hook on '%s': %s (%d)\n",
			iface_name, strerror(-ret), ret);
		retcode = 1;
		goto out;
	}
	memset(&tc_opts, 0, sizeof(tc_opts));
	tc_opts.sz = sizeof(tc_opts);
	tc_opts.prog_fd = ldeg.prog_fd;
	ret = bpf_tc_attach(&tc_hook, &tc_opts);
	if (ret < 0) {
		fprintf(stderr,
			"og_loader: cannot attach egress TC to '%s': %s (%d)\n",
			iface_name, strerror(-ret), ret);
		retcode = 1;
		goto out;
	}
	tc_attached = 1;

	printf("{");
	og_print_obj_json(stdout, "tier1", &ld1);
	printf(",");
	og_print_obj_json(stdout, "tier2", &ld2);
	printf(",");
	og_print_obj_json(stdout, "egress_tc", &ldeg);
	printf(",\"iface\":");
	og_print_json_string(stdout, iface_name);
	printf(",\"pin_dir\":");
	og_print_json_string(stdout, pin_dir);
	printf(",\"tc_attached\":true,\"attached\":[");
	og_print_json_string(stdout, iface_name);
	printf("]}\n");

out:
	if (retcode != 0) {
		if (tc_attached) {
			struct bpf_tc_opts dopts;

			memset(&dopts, 0, sizeof(dopts));
			dopts.sz = sizeof(dopts);
			dopts.prog_fd = ldeg.prog_fd;
			ret = bpf_tc_detach(&tc_hook, &dopts);
			if (ret < 0)
				fprintf(stderr,
					"og_loader: warning: TC detach on cleanup failed: %s (%d)\n",
					strerror(-ret), ret);
		}
		if (tc_hook_created &&
		    bpf_tc_hook_destroy(&tc_hook) < 0)
			fprintf(stderr,
				"og_loader: warning: TC hook destroy on cleanup failed: %s\n",
				strerror(errno));
		if (xdp_attached)
			og_detach_ifindex(iface_name);
	}
	og_unload_object(&ldeg);
	og_unload_object(&ld2);
	og_unload_object(&ld1);
	return retcode;
}

/* Phase 7D-1 (K2) vanilla single-host attach: vanilla XDP ingress
 * plus the TC egress program on the same interface (the victim
 * host's own iface), sharing the pinned og_config_map /
 * og_metrics_map / egress_reply_map instances. This mirrors
 * og-attach-host (load + pin vanilla first, reuse the pinned
 * shared maps for the egress object, SKB XDP attach, TC egress
 * attach, identical failure cleanup) with the vanilla object in
 * place of tier1+tier2: there is no prog_array and no tail call.
 * The model (--model) uses the existing vanilla CSV loader
 * (og_parse_model_csv into 16-byte struct dt_node values,
 * og_write_tree_fd), written into vanilla_nodes unchanged.
 * Config layering: og_default_rt_config overlaid with the legacy
 * vanilla knobs (--enforce/--min-pkts/--victim-ip/--frag-policy/
 * --lan-drop-pct, as og_cmd_attach accepts, plus --bidir for the
 * v2 bidirectional features) and the v2 knobs via
 * og_apply_v2_knobs. Note the og_default_rt_config victim default
 * (10.10.2.2 unless --victim-ip is given), matching og-attach-host;
 * the pre-v2 legacy attach instead defaulted victim_ip_be to the
 * 0.0.0.0 wildcard.
 *
 * JSON (one line): {"vanilla":{...},"egress_tc":{...},
 * "tc_attached":true,"iface":...,"pin_dir":...} using the shared
 * og_print_obj_json per-program blocks. On any failure after an
 * attach point: TC detach/hook-destroy (when this invocation
 * created the hook), XDP detach, object close, nonzero exit. */
static int og_cmd_og_attach_vanilla_host(int argc, char **argv)
{
	const char *positionals[16];
	const char *netns_arg = NULL;
	const char *model_path = NULL;
	const char *victim_text = NULL;
	const char *iface_name;
	const char *vanilla_obj_path;
	const char *egress_obj_path;
	const char *pin_dir;
	long long enforce = 0;
	long long bidir = 0;
	long long min_pkts = OG_DEFAULT_MIN_PKTS;
	long long frag_policy = 0;
	long long lan_drop_pct = 0;
	__u32 victim_ip_be = 0;
	int victim_set = 0;
	int npos = 0;
	int i;
	struct dt_node nodes[OG_MAX_TREE_NODES];
	int num_nodes = 0;
	unsigned int ifindex;
	struct og_loaded ldv;
	struct og_loaded ldeg;
	struct og_rt_config cfg;
	struct og_v2_knobs v2knobs;
	struct bpf_map *map;
	int fd;
	int xdp_attached = 0;
	int tc_hook_created = 0;
	int tc_attached = 0;
	int retcode = 0;
	int ret;
	char path[PATH_MAX];
	size_t name_i;
	struct bpf_tc_hook tc_hook;
	struct bpf_tc_opts tc_opts;

	memset(&ldv, 0, sizeof(ldv));
	memset(&ldeg, 0, sizeof(ldeg));
	memset(&v2knobs, 0, sizeof(v2knobs));
	memset(&tc_hook, 0, sizeof(tc_hook));
	memset(&tc_opts, 0, sizeof(tc_opts));

	for (i = 2; i < argc; i++) {
		int v2r = og_parse_v2_knob(argc, argv, &i, &v2knobs);

		if (v2r < 0) {
			og_usage(argv[0]);
			return 2;
		}
		if (v2r > 0)
			continue;
		if (strcmp(argv[i], "--netns") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			netns_arg = argv[++i];
		} else if (strcmp(argv[i], "--enforce") == 0) {
			og_parse_bool_opt(argc, argv, &i, &enforce);
		} else if (strcmp(argv[i], "--bidir") == 0) {
			og_parse_bool_opt(argc, argv, &i, &bidir);
		} else if (strcmp(argv[i], "--model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			model_path = argv[++i];
		} else if (strcmp(argv[i], "--victim-ip") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			victim_text = argv[++i];
			victim_set = 1;
		} else if (strcmp(argv[i], "--min-pkts") == 0) {
			/* Legacy vanilla attach accepted 0 (eval from
			 * the first window packet); keep that range. */
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &min_pkts) != 0 ||
			    min_pkts < 0 || min_pkts > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--frag-policy") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &frag_policy) != 0 ||
			    frag_policy < 0 || frag_policy > 2) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--lan-drop-pct") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &lan_drop_pct) != 0 ||
			    lan_drop_pct < 0 || lan_drop_pct > 100) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strncmp(argv[i], "--", 2) == 0) {
			og_usage(argv[0]);
			return 2;
		} else {
			if (npos >= 16) {
				og_usage(argv[0]);
				return 2;
			}
			positionals[npos++] = argv[i];
		}
	}

	if (npos != 4) {
		og_usage(argv[0]);
		return 2;
	}
	iface_name = positionals[0];
	vanilla_obj_path = positionals[1];
	egress_obj_path = positionals[2];
	pin_dir = positionals[3];

	if (victim_set &&
	    og_parse_be32_ipv4(victim_text, &victim_ip_be) != 0) {
		fprintf(stderr, "og_loader: invalid --victim-ip '%s'\n",
			victim_text);
		return 2;
	}

	if (model_path != NULL &&
	    og_parse_model_csv(model_path, nodes, OG_MAX_TREE_NODES,
			       &num_nodes) != 0)
		return 1;

	og_ensure_bpffs(pin_dir);
	if (og_mkdir_p(pin_dir) != 0) {
		fprintf(stderr, "og_loader: cannot create pin dir '%s': %s\n",
			pin_dir, strerror(errno));
		return 1;
	}

	if (netns_arg != NULL && og_enter_netns(netns_arg) != 0)
		return 1;

	ifindex = if_nametoindex(iface_name);
	if (ifindex == 0) {
		fprintf(stderr, "og_loader: interface '%s' not found: %s\n",
			iface_name, strerror(errno));
		return 1;
	}

	if (og_load_object(vanilla_obj_path, &ldv) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ldv, stderr);

	for (name_i = 0; og_vanilla_pin_map_names[name_i] != NULL; name_i++) {
		map = bpf_object__find_map_by_name(ldv.obj,
			og_vanilla_pin_map_names[name_i]);
		if (!map)
			continue;
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_vanilla_pin_map_names[name_i]) != 0) {
			fprintf(stderr, "og_loader: pin path too long\n");
			retcode = 1;
			goto out;
		}
		unlink(path);
		if (bpf_map__pin(map, path) != 0) {
			fprintf(stderr, "og_loader: cannot pin %s: %s\n", path,
				strerror(errno));
			retcode = 1;
			goto out;
		}
	}

	/* Record the vanilla program handle like og-attach-host. */
	if (og_join_path(path, sizeof(path), pin_dir, OG_PIN_XDP_LINK) == 0) {
		unlink(path);
		if (bpf_obj_pin(ldv.prog_fd, path) != 0)
			fprintf(stderr,
				"og_loader: warning: cannot pin %s: %s\n", path,
				strerror(errno));
	}

	if (model_path != NULL) {
		map = bpf_object__find_map_by_name(ldv.obj, "vanilla_nodes");
		fd = map ? bpf_map__fd(map) : -1;
		if (fd < 0 || og_write_tree_fd(fd, nodes, num_nodes) != 0) {
			retcode = 1;
			goto out;
		}
	}

	og_default_rt_config(&cfg);
	cfg.enforce_mode = (__u32)enforce;
	cfg.bidirectional_mode = (__u32)bidir;
	cfg.min_pkts_to_eval = (__u32)min_pkts;
	cfg.frag_policy = (__u32)frag_policy;
	cfg.lan_drop_prob_pct = (__u32)lan_drop_pct;
	og_apply_v2_knobs(&cfg, &v2knobs);
	if (victim_set)
		cfg.victim_ip_be = victim_ip_be;

	map = bpf_object__find_map_by_name(ldv.obj, "og_config_map");
	fd = map ? bpf_map__fd(map) : -1;
	if (fd < 0 || og_write_rt_config_fd(fd, &cfg) != 0) {
		retcode = 1;
		goto out;
	}

	/* Egress TC object last (after the pins), reusing the pinned
	 * shared map instances. */
	if (og_load_object_reuse_pinned(egress_obj_path, &ldeg, pin_dir,
					og_egress_shared_map_names) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ldeg, stderr);

	/* Pin the egress program so og-detach-host can recover its fd
	 * with bpf_obj_get for bpf_tc_detach. Fatal here (before any
	 * attach) because a detachable handle is part of the contract. */
	if (og_join_path(path, sizeof(path), pin_dir,
			 OG_PIN_EGRESS_PROG) != 0) {
		fprintf(stderr, "og_loader: pin path too long\n");
		retcode = 1;
		goto out;
	}
	unlink(path);
	if (bpf_obj_pin(ldeg.prog_fd, path) != 0) {
		fprintf(stderr, "og_loader: cannot pin %s: %s\n", path,
			strerror(errno));
		retcode = 1;
		goto out;
	}

	{
		struct bpf_xdp_attach_opts xopts;

		memset(&xopts, 0, sizeof(xopts));
		xopts.sz = sizeof(xopts);
		ret = bpf_xdp_attach((int)ifindex, ldv.prog_fd,
				     XDP_FLAGS_SKB_MODE, &xopts);
		if (ret < 0) {
			fprintf(stderr,
				"og_loader: cannot attach vanilla XDP (SKB mode) to '%s': %s (%d)\n",
				iface_name, strerror(-ret), ret);
			retcode = 1;
			goto out;
		}
		xdp_attached = 1;
	}

	/* TC egress hook on the same iface (libbpf 1.3 TC API; hook and
	 * opts are sz-initialised). -EEXIST from hook creation means
	 * the clsact hook already exists and is tolerated. */
	memset(&tc_hook, 0, sizeof(tc_hook));
	tc_hook.sz = sizeof(tc_hook);
	tc_hook.ifindex = (int)ifindex;
	tc_hook.attach_point = BPF_TC_EGRESS;
	ret = bpf_tc_hook_create(&tc_hook);
	if (ret == 0) {
		tc_hook_created = 1;
	} else if (ret != -EEXIST) {
		fprintf(stderr,
			"og_loader: cannot create TC egress hook on '%s': %s (%d)\n",
			iface_name, strerror(-ret), ret);
		retcode = 1;
		goto out;
	}
	memset(&tc_opts, 0, sizeof(tc_opts));
	tc_opts.sz = sizeof(tc_opts);
	tc_opts.prog_fd = ldeg.prog_fd;
	ret = bpf_tc_attach(&tc_hook, &tc_opts);
	if (ret < 0) {
		fprintf(stderr,
			"og_loader: cannot attach egress TC to '%s': %s (%d)\n",
			iface_name, strerror(-ret), ret);
		retcode = 1;
		goto out;
	}
	tc_attached = 1;

	printf("{");
	og_print_obj_json(stdout, "vanilla", &ldv);
	printf(",");
	og_print_obj_json(stdout, "egress_tc", &ldeg);
	printf(",\"tc_attached\":true,\"iface\":");
	og_print_json_string(stdout, iface_name);
	printf(",\"pin_dir\":");
	og_print_json_string(stdout, pin_dir);
	printf("}\n");

out:
	if (retcode != 0) {
		if (tc_attached) {
			struct bpf_tc_opts dopts;

			memset(&dopts, 0, sizeof(dopts));
			dopts.sz = sizeof(dopts);
			dopts.prog_fd = ldeg.prog_fd;
			ret = bpf_tc_detach(&tc_hook, &dopts);
			if (ret < 0)
				fprintf(stderr,
					"og_loader: warning: TC detach on cleanup failed: %s (%d)\n",
					strerror(-ret), ret);
		}
		if (tc_hook_created &&
		    bpf_tc_hook_destroy(&tc_hook) < 0)
			fprintf(stderr,
				"og_loader: warning: TC hook destroy on cleanup failed: %s\n",
				strerror(errno));
		if (xdp_attached)
			og_detach_ifindex(iface_name);
	}
	og_unload_object(&ldeg);
	og_unload_object(&ldv);
	return retcode;
}

/* Phase 7B v2 (A4) single-host detach, tolerant and idempotent:
 * TC detach with the prog fd recovered from the pinned egress
 * program (<pin_dir>/orthoguard_egress_tc), TC hook destroy, XDP
 * detach by ifindex, then unpin every known map/program name.
 * Phase 7D-1: the same path removes og-attach-vanilla-host
 * attaches unchanged; the og_all_pin_names unpin list includes
 * the vanilla pins flow_table / vanilla_nodes / egress_reply_map
 * / og_config_map / og_metrics_map plus the xdp_link prog pin
 * (handled above the unpin loop), so no vanilla-specific detach
 * branch is needed. Missing pieces are not fatal; the one-line
 * JSON reports tc_detached / tc_hook_destroyed /
 * egress_prog_pin_found. */
static int og_cmd_og_detach_host(int argc, char **argv)
{
	const char *positionals[8];
	const char *netns_arg = NULL;
	const char *iface_name;
	const char *pin_dir;
	int npos = 0;
	int i;
	unsigned int ifindex;
	int prog_fd = -1;
	int tc_detached = 0;
	int tc_hook_destroyed = 0;
	int egress_pin_found = 0;
	int ret;
	char path[PATH_MAX];
	size_t n;
	struct bpf_tc_hook tc_hook;
	struct bpf_tc_opts tc_opts;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--netns") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			netns_arg = argv[++i];
		} else if (strncmp(argv[i], "--", 2) == 0) {
			og_usage(argv[0]);
			return 2;
		} else {
			if (npos >= 8) {
				og_usage(argv[0]);
				return 2;
			}
			positionals[npos++] = argv[i];
		}
	}

	if (npos != 2) {
		og_usage(argv[0]);
		return 2;
	}
	iface_name = positionals[0];
	pin_dir = positionals[1];

	if (netns_arg != NULL && og_enter_netns(netns_arg) != 0)
		return 1;

	ifindex = if_nametoindex(iface_name);
	memset(&tc_hook, 0, sizeof(tc_hook));
	tc_hook.sz = sizeof(tc_hook);
	tc_hook.ifindex = (int)ifindex;
	tc_hook.attach_point = BPF_TC_EGRESS;
	prog_fd = og_open_pinned_quiet(pin_dir, OG_PIN_EGRESS_PROG);
	egress_pin_found = prog_fd >= 0;
	if (ifindex == 0) {
		fprintf(stderr,
			"og_loader: warning: interface '%s' not found; skipping TC detach\n",
			iface_name);
	} else {
		if (prog_fd >= 0) {
			memset(&tc_opts, 0, sizeof(tc_opts));
			tc_opts.sz = sizeof(tc_opts);
			tc_opts.prog_fd = prog_fd;
			ret = bpf_tc_detach(&tc_hook, &tc_opts);
			if (ret == 0) {
				tc_detached = 1;
			} else {
				fprintf(stderr,
					"og_loader: warning: TC detach on '%s' reported %s (%d)\n",
					iface_name,
					ret < 0 ? strerror(-ret) : "unknown error",
					ret);
			}
		}
		ret = bpf_tc_hook_destroy(&tc_hook);
		if (ret == 0) {
			tc_hook_destroyed = 1;
		} else {
			fprintf(stderr,
				"og_loader: warning: TC hook destroy on '%s' reported %s (%d)\n",
				iface_name,
				ret < 0 ? strerror(-ret) : "unknown error", ret);
		}
	}
	if (prog_fd >= 0)
		close(prog_fd);

	og_detach_ifindex(iface_name);
	og_handle_pinned_prog(pin_dir, OG_PIN_XDP_LINK);
	og_handle_pinned_prog(pin_dir, "lan_xdp_link");

	for (n = 0; og_all_pin_names[n] != NULL; n++) {
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_all_pin_names[n]) == 0)
			unlink(path);
	}
	if (rmdir(pin_dir) != 0) {
		/* Best effort only. */
	}
	printf("{\"iface\":");
	og_print_json_string(stdout, iface_name);
	printf(",\"pin_dir\":");
	og_print_json_string(stdout, pin_dir);
	printf(",\"tc_detached\":%s,\"tc_hook_destroyed\":%s,\"egress_prog_pin_found\":%s}\n",
	       tc_detached ? "true" : "false",
	       tc_hook_destroyed ? "true" : "false",
	       egress_pin_found ? "true" : "false");
	return 0;
}

static int og_cmd_og_attach(int argc, char **argv)
{
	const char *positionals[16];
	const char *lan_if_override = NULL;
	const char *netns_arg = NULL;
	const char *tier1_model_path = NULL;
	const char *tier2_model_path = NULL;
	const char *victim_text = NULL;
	const char *wan_if;
	const char *lan_if;
	const char *tier1_obj_path;
	const char *tier2_obj_path;
	const char *lan_obj_path;
	const char *pin_dir;
	long long enforce = 0;
	long long bidir = 0;
	long long ringbuf_enabled = 1;
	long long force_t2 = 0;
	long long capture_horizons = 0;
	long long min_pkts = OG_DEFAULT_MIN_PKTS;
	long long salt = 0;
	long long admission = 2;
	long long rate = 300;
	long long burst = 32;
	long long cooldown_ms = 5000;
	long long sticky = 20;
	long long threshold = 0;
	long long frag_policy = 0;
	long long lan_drop_pct = 0;
	__u32 victim_ip_be = 0;
	int victim_set = 0;
	int npos = 0;
	int i;
	struct og_dt_node tier1_nodes[OG_TIER1_MAX_NODES];
	static struct og_dt_node tier2_nodes[OG_NUM_EXPERTS]
					       [OG_TIER2_MAX_NODES_PER_EXPERT];
	int tier2_counts[OG_NUM_EXPERTS];
	int num_tier1 = 0;
	unsigned int wan_index;
	unsigned int lan_index = 0;
	int has_lan;
	struct og_loaded ld1;
	struct og_loaded ld2;
	struct og_loaded ldlan;
	struct og_rt_config cfg;
	struct og_v2_knobs v2knobs;
	struct bpf_map *map;
	int fd;
	int wan_attached = 0;
	int lan_attached = 0;
	int retcode = 0;
	int ret;
	char path[PATH_MAX];
	size_t name_i;

	memset(&ld1, 0, sizeof(ld1));
	memset(&ld2, 0, sizeof(ld2));
	memset(&ldlan, 0, sizeof(ldlan));
	memset(&v2knobs, 0, sizeof(v2knobs));
	for (i = 0; i < OG_NUM_EXPERTS; i++)
		tier2_counts[i] = 0;

	for (i = 2; i < argc; i++) {
		int v2r = og_parse_v2_knob(argc, argv, &i, &v2knobs);

		if (v2r < 0) {
			og_usage(argv[0]);
			return 2;
		}
		if (v2r > 0)
			continue;
		if (strcmp(argv[i], "--lan-if") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			lan_if_override = argv[++i];
		} else if (strcmp(argv[i], "--netns") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			netns_arg = argv[++i];
		} else if (strcmp(argv[i], "--enforce") == 0) {
			og_parse_bool_opt(argc, argv, &i, &enforce);
		} else if (strcmp(argv[i], "--bidir") == 0) {
			og_parse_bool_opt(argc, argv, &i, &bidir);
		} else if (strcmp(argv[i], "--ringbuf") == 0) {
			og_parse_bool_opt(argc, argv, &i, &ringbuf_enabled);
		} else if (strcmp(argv[i], "--force-t2") == 0 ||
			   strcmp(argv[i], "--force-tier2") == 0) {
			og_parse_bool_opt(argc, argv, &i, &force_t2);
		} else if (strcmp(argv[i], "--capture-horizons") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &capture_horizons) != 0 ||
			    capture_horizons < 0 || capture_horizons > 1) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--tier1-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier1_model_path = argv[++i];
		} else if (strcmp(argv[i], "--tier2-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_model_path = argv[++i];
		} else if (strcmp(argv[i], "--victim-ip") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			victim_text = argv[++i];
			victim_set = 1;
		} else if (strcmp(argv[i], "--min-pkts") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &min_pkts) != 0 ||
			    min_pkts < 1 || min_pkts > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--salt") == 0 ||
			   strcmp(argv[i], "--epoch-salt") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &salt) != 0 ||
			    salt < 0 || salt > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--admission") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &admission) != 0 ||
			    admission < 0 || admission > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--rate") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &rate) != 0 ||
			    rate < 0 || rate > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--burst") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &burst) != 0 ||
			    burst < 0 || burst > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--cooldown-ms") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &cooldown_ms) != 0 ||
			    cooldown_ms < 0 ||
			    (unsigned long long)cooldown_ms >
				    18446744073709551615ULL / 1000000ULL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--sticky-weight-x10") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &sticky) != 0 ||
			    sticky < -1000 || sticky > 1000) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--tier2-threshold") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &threshold) != 0 ||
			    threshold < INT_MIN || threshold > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--frag-policy") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &frag_policy) != 0 ||
			    frag_policy < 0 || frag_policy > 2) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--lan-drop-pct") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &lan_drop_pct) != 0 ||
			    lan_drop_pct < 0 || lan_drop_pct > 100) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strncmp(argv[i], "--", 2) == 0) {
			og_usage(argv[0]);
			return 2;
		} else {
			if (npos >= 16) {
				og_usage(argv[0]);
				return 2;
			}
			positionals[npos++] = argv[i];
		}
	}

	/* Positional forms: the contracted 6-argument form, plus the
	 * 5-argument shorthand with --lan-if (or no LAN at all). */
	if (npos == 6) {
		wan_if = positionals[0];
		lan_if = positionals[1];
		tier1_obj_path = positionals[2];
		tier2_obj_path = positionals[3];
		lan_obj_path = positionals[4];
		pin_dir = positionals[5];
	} else if (npos == 5) {
		wan_if = positionals[0];
		lan_if = lan_if_override != NULL ? lan_if_override : "-";
		tier1_obj_path = positionals[1];
		tier2_obj_path = positionals[2];
		lan_obj_path = positionals[3];
		pin_dir = positionals[4];
	} else {
		og_usage(argv[0]);
		return 2;
	}
	if (lan_if_override != NULL && npos == 6)
		lan_if = lan_if_override;
	has_lan = strcmp(lan_if, "-") != 0;

	if (victim_set &&
	    og_parse_be32_ipv4(victim_text, &victim_ip_be) != 0) {
		fprintf(stderr, "og_loader: invalid --victim-ip '%s'\n",
			victim_text);
		return 2;
	}

	if (tier1_model_path != NULL &&
	    og_parse_tier1_csv(tier1_model_path, tier1_nodes,
			       OG_TIER1_MAX_NODES, &num_tier1) != 0)
		return 1;
	if (tier2_model_path != NULL &&
	    og_parse_tier2_csv(tier2_model_path, tier2_nodes,
			       tier2_counts) != 0)
		return 1;

	og_ensure_bpffs(pin_dir);
	if (og_mkdir_p(pin_dir) != 0) {
		fprintf(stderr, "og_loader: cannot create pin dir '%s': %s\n",
			pin_dir, strerror(errno));
		return 1;
	}

	/* Enter the namespace before any ifindex lookup so wan+lan
	 * resolve in the same netns (Phase 1 setns pattern). */
	if (netns_arg != NULL && og_enter_netns(netns_arg) != 0)
		return 1;

	wan_index = if_nametoindex(wan_if);
	if (wan_index == 0) {
		fprintf(stderr, "og_loader: interface '%s' not found: %s\n",
			wan_if, strerror(errno));
		return 1;
	}
	if (has_lan) {
		lan_index = if_nametoindex(lan_if);
		if (lan_index == 0) {
			fprintf(stderr,
				"og_loader: interface '%s' not found: %s\n",
				lan_if, strerror(errno));
			return 1;
		}
	}

	if (og_load_object(tier1_obj_path, &ld1) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ld1, stderr);

	for (name_i = 0; og_tier1_pin_map_names[name_i] != NULL; name_i++) {
		map = bpf_object__find_map_by_name(ld1.obj,
						   og_tier1_pin_map_names[name_i]);
		if (!map)
			continue;
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_tier1_pin_map_names[name_i]) != 0) {
			fprintf(stderr, "og_loader: pin path too long\n");
			retcode = 1;
			goto out;
		}
		unlink(path);
		if (bpf_map__pin(map, path) != 0) {
			fprintf(stderr, "og_loader: cannot pin %s: %s\n", path,
				strerror(errno));
			retcode = 1;
			goto out;
		}
	}

	/* Record the tier1 program handle like the legacy attach. */
	if (og_join_path(path, sizeof(path), pin_dir, OG_PIN_XDP_LINK) == 0) {
		unlink(path);
		if (bpf_obj_pin(ld1.prog_fd, path) != 0)
			fprintf(stderr,
				"og_loader: warning: cannot pin %s: %s\n", path,
				strerror(errno));
	}

	if (og_load_object_reuse_pinned(tier2_obj_path, &ld2, pin_dir,
					og_tier2_shared_map_names) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ld2, stderr);

	map = bpf_object__find_map_by_name(ld1.obj, "prog_array");
	fd = map ? bpf_map__fd(map) : -1;
	{
		__u32 zero = 0;

		if (fd < 0 ||
		    bpf_map_update_elem(fd, &zero, &ld2.prog_fd, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot insert tier2 prog into prog_array: %s\n",
				strerror(errno));
			retcode = 1;
			goto out;
		}
	}

	if (og_load_object_reuse_pinned(lan_obj_path, &ldlan, pin_dir,
					og_lan_shared_map_names) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ldlan, stderr);

	og_default_rt_config(&cfg);
	cfg.enforce_mode = (__u32)enforce;
	cfg.bidirectional_mode = (__u32)bidir;
	cfg.ringbuf_enabled = (__u32)ringbuf_enabled;
	cfg.force_tier2_mode = (__u32)force_t2;
	cfg.capture_horizons_mode = (__u32)capture_horizons;
	cfg.min_pkts_to_eval = (__u32)min_pkts;
	cfg.epoch_salt = (__u32)salt;
	cfg.admission_threshold = (__u32)admission;
	cfg.ringbuf_rate_per_sec = (__u32)rate;
	cfg.ringbuf_burst = (__u32)burst;
	cfg.ringbuf_cooldown_ns = (__u64)cooldown_ms * 1000000ULL;
	cfg.sticky_weight_x10 = (__u32)(__s32)sticky;
	cfg.tier2_vote_threshold = (__u32)(__s32)threshold;
	cfg.frag_policy = (__u32)frag_policy;
	cfg.lan_drop_prob_pct = (__u32)lan_drop_pct;
	og_apply_v2_knobs(&cfg, &v2knobs);
	if (victim_set)
		cfg.victim_ip_be = victim_ip_be;

	map = bpf_object__find_map_by_name(ld1.obj, "og_config_map");
	fd = map ? bpf_map__fd(map) : -1;
	if (fd < 0 || og_write_rt_config_fd(fd, &cfg) != 0) {
		retcode = 1;
		goto out;
	}

	if (tier1_model_path != NULL) {
		map = bpf_object__find_map_by_name(ld1.obj, "tier1_nodes");
		fd = map ? bpf_map__fd(map) : -1;
		if (fd < 0 ||
		    og_write_tier1_bank_fd(fd, 0, tier1_nodes, num_tier1, 0) != 0) {
			retcode = 1;
			goto out;
		}
	}
	if (tier2_model_path != NULL) {
		map = bpf_object__find_map_by_name(ld1.obj, "tier2_nodes");
		fd = map ? bpf_map__fd(map) : -1;
		if (fd < 0 ||
		    og_write_tier2_bank_fd(fd, 0, tier2_nodes,
					   tier2_counts, 0) != 0) {
			retcode = 1;
			goto out;
		}
	}

	{
		struct bpf_xdp_attach_opts xopts;

		memset(&xopts, 0, sizeof(xopts));
		xopts.sz = sizeof(xopts);
		ret = bpf_xdp_attach((int)wan_index, ld1.prog_fd,
				     XDP_FLAGS_SKB_MODE, &xopts);
		if (ret < 0) {
			fprintf(stderr,
				"og_loader: cannot attach tier1 XDP (SKB mode) to '%s': %s (%d)\n",
				wan_if, strerror(-ret), ret);
			retcode = 1;
			goto out;
		}
		wan_attached = 1;

		if (has_lan) {
			memset(&xopts, 0, sizeof(xopts));
			xopts.sz = sizeof(xopts);
			ret = bpf_xdp_attach((int)lan_index, ldlan.prog_fd,
					     XDP_FLAGS_SKB_MODE, &xopts);
			if (ret < 0) {
				fprintf(stderr,
					"og_loader: cannot attach lan_rx XDP (SKB mode) to '%s': %s (%d)\n",
					lan_if, strerror(-ret), ret);
				retcode = 1;
				goto out;
			}
			lan_attached = 1;
			if (og_join_path(path, sizeof(path), pin_dir,
					 "lan_xdp_link") == 0) {
				unlink(path);
				if (bpf_obj_pin(ldlan.prog_fd, path) != 0)
					fprintf(stderr,
						"og_loader: warning: cannot pin %s: %s\n",
						path, strerror(errno));
			}
		}
	}

	printf("{");
	og_print_obj_json(stdout, "tier1", &ld1);
	printf(",");
	og_print_obj_json(stdout, "tier2", &ld2);
	printf(",");
	og_print_obj_json(stdout, "lan_rx", &ldlan);
	printf(",\"attached\":[");
	og_print_json_string(stdout, wan_if);
	if (lan_attached) {
		printf(",");
		og_print_json_string(stdout, lan_if);
	}
	printf("],\"pin_dir\":");
	og_print_json_string(stdout, pin_dir);
	printf("}\n");

out:
	if (retcode != 0) {
		if (lan_attached)
			og_detach_ifindex(lan_if);
		if (wan_attached)
			og_detach_ifindex(wan_if);
	}
	og_unload_object(&ldlan);
	og_unload_object(&ld2);
	og_unload_object(&ld1);
	return retcode;
}

static int og_cmd_og_detach(int argc, char **argv)
{
	const char *positionals[8];
	const char *netns_arg = NULL;
	const char *lan_if_override = NULL;
	const char *wan_if;
	const char *lan_if;
	const char *pin_dir;
	int npos = 0;
	int i;
	char path[PATH_MAX];
	size_t n;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--netns") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			netns_arg = argv[++i];
		} else if (strcmp(argv[i], "--lan-if") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			lan_if_override = argv[++i];
		} else if (strncmp(argv[i], "--", 2) == 0) {
			og_usage(argv[0]);
			return 2;
		} else {
			if (npos >= 8) {
				og_usage(argv[0]);
				return 2;
			}
			positionals[npos++] = argv[i];
		}
	}

	if (npos == 3) {
		wan_if = positionals[0];
		lan_if = positionals[1];
		pin_dir = positionals[2];
	} else if (npos == 2) {
		wan_if = positionals[0];
		lan_if = "-";
		pin_dir = positionals[1];
	} else {
		og_usage(argv[0]);
		return 2;
	}
	if (lan_if_override != NULL)
		lan_if = lan_if_override;

	if (netns_arg != NULL && og_enter_netns(netns_arg) != 0)
		return 1;

	/* LAN first, then WAN (legacy SKB detach by ifindex). */
	if (strcmp(lan_if, "-") != 0)
		og_detach_ifindex(lan_if);
	og_detach_ifindex(wan_if);

	og_handle_pinned_prog(pin_dir, OG_PIN_XDP_LINK);
	og_handle_pinned_prog(pin_dir, "lan_xdp_link");

	for (n = 0; og_all_pin_names[n] != NULL; n++) {
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_all_pin_names[n]) == 0)
			unlink(path);
	}
	if (rmdir(pin_dir) != 0) {
		/* Best effort only. */
	}
	return 0;
}

static int og_cmd_og_set_config(int argc, char **argv)
{
	const char *pin_dir = NULL;
	const char *victim_text = NULL;
	long long enforce = 0;
	long long bidir = 0;
	long long bank = 0;
	long long salt = 0;
	long long ringbuf_enabled = 0;
	long long rate = 0;
	long long burst = 0;
	long long cooldown_ms = 0;
	long long force_t2 = 0;
	long long capture_horizons = 0;
	long long admission = 0;
	long long min_pkts = 0;
	long long sticky = 0;
	long long threshold = 0;
	long long frag_policy = 0;
	long long lan_drop_pct = 0;
	__u32 victim_ip_be = 0;
	int victim_set = 0;
	int enforce_set = 0;
	int bidir_set = 0;
	int bank_set = 0;
	int salt_set = 0;
	int ringbuf_set = 0;
	int rate_set = 0;
	int burst_set = 0;
	int cooldown_set = 0;
	int force_set = 0;
	int capture_set = 0;
	int admission_set = 0;
	int min_pkts_set = 0;
	int sticky_set = 0;
	int threshold_set = 0;
	int frag_set = 0;
	int lan_drop_set = 0;
	int fd;
	__u32 k = 0;
	struct og_rt_config cfg;
	struct og_v2_knobs v2knobs;
	int i;

	memset(&v2knobs, 0, sizeof(v2knobs));
	for (i = 2; i < argc; i++) {
		int v2r = og_parse_v2_knob(argc, argv, &i, &v2knobs);

		if (v2r < 0) {
			og_usage(argv[0]);
			return 2;
		}
		if (v2r > 0)
			continue;
		if (strcmp(argv[i], "--enforce") == 0) {
			og_parse_bool_opt(argc, argv, &i, &enforce);
			enforce_set = 1;
		} else if (strcmp(argv[i], "--bidir") == 0) {
			og_parse_bool_opt(argc, argv, &i, &bidir);
			bidir_set = 1;
		} else if (strcmp(argv[i], "--ringbuf") == 0) {
			og_parse_bool_opt(argc, argv, &i, &ringbuf_enabled);
			ringbuf_set = 1;
		} else if (strcmp(argv[i], "--force-t2") == 0 ||
			   strcmp(argv[i], "--force-tier2") == 0) {
			og_parse_bool_opt(argc, argv, &i, &force_t2);
			force_set = 1;
		} else if (strcmp(argv[i], "--capture-horizons") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &capture_horizons) != 0 ||
			    capture_horizons < 0 || capture_horizons > 1) {
				og_usage(argv[0]);
				return 2;
			}
			capture_set = 1;
		} else if (strcmp(argv[i], "--bank") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &bank) != 0 ||
			    bank < 0 || bank > 1) {
				og_usage(argv[0]);
				return 2;
			}
			bank_set = 1;
		} else if (strcmp(argv[i], "--salt") == 0 ||
			   strcmp(argv[i], "--epoch-salt") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &salt) != 0 ||
			    salt < 0 || salt > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			salt_set = 1;
		} else if (strcmp(argv[i], "--rate") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &rate) != 0 ||
			    rate < 0 || rate > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			rate_set = 1;
		} else if (strcmp(argv[i], "--burst") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &burst) != 0 ||
			    burst < 0 || burst > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			burst_set = 1;
		} else if (strcmp(argv[i], "--cooldown-ms") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &cooldown_ms) != 0 ||
			    cooldown_ms < 0 ||
			    (unsigned long long)cooldown_ms >
				    18446744073709551615ULL / 1000000ULL) {
				og_usage(argv[0]);
				return 2;
			}
			cooldown_set = 1;
		} else if (strcmp(argv[i], "--admission") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &admission) != 0 ||
			    admission < 0 || admission > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			admission_set = 1;
		} else if (strcmp(argv[i], "--min-pkts") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &min_pkts) != 0 ||
			    min_pkts < 1 || min_pkts > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			min_pkts_set = 1;
		} else if (strcmp(argv[i], "--sticky-weight-x10") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &sticky) != 0 ||
			    sticky < -1000 || sticky > 1000) {
				og_usage(argv[0]);
				return 2;
			}
			sticky_set = 1;
		} else if (strcmp(argv[i], "--tier2-threshold") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &threshold) != 0 ||
			    threshold < INT_MIN || threshold > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
			threshold_set = 1;
		} else if (strcmp(argv[i], "--frag-policy") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &frag_policy) != 0 ||
			    frag_policy < 0 || frag_policy > 2) {
				og_usage(argv[0]);
				return 2;
			}
			frag_set = 1;
		} else if (strcmp(argv[i], "--lan-drop-pct") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &lan_drop_pct) != 0 ||
			    lan_drop_pct < 0 || lan_drop_pct > 100) {
				og_usage(argv[0]);
				return 2;
			}
			lan_drop_set = 1;
		} else if (strcmp(argv[i], "--victim-ip") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			victim_text = argv[++i];
			victim_set = 1;
		} else if (strncmp(argv[i], "--", 2) == 0 || pin_dir != NULL) {
			og_usage(argv[0]);
			return 2;
		} else {
			pin_dir = argv[i];
		}
	}

	if (pin_dir == NULL) {
		og_usage(argv[0]);
		return 2;
	}
	if (victim_set &&
	    og_parse_be32_ipv4(victim_text, &victim_ip_be) != 0) {
		fprintf(stderr, "og_loader: invalid --victim-ip '%s'\n",
			victim_text);
		return 2;
	}
	/* Boolean values consumed by og_parse_bool_opt are 0/1 by
	 * construction; a stray non-boolean token after a boolean
	 * flag lands in the pin/extra-positional checks above and
	 * also exits 2. */

	fd = og_open_pinned(pin_dir, "og_config_map");
	if (fd < 0)
		return 1;
	if (og_rt_config_check_size(fd) != 0) {
		close(fd);
		return 1;
	}
	if (bpf_map_lookup_elem(fd, &k, &cfg) != 0) {
		fprintf(stderr, "og_loader: cannot read og_config_map: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}

	if (enforce_set)
		cfg.enforce_mode = (__u32)enforce;
	if (bidir_set)
		cfg.bidirectional_mode = (__u32)bidir;
	if (bank_set)
		cfg.active_bank_idx = (__u32)bank;
	if (salt_set)
		cfg.epoch_salt = (__u32)salt;
	if (ringbuf_set)
		cfg.ringbuf_enabled = (__u32)ringbuf_enabled;
	if (rate_set)
		cfg.ringbuf_rate_per_sec = (__u32)rate;
	if (burst_set)
		cfg.ringbuf_burst = (__u32)burst;
	if (cooldown_set)
		cfg.ringbuf_cooldown_ns =
			(__u64)cooldown_ms * 1000000ULL;
	if (force_set)
		cfg.force_tier2_mode = (__u32)force_t2;
	if (capture_set)
		cfg.capture_horizons_mode = (__u32)capture_horizons;
	if (admission_set)
		cfg.admission_threshold = (__u32)admission;
	if (min_pkts_set)
		cfg.min_pkts_to_eval = (__u32)min_pkts;
	if (sticky_set)
		cfg.sticky_weight_x10 = (__u32)(__s32)sticky;
	if (threshold_set)
		cfg.tier2_vote_threshold = (__u32)(__s32)threshold;
	if (frag_set)
		cfg.frag_policy = (__u32)frag_policy;
	if (lan_drop_set)
		cfg.lan_drop_prob_pct = (__u32)lan_drop_pct;
	if (victim_set)
		cfg.victim_ip_be = victim_ip_be;
	og_apply_v2_knobs(&cfg, &v2knobs);

	if (og_write_rt_config_fd(fd, &cfg) != 0) {
		close(fd);
		return 1;
	}
	close(fd);
	return 0;
}

static int og_cmd_og_load_models(int argc, char **argv)
{
	const char *pin_dir = NULL;
	const char *tier1_path = NULL;
	const char *tier2_path = NULL;
	long long bank = -1;
	long long pace_us_ll = 0;
	unsigned int pace_us = 0;
	int bank_set = 0;
	int i;
	struct og_dt_node tier1_nodes[OG_TIER1_MAX_NODES];
	static struct og_dt_node tier2_nodes[OG_NUM_EXPERTS]
					       [OG_TIER2_MAX_NODES_PER_EXPERT];
	int tier2_counts[OG_NUM_EXPERTS];
	int num_tier1 = 0;
	int tier1_written = 0;
	int tier2_written = 0;
	int fd;
	int e;

	for (i = 0; i < OG_NUM_EXPERTS; i++)
		tier2_counts[i] = 0;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--bank") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &bank) != 0 ||
			    bank < 0 || bank > 1) {
				og_usage(argv[0]);
				return 2;
			}
			bank_set = 1;
		} else if (strcmp(argv[i], "--tier1") == 0 ||
			   strcmp(argv[i], "--tier1-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier1_path = argv[++i];
		} else if (strcmp(argv[i], "--tier2") == 0 ||
			   strcmp(argv[i], "--tier2-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_path = argv[++i];
		} else if (strcmp(argv[i], "--pace-us") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &pace_us_ll) != 0 ||
			    pace_us_ll < 0 || pace_us_ll > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			pace_us = (unsigned int)pace_us_ll;
		} else if (strncmp(argv[i], "--", 2) == 0 || pin_dir != NULL) {
			og_usage(argv[0]);
			return 2;
		} else {
			pin_dir = argv[i];
		}
	}

	if (pin_dir == NULL || !bank_set ||
	    (tier1_path == NULL && tier2_path == NULL)) {
		og_usage(argv[0]);
		return 2;
	}

	if (tier1_path != NULL &&
	    og_parse_tier1_csv(tier1_path, tier1_nodes, OG_TIER1_MAX_NODES,
			       &num_tier1) != 0)
		return 1;
	if (tier2_path != NULL &&
	    og_parse_tier2_csv(tier2_path, tier2_nodes, tier2_counts) != 0)
		return 1;

	/* Zero-then-write the requested bank slices only; the active
	 * bank in og_config_map is deliberately not flipped here. */
	if (tier1_path != NULL) {
		fd = og_open_pinned(pin_dir, "tier1_nodes");
		if (fd < 0)
			return 1;
		if (og_write_tier1_bank_fd(fd, (__u32)bank, tier1_nodes,
					   num_tier1, pace_us) != 0) {
			close(fd);
			return 1;
		}
		close(fd);
		tier1_written = num_tier1;
	}
	if (tier2_path != NULL) {
		fd = og_open_pinned(pin_dir, "tier2_nodes");
		if (fd < 0)
			return 1;
		if (og_write_tier2_bank_fd(fd, (__u32)bank, tier2_nodes,
					   tier2_counts, pace_us) != 0) {
			close(fd);
			return 1;
		}
		close(fd);
		for (e = 0; e < OG_NUM_EXPERTS; e++)
			tier2_written += tier2_counts[e];
	}

	printf("{\"bank\":%lld,\"tier1_nodes_written\":%d,\"tier2_nodes_written\":%d}\n",
	       bank, tier1_written, tier2_written);
	return 0;
}

/* og-hot-swap: stage a new tier1+tier2 model pair into the shadow
 * (inactive) bank, then flip og_config_map.active_bank_idx to it
 * with a single config-map write. The shadow bank must differ from
 * the active bank read from og_config_map[0]; a request naming the
 * active bank is refused before any map write. Stage 1 parses both
 * CSVs with the same parsers og-load-models uses and writes them
 * with the same bank writers (identical tier1 base and tier2
 * per-expert offsets), paced after every 16 updates when --pace-us
 * is given; any stage-1 failure leaves the config untouched. Stage 2
 * applies the optional tier2-threshold / sticky-weight / epoch-salt
 * overrides and publishes the shadow bank. On success exactly one
 * JSON line is printed: shadow_write_ms is stage-1 milliseconds as
 * a double (%.3f), atomic_flip_us is the stage-2 flip in integer
 * microseconds. */
static int og_cmd_og_hot_swap(int argc, char **argv)
{
	const char *pin_dir = NULL;
	const char *tier1_path = NULL;
	const char *tier2_path = NULL;
	long long shadow_bank_ll = -1;
	long long tier2_thr = 0;
	long long sticky_weight = 0;
	long long sticky_weight_x10 = 0;
	long long other_weight = 0;
	long long new_salt = 0;
	long long pace_us_ll = 0;
	unsigned int pace_us = 0;
	unsigned int old_bank;
	unsigned int new_bank;
	unsigned int tier1_nodes_written = 0;
	unsigned int tier2_nodes_written = 0;
	int shadow_bank_set = 0;
	int tier2_thr_set = 0;
	int sticky_set = 0;
	int sticky_weight_x10_set = 0;
	int other_weight_set = 0;
	int new_salt_set = 0;
	int i;
	int e;
	struct og_rt_config cfg;
	struct timespec t0;
	struct timespec t1;
	struct timespec t2;
	struct og_dt_node tier1_nodes[OG_TIER1_MAX_NODES];
	static struct og_dt_node tier2_nodes[OG_NUM_EXPERTS]
					       [OG_TIER2_MAX_NODES_PER_EXPERT];
	int tier2_counts[OG_NUM_EXPERTS];
	int num_tier1 = 0;
	int cfg_fd;
	int tier1_fd;
	int tier2_fd;
	int flip_ret;
	double shadow_write_ms;
	long long atomic_flip_us;

	for (e = 0; e < OG_NUM_EXPERTS; e++)
		tier2_counts[e] = 0;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--shadow-bank") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &shadow_bank_ll) != 0 ||
			    shadow_bank_ll < 0 || shadow_bank_ll > 1) {
				og_usage(argv[0]);
				return 2;
			}
			shadow_bank_set = 1;
		} else if (strcmp(argv[i], "--tier1") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier1_path = argv[++i];
		} else if (strcmp(argv[i], "--tier2") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_path = argv[++i];
		} else if (strcmp(argv[i], "--tier2-thr") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &tier2_thr) != 0 ||
			    tier2_thr < INT_MIN || tier2_thr > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_thr_set = 1;
		} else if (strcmp(argv[i], "--sticky-weight") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &sticky_weight) != 0 ||
			    sticky_weight < 0 || sticky_weight > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			sticky_set = 1;
		} else if (strcmp(argv[i], "--sticky-weight-x10") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &sticky_weight_x10) != 0 ||
			    sticky_weight_x10 < INT_MIN ||
			    sticky_weight_x10 > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
			sticky_weight_x10_set = 1;
		} else if (strcmp(argv[i], "--other-weight") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &other_weight) != 0 ||
			    other_weight < 0 || other_weight > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			other_weight_set = 1;
		} else if (strcmp(argv[i], "--new-salt") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &new_salt) != 0 ||
			    new_salt < 0 || new_salt > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			new_salt_set = 1;
		} else if (strcmp(argv[i], "--pace-us") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &pace_us_ll) != 0 ||
			    pace_us_ll < 0 || pace_us_ll > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			pace_us = (unsigned int)pace_us_ll;
		} else if (strncmp(argv[i], "--", 2) == 0 || pin_dir != NULL) {
			og_usage(argv[0]);
			return 2;
		} else {
			pin_dir = argv[i];
		}
	}

	if (pin_dir == NULL || !shadow_bank_set ||
	    tier1_path == NULL || tier2_path == NULL) {
		og_usage(argv[0]);
		return 2;
	}

	/* Refuse to overwrite the active bank before opening the tier
	 * maps or writing anything: the only map touched so far is a
	 * read of og_config_map[0]. Size-guard first: a value_size
	 * mismatch fails before any shadow staging, leaving the
	 * active bank untouched. */
	cfg_fd = og_open_pinned(pin_dir, "og_config_map");
	if (cfg_fd < 0)
		return 1;
	if (og_rt_config_check_size(cfg_fd) != 0) {
		close(cfg_fd);
		return 1;
	}
	memset(&cfg, 0, sizeof(cfg));
	{
		__u32 k = 0;

		if (bpf_map_lookup_elem(cfg_fd, &k, &cfg) != 0) {
			fprintf(stderr, "og_loader: cannot read og_config_map: %s\n",
				strerror(errno));
			close(cfg_fd);
			return 1;
		}
	}
	old_bank = cfg.active_bank_idx & 1U;
	new_bank = (unsigned int)shadow_bank_ll;
	if (new_bank == old_bank) {
		fprintf(stderr,
			"og_loader: og-hot-swap: refusing to overwrite active bank %u: --shadow-bank %u is the active bank; no maps written\n",
			old_bank, new_bank);
		close(cfg_fd);
		return 1;
	}

	/* Stage 1: parse both models, then write the shadow bank. Any
	 * failure here returns without flipping og_config_map. */
	if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
		fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
			strerror(errno));
		close(cfg_fd);
		return 1;
	}
	if (og_parse_tier1_csv(tier1_path, tier1_nodes, OG_TIER1_MAX_NODES,
			       &num_tier1) != 0) {
		close(cfg_fd);
		return 1;
	}
	if (og_parse_tier2_csv(tier2_path, tier2_nodes, tier2_counts) != 0) {
		close(cfg_fd);
		return 1;
	}
	tier1_fd = og_open_pinned(pin_dir, "tier1_nodes");
	if (tier1_fd < 0) {
		close(cfg_fd);
		return 1;
	}
	tier2_fd = og_open_pinned(pin_dir, "tier2_nodes");
	if (tier2_fd < 0) {
		close(tier1_fd);
		close(cfg_fd);
		return 1;
	}
	if (og_write_tier1_bank_fd(tier1_fd, (__u32)new_bank, tier1_nodes,
				   num_tier1, pace_us) != 0) {
		close(tier2_fd);
		close(tier1_fd);
		close(cfg_fd);
		return 1;
	}
	tier1_nodes_written = (unsigned int)num_tier1;
	if (og_write_tier2_bank_fd(tier2_fd, (__u32)new_bank, tier2_nodes,
				   tier2_counts, pace_us) != 0) {
		close(tier2_fd);
		close(tier1_fd);
		close(cfg_fd);
		return 1;
	}
	for (e = 0; e < OG_NUM_EXPERTS; e++)
		tier2_nodes_written += (unsigned int)tier2_counts[e];

	/* Stage 2: one config-map write flips the active bank (plus any
	 * requested threshold/weight/salt overrides). */
	if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
		fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
			strerror(errno));
		close(tier2_fd);
		close(tier1_fd);
		close(cfg_fd);
		return 1;
	}
	cfg.active_bank_idx = (__u32)new_bank;
	if (tier2_thr_set)
		cfg.tier2_vote_threshold = (__u32)tier2_thr;
	if (sticky_set)
		cfg.sticky_weight = (__u32)sticky_weight;
	if (sticky_weight_x10_set)
		cfg.sticky_weight_x10 = (__u32)(__s32)sticky_weight_x10;
	if (other_weight_set)
		cfg.other_weight = (__u32)other_weight;
	if (new_salt_set)
		cfg.epoch_salt = (__u32)new_salt;
	/* t2 is taken immediately after the single config write, before
	 * branching on its result, so a (not expected) clock failure here
	 * after a successful flip cannot turn a completed flip into a
	 * reported failure; t2 then falls back to t1 (flip_us == 0). */
	flip_ret = og_write_rt_config_fd(cfg_fd, &cfg);
	if (clock_gettime(CLOCK_MONOTONIC, &t2) != 0)
		t2 = t1;
	if (flip_ret != 0) {
		close(tier2_fd);
		close(tier1_fd);
		close(cfg_fd);
		return 1;
	}

	shadow_write_ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0 +
			(double)(t1.tv_nsec - t0.tv_nsec) / 1000000.0;
	atomic_flip_us = (long long)(t2.tv_sec - t1.tv_sec) * 1000000LL +
			(long long)(t2.tv_nsec - t1.tv_nsec) / 1000LL;

	close(tier2_fd);
	close(tier1_fd);
	close(cfg_fd);

	printf("{\"old_bank\": %u, \"new_bank\": %u, \"tier1_nodes_written\": %u, \"tier2_nodes_written\": %u, \"pace_us\": %u, \"shadow_write_ms\": %.3f, \"atomic_flip_us\": %lld}\n",
	       old_bank, new_bank, tier1_nodes_written, tier2_nodes_written,
	       pace_us, shadow_write_ms, atomic_flip_us);
	return 0;
}

/* og-flip-bank: read-modify-write the pinned og_config_map in a
 * single update. Idempotent: flipping to the already-active bank
 * succeeds with flipped:false (optional fields still applied). */
static int og_cmd_og_flip_bank(int argc, char **argv)
{
	const char *pin_dir = NULL;
	long long bank_ll = -1;
	long long sticky_weight = 0;
	long long other_weight = 0;
	long long tier2_thr = 0;
	int bank_set = 0;
	int sticky_set = 0;
	int other_weight_set = 0;
	int tier2_thr_set = 0;
	int fd;
	int i;
	struct og_rt_config cfg;
	__u32 k = 0;
	unsigned int old_bank;
	unsigned int new_bank;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--bank") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &bank_ll) != 0 ||
			    bank_ll < 0 || bank_ll > 1) {
				og_usage(argv[0]);
				return 2;
			}
			bank_set = 1;
		} else if (strcmp(argv[i], "--sticky-weight") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &sticky_weight) != 0 ||
			    sticky_weight < 0 || sticky_weight > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			sticky_set = 1;
		} else if (strcmp(argv[i], "--other-weight") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &other_weight) != 0 ||
			    other_weight < 0 || other_weight > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			other_weight_set = 1;
		} else if (strcmp(argv[i], "--tier2-thr") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &tier2_thr) != 0 ||
			    tier2_thr < INT_MIN || tier2_thr > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_thr_set = 1;
		} else if (strncmp(argv[i], "--", 2) == 0 || pin_dir != NULL) {
			og_usage(argv[0]);
			return 2;
		} else {
			pin_dir = argv[i];
		}
	}
	if (pin_dir == NULL || !bank_set) {
		og_usage(argv[0]);
		return 2;
	}
	fd = og_open_pinned(pin_dir, "og_config_map");
	if (fd < 0)
		return 1;
	if (og_rt_config_check_size(fd) != 0) {
		close(fd);
		return 1;
	}
	memset(&cfg, 0, sizeof(cfg));
	if (bpf_map_lookup_elem(fd, &k, &cfg) != 0) {
		fprintf(stderr, "og_loader: cannot read og_config_map: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	old_bank = cfg.active_bank_idx & 1U;
	new_bank = (unsigned int)bank_ll & 1U;
	cfg.active_bank_idx = (__u32)new_bank;
	if (sticky_set)
		cfg.sticky_weight = (__u32)sticky_weight;
	if (other_weight_set)
		cfg.other_weight = (__u32)other_weight;
	if (tier2_thr_set)
		cfg.tier2_vote_threshold = (__u32)tier2_thr;
	if (og_write_rt_config_fd(fd, &cfg) != 0) {
		close(fd);
		return 1;
	}
	close(fd);
	printf("{\"pin_dir\":");
	og_print_json_string(stdout, pin_dir);
	printf(",\"old_bank\":%u,\"new_bank\":%u,\"active_bank_idx\":%u,\"flipped\":%s}\n",
	       old_bank, new_bank, new_bank,
	       old_bank != new_bank ? "true" : "false");
	return 0;
}

/* Userspace equivalent of bpf_ktime_get_ns(): CLOCK_MONOTONIC in
 * nanoseconds. Used only to stamp seeded bench flow state so the
 * first real bench packet computes a near-zero IAT instead of a
 * huge IAT against a zero last_ts_ns. */
static __u64 og_now_monotonic_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static int og_cmd_og_bench(int argc, char **argv)
{
	const char *positionals[8];
	const char *tier1_obj_path = NULL;
	const char *tier2_obj_path = NULL;
	const char *tier1_model_path = NULL;
	const char *tier2_model_path = NULL;
	const char *mode = "cascaded";
	const char *input_flows_path = NULL;
	struct og_bench_profile bench_profile;
	long long repeats = OG_BENCH_DEFAULT_REPEATS;
	long long force_ll = 0;
	int force_set = 0;
	int force_tier2 = 0;
	long long seed_pkt_count = 0;
	long long seed_srv_pkts = 0;
	long long seed_srv_bytes = 0;
	long long seed_pkt_len = 0;
	long long reseed_every = 0;
	long long batches = 1;
	long long audit_mask = -1;
	long long seed_win_pkts = -1;
	long long seed_epoch = -1;
	long long seed_cached_epoch = -1;
	long long seed_ewma_iat_us = -1;
	int seed_srv_pkts_set = 0;
	int seed_srv_bytes_set = 0;
	int seed_win_pkts_set = 0;
	int seed_epoch_set = 0;
	int seed_cached_epoch_set = 0;
	int seed_ewma_iat_us_set = 0;
	int npos = 0;
	int i;
	struct og_dt_node tier1_nodes[OG_TIER1_MAX_NODES];
	static struct og_dt_node tier2_nodes[OG_NUM_EXPERTS]
					       [OG_TIER2_MAX_NODES_PER_EXPERT];
	int tier2_counts[OG_NUM_EXPERTS];
	int num_tier1 = 0;
	int model_loaded = 0;
	struct og_loaded ld1;
	struct og_loaded ld2;
	struct bpf_map *map;
	int metrics_fd = -1;
	int prog_array_fd = -1;
	struct og_metrics before;
	struct og_metrics after;
	struct og_rt_config cfg;
	struct og_flow_key bench_key;
	struct og_flow_state seed_st;
	struct og_flow_state snap_st;
	struct og_lan_reply_state seed_lan;
	struct og_egress_reply seed_eg;
	int egress_valid = 0;
	int have_snapshot = 0;
	int flow_fd = -1;
	int lan_fd = -1;
	int eg_fd = -1;
	int suspect_fd = -1;
	long long batch_total_pkts = 0;
	__u64 acc_wall_ns = 0;
	__u64 acc_kernel_ns = 0;
	__u64 kernel_ns_per_pkt = 0;
	unsigned int last_retval = 0;
	unsigned char pkt[1500];
	unsigned char pkt_out[1500];
	struct bpf_test_run_opts opts;
	struct timespec t0;
	struct timespec t1;
	long long total_wall_ns;
	long long wall_ns_per_pkt;
	unsigned int kernel_duration = 0;
	unsigned int ret_val = 0;
	int retcode = 0;
	int ret;
	__u32 zero = 0;

	memset(&ld1, 0, sizeof(ld1));
	memset(&ld2, 0, sizeof(ld2));
	memset(&before, 0, sizeof(before));
	og_bench_profile_default(&bench_profile);
	memset(&after, 0, sizeof(after));
	memset(&bench_key, 0, sizeof(bench_key));
	memset(&seed_st, 0, sizeof(seed_st));
	memset(&snap_st, 0, sizeof(snap_st));
	memset(&seed_lan, 0, sizeof(seed_lan));
	memset(&seed_eg, 0, sizeof(seed_eg));
	for (i = 0; i < OG_NUM_EXPERTS; i++)
		tier2_counts[i] = 0;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--mode") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			mode = argv[++i];
		} else if (strcmp(argv[i], "--force-t2") == 0 ||
			   strcmp(argv[i], "--force-tier2") == 0) {
			og_parse_bool_opt(argc, argv, &i, &force_ll);
			force_set = 1;
		} else if (strcmp(argv[i], "--repeats") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &repeats) != 0 ||
			    repeats <= 0 || repeats > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--seed-pkt-count") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_pkt_count) != 0 ||
			    seed_pkt_count < 0 || seed_pkt_count > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--seed-srv-pkts") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_srv_pkts) != 0 ||
			    seed_srv_pkts < 0) {
				og_usage(argv[0]);
				return 2;
			}
			seed_srv_pkts_set = 1;
		} else if (strcmp(argv[i], "--seed-srv-bytes") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_srv_bytes) != 0 ||
			    seed_srv_bytes < 0) {
				og_usage(argv[0]);
				return 2;
			}
			seed_srv_bytes_set = 1;
		} else if (strcmp(argv[i], "--seed-pkt-len") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_pkt_len) != 0 ||
			    seed_pkt_len < 0 || seed_pkt_len > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--reseed-every") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &reseed_every) != 0 ||
			    reseed_every < 0 || reseed_every > 24) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--batches") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &batches) != 0 ||
			    batches < 1 || batches > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--audit-mask") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &audit_mask) != 0 ||
			    audit_mask < 0 || audit_mask > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
		} else if (strcmp(argv[i], "--seed-win-pkts") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_win_pkts) != 0 ||
			    seed_win_pkts < 0 || seed_win_pkts > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
			seed_win_pkts_set = 1;
		} else if (strcmp(argv[i], "--seed-epoch") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_epoch) != 0 ||
			    seed_epoch < 0 || seed_epoch > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			seed_epoch_set = 1;
		} else if (strcmp(argv[i], "--seed-cached-epoch") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_cached_epoch) != 0 ||
			    seed_cached_epoch < 0 || seed_cached_epoch > 4294967295LL) {
				og_usage(argv[0]);
				return 2;
			}
			seed_cached_epoch_set = 1;
		} else if (strcmp(argv[i], "--seed-ewma-iat-us") == 0) {
			if (i + 1 >= argc ||
			    og_parse_ll(argv[++i], &seed_ewma_iat_us) != 0 ||
			    seed_ewma_iat_us < 0 || seed_ewma_iat_us > INT_MAX) {
				og_usage(argv[0]);
				return 2;
			}
			seed_ewma_iat_us_set = 1;
		} else if (strcmp(argv[i], "--input-flows") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			input_flows_path = argv[++i];
		} else if (strcmp(argv[i], "--tier1-obj") == 0 ||
			   strcmp(argv[i], "--tier1") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier1_obj_path = argv[++i];
		} else if (strcmp(argv[i], "--tier2-obj") == 0 ||
			   strcmp(argv[i], "--tier2") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_obj_path = argv[++i];
		} else if (strcmp(argv[i], "--tier1-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier1_model_path = argv[++i];
		} else if (strcmp(argv[i], "--tier2-model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier2_model_path = argv[++i];
		} else if (strcmp(argv[i], "--model") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			tier1_model_path = argv[++i];
		} else if (strncmp(argv[i], "--", 2) == 0) {
			og_usage(argv[0]);
			return 2;
		} else {
			if (npos >= 8) {
				og_usage(argv[0]);
				return 2;
			}
			positionals[npos++] = argv[i];
		}
	}

	if (tier1_obj_path != NULL && tier2_obj_path != NULL) {
		if (npos != 0) {
			og_usage(argv[0]);
			return 2;
		}
	} else if (tier1_obj_path != NULL) {
		if (npos != 1) {
			og_usage(argv[0]);
			return 2;
		}
		tier2_obj_path = positionals[0];
	} else if (tier2_obj_path != NULL) {
		if (npos != 1) {
			og_usage(argv[0]);
			return 2;
		}
		tier1_obj_path = positionals[0];
	} else if (npos == 4 && tier1_model_path == NULL &&
		   tier2_model_path == NULL) {
		/* Shorthand: <tier1_obj> <tier2_obj> <tier1.csv> <tier2.csv> */
		tier1_obj_path = positionals[0];
		tier2_obj_path = positionals[1];
		tier1_model_path = positionals[2];
		tier2_model_path = positionals[3];
	} else {
		if (npos != 2) {
			og_usage(argv[0]);
			return 2;
		}
		tier1_obj_path = positionals[0];
		tier2_obj_path = positionals[1];
	}

	if (force_set)
		force_tier2 = (int)force_ll;
	else if (strstr(mode, "tier2") != NULL || strstr(mode, "force") != NULL)
		force_tier2 = 1;

	/* Seed-flag validation is a usage error and happens before any
	 * BPF load, like --input-flows parsing below. LAN-reply seeding
	 * only makes sense attached to a seeded flow. */
	if ((seed_srv_pkts_set || seed_srv_bytes_set) &&
	    seed_pkt_count == 0) {
		og_usage(argv[0]);
		return 2;
	}
	if (!seed_win_pkts_set)
		seed_win_pkts = reseed_every > 0 ? 5 : 0;
	if (!seed_epoch_set)
		seed_epoch = reseed_every > 0 ? 1 : 0;
	if (!seed_cached_epoch_set)
		seed_cached_epoch = reseed_every > 0 ? seed_epoch : 0;
	if (!seed_ewma_iat_us_set)
		seed_ewma_iat_us = reseed_every > 0 ? 1000 : 0;
	if (reseed_every > 0 &&
	    (seed_pkt_count == 0 || seed_win_pkts + reseed_every > 32 ||
	     batches > INT_MAX / reseed_every)) {
		og_usage(argv[0]);
		return 2;
	}

	/* Parse --input-flows before loading any BPF object. */
	if (input_flows_path != NULL &&
	    og_parse_input_flows_csv(input_flows_path, &bench_profile) != 0)
		return 1;

	if (tier1_model_path != NULL &&
	    og_parse_tier1_csv(tier1_model_path, tier1_nodes,
			       OG_TIER1_MAX_NODES, &num_tier1) != 0)
		return 1;
	if (tier2_model_path != NULL &&
	    og_parse_tier2_csv(tier2_model_path, tier2_nodes,
			       tier2_counts) != 0)
		return 1;

	if (og_load_object(tier1_obj_path, &ld1) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ld1, stderr);

	if (og_open_object(tier2_obj_path, &ld2) != 0) {
		retcode = 1;
		goto out;
	}
	if (og_reuse_maps_from_object(ld2.obj, ld1.obj,
				      og_tier2_shared_map_names) != 0) {
		og_close_loaded_failed(&ld2);
		retcode = 1;
		goto out;
	}
	if (og_finish_loaded_object(tier2_obj_path, &ld2) != 0) {
		retcode = 1;
		goto out;
	}
	og_print_load_summary(&ld2, stderr);

	map = bpf_object__find_map_by_name(ld1.obj, "prog_array");
	prog_array_fd = map ? bpf_map__fd(map) : -1;
	if (prog_array_fd < 0 ||
	    bpf_map_update_elem(prog_array_fd, &zero, &ld2.prog_fd, 0) != 0) {
		fprintf(stderr,
			"og_loader: cannot insert tier2 prog into prog_array: %s\n",
			strerror(errno));
		retcode = 1;
		goto out;
	}

	if (tier1_model_path != NULL) {
		map = bpf_object__find_map_by_name(ld1.obj, "tier1_nodes");
		if (!map ||
		    og_write_tier1_bank_fd(bpf_map__fd(map), 0, tier1_nodes,
					   num_tier1, 0) != 0) {
			retcode = 1;
			goto out;
		}
		model_loaded = 1;
	}
	if (tier2_model_path != NULL) {
		map = bpf_object__find_map_by_name(ld1.obj, "tier2_nodes");
		if (!map ||
		    og_write_tier2_bank_fd(bpf_map__fd(map), 0, tier2_nodes,
					   tier2_counts, 0) != 0) {
			retcode = 1;
			goto out;
		}
		model_loaded = 1;
	}

	map = bpf_object__find_map_by_name(ld1.obj, "og_metrics_map");
	metrics_fd = map ? bpf_map__fd(map) : -1;
	if (metrics_fd < 0) {
		fprintf(stderr, "og_loader: bench object has no og_metrics_map\n");
		retcode = 1;
		goto out;
	}

	map = bpf_object__find_map_by_name(ld1.obj, "og_config_map");
	if (!map) {
		fprintf(stderr, "og_loader: bench object has no og_config_map\n");
		retcode = 1;
		goto out;
	}
	og_default_rt_config(&cfg);
	if (audit_mask >= 0)
		cfg.fast_path_audit_mask = (__u32)audit_mask;
	cfg.enforce_mode = 0;
	cfg.bidirectional_mode = seed_pkt_count > 0 ? 1 : 0;
	/* Admission threshold 1: the bench packet repeats one flow,
	 * and a threshold above 1 would keep filtering its SYNs. */
	cfg.admission_threshold = 1;
	cfg.min_pkts_to_eval = OG_DEFAULT_MIN_PKTS;
	cfg.ringbuf_enabled = 0;
	cfg.force_tier2_mode = (__u32)force_tier2;
	if (og_write_rt_config_fd(bpf_map__fd(map), &cfg) != 0) {
		retcode = 1;
		goto out;
	}

	/* Phase 4A bench seeding (after objects, prog_array wiring,
	 * models, and bench config above): pre-populate the bench
	 * flow and its canonical LAN-reply entry so the first warmup
	 * packet already sees pkt_count/srv features instead of a
	 * fresh flow. first/last are stamped with the loader's
	 * CLOCK_MONOTONIC now (the userspace equivalent of
	 * bpf_ktime_get_ns()) so the first bench packet IAT is ~0
	 * rather than huge against a zero timestamp. */
	if (seed_pkt_count > 0) {
		__u64 seed_len;
		__u64 seed_now_ns;
		__u32 seed_src_ip_be = 0;
		__u32 seed_dst_ip_be = 0;
		int seed_fd;

		seed_len = seed_pkt_len > 0 ? (__u64)seed_pkt_len :
			(__u64)bench_profile.pkt_len;
		seed_now_ns = og_now_monotonic_ns();

		memset(&bench_key, 0, sizeof(bench_key));
		if (og_parse_be32_ipv4("10.10.1.2", &seed_src_ip_be) != 0 ||
		    og_parse_be32_ipv4("10.10.2.2", &seed_dst_ip_be) != 0) {
			fprintf(stderr,
				"og_loader: cannot parse bench seed addresses\n");
			retcode = 1;
			goto out;
		}
		/* Must exactly match the key tier1 builds from the
		 * bench packet (see og_build_bench_packet_sized). */
		/* v2 canonical key: family AF_INET, wire addresses in
		 * word 0, ports as-on-wire (__be16). */
		bench_key.family = OG_AF_INET;
		bench_key.src_ip[0] = seed_src_ip_be;
		bench_key.dst_ip[0] = seed_dst_ip_be;
		bench_key.src_port = htons(49152U);
		bench_key.dst_port = htons(bench_profile.dst_port);
		bench_key.proto = 6;

		memset(&seed_st, 0, sizeof(seed_st));
		seed_st.pkt_count = (__u64)seed_pkt_count;
		seed_st.byte_count = (__u64)seed_pkt_count * seed_len;
		seed_st.min_pkt_len = seed_len;
		seed_st.max_pkt_len = seed_len;
		seed_st.first_ts_ns = seed_now_ns;
		seed_st.last_ts_ns = seed_now_ns;
		seed_st.syn_cnt =
			(bench_profile.tcp_flags & OG_BENCH_TCP_SYN) ? 1 : 0;
		seed_st.ack_cnt =
			(bench_profile.tcp_flags & OG_BENCH_TCP_ACK) ? 1 : 0;
		seed_st.psh_cnt =
			(bench_profile.tcp_flags & OG_BENCH_TCP_PSH) ? 1 : 0;
		seed_st.small_pkt_cnt =
			seed_len <= 100 ? (__u64)seed_pkt_count : 0;
		seed_st.expert_id = og_expert_id(&bench_key, cfg.epoch_salt);
		seed_st.model_gen_id = 0;
		seed_st.tier_state = OG_TIER_STATE_FLOW;
		seed_st.ever_evaluated = seed_pkt_count >= 4 ? 1 : 0;
		if (reseed_every > 0) {
			__u64 iat_ns = (__u64)seed_ewma_iat_us * 1000ULL;
			__u64 last_ns = (seed_ewma_iat_us > 0 &&
					 seed_now_ns > iat_ns) ?
				seed_now_ns - iat_ns : seed_now_ns;

			seed_st.win_pkts = (__u64)seed_win_pkts;
			seed_st.win_bytes = (__u64)seed_win_pkts * seed_len;
			if (seed_win_pkts > 0) {
				seed_st.win_min_pkt_len = seed_len;
				seed_st.win_max_pkt_len = seed_len;
				seed_st.win_small_pkt_cnt =
					seed_len <= 100 ?
					(__u64)seed_win_pkts : 0;
			}
			seed_st.ewma_pkt_len = seed_len;
			seed_st.ewma_iat_us = (__u64)seed_ewma_iat_us;
			seed_st.epoch_id = (__u32)seed_epoch;
			seed_st.fast_pass_cached_epoch =
				(__u32)seed_cached_epoch;
			seed_st.last_ts_ns = last_ns;
			seed_st.last_pkt_ns = last_ns;
			if (seed_win_pkts > 0) {
				__u64 win_span_ns =
					(__u64)(seed_win_pkts - 1) * iat_ns;

				seed_st.win_start_ns =
					last_ns >= win_span_ns ?
					last_ns - win_span_ns : last_ns;
			} else {
				seed_st.win_start_ns = seed_now_ns;
			}
			if (seed_win_pkts > 1) {
				seed_st.win_min_iat_us =
					(__u64)seed_ewma_iat_us;
				seed_st.win_max_iat_us =
					(__u64)seed_ewma_iat_us;
			}
		}

		map = bpf_object__find_map_by_name(ld1.obj, "flow_table");
		seed_fd = map ? bpf_map__fd(map) : -1;
		if (seed_fd < 0 ||
		    bpf_map_update_elem(seed_fd, &bench_key, &seed_st, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot seed bench flow_table: %s\n",
				strerror(errno));
			retcode = 1;
			goto out;
		}
		flow_fd = seed_fd;

		memset(&seed_lan, 0, sizeof(seed_lan));
		seed_lan.srv_pkts = (__u64)seed_srv_pkts;
		seed_lan.srv_bytes = (__u64)seed_srv_bytes;
		seed_lan.srv_ack_seen = seed_srv_pkts > 0 ? 1 : 0;
		seed_lan.srv_rst_seen = 0;
		map = bpf_object__find_map_by_name(ld1.obj,
					       "lan_reply_map");
		seed_fd = map ? bpf_map__fd(map) : -1;
		if (seed_fd < 0 ||
		    bpf_map_update_elem(seed_fd, &bench_key, &seed_lan, 0) != 0) {
			fprintf(stderr,
				"og_loader: cannot seed bench lan_reply_map: %s\n",
				strerror(errno));
			retcode = 1;
			goto out;
		}
		lan_fd = seed_fd;

		/* v2: seed the egress reply entry too (skipped when
		 * the loaded tier1 object predates egress_reply_map);
		 * base_srv_* stay 0 so win_srv_* equal the seeded
		 * cumulative totals. */
		map = bpf_object__find_map_by_name(ld1.obj,
					       "egress_reply_map");
		if (map) {
			memset(&seed_eg, 0, sizeof(seed_eg));
			seed_eg.srv_pkts = (__u64)seed_srv_pkts;
			seed_eg.srv_bytes = (__u64)seed_srv_bytes;
			seed_eg.first_reply_ns =
				seed_srv_pkts > 0 ? seed_now_ns : 0;
			seed_eg.last_reply_ns = seed_eg.first_reply_ns;
			seed_eg.syn_ack_seen =
				seed_srv_pkts > 0 ? 1 : 0;
			seed_fd = bpf_map__fd(map);
			if (seed_fd < 0 ||
			    bpf_map_update_elem(seed_fd, &bench_key,
						&seed_eg, 0) != 0) {
				fprintf(stderr,
					"og_loader: cannot seed bench egress_reply_map: %s\n",
					strerror(errno));
				retcode = 1;
				goto out;
			}
			eg_fd = seed_fd;
			egress_valid = 1;
		}
		map = bpf_object__find_map_by_name(ld1.obj,
					       "suspect_flow_map");
		suspect_fd = map ? bpf_map__fd(map) : -1;
		snap_st = seed_st;
		have_snapshot = 1;
	}

	og_build_bench_packet_sized(pkt,
				(size_t)bench_profile.pkt_len,
				bench_profile.dst_port,
				bench_profile.tcp_flags);

	memset(&opts, 0, sizeof(opts));
	opts.sz = sizeof(opts);
	opts.data_in = pkt;
	opts.data_size_in = (__u32)bench_profile.pkt_len;
	opts.data_out = pkt_out;
	opts.data_size_out = (__u32)bench_profile.pkt_len;
	opts.repeat = 1;
	ret = bpf_prog_test_run_opts(ld1.prog_fd, &opts);
	if (ret != 0) {
		fprintf(stderr, "og_loader: bench warmup test run failed: %s (%d)\n",
			ret < 0 ? strerror(-ret) : "unknown error", ret);
		retcode = 1;
		goto out;
	}

	if (og_read_og_metrics_sum(metrics_fd, &before) != 0) {
		retcode = 1;
		goto out;
	}

	if (reseed_every > 0) {
		long long b;

		batch_total_pkts = reseed_every * batches;
		for (b = 0; b < batches; b++) {
			__u64 rnow;
			__u64 base;
			__u64 win_span_ns;
			__int128 span;
			long long delta_ns;

			/* Re-stamp times at restore so first IAT ~U, not elapsed wall time. */
			rnow = og_now_monotonic_ns();
			base = (seed_ewma_iat_us > 0 &&
				rnow > (__u64)seed_ewma_iat_us * 1000ULL) ?
				rnow - (__u64)seed_ewma_iat_us * 1000ULL : rnow;
			snap_st.last_ts_ns = base;
			snap_st.last_pkt_ns = base;
			span = (__int128)seed_pkt_count *
				(__int128)seed_ewma_iat_us * 1000;
			snap_st.first_ts_ns = (span < (__int128)rnow) ?
				(__u64)(rnow - (unsigned long long)span) :
				rnow;
			win_span_ns = seed_win_pkts > 0 ?
				(__u64)(seed_win_pkts - 1) *
				(__u64)seed_ewma_iat_us * 1000ULL : 0;
			snap_st.win_start_ns = seed_win_pkts > 0 ?
				(base >= win_span_ns ?
				 base - win_span_ns : base) : rnow;
			/* Snapshot is pre-audit state; suspect-resident flows bypass
			 * the epoch cache (tier1 suspect-first), so roll back promotion. */
			if (suspect_fd >= 0 &&
			    bpf_map_delete_elem(suspect_fd, &bench_key) != 0 &&
			    errno != ENOENT) {
				fprintf(stderr,
					"og_loader: cannot delete bench suspect_flow_map entry: %s\n",
					strerror(errno));
				retcode = 1;
				goto out;
			}
			if (!have_snapshot || flow_fd < 0 ||
			    bpf_map_update_elem(flow_fd, &bench_key,
						&snap_st, 0) != 0) {
				fprintf(stderr,
					"og_loader: cannot restore bench flow_table: %s\n",
					strerror(errno));
				retcode = 1;
				goto out;
			}
			if (lan_fd < 0 ||
			    bpf_map_update_elem(lan_fd, &bench_key,
						&seed_lan, 0) != 0) {
				fprintf(stderr,
					"og_loader: cannot restore bench lan_reply_map: %s\n",
					strerror(errno));
				retcode = 1;
				goto out;
			}
			if (egress_valid && eg_fd >= 0 &&
			    bpf_map_update_elem(eg_fd, &bench_key,
						&seed_eg, 0) != 0) {
				fprintf(stderr,
					"og_loader: cannot restore bench egress_reply_map: %s\n",
					strerror(errno));
				retcode = 1;
				goto out;
			}
			memset(&opts, 0, sizeof(opts));
			opts.sz = sizeof(opts);
			opts.data_in = pkt;
			opts.data_size_in = (__u32)bench_profile.pkt_len;
			opts.data_out = pkt_out;
			opts.data_size_out = (__u32)bench_profile.pkt_len;
			opts.repeat = (int)reseed_every;
			if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
				fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
					strerror(errno));
				retcode = 1;
				goto out;
			}
			ret = bpf_prog_test_run_opts(ld1.prog_fd, &opts);
			if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
				fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
					strerror(errno));
				retcode = 1;
				goto out;
			}
			if (ret != 0) {
				fprintf(stderr, "og_loader: bench test run failed: %s (%d)\n",
					ret < 0 ? strerror(-ret) : "unknown error", ret);
				retcode = 1;
				goto out;
			}
			delta_ns = (long long)(t1.tv_sec - t0.tv_sec) *
				1000000000LL +
				(long long)(t1.tv_nsec - t0.tv_nsec);
			if (delta_ns < 0)
				delta_ns = 0;
			acc_wall_ns += (__u64)delta_ns;
			acc_kernel_ns += (__u64)opts.duration *
				(__u64)reseed_every;
			last_retval = opts.retval;
		}
	} else {
		memset(&opts, 0, sizeof(opts));
		opts.sz = sizeof(opts);
		opts.data_in = pkt;
		opts.data_size_in = (__u32)bench_profile.pkt_len;
		opts.data_out = pkt_out;
		opts.data_size_out = (__u32)bench_profile.pkt_len;
		opts.repeat = (int)repeats;

		if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
			fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
				strerror(errno));
			retcode = 1;
			goto out;
		}
		ret = bpf_prog_test_run_opts(ld1.prog_fd, &opts);
		if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
			fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
				strerror(errno));
			retcode = 1;
			goto out;
		}
		if (ret != 0) {
			fprintf(stderr, "og_loader: bench test run failed: %s (%d)\n",
				ret < 0 ? strerror(-ret) : "unknown error", ret);
			retcode = 1;
			goto out;
		}
	}

	if (og_read_og_metrics_sum(metrics_fd, &after) != 0) {
		retcode = 1;
		goto out;
	}

	if (reseed_every > 0) {
		ret_val = last_retval;
		total_wall_ns = (long long)acc_wall_ns;
		kernel_ns_per_pkt = batch_total_pkts > 0 ?
			acc_kernel_ns / (__u64)batch_total_pkts : 0;
		wall_ns_per_pkt = batch_total_pkts > 0 ?
			(long long)((acc_wall_ns +
				(__u64)(batch_total_pkts / 2)) /
				(__u64)batch_total_pkts) : 0;
	} else {
		ret_val = opts.retval;
		kernel_duration = opts.duration;
		kernel_ns_per_pkt = kernel_duration;
		batch_total_pkts = repeats;
		total_wall_ns = (long long)(t1.tv_sec - t0.tv_sec) * 1000000000LL +
			(long long)(t1.tv_nsec - t0.tv_nsec);
		if (total_wall_ns < 0)
			total_wall_ns = 0;
		wall_ns_per_pkt = (total_wall_ns + repeats / 2) / repeats;
	}

	printf("{\"mode\":");
	og_print_json_string(stdout, mode);
	printf(",\"repeats\":%lld,\"duration_ns_per_pkt\":%lld,\"wall_ns_per_pkt\":%lld,\"kernel_duration_ns_per_pkt\":",
	       reseed_every > 0 ? batch_total_pkts : repeats,
	       wall_ns_per_pkt, wall_ns_per_pkt);
	if (reseed_every > 0)
		printf("%llu", (unsigned long long)kernel_ns_per_pkt);
	else if (kernel_duration > 0)
		printf("%u", kernel_duration);
	else
		printf("null");
	printf(",\"total_wall_ns\":%lld,\"ret_val\":%u",
	       total_wall_ns, ret_val);
	printf(",");
	og_print_obj_json(stdout, "tier1", &ld1);
	printf(",");
	og_print_obj_json(stdout, "tier2", &ld2);
	printf(",\"lan_rx\":null,\"tier1_fast_pass\":%llu,\"tier2_execs\":%llu,\"tier1_escalate_t2\":%llu,\"tail_call_failures\":%llu,\"model_loaded\":%s",
	       (unsigned long long)(after.tier1_fast_pass -
				    before.tier1_fast_pass),
	       (unsigned long long)(after.tier2_execs - before.tier2_execs),
	       (unsigned long long)(after.tier1_escalate_t2 -
				    before.tier1_escalate_t2),
	       (unsigned long long)(after.tail_call_failures -
				    before.tail_call_failures),
	       model_loaded ? "true" : "false");
	printf(",\"input_flows\":");
	if (input_flows_path)
		og_print_json_string(stdout, input_flows_path);
	else
		printf("null");
	printf(",\"bench_pkt_len\":%d,\"seeded_flow\":%s",
	       bench_profile.pkt_len,
	       seed_pkt_count > 0 ? "true" : "false");
	printf(",\"total_pkts\":%lld,\"reseed_every\":%lld,\"batches\":%lld,\"kernel_ns_per_pkt\":%llu,\"fast_path_cache_hits\":%llu,\"probabilistic_audits\":%llu,\"seed_win_pkts\":%lld,\"seed_epoch_id\":%lld,\"seed_cached_epoch\":%lld,\"seed_ewma_iat_us\":%lld,\"audit_mask\":%lld}\n",
	       batch_total_pkts, reseed_every, batches,
	       (unsigned long long)kernel_ns_per_pkt,
	       (unsigned long long)(after.fast_path_cache_hits -
				    before.fast_path_cache_hits),
	       (unsigned long long)(after.probabilistic_audits -
				    before.probabilistic_audits),
	       seed_win_pkts, seed_epoch, seed_cached_epoch,
	       seed_ewma_iat_us, (long long)cfg.fast_path_audit_mask);

out:
	og_unload_object(&ld2);
	og_unload_object(&ld1);
	return retcode;
}

struct og_ringbuf_ctx {
	FILE *out;
	FILE *out_csv;
	unsigned long long events;
	unsigned long long undersized_dropped;
};

static int og_ringbuf_cb(void *ctx, void *data, size_t size)
{
	struct og_ringbuf_ctx *rctx = (struct og_ringbuf_ctx *)ctx;
	const struct og_suspect_event *ev =
		(const struct og_suspect_event *)data;
	char src_ip[64];
	char dst_ip[64];
	int i;

	if (!rctx)
		return 0;
	/* Count undersized records instead of silently dropping them;
	 * well-formed records are handled identically to before. */
	if (size < sizeof(*ev)) {
		rctx->undersized_dropped++;
		return 0;
	}
	if ((!rctx->out && !rctx->out_csv) || !ev)
		return 0;

	og_format_flow_ip(ev->key.src_ip, ev->key.family, src_ip,
			  sizeof(src_ip));
	og_format_flow_ip(ev->key.dst_ip, ev->key.family, dst_ip,
			  sizeof(dst_ip));

	if (rctx->out) {
		fprintf(rctx->out, "{\"now_ns\":%llu,\"src_ip\":",
			(unsigned long long)ev->now_ns);
		og_print_json_string(rctx->out, src_ip);
		fprintf(rctx->out, ",\"dst_ip\":");
		og_print_json_string(rctx->out, dst_ip);
		fprintf(rctx->out,
			",\"src_port\":%u,\"dst_port\":%u,\"proto\":%u,\"features\":[",
			(unsigned int)ntohs(ev->key.src_port),
			(unsigned int)ntohs(ev->key.dst_port),
			(unsigned int)ev->key.proto);
		for (i = 0; i < 18; i++)
			fprintf(rctx->out, "%s%lld", i == 0 ? "" : ",",
				(long long)ev->features[i]);
		fprintf(rctx->out,
			"],\"expert_id\":%u,\"active_bank_idx\":%u,\"expert_scores\":[%d,%d,%d],\"final_verdict\":%u,\"disagreement_flag\":%u}\n",
			(unsigned int)ev->expert_id,
			(unsigned int)ev->active_bank_idx,
			(int)ev->expert_scores[0], (int)ev->expert_scores[1],
			(int)ev->expert_scores[2],
			(unsigned int)ev->final_verdict,
			(unsigned int)ev->disagreement_flag);
	}

	if (rctx->out_csv) {
		fprintf(rctx->out_csv,
			"%llu,%s,%s,%u,%u,%u,%u,%u,%u,%u,%d,%d,%d",
			(unsigned long long)ev->now_ns, src_ip, dst_ip,
			(unsigned int)ntohs(ev->key.src_port),
			(unsigned int)ntohs(ev->key.dst_port),
			(unsigned int)ev->key.proto,
			(unsigned int)ev->expert_id,
			(unsigned int)ev->active_bank_idx,
			(unsigned int)ev->final_verdict,
			(unsigned int)ev->disagreement_flag,
			(int)ev->expert_scores[0], (int)ev->expert_scores[1],
			(int)ev->expert_scores[2]);
		for (i = 0; i < 18; i++)
			fprintf(rctx->out_csv, ",%lld",
				(long long)ev->features[i]);
		fprintf(rctx->out_csv, "\n");
	}
	rctx->events++;
	return 0;
}

static long long og_remaining_ns(const struct timespec *deadline,
				 const struct timespec *now)
{
	__int128 diff_ns;

	if (now->tv_sec > deadline->tv_sec ||
	    (now->tv_sec == deadline->tv_sec &&
	     now->tv_nsec >= deadline->tv_nsec))
		return 0;
	diff_ns = (__int128)(deadline->tv_sec - now->tv_sec) * 1000000000LL +
		  (__int128)(deadline->tv_nsec - now->tv_nsec);
	if (diff_ns > 9000000000000000000LL)
		return 9000000000000000000LL;
	return (long long)diff_ns;
}

static int og_cmd_og_read_ringbuf(int argc, char **argv)
{
	const char *pin_dir = NULL;
	const char *out_path = NULL;
	const char *out_csv_path = NULL;
	const char *duration_text = NULL;
	double duration_s = 0.0;
	char *end = NULL;
	int fd;
	FILE *out = NULL;
	FILE *out_csv = NULL;
	struct og_ringbuf_ctx rctx;
	struct ring_buffer *rb = NULL;
	struct ring_buffer_opts ropts;
	struct timespec start_ts;
	struct timespec deadline;
	int poll_failed = 0;
	int i;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--duration") == 0 ||
		    strcmp(argv[i], "--duration-s") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			duration_text = argv[++i];
		} else if (strcmp(argv[i], "--out") == 0 ||
		    strcmp(argv[i], "--out-file") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			out_path = argv[++i];
		} else if (strcmp(argv[i], "--out-csv") == 0) {
			if (i + 1 >= argc) {
				og_usage(argv[0]);
				return 2;
			}
			out_csv_path = argv[++i];
		} else if (strncmp(argv[i], "--", 2) == 0 || pin_dir != NULL) {
			og_usage(argv[0]);
			return 2;
		} else {
			pin_dir = argv[i];
		}
	}

	if (pin_dir == NULL ||
	    (out_path == NULL && out_csv_path == NULL) ||
	    duration_text == NULL) {
		og_usage(argv[0]);
		return 2;
	}

	errno = 0;
	duration_s = strtod(duration_text, &end);
	if (errno != 0 || end == duration_text || end == NULL ||
	    !isfinite(duration_s) || duration_s < 0.0 ||
	    duration_s > 10000000000.0) {
		fprintf(stderr, "og_loader: invalid --duration '%s'\n",
			duration_text);
		return 2;
	}
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end != '\0') {
		fprintf(stderr, "og_loader: invalid --duration '%s'\n",
			duration_text);
		return 2;
	}

	fd = og_open_pinned(pin_dir, "suspect_ringbuf");
	if (fd < 0)
		return 1;

	if (out_path != NULL) {
		out = fopen(out_path, "a");
		if (!out) {
			fprintf(stderr,
				"og_loader: cannot open ringbuf output '%s': %s\n",
				out_path, strerror(errno));
			close(fd);
			return 1;
		}
	}

	if (out_csv_path != NULL) {
		out_csv = fopen(out_csv_path, "w");
		if (!out_csv) {
			fprintf(stderr,
				"og_loader: cannot open ringbuf csv output '%s': %s\n",
				out_csv_path, strerror(errno));
			if (out)
				fclose(out);
			close(fd);
			return 1;
		}
		if (fputs("now_ns,src_ip,dst_ip,src_port,dst_port,proto,expert_id,active_bank_idx,final_verdict,disagreement_flag,expert_score_0,expert_score_1,expert_score_2,feat_0,feat_1,feat_2,feat_3,feat_4,feat_5,feat_6,feat_7,feat_8,feat_9,feat_10,feat_11,feat_12,feat_13,feat_14,feat_15,feat_16,feat_17\n",
			  out_csv) == EOF) {
			fprintf(stderr,
				"og_loader: cannot write ringbuf csv header '%s': %s\n",
				out_csv_path, strerror(errno));
			fclose(out_csv);
			if (out)
				fclose(out);
			close(fd);
			return 1;
		}
	}

	memset(&rctx, 0, sizeof(rctx));
	rctx.out = out;
	rctx.out_csv = out_csv;
	rctx.events = 0;
	rctx.undersized_dropped = 0;

	memset(&ropts, 0, sizeof(ropts));
	ropts.sz = sizeof(ropts);
	rb = ring_buffer__new(fd, og_ringbuf_cb, &rctx, &ropts);
	if (!rb) {
		fprintf(stderr, "og_loader: cannot create ring buffer: %s\n",
			strerror(errno));
		if (out)
			fclose(out);
		if (out_csv)
			fclose(out_csv);
		close(fd);
		return 1;
	}

	if (clock_gettime(CLOCK_MONOTONIC, &start_ts) != 0) {
		fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
			strerror(errno));
		ring_buffer__free(rb);
		if (out)
			fclose(out);
		if (out_csv)
			fclose(out_csv);
		close(fd);
		return 1;
	}
	deadline = start_ts;
	{
		long long whole_s = (long long)duration_s;
		long long frac_ns =
			(long long)((duration_s - (double)whole_s) *
				    1000000000.0 +
				    0.5);

		deadline.tv_sec += (time_t)whole_s;
		deadline.tv_nsec += (long)frac_ns;
		if (deadline.tv_nsec >= 1000000000L) {
			deadline.tv_nsec -= 1000000000L;
			deadline.tv_sec += 1;
		}
	}

	for (;;) {
		struct timespec now_ts;
		long long remaining;
		long long timeout_ms;
		int ret;

		if (clock_gettime(CLOCK_MONOTONIC, &now_ts) != 0) {
			fprintf(stderr, "og_loader: clock_gettime failed: %s\n",
				strerror(errno));
			poll_failed = 1;
			break;
		}
		remaining = og_remaining_ns(&deadline, &now_ts);
		if (remaining <= 0)
			break;
		timeout_ms = (remaining + 999999LL) / 1000000LL;
		if (timeout_ms > 100)
			timeout_ms = 100;
		if (timeout_ms < 1)
			timeout_ms = 1;

		ret = ring_buffer__poll(rb, (int)timeout_ms);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "og_loader: ring buffer poll failed: %s (%d)\n",
				strerror(errno), ret);
			poll_failed = 1;
			break;
		}
	}

	ring_buffer__free(rb);
	if (out && fclose(out) != 0) {
		fprintf(stderr, "og_loader: cannot finish ringbuf output '%s': %s\n",
			out_path, strerror(errno));
		poll_failed = 1;
	}
	if (out_csv && fclose(out_csv) != 0) {
		fprintf(stderr,
			"og_loader: cannot finish ringbuf csv output '%s': %s\n",
			out_csv_path, strerror(errno));
		poll_failed = 1;
	}
	close(fd);

	if (poll_failed)
		return 1;

	printf("{\"events\":%llu,\"duration_s\":%g,\"out\":",
	       rctx.events, duration_s);
	if (out_path)
		og_print_json_string(stdout, out_path);
	else
		printf("null");
	printf(",\"out_csv\":");
	if (out_csv_path)
		og_print_json_string(stdout, out_csv_path);
	else
		printf("null");
	printf(",\"undersized_dropped\":%llu}\n", rctx.undersized_dropped);
	return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
	libbpf_set_print(og_libbpf_print);

	if (argc < 2) {
		og_usage(argv[0]);
		return 2;
	}

	if (strcmp(argv[1], "attach") == 0)
		return og_cmd_attach(argc, argv);
	if (strcmp(argv[1], "og-attach") == 0)
		return og_cmd_og_attach(argc, argv);
	if (strcmp(argv[1], "detach") == 0)
		return og_cmd_detach(argc, argv);
	if (strcmp(argv[1], "og-detach") == 0)
		return og_cmd_og_detach(argc, argv);
	if (strcmp(argv[1], "og-attach-host") == 0)
		return og_cmd_og_attach_host(argc, argv);
	if (strcmp(argv[1], "og-attach-vanilla-host") == 0)
		return og_cmd_og_attach_vanilla_host(argc, argv);
	if (strcmp(argv[1], "og-detach-host") == 0)
		return og_cmd_og_detach_host(argc, argv);
	if (strcmp(argv[1], "load-model") == 0)
		return og_cmd_load_model(argc, argv);
	if (strcmp(argv[1], "og-load-models") == 0 ||
	    strcmp(argv[1], "og-load-model") == 0)
		return og_cmd_og_load_models(argc, argv);
	if (strcmp(argv[1], "og-hot-swap") == 0)
		return og_cmd_og_hot_swap(argc, argv);
	if (strcmp(argv[1], "og-flip-bank") == 0)
		return og_cmd_og_flip_bank(argc, argv);
	if (strcmp(argv[1], "og-set-config") == 0)
		return og_cmd_og_set_config(argc, argv);
	if (strcmp(argv[1], "og-rotate-cms") == 0)
		return og_cmd_og_rotate_cms(argc, argv);
	if (strcmp(argv[1], "clear-flows") == 0 ||
	    strcmp(argv[1], "og-clear-flows") == 0)
		return og_cmd_clear_flows(argc, argv);
	if (strcmp(argv[1], "og-clear-state") == 0)
		return og_cmd_clear_state(argc, argv);
	if (strcmp(argv[1], "stats") == 0)
		return og_cmd_stats(argc, argv);
	if (strcmp(argv[1], "og-stats") == 0)
		return og_cmd_og_stats(argc, argv);
	if (strcmp(argv[1], "dump-flows") == 0 ||
	    strcmp(argv[1], "og-dump-flows") == 0)
		return og_cmd_dump_flows(argc, argv);
	if (strcmp(argv[1], "bench") == 0)
		return og_cmd_bench(argc, argv);
	if (strcmp(argv[1], "og-bench") == 0)
		return og_cmd_og_bench(argc, argv);
	if (strcmp(argv[1], "og-read-ringbuf") == 0)
		return og_cmd_og_read_ringbuf(argc, argv);

	og_usage(argv[0]);
	return 2;
}
