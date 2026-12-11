#define _GNU_SOURCE 1

/*
 * OrthoGuard-XDP userspace loader / inspector / benchmark driver.
 *
 * Subcommands:
 *   attach <ifname> <bpf_obj> <pin_dir> [--enforce 0|1] [--min-pkts N]
 *          [--victim-ip A.B.C.D] [--model model.csv] [--netns name-or-path]
 *   detach <ifname> <pin_dir> [--netns name-or-path]
 *   load-model <pin_dir> <model.csv> [--enforce 0|1] [--min-pkts N]
 *   clear-flows <pin_dir>
 *   stats <pin_dir>
 *   dump-flows <pin_dir> <out_csv>
 *   bench <bpf_obj> [--model model.csv] [--repeats N]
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

#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE (1U << 1)
#endif

#define OG_PIN_XDP_LINK "xdp_link"
#define OG_DEFAULT_MIN_PKTS 4
#define OG_BENCH_DEFAULT_REPEATS 100000LL
#define OG_LOG_CAPTURE_BYTES (4U * 1024U * 1024U)

static const char *const og_map_names[] = {
	"flow_table",
	"tree_nodes",
	"config_map",
	"metrics_map",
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
	size_t used;
	size_t avail;
	size_t copy_len;
	int n;

	(void)level;
	if (!format)
		return 0;

	n = vsnprintf(tmp, sizeof(tmp), format, ap);
	if (n < 0)
		return 0;
	tmp[sizeof(tmp) - 1] = '\0';

	fputs(tmp, stderr);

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

/* ------------------------------------------------------------------ */
/* Small utilities                                                    */
/* ------------------------------------------------------------------ */

static void og_usage(const char *prog)
{
	fprintf(stderr,
		"usage:\n"
		"  %s attach <ifname> <bpf_obj> <pin_dir> [--enforce 0|1] [--min-pkts N] [--victim-ip A.B.C.D] [--model model.csv] [--netns name-or-path]\n"
		"  %s detach <ifname> <pin_dir> [--netns name-or-path]\n"
		"  %s load-model <pin_dir> <model.csv> [--enforce 0|1] [--min-pkts N]\n"
		"  %s clear-flows <pin_dir>\n"
		"  %s stats <pin_dir>\n"
		"  %s dump-flows <pin_dir> <out_csv>\n"
		"  %s bench <bpf_obj> [--model model.csv] [--repeats N]\n",
		prog, prog, prog, prog, prog, prog, prog);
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
	if (inet_pton(AF_INET, text, &addr) != 1)
		return -1;
	memcpy(out_be, &addr, sizeof(addr));
	return 0;
}

static size_t og_percpu_stride(void)
{
	size_t sz = sizeof(struct xdp_metrics);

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

/* ------------------------------------------------------------------ */
/* model.csv parsing (shared by attach, load-model and bench)         */
/* ------------------------------------------------------------------ */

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
		size_t len;
		char *save = NULL;
		char *tok;
		long long vals[7];
		int ntok = 0;

		lineno++;
		len = strlen(line);
		while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
			line[--len] = '\0';
		if (len == 0)
			continue;

		if (first_line && strncmp(line, "node_id", 7) == 0) {
			first_line = 0;
			continue;
		}
		first_line = 0;

		for (tok = strtok_r(line, ",", &save); tok != NULL;
		     tok = strtok_r(NULL, ",", &save)) {
			if (ntok >= 7) {
				fprintf(stderr,
					"og_loader: %s:%d: too many fields\n",
					path, lineno);
				fclose(f);
				return -1;
			}
			if (og_parse_ll(tok, &vals[ntok]) != 0) {
				fprintf(stderr,
					"og_loader: %s:%d: bad integer field '%s'\n",
					path, lineno, tok);
				fclose(f);
				return -1;
			}
			ntok++;
		}
		if (ntok != 7) {
			fprintf(stderr,
				"og_loader: %s:%d: expected 7 fields, got %d\n",
				path, lineno, ntok);
			fclose(f);
			return -1;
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

static int og_write_config_fd(int fd, const struct og_config *cfg)
{
	__u32 k = 0;

	if (bpf_map_update_elem(fd, &k, cfg, 0) != 0) {
		fprintf(stderr, "og_loader: cannot write config_map: %s\n",
			strerror(errno));
		return -1;
	}
	return 0;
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
};

static int og_load_object(const char *path, struct og_loaded *ld)
{
	struct bpf_object_open_opts opts;
	struct bpf_prog_info info;
	__u32 info_len;
	int ret;

	memset(ld, 0, sizeof(*ld));
	ld->prog_fd = -1;
	ld->jited_prog_len = -1;
	ld->xlated_prog_len = -1;

	memset(&opts, 0, sizeof(opts));
	opts.sz = sizeof(opts);
	opts.kernel_log_level = 1;

	ld->obj = bpf_object__open_file(path, &opts);
	if (!ld->obj) {
		fprintf(stderr, "og_loader: cannot open BPF object '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	ret = bpf_object__load(ld->obj);
	if (ret != 0) {
		fprintf(stderr, "og_loader: cannot load BPF object '%s': %s (%d)\n",
			path, ret < 0 ? strerror(-ret) : "unknown error", ret);
		bpf_object__close(ld->obj);
		ld->obj = NULL;
		return -1;
	}

	bpf_object__for_each_program(ld->prog, ld->obj) {
		break;
	}
	if (!ld->prog) {
		fprintf(stderr, "og_loader: BPF object '%s' has no programs\n",
			path);
		bpf_object__close(ld->obj);
		ld->obj = NULL;
		return -1;
	}

	ld->prog_fd = bpf_program__fd(ld->prog);
	if (ld->prog_fd < 0) {
		fprintf(stderr, "og_loader: program has no fd in '%s'\n", path);
		bpf_object__close(ld->obj);
		ld->obj = NULL;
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
	int found = 0;
	long long processed = og_parse_processed_insns(&found);

	fprintf(out,
		"loaded prog=%s jited_prog_len=%lld xlated_prog_len=%lld nr_prog_insns=%llu verifier_processed_insns=%lld\n",
		name ? name : "?",
		ld->jited_prog_len, ld->xlated_prog_len, ld->nr_prog_insns,
		found ? processed : -1LL);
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
	__u32 victim_ip_be = 0;
	struct dt_node nodes[OG_MAX_TREE_NODES];
	int num_nodes = 0;
	struct og_loaded ld;
	unsigned int ifindex;
	struct bpf_map *map;
	size_t i;
	int tree_fd;
	int config_fd;
	struct og_config cfg;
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

	/*
	 * WSL2 may not auto-mount bpffs (/sys/fs/bpf is then an empty
	 * sysfs dir and mkdir fails with ENOENT). If /sys/fs/bpf is
	 * already bpffs (statfs magic match, e.g. inherited by this
	 * mount namespace), skip mount() entirely: mounting again
	 * would stack a private bpffs instance whose pins die with
	 * this process. Otherwise mount bpffs first; EBUSY/EINVAL
	 * mean it is already mounted.
	 */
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

	if (model_path != NULL) {
		map = bpf_object__find_map_by_name(ld.obj, "tree_nodes");
		if (!map) {
			fprintf(stderr,
				"og_loader: --model given but object has no tree_nodes map\n");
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

	/* Unlink only the known pin names inside pin_dir. */
	for (i = 0; i < sizeof(og_map_names) / sizeof(og_map_names[0]); i++) {
		if (og_join_path(path, sizeof(path), pin_dir,
				 og_map_names[i]) == 0)
			unlink(path);
	}
	if (og_join_path(path, sizeof(path), pin_dir, OG_PIN_XDP_LINK) == 0)
		unlink(path);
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
	struct og_config cfg;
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

static int og_cmd_clear_flows(int argc, char **argv)
{
	const char *pin_dir;
	int flow_fd;
	int metrics_fd;
	struct flow_key *keys = NULL;
	struct flow_key cur;
	struct flow_key nxt;
	size_t nkeys = 0;
	size_t cap = 0;
	int have_cur = 0;
	size_t i;
	int failures = 0;
	int ncpus;
	size_t stride;
	size_t val_sz;
	unsigned char *vals;
	__u32 k = 0;

	if (argc != 3) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = argv[2];

	flow_fd = og_open_pinned(pin_dir, "flow_table");
	if (flow_fd < 0)
		return 1;
	metrics_fd = og_open_pinned(pin_dir, "metrics_map");
	if (metrics_fd < 0) {
		close(flow_fd);
		return 1;
	}

	/* Collect first, then delete: no mutation during iteration. */
	for (;;) {
		int r = bpf_map_get_next_key(flow_fd,
					     have_cur ? (void *)&cur : NULL,
					     &nxt);
		if (r != 0)
			break;
		if (nkeys == cap) {
			size_t new_cap = cap == 0 ? 64 : cap * 2;
			struct flow_key *grown =
				realloc(keys, new_cap * sizeof(*keys));

			if (!grown) {
				fprintf(stderr, "og_loader: out of memory\n");
				free(keys);
				close(flow_fd);
				close(metrics_fd);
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
		if (bpf_map_delete_elem(flow_fd, &keys[i]) != 0) {
			fprintf(stderr, "og_loader: cannot delete flow: %s\n",
				strerror(errno));
			failures++;
		}
	}
	free(keys);

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "og_loader: cannot determine CPU count\n");
		close(flow_fd);
		close(metrics_fd);
		return 1;
	}
	stride = og_percpu_stride();
	val_sz = stride * (size_t)ncpus;
	vals = calloc(1, val_sz);
	if (!vals) {
		fprintf(stderr, "og_loader: out of memory\n");
		close(flow_fd);
		close(metrics_fd);
		return 1;
	}
	/* One all-zero percpu update zeroes every CPU slot at key 0. */
	if (bpf_map_update_elem(metrics_fd, &k, vals, 0) != 0) {
		fprintf(stderr, "og_loader: cannot zero metrics_map: %s\n",
			strerror(errno));
		failures++;
	}
	free(vals);

	close(flow_fd);
	close(metrics_fd);
	return failures != 0 ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* stats                                                              */
/* ------------------------------------------------------------------ */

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
	}

	printf("{\"rx_pkts\":%llu,\"pass_pkts\":%llu,\"drop_pkts\":%llu,\"flow_creates\":%llu,\"flow_evals\":%llu,\"bypass_pkts\":%llu}\n",
	       (unsigned long long)total.rx_pkts,
	       (unsigned long long)total.pass_pkts,
	       (unsigned long long)total.drop_pkts,
	       (unsigned long long)total.flow_creates,
	       (unsigned long long)total.flow_evals,
	       (unsigned long long)total.bypass_pkts);

	free(vals);
	close(metrics_fd);
	return 0;
}

/* ------------------------------------------------------------------ */
/* dump-flows                                                         */
/* ------------------------------------------------------------------ */

static int og_cmd_dump_flows(int argc, char **argv)
{
	const char *pin_dir;
	const char *out_path;
	int flow_fd;
	FILE *out;
	struct flow_key cur;
	struct flow_key nxt;
	int have_cur = 0;

	if (argc != 4) {
		og_usage(argv[0]);
		return 2;
	}
	pin_dir = argv[2];
	out_path = argv[3];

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
		"src_ip,dst_ip,src_port,dst_port,proto,pkt_count,byte_count,mean_pkt_len,min_pkt_len,max_pkt_len,duration_us,mean_iat_us,min_iat_us,max_iat_us,syn_cnt,psh_cnt,ack_cnt,verdict,eval_count\n");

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

		if (bpf_map_lookup_elem(flow_fd, &cur, &st) != 0)
			continue;

		og_compute_features(&st, feat);
		og_format_ip_be32(cur.src_ip, src_ip, sizeof(src_ip));
		og_format_ip_be32(cur.dst_ip, dst_ip, sizeof(dst_ip));

		fprintf(out,
			"%s,%s,%u,%u,%u,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%u,%u\n",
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
			(unsigned int)st.eval_count);
	}

	if (fclose(out) != 0) {
		fprintf(stderr, "og_loader: cannot finish flows output '%s': %s\n",
			out_path, strerror(errno));
		close(flow_fd);
		return 1;
	}
	close(flow_fd);
	return 0;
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

static void og_build_bench_packet(unsigned char pkt[54])
{
	unsigned char pseudo[12];
	uint32_t sum;

	memset(pkt, 0, 54);

	/* Ethernet: dst 00:11:22:33:44:55, src 66:77:88:99:aa:bb. */
	pkt[0] = 0x00; pkt[1] = 0x11; pkt[2] = 0x22;
	pkt[3] = 0x33; pkt[4] = 0x44; pkt[5] = 0x55;
	pkt[6] = 0x66; pkt[7] = 0x77; pkt[8] = 0x88;
	pkt[9] = 0x99; pkt[10] = 0xaa; pkt[11] = 0xbb;
	og_put16be(pkt + 12, 0x0800U);

	/* IPv4 header at offset 14: 10.10.1.2 -> 10.10.2.2, proto TCP. */
	pkt[14] = 0x45;
	pkt[15] = 0x00;
	og_put16be(pkt + 16, 40U);
	og_put16be(pkt + 18, 0x1234U);
	og_put16be(pkt + 20, 0U);
	pkt[22] = 64;
	pkt[23] = 6;
	pkt[24] = 0; pkt[25] = 0;
	pkt[26] = 10; pkt[27] = 10; pkt[28] = 1; pkt[29] = 2;
	pkt[30] = 10; pkt[31] = 10; pkt[32] = 2; pkt[33] = 2;
	sum = og_csum_add(pkt + 14, 20);
	og_put16be(pkt + 24, og_csum_fold(sum));

	/* TCP header at offset 34: 49152 -> 8080, SYN|ACK, seq=ack=1. */
	og_put16be(pkt + 34, 49152U);
	og_put16be(pkt + 36, 8080U);
	og_put32be(pkt + 38, 1U);
	og_put32be(pkt + 42, 1U);
	pkt[46] = 0x50;
	pkt[47] = 0x12;
	og_put16be(pkt + 48, 65535U);
	pkt[50] = 0; pkt[51] = 0;
	pkt[52] = 0; pkt[53] = 0;

	memcpy(pseudo, pkt + 26, 8);
	pseudo[8] = 0;
	pseudo[9] = 6;
	og_put16be(pseudo + 10, 20U);
	sum = og_csum_add(pseudo, sizeof(pseudo));
	sum += og_csum_add(pkt + 34, 20);
	og_put16be(pkt + 50, og_csum_fold(sum));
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
	struct og_config cfg;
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

	tree_map = bpf_object__find_map_by_name(ld.obj, "tree_nodes");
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
				"og_loader: warning: --model ignored, object has no tree_nodes map\n");
		}
	}

	if (config_map) {
		int config_fd = bpf_map__fd(config_map);

		memset(&cfg, 0, sizeof(cfg));
		cfg.enforce_mode = 0;
		cfg.min_pkts_to_eval = OG_DEFAULT_MIN_PKTS;
		if (og_parse_be32_ipv4("10.10.2.2", &victim_ip_be) == 0)
			cfg.victim_ip_be = victim_ip_be;
		cfg.tree_loaded = model_loaded ? 1 : 0;
		if (config_fd < 0 || og_write_config_fd(config_fd, &cfg) != 0) {
			og_unload_object(&ld);
			return 1;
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
	if (strcmp(argv[1], "detach") == 0)
		return og_cmd_detach(argc, argv);
	if (strcmp(argv[1], "load-model") == 0)
		return og_cmd_load_model(argc, argv);
	if (strcmp(argv[1], "clear-flows") == 0)
		return og_cmd_clear_flows(argc, argv);
	if (strcmp(argv[1], "stats") == 0)
		return og_cmd_stats(argc, argv);
	if (strcmp(argv[1], "dump-flows") == 0)
		return og_cmd_dump_flows(argc, argv);
	if (strcmp(argv[1], "bench") == 0)
		return og_cmd_bench(argc, argv);

	og_usage(argv[0]);
	return 2;
}
